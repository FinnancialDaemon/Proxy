"""TLS only (P3): plaintext gets no answer, minimum version, ALPN, certificate swap on reload, a failed reload keeps the old pair."""
import logging
import shutil
import socket
import ssl

import pytest

from harness import ProxyHarness, Stack, wait_for
from pki import make_pki


def peer_der(h: ProxyHarness) -> bytes:
    s = h.connect()
    try:
        return s.getpeercert(binary_form=True)
    finally:
        s.close()


def test_plaintext_http_gets_no_http_response(stack):
    st = stack()
    s = socket.create_connection(("127.0.0.1", st.proxy.port), timeout=3)
    s.sendall(b"GET /datafeeder/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
    try:
        data = s.recv(4096)
    except (ConnectionError, TimeoutError):
        data = b""
    s.close()
    assert b"HTTP/" not in data and st.seen() == {}


def test_alpn_http11_only_and_tls_version_floor(stack):
    st = stack()
    s = st.proxy.connect()
    assert s.selected_alpn_protocol() == "http/1.1" and s.version() in ("TLSv1.2", "TLSv1.3")
    s.close()


def test_min_version_13_refuses_tls12_clients(stack):
    st = stack(**{"tls.min_version": "1.3"})
    c = st.proxy.ctx()
    c.maximum_version = ssl.TLSVersion.TLSv1_2
    raw = socket.create_connection(("127.0.0.1", st.proxy.port), timeout=3)
    with pytest.raises(ssl.SSLError):
        c.wrap_socket(raw, server_hostname="localhost")
    raw.close()
    ok = st.proxy.connect()
    assert ok.version() == "TLSv1.3"
    ok.close()


def test_tls_1_1_is_refused(stack):
    st = stack()
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.load_verify_locations(str(st.proxy.ca))
    try:
        c.minimum_version = ssl.TLSVersion.TLSv1
        c.maximum_version = ssl.TLSVersion.TLSv1_1
    except (ValueError, ssl.SSLError):
        pytest.skip("this OpenSSL cannot offer TLS 1.1 at all")
    raw = socket.create_connection(("127.0.0.1", st.proxy.port), timeout=3)
    with pytest.raises((ssl.SSLError, OSError)):
        c.wrap_socket(raw, server_hostname="localhost")
    raw.close()


def test_a_client_that_does_not_trust_the_ca_cannot_connect(stack):
    st = stack()
    raw = socket.create_connection(("127.0.0.1", st.proxy.port), timeout=3)
    with pytest.raises(ssl.SSLError):
        ssl.create_default_context().wrap_socket(raw, server_hostname="localhost")
    raw.close()


def test_reload_swaps_certificate_and_bad_reload_keeps_old(tmp_path, caplog):
    pki = make_pki(tmp_path / "pki", leaf="hub")
    stk = Stack(tmp_path, pki=pki)
    try:
        h = stk.proxy
        before = peer_der(h)
        make_pki(tmp_path / "pki", leaf="new")
        shutil.copy(tmp_path / "pki" / "new.crt", h.crt)
        shutil.copy(tmp_path / "pki" / "new.key", h.key)
        h.key.chmod(0o600)
        assert h.server.reload() is True
        after = peer_der(h)
        assert after != before and h.get("/datafeeder/v1/health").status == 200
        # a bad reload keeps the pair in use and logs exactly one fixed line
        h.crt.write_text("not a certificate")
        caplog.clear()
        with caplog.at_level(logging.DEBUG, logger="finnproxy"):
            assert h.server.reload() is False
        assert [r.getMessage() for r in caplog.records] == ["reload_failed"]
        assert peer_der(h) == after and h.get("/datafeeder/v1/health").status == 200
    finally:
        stk.stop()


def test_reload_applies_new_limits_but_not_a_new_listen_address(tmp_path):
    from cfgfix import to_toml
    stk = Stack(tmp_path)
    try:
        h = stk.proxy
        c = dict(h.conf)
        c["limits"] = {**c["limits"], "per_ip_burst": 1,
                       "per_ip_requests_per_minute": 60}
        h.cfg_path.write_text(to_toml(c))
        assert h.server.reload()
        assert [h.get("/datafeeder/v1/health").status for _ in range(2)] == [200, 429]
        c["listen"] = {**c["listen"], "port": c["listen"]["port"] + 1}
        h.cfg_path.write_text(to_toml(c))
        assert h.server.reload() is False
    finally:
        stk.stop()


def test_client_certificate_required_when_configured(tmp_path):
    pki = make_pki(tmp_path / "pki", leaf="hub")
    crt, key, ca = make_pki(tmp_path / "pki", leaf="client")
    stk = Stack(tmp_path, pki=pki, **{"tls.client_ca_file": str(ca)})
    try:
        h = stk.proxy
        s = h.connect()
        s.sendall(b"GET /datafeeder/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        try:
            data = s.recv(4096)
        except (ssl.SSLError, ConnectionError):
            data = b""
        s.close()
        assert b"200" not in data
        c = h.ctx()
        c.load_cert_chain(str(crt), str(key))
        s = c.wrap_socket(socket.create_connection(("127.0.0.1", h.port), timeout=3), server_hostname="localhost")
        s.sendall(b"GET /datafeeder/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert b" 200 " in s.recv(4096)
        s.close()
    finally:
        stk.stop()
