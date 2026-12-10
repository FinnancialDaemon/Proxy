"""Per-address limits end to end, including the P11 lockout (owner numbers here are TEST values)."""
import time

import pytest

from harness import wait_for

TOKENS = {"df_ana": ("ana", "datafeeder"), "nf_ana": ("ana", "newsfeeder")}


def test_sixth_401_in_the_window_is_refused_without_reaching_the_daemon(stack):
    st = stack(tokens=TOKENS)
    for i in range(5):
        r = st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer wrong"})
        assert r.status == 401 and r.json()["code"] == "unauthorized"          # the service's own answer, unchanged
    n = len(st.ups["datafeeder"].requests)
    r = st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer df_ana"})   # even a valid token is held back
    assert r.status == 429 and r.json()["code"] == "rate_limited" and r.json()["rule"] == "proxy"
    assert int(r.header("Retry-After")) >= 1
    assert len(st.ups["datafeeder"].requests) == n
    # any service is held back for that address, health included
    assert st.proxy.get("/eventhub/v1/health").status == 429


def test_401_from_any_service_counts_toward_the_same_address(stack):
    st = stack(tokens=TOKENS)
    for _ in range(3):
        st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer nf_ana"})     # a token of another service
    for _ in range(2):
        st.proxy.get("/screener/v1/ideas")                                                      # no token at all
    assert st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer df_ana"}).status == 429


def test_success_and_non_401_errors_do_not_count(stack):
    st = stack(tokens=TOKENS)
    st.ups["screener"].respond = lambda req: (403, [], b'{"code":"forbidden"}')
    for _ in range(12):
        assert st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer df_ana"}).status == 200
        assert st.proxy.get("/screener/v1/ideas").status == 403
    assert st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer df_ana"}).status == 200


def test_block_ends_with_the_window(stack):
    st = stack(tokens=TOKENS, **{"limits.auth_failure_window_s": 1})
    for _ in range(5):
        st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer x"})
    assert st.proxy.get("/datafeeder/v1/health").status == 429
    assert wait_for(lambda: st.proxy.get("/datafeeder/v1/health").status == 200, timeout=4)


def test_refused_requests_do_not_count_as_401(stack):
    st = stack(tokens=TOKENS)
    for _ in range(12):
        assert st.proxy.get("/datafeeder/v1/levels").status == 403
    assert st.proxy.get("/datafeeder/v1/health").status == 200


def test_second_address_unaffected(stack):
    """A second source address: ::1 is not available everywhere, so use the lockout table directly through the server."""
    st = stack(tokens=TOKENS)
    srv = st.proxy.server.rt
    for _ in range(5):
        st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer x"})
    assert srv.lockout.blocked("127.0.0.1") > 0 and srv.lockout.blocked("127.0.0.2") == 0
    srv.lockout.note_401("127.0.0.2")
    assert srv.lockout.blocked("127.0.0.2") == 0


def test_request_rate_burst_then_429_with_retry_after(stack):
    st = stack(**{"limits.per_ip_requests_per_minute": 60, "limits.per_ip_burst": 3})
    codes = [st.proxy.get("/datafeeder/v1/health").status for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[3:] == [429, 429]
    r = st.proxy.get("/datafeeder/v1/health")
    assert r.json()["code"] == "rate_limited" and int(r.header("Retry-After")) >= 1


def test_per_address_connection_cap_is_429_total_cap_closes(stack):
    st = stack(**{"limits.max_connections_per_ip": 2, "limits.max_connections_total": 3})
    held = [st.proxy.connect() for _ in range(2)]          # idle, handshaken connections hold their slots
    time.sleep(0.2)
    r = st.proxy.get("/datafeeder/v1/health")
    assert r.status == 429 and r.json()["code"] == "rate_limited"
    for s in held:
        s.close()
    assert wait_for(lambda: st.proxy.get("/datafeeder/v1/health").status == 200)


def test_total_connection_cap_drops_before_tls(stack):
    import socket
    st = stack(**{"limits.max_connections_per_ip": 5, "limits.max_connections_total": 2})
    held = [st.proxy.connect() for _ in range(2)]
    time.sleep(0.2)
    s = socket.create_connection(("127.0.0.1", st.proxy.port), timeout=3)
    s.sendall(b"\x16\x03\x01")
    s.settimeout(3)
    try:
        assert s.recv(10) == b""
    except ConnectionError:
        pass
    for h in held:
        h.close()


def test_counters_hold_no_data_beyond_address_numbers(stack):
    st = stack(tokens=TOKENS)
    st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer secretvalue"})
    rt = st.proxy.server.rt
    blob = repr(rt.lockout._state) + repr(rt.rate._b) + repr(rt.conns._by) + repr(rt.streams._by)
    assert "secretvalue" not in blob and "/v1" not in blob
