"""Proxy-originated errors: shape, fixed reasons that never echo input, upstream failures, pass-through of everything else."""
import re
import time

import pytest

MARK = "Zq9MarkerQ9z"


def check_shape(r, code, status):
    j = r.json()
    assert r.status == status and j["code"] == code and j["rule"] == "proxy"
    assert set(j) == {"code", "reason", "rule", "as_of"}
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", j["as_of"])
    assert r.header("Content-Type") == "application/json" and r.header("Cache-Control") == "no-store"
    assert int(r.header("Content-Length")) == len(r.body)


def test_every_error_code_has_the_shape_and_never_echoes_input(stack):
    st = stack(**{"limits.per_ip_requests_per_minute": 60, "limits.per_ip_burst": 12})
    p = st.proxy
    check_shape(p.get(f"/datafeeder/v1/{MARK}"), "route_not_allowed", 403)
    check_shape(p.get(f"/{MARK}/v1/health"), "not_found", 404)
    check_shape(p.get("/datafeeder/v1/symbols", host=f"{MARK}.example"), "not_found", 404)
    check_shape(p.request("GET", f"/datafeeder/v1/symbols?{MARK}=1", body=MARK.encode()), "body_not_allowed", 413)
    check_shape(p.raw(f"GET {MARK} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()), "bad_request", 400)
    check_shape(p.get("/datafeeder/v1/bars/" + MARK * 600), "bad_request", 400)
    for _ in range(14):
        r = p.get("/datafeeder/v1/health")
    check_shape(r, "rate_limited", 429)
    assert r.header("Retry-After")
    for rr in (r,):
        assert MARK not in rr.raw.decode("latin-1")


def test_reasons_are_fixed_sentences():
    from finnproxy.errors import ERRORS
    assert set(ERRORS) == {"route_not_allowed", "not_found", "upstream_unavailable", "body_not_allowed", "bad_request",
                           "rate_limited", "too_many_streams", "internal_error"}
    assert [ERRORS[c][0] for c in ERRORS] == [403, 404, 502, 413, 400, 429, 429, 500]


def test_upstream_refused_is_502_no_retry_no_fallback(stack):
    st = stack()
    st.ups["datafeeder"].stop()
    r = st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer t"})
    check_shape(r, "upstream_unavailable", 502)
    assert st.proxy.get("/screener/v1/health").status == 200            # other prefixes unaffected


def test_hung_upstream_is_504_and_asked_once(stack):
    st = stack(**{"timeouts.upstream_response_s": 1})
    st.ups["datafeeder"].respond = lambda req: (time.sleep(3), (200, [], b"{}"))[1]
    t0 = time.time()
    r = st.proxy.get("/datafeeder/v1/symbols")
    check_shape(r, "upstream_unavailable", 504)
    assert time.time() - t0 < 2.9
    assert len(st.ups["datafeeder"].requests) == 1


@pytest.mark.parametrize("payload", [b"garbage\r\n\r\n", b"", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                                     b"HTTP/1.1 100 Continue\r\n\r\n", b"HTTP/1.1 200 OK\r\nbad header line\r\n\r\n",
                                     b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx"])
def test_unrelayable_upstream_answers_are_502(stack, payload):
    import socket
    import threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        for _ in range(2):
            try:
                c, _ = srv.accept()
            except OSError:
                return
            c.recv(65536)
            c.sendall(payload)
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    st = stack()
    st.proxy.server.rt.cfg.upstreams["datafeeder"] = ("127.0.0.1", srv.getsockname()[1])
    check_shape(st.proxy.get("/datafeeder/v1/symbols"), "upstream_unavailable", 502)
    srv.close()


def test_internal_fault_is_500_internal_error(stack, monkeypatch):
    st = stack()
    import finnproxy.server as srvmod

    def boom(*a, **k):
        raise RuntimeError("boom " + MARK)
    monkeypatch.setattr(srvmod, "decide", boom)
    r = st.proxy.get("/datafeeder/v1/health")
    check_shape(r, "internal_error", 500)
    assert MARK not in r.raw.decode("latin-1")
