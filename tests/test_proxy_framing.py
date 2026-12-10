"""Framing, bodies and the three POSTs (caps checked on size only; the services validate content)."""
import pytest

from finnproxy import allowlist as al


@pytest.fixture
def st(stack):
    return stack()


def raw(st, text: bytes):
    return st.proxy.raw(text)


H = b"Host: localhost\r\n"


def test_transfer_encoding_chunked_is_400(st):
    r = raw(st, b"POST /screener/v1/ticker-requests HTTP/1.1\r\n" + H + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
    assert r.status == 400 and r.json()["code"] == "bad_request" and st.seen() == {}


def test_two_content_lengths_is_400(st):
    r = raw(st, b"POST /screener/v1/ticker-requests HTTP/1.1\r\n" + H + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}")
    assert r.status == 400 and st.seen() == {}


@pytest.mark.parametrize("cl", [b"-1", b"1,1", b"abc", b"0x10", b"1 2"])
def test_bad_content_length_is_400(st, cl):
    r = raw(st, b"POST /screener/v1/ticker-requests HTTP/1.1\r\n" + H + b"Content-Length: " + cl + b"\r\n\r\n{}")
    assert r.status == 400 and st.seen() == {}


def test_expect_continue_is_400_and_no_100_is_sent(st):
    r = raw(st, b"POST /screener/v1/ticker-requests HTTP/1.1\r\n" + H + b"Expect: 100-continue\r\nContent-Length: 2\r\n\r\n{}")
    assert r.status == 400 and b"100 Continue" not in r.raw and st.seen() == {}
    r = raw(st, b"GET /datafeeder/v1/health HTTP/1.1\r\n" + H + b"Expect: whatever\r\n\r\n")
    assert r.status == 400


@pytest.mark.parametrize("line", [
    b"GET /datafeeder/v1/health\r\n", b"GET /datafeeder/v1/health HTTP/2.0\r\n", b"GET  /datafeeder/v1/health HTTP/1.1\r\n",
    b"GET /datafeeder/v1/health HTTP/1.1 x\r\n", b"GARBAGE\r\n", b"GET http://localhost/datafeeder/v1/health HTTP/1.1\r\n",
    b"GET * HTTP/1.1\r\n", b"CONNECT localhost:443 HTTP/1.1\r\n",
])
def test_malformed_request_lines(st, line):
    r = raw(st, line + H + b"\r\n")
    assert r.status in (400, 403) and r.json()["rule"] == "proxy" and st.seen() == {}


def test_very_long_request_line_is_400(st):
    r = raw(st, b"GET /datafeeder/v1/bars/" + b"A" * 70000 + b" HTTP/1.1\r\n" + H + b"\r\n")
    assert r.status == 400
    r = st.proxy.get("/datafeeder/v1/bars/" + "A" * 5000)
    assert r.status == 400 and st.seen() == {}


def test_oversize_headers_and_query_are_400(st):
    r = st.proxy.get("/datafeeder/v1/symbols", headers={"X-Big": "a" * 9000})
    assert r.status == 400
    r = st.proxy.get("/datafeeder/v1/symbols?q=" + "a" * 2100)
    assert r.status == 400 and st.seen() == {}


def test_duplicate_host_and_missing_host(st):
    r = raw(st, b"GET /datafeeder/v1/health HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n")
    assert r.status == 400
    r = raw(st, b"GET /datafeeder/v1/health HTTP/1.1\r\n\r\n")
    assert r.status == 404 and r.json()["code"] == "not_found"
    assert st.seen() == {}


@pytest.mark.parametrize("host,ok", [("localhost", True), ("LOCALHOST", True), ("localhost:8443", True), ("127.0.0.1:1", True),
                                      ("evil.example", False), ("localhost.evil", False), ("", False)])
def test_host_must_match_server_names(st, host, ok):
    r = st.proxy.get("/datafeeder/v1/health", host=host)
    assert (r.status == 200) == ok
    if not ok:
        assert r.status == 404


def test_body_on_a_get_is_413(st):
    r = st.proxy.request("GET", "/datafeeder/v1/symbols", body=b"x")
    assert r.status == 413 and r.json()["code"] == "body_not_allowed" and st.seen() == {}


@pytest.mark.parametrize("rid,path,cap", [("SC9", "/screener/v1/ticker-requests", 256), ("DS2", "/desk/v1/submissions", 256),
                                           ("EH5", "/eventhub/v1/cursor", 1024)])
def test_post_caps_exact_byte(st, rid, path, cap):
    ok = st.proxy.request("POST", path, body=b"x" * cap, headers={"Content-Type": "application/json"})
    assert ok.status == 200
    over = st.proxy.request("POST", path, body=b"x" * (cap + 1), headers={"Content-Type": "application/json"})
    assert over.status == 413 and over.json()["code"] == "body_not_allowed"
    assert len(st.seen()[al.BY_ID[rid].prefix.lstrip("/")]) == 1          # only the first reached the daemon


@pytest.mark.parametrize("path", ["/screener/v1/ticker-requests", "/desk/v1/submissions", "/eventhub/v1/cursor"])
def test_post_without_body_or_zero_length_is_413(st, path):
    assert st.proxy.request("POST", path).status == 413
    assert st.proxy.request("POST", path, body=b"").status == 413
    assert st.seen() == {}


def test_post_body_shorter_than_declared_is_400(st):
    r = raw(st, b"POST /desk/v1/submissions HTTP/1.1\r\n" + H + b"Content-Length: 50\r\n\r\n{}")
    assert r.status == 400 and st.seen() == {}


def test_only_the_three_posts_cross_with_their_body(st):
    body = b'{"symbol": "XYZ"}'
    st.proxy.request("POST", "/screener/v1/ticker-requests", body=body, headers={"Content-Type": "application/json"})
    st.proxy.request("POST", "/desk/v1/submissions", body=body, headers={"Content-Type": "application/json"})
    st.proxy.request("POST", "/eventhub/v1/cursor", body=b'{"last_id": 5}', headers={"Content-Type": "application/json"})
    assert [r["body"] for r in st.ups["screener"].requests] == [body]
    assert [r["body"] for r in st.ups["desk"].requests] == [body]
    assert [r["body"] for r in st.ups["eventhub"].requests] == [b'{"last_id": 5}']
    for path in ("/eventhub/v1/events", "/desk/v1/submissions/" + "123e4567-e89b-12d3-a456-426614174000", "/registrar/v1/theses",
                 "/predictor/v1/scores", "/predictor/v1/scores/t1", "/predictor/v1/models",
                 "/datafeeder/v1/bars/NVDA", "/newsfeeder/v1/news", "/screener/v1/ideas", "/eventhub/v1/watch"):
        assert st.proxy.request("POST", path, body=b"{}").status == 403
    assert sum(len(u.requests) for u in st.ups.values()) == 3


def test_one_request_per_connection_connection_close(st):
    r = st.proxy.get("/datafeeder/v1/health")
    assert r.header("Connection") == "close"
