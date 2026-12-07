"""Header and body scrubbing: only the allow-listed request headers cross; responses lose only hop-by-hop headers and Server."""
import pytest


@pytest.fixture
def st(stack):
    return stack()


def hdrs(st, name):
    return {k.lower(): v for k, v in st.ups[name].requests[-1]["headers"]}


def test_only_allow_listed_request_headers_reach_the_daemon(st):
    st.proxy.get("/datafeeder/v1/symbols", headers={
        "Authorization": "Bearer t", "Accept": "application/json", "Cookie": "s=1", "X-Forwarded-For": "6.6.6.6", "Origin": "http://x",
        "Referer": "http://x", "User-Agent": "ua", "Content-Type": "text/plain", "Last-Event-ID": "5", "X-Custom": "1",
        "Forwarded": "for=1.1.1.1", "X-Real-IP": "1.1.1.1", "Proxy-Authorization": "x", "TE": "trailers", "Upgrade": "websocket",
        "Accept-Encoding": "gzip", "If-None-Match": "x", "Range": "bytes=0-1"})
    h = hdrs(st, "datafeeder")
    assert set(h) == {"host", "authorization", "accept", "connection"}
    assert h["host"].startswith("127.0.0.1:") and h["connection"] == "close"
    assert h["authorization"] == "Bearer t" and h["accept"] == "application/json"


def test_content_type_only_on_the_three_posts_last_event_id_only_on_eh2(st):
    st.proxy.request("POST", "/desk/v1/submissions", body=b"{}", headers={"Content-Type": "application/json", "Last-Event-ID": "9"})
    h = hdrs(st, "desk")
    assert h["content-type"] == "application/json" and "last-event-id" not in h and h["content-length"] == "2"
    st.ups["eventhub"].stream_script = lambda w, req: None
    st.proxy.get("/eventhub/v1/events/stream", headers={"Last-Event-ID": "42", "Content-Type": "x", "Cookie": "a=b"})
    h = hdrs(st, "eventhub")
    assert h["last-event-id"] == "42" and "content-type" not in h and "cookie" not in h
    st.proxy.get("/eventhub/v1/events", headers={"Last-Event-ID": "42"})
    assert "last-event-id" not in hdrs(st, "eventhub")


def test_duplicate_authorization_is_400_accept_is_joined(st):
    r = st.proxy.raw(b"GET /datafeeder/v1/symbols HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n")
    assert r.status == 400 and st.seen() == {}
    st.proxy.raw(b"GET /datafeeder/v1/symbols HTTP/1.1\r\nHost: localhost\r\nAccept: a/b\r\nAccept: c/d\r\n\r\n")
    assert hdrs(st, "datafeeder")["accept"] == "a/b, c/d"


def test_obs_fold_in_a_forwarded_header_is_refused(st):
    r = st.proxy.raw(b"GET /datafeeder/v1/symbols HTTP/1.1\r\nHost: localhost\r\nAccept: a/b\r\n  injected: 1\r\n\r\n")
    assert r.status == 400 and st.seen() == {}


def test_proxy_adds_no_forwarding_headers_and_no_client_address(st):
    st.proxy.get("/datafeeder/v1/symbols", headers={"Authorization": "Bearer t"})
    assert not any(b"127.0.0.1" in v.encode() and k.lower() != "host" for k, v in st.ups["datafeeder"].requests[-1]["headers"])


def test_upstream_response_never_rewritten_no_compression_no_redirect_follow(st):
    st.ups["datafeeder"].respond = lambda req: (302, [("Location", "http://169.254.169.254/")], b"")
    r = st.proxy.get("/datafeeder/v1/symbols")
    assert r.status == 302 and r.header("Location") == "http://169.254.169.254/"
    assert [x for x in st.seen()["datafeeder"]] == [("GET", "/v1/symbols")]          # not followed


def test_request_with_query_and_odd_bytes_passes_unchanged(st):
    q = "a=1&b=%E2%82%AC&c=x+y&d=%20&e"
    st.proxy.get(f"/datafeeder/v1/symbols?{q}")
    assert st.ups["datafeeder"].requests[-1]["target"] == f"/v1/symbols?{q}"
