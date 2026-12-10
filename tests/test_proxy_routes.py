"""Every allowed route reaches the right daemon, prefix stripped, nothing altered; every refused route reaches none."""
import json

import pytest

from finnproxy import allowlist as al
from test_matcher import REFUSED, UUID, sample_path

PREFIX_TO_NAME = {p: p.lstrip("/") for p in al.PREFIXES}


@pytest.fixture
def st(stack):
    return stack()


@pytest.mark.parametrize("r", al.ROUTES, ids=lambda r: r.id)
def test_allowed_route_reaches_exactly_its_daemon(st, r):
    path = sample_path(r) + "?x=1&y=%3A"
    body = b'{"last_id": 3}' if r.id == "EH5" else b'{"symbol": "XYZ"}' if r.body_cap else None
    if r.id == "EH2":
        st.ups["eventhub"].stream_script = lambda w, req: w.write(b": connected\n\n")
    hdr = {"Authorization": "Bearer ana_token"}
    if body:
        hdr["Content-Type"] = "application/json"
    resp = st.proxy.request(r.method, path, headers=hdr, body=body)
    assert resp.status == 200, resp.raw[:200]
    name = PREFIX_TO_NAME[r.prefix]
    assert st.seen() == {name: [(r.method, path[len(r.prefix):])]}
    got = st.ups[name].requests[0]
    assert got["auth"] == "Bearer ana_token"
    assert got["body"] == (body or b"")


@pytest.mark.parametrize("method,target", REFUSED)
def test_refused_route_is_403_and_reaches_no_daemon(st, method, target):
    body = b"{}" if method == "POST" else None
    resp = st.proxy.request(method, target, body=body, headers={"Authorization": "Bearer t"})
    assert resp.status == 403 and resp.json()["code"] == "route_not_allowed"
    assert st.seen() == {}


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"])
def test_other_methods_are_403_on_an_allowed_path(st, method):
    resp = st.proxy.request(method, "/datafeeder/v1/symbols")
    assert resp.status == 403
    assert st.seen() == {}


def test_futures_symbols_pass_unchanged_both_forms(st):
    for t in ("ES:FUT:2026-12", "ES%3AFUT%3Afront", "%5EGSPC"):
        assert st.proxy.get(f"/datafeeder/v1/bars/{t}?timeframe=1d").status == 200
    assert [x[1] for x in st.seen()["datafeeder"]] == ["/v1/bars/ES:FUT:2026-12?timeframe=1d", "/v1/bars/ES%3AFUT%3Afront?timeframe=1d",
                                                        "/v1/bars/%5EGSPC?timeframe=1d"]


def test_unknown_prefix_404_and_unconfigured_upstream_404(stack):
    s = stack(**{"upstreams.newsfeeder": None})
    r = s.proxy.get("/unknown/v1/health")
    assert r.status == 404 and r.json()["code"] == "not_found"
    r = s.proxy.get("/newsfeeder/v1/health")
    assert r.status == 404 and r.json()["code"] == "not_found"
    assert s.seen() == {}


def test_upstream_answers_pass_through_byte_for_byte(st):
    for status in (401, 404, 409, 422, 429, 500):
        body = json.dumps({"code": f"c{status}", "reason": "x", "n": status}).encode()
        st.ups["datafeeder"].respond = lambda req, s=status, b=body: (s, [("Retry-After", "7")], b)
        r = st.proxy.get("/datafeeder/v1/symbols")
        assert r.status == status and r.body == body
        assert r.header("Retry-After") == "7" and r.header("Content-Type") == "application/json"


def test_response_headers_only_hop_by_hop_and_server_removed(st):
    st.ups["datafeeder"].respond = lambda req: (200, [("X-Custom", "1"), ("Set-Cookie", "a=b"), ("Set-Cookie", "c=d"),
                                                       ("Keep-Alive", "timeout=5")], b"{}")
    r = st.proxy.get("/datafeeder/v1/symbols")
    names = [k.lower() for k, _ in r.headers]
    assert "server" not in names and "keep-alive" not in names
    assert names.count("set-cookie") == 2 and "x-custom" in names and "cache-control" in names
    assert r.header("Connection") == "close"
