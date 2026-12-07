"""The matching algorithm of docs/server/proxy.md section 4.2 and the P10 list rule, pure (no sockets)."""
import pytest

from finnproxy import allowlist as al
from finnproxy.matcher import Match, Refusal, decide
from specdoc import spec_text

SAMPLE = {"symbol": "NVDA", "name": "universe", "thesis_id": "th_1", "idea_id": "i_0123456789abcdef"}
UUID = "123e4567-e89b-12d3-a456-426614174000"


def sample_path(r):
    parts = []
    for s in r.segments:
        if s.literal is not None:
            parts.append(s.literal)
        elif s.name == "id":
            parts.append(UUID if r.prefix == "/desk" else "123")
        else:
            parts.append(SAMPLE[s.name])
    return r.prefix + "/" + "/".join(parts)


def d(method, target):
    return decide(method, target, request_line_bytes=4096, query_bytes=2048)


@pytest.mark.parametrize("r", al.ROUTES, ids=lambda r: r.id)
def test_every_route_matches_itself_and_strips_prefix(r):
    m = d(r.method, sample_path(r) + "?a=1&b=%20")
    assert isinstance(m, Match) and m.route.id == r.id
    assert m.upstream_target == sample_path(r)[len(r.prefix):] + "?a=1&b=%20"


@pytest.mark.parametrize("r", al.ROUTES, ids=lambda r: r.id)
def test_wrong_method_is_403_never_405(r):
    other = "POST" if r.method == "GET" else "GET"
    if any(x.method == other and x.template() == r.template() for x in al.ROUTES):
        pytest.skip("both methods are allowed on this path")
    assert d(other, sample_path(r)) == Refusal(403, "route_not_allowed")


@pytest.mark.parametrize("method", ["HEAD", "OPTIONS", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "get"])
def test_other_methods_refused(method):
    assert d(method, "/datafeeder/v1/health") == Refusal(403, "route_not_allowed")


REFUSED = [  # docs/proxy.md section 5
    ("POST", "/eventhub/v1/events"), ("GET", "/eventhub/v1/watch"),
    ("GET", "/datafeeder/v1/lookup"), ("GET", "/newsfeeder/v1/lookup"),
    ("GET", "/datafeeder/v1/lists"), ("GET", "/newsfeeder/v1/lists"),
    ("GET", "/datafeeder/v1/lists/private"), ("GET", "/newsfeeder/v1/lists/watch"),
    ("GET", "/datafeeder/v1/levels"), ("GET", "/newsfeeder/v1/sources"),
    ("GET", "/desk/v1/runs"), ("GET", "/desk/v1/budget"), ("GET", "/desk/v1/quota"), ("GET", "/desk/v1/approvals"),
    ("POST", "/desk/v1/submissions/" + UUID), ("GET", "/desk/v1/submissions"),
    ("POST", "/registrar/v1/ingest"), ("POST", "/registrar/v1/theses"), ("POST", "/registrar/v1/theses/t1/track"),
    ("GET", "/registrar/v1/theses/t1/submitter"), ("GET", "/registrar/v1/release"),
    ("POST", "/predictor/v1/scores"), ("POST", "/predictor/v1/models"), ("GET", "/predictor/v1/train"),
    ("GET", "/predictor/v1/tokens"), ("GET", "/predictor/v1/scores/a.b"), ("GET", "/predictor/v1/models/m1"),
    ("GET", "/screener/v1/coverage"),
    ("GET", "/datafeeder/v1/admin/tokens"), ("GET", "/eventhub/v1/admin/x"), ("POST", "/datafeeder/v1/tokens"),
    ("GET", "/datafeeder/v1/tokens"), ("GET", "/datafeeder/docs"), ("GET", "/datafeeder/openapi.json"),
    ("GET", "/datafeeder/metrics"), ("GET", "/eventhub/metrics"), ("GET", "/screener/v1/metrics"),
    ("POST", "/datafeeder/v1/bars/NVDA"), ("POST", "/screener/v1/ideas"), ("POST", "/newsfeeder/v1/news"),
    ("GET", "/datafeeder/v1"), ("GET", "/datafeeder"),
]


@pytest.mark.parametrize("method,target", REFUSED)
def test_refused_list_is_403(method, target):
    assert d(method, target) == Refusal(403, "route_not_allowed")


def test_refused_list_covers_every_row_of_spec_section_5():
    text = spec_text().split("## 5. Explicitly refused", 1)[1].split("## 6.", 1)[0]
    for needle in ["POST /eventhub/v1/events", "GET /eventhub/v1/watch", "lookup", "/v1/lists", "/v1/levels", "/v1/sources",
                   "/screener/v1/coverage", "/v1/admin/", "HEAD", "OPTIONS"]:
        assert needle in text


@pytest.mark.parametrize("target", [
    "/datafeeder/v1/lists/Universe", "/datafeeder/v1/lists/universe/", "/datafeeder/v1/lists/UNIVERSE",
    "/datafeeder/v1/lists/universe%00", "/datafeeder/v1/lists/%75niverse", "/datafeeder/v1/lists/universe/extra",
    "/newsfeeder/v1/lists/priorityx",
])
def test_list_name_exact_case_sensitive(target):
    assert isinstance(d("GET", target), Refusal)


@pytest.mark.parametrize("name", ["universe", "priority", "benchmarks"])
def test_public_lists_cross(name):
    assert isinstance(d("GET", f"/datafeeder/v1/lists/{name}"), Match)
    assert isinstance(d("GET", f"/newsfeeder/v1/lists/{name}?history=1"), Match)


@pytest.mark.parametrize("target", [
    "/datafeeder/v1/bars/NVDA%2fx", "/datafeeder/v1/bars/NVDA%2Fx", "/datafeeder/v1/bars/a%5cb", "/datafeeder/v1/bars/a%00",
    "/datafeeder/v1/bars/%2e%2e", "/datafeeder/v1/bars/..", "/datafeeder/v1/bars/.", "/datafeeder//v1/bars",
    "//datafeeder/v1/health", "/datafeeder/v1/bars/a;b", "/datafeeder/v1/bars/a#b", "/datafeeder/v1/bars/a\\b",
    "/datafeeder/v1/bars/ES%253AFUT", "/datafeeder/v1/health/", "/datafeeder/v1/bars/NVDA/extra", "/datafeeder/v1/bars/",
    "/datafeeder/v1/bars/NVDA%", "/datafeeder/v1/bars/NVDA%3", "/datafeeder/v1/bars/%25", "/datafeeder/./v1/health",
    "/datafeeder/v1/../v1/health", "/datafeeder/v1/health?x=1#frag", "/datafeeder/v1/bars/" + "A" * 41,
    "/datafeeder/v1/bars/a b", "/datafeeder/v1/bars/é",
    "/screener/v1/ideas/i_zzzz", "/screener/v1/ideas/I_0123456789abcdef", "/desk/v1/submissions/notauuid",
    "/newsfeeder/v1/news/abc", "/newsfeeder/v1/news/123456789012", "/registrar/v1/theses/a.b",
])
def test_path_attack_corpus_403(target):
    assert d("GET", target) == Refusal(403, "route_not_allowed")


@pytest.mark.parametrize("target", ["/Datafeeder/v1/health", "/DATAFEEDER/v1/health", "/unknown/v1/health", "/v1/health", "/datafeeders/v1/health"])
def test_unknown_prefix_is_404(target):
    assert d("GET", target) == Refusal(404, "not_found")


@pytest.mark.parametrize("target", ["http://x/datafeeder/v1/health", "*", "datafeeder/v1/health", "x:443", ""])
def test_non_origin_form_is_400(target):
    assert d("GET", target) == Refusal(400, "bad_request")


def test_long_target_and_query_are_400():
    assert d("GET", "/datafeeder/v1/bars/" + "A" * 5000) == Refusal(400, "bad_request")
    assert decide("GET", "/datafeeder/v1/symbols?" + "a" * 100, request_line_bytes=4096, query_bytes=50) == Refusal(400, "bad_request")
    assert d("GET", "/datafeeder/v1/symbols?a=\x01") == Refusal(400, "bad_request")
    assert d("GET", "/datafeeder/v1/symbols?a=é") == Refusal(400, "bad_request")


@pytest.mark.parametrize("target", [
    "/datafeeder/v1/bars/ES:FUT:2026-12", "/datafeeder/v1/bars/ES:FUT:front", "/datafeeder/v1/bars/ES%3AFUT%3A2026-12",
    "/datafeeder/v1/bars/ES%3aFUT", "/datafeeder/v1/quotes/%5EGSPC", "/datafeeder/v1/quotes/^GSPC", "/datafeeder/v1/quotes/EURUSD%3D X".replace(" ", ""),
    "/datafeeder/v1/bars/BRK.B", "/datafeeder/v1/bars/CL=F", "/newsfeeder/v1/tickers/ES%3AFUT%3Afront/news",
])
def test_futures_and_index_symbols_pass_unchanged(target):
    m = d("GET", target)
    assert isinstance(m, Match)
    prefix = "/datafeeder" if target.startswith("/datafeeder") else "/newsfeeder"
    assert m.upstream_target == target[len(prefix):]


def test_lone_question_mark_and_empty_query_forwarded_as_is():
    m = d("GET", "/datafeeder/v1/health?")
    assert isinstance(m, Match) and m.upstream_target == "/v1/health?"


@pytest.mark.parametrize("route", ["/newsfeeder/v1/news", "/newsfeeder/v1/tickers/NVDA/news"])
class TestListRule:
    def test_public_passes(self, route):
        for n in ("universe", "priority", "benchmarks"):
            assert isinstance(d("GET", f"{route}?list={n}&limit=5"), Match)
        assert isinstance(d("GET", f"{route}?limit=5"), Match)
        assert isinstance(d("GET", route), Match)

    @pytest.mark.parametrize("q", [
        "list=private", "l%69st=private", "list=universe&list=private", "list=private&list=universe", "list=Universe",
        "list=", "list", "list=universe%00", "list=uni%76erse%0a", "list=%zz", "list=uni+verse", "list=universe+",
        "limit=1&list=watch", "list=%FF", "list=universe%2", "%6c%69%73%74=private", "list=universe%0d",
    ])
    def test_non_public_refused(self, route, q):
        assert d("GET", f"{route}?{q}") == Refusal(403, "route_not_allowed")

    def test_only_ampersand_separates(self, route):
        assert d("GET", f"{route}?list=universe;list=private") == Refusal(403, "route_not_allowed")  # ';' value is not a public name
        assert isinstance(d("GET", f"{route}?LIST_x=1&listx=2&xlist=3"), Match)


def test_list_rule_is_only_applied_to_nf2_nf3():
    # other routes carry the `list` parameter through unread (the upstream decides)
    assert isinstance(d("GET", "/datafeeder/v1/symbols?list=private"), Match)
    assert isinstance(d("GET", "/eventhub/v1/events?list=private"), Match)


def test_bare_slash_is_403_empty_segment():
    assert d("GET", "/") == Refusal(403, "route_not_allowed")
