"""Tokens (P7) under the user.service scheme (docs/multiuser.md): the Proxy neither reads nor stores nor swaps a token;
each token reaches only the daemon of the prefix it was sent to; the services' own answers come back unchanged."""
import json

import pytest

SERVICES = {"datafeeder": "df", "newsfeeder": "nf", "screener": "sc", "eventhub": "eh", "desk": "ds", "registrar": "rg", "predictor": "pd"}
# eight tokens per user: <user>.<service>; eventhub has two consumers (waker, alerts)
USERS = ("ana", "bo")


def make_tokens():
    t = {}
    for u in USERS:
        for svc, pre in SERVICES.items():
            t[f"{pre}_{u}_secret_{svc}"] = (u, svc)
    t["eh_ana_secret_alerts"] = ("ana", "eventhub")
    return t


def bearer(tok):
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture
def st(stack):
    return stack(tokens=make_tokens())


ROUTE_FOR = {"datafeeder": "/datafeeder/v1/symbols", "newsfeeder": "/newsfeeder/v1/news", "screener": "/screener/v1/ideas",
             "eventhub": "/eventhub/v1/kinds", "desk": "/desk/v1/submissions/123e4567-e89b-12d3-a456-426614174000",
             "registrar": "/registrar/v1/theses", "predictor": "/predictor/v1/scores/t1"}


@pytest.mark.parametrize("user", USERS)
@pytest.mark.parametrize("svc", list(SERVICES))
def test_own_service_token_works_each_token_reaches_only_its_daemon(st, user, svc):
    tok = f"{SERVICES[svc]}_{user}_secret_{svc}"
    assert st.proxy.get(ROUTE_FOR[svc], headers=bearer(tok)).status == 200
    for name, up in st.ups.items():
        auths = [r["auth"] for r in up.requests]
        assert auths == ([f"Bearer {tok}"] if name == svc else [])


def test_a_token_sent_to_another_service_is_the_services_401_and_stays_there(st):
    # ana's datafeeder token presented at the screener prefix: the screener answers 401 itself; the Proxy has no opinion
    r = st.proxy.get(ROUTE_FOR["screener"], headers=bearer("df_ana_secret_datafeeder"))
    assert r.status == 401 and r.json()["code"] == "unauthorized" and "rule" not in r.json()
    assert [x["auth"] for x in st.ups["screener"].requests] == ["Bearer df_ana_secret_datafeeder"]
    assert st.ups["datafeeder"].requests == []                       # not replayed anywhere else


def test_no_token_or_malformed_header_is_the_services_decision(st):
    assert st.proxy.get(ROUTE_FOR["datafeeder"]).status == 401
    assert st.proxy.get(ROUTE_FOR["datafeeder"], headers={"Authorization": "Basic abc"}).status == 401
    assert [r["auth"] for r in st.ups["datafeeder"].requests] == [None, "Basic abc"]


def test_health_is_public_and_forwarded_without_a_token(st):
    for svc in SERVICES:
        assert st.proxy.get(f"/{svc}/v1/health").status == 200


def test_proxy_never_adds_or_substitutes_a_credential(st):
    st.proxy.get(ROUTE_FOR["datafeeder"])
    st.proxy.get(ROUTE_FOR["datafeeder"], headers=bearer("df_ana_secret_datafeeder"))
    assert [r["auth"] for r in st.ups["datafeeder"].requests] == [None, "Bearer df_ana_secret_datafeeder"]


def test_both_eventhub_consumers_tokens_pass_unchanged_distinct(st):
    for tok in ("eh_ana_secret_eventhub", "eh_ana_secret_alerts"):
        st.proxy.get(ROUTE_FOR["eventhub"], headers=bearer(tok))
    assert [r["auth"] for r in st.ups["eventhub"].requests] == ["Bearer eh_ana_secret_eventhub", "Bearer eh_ana_secret_alerts"]


def test_submission_of_one_user_is_404_for_another_end_to_end(st):
    """The Desk answers per token (IF-B5); the Proxy only forwards. Verified through the Proxy for both users."""
    sub_id = "123e4567-e89b-12d3-a456-426614174000"
    owners = {}

    def desk(req):
        user = make_tokens().get((req["auth"] or "")[7:], (None,))[0]
        if user is None:
            return 401, [], json.dumps({"code": "unauthorized"}).encode()
        if req["method"] == "POST":
            owners[sub_id] = user
            return 202, [], json.dumps({"submission_id": sub_id}).encode()
        if owners.get(sub_id) == user:
            return 200, [], json.dumps({"state": "queued"}).encode()
        return 404, [], json.dumps({"code": "not_found"}).encode()

    st.ups["desk"].respond = desk
    r = st.proxy.request("POST", "/desk/v1/submissions", body=b'{"symbol":"XYZ"}', headers={**bearer("ds_ana_secret_desk"), "Content-Type": "application/json"})
    assert r.status == 202
    assert st.proxy.get(f"/desk/v1/submissions/{sub_id}", headers=bearer("ds_ana_secret_desk")).status == 200
    other = st.proxy.get(f"/desk/v1/submissions/{sub_id}", headers=bearer("ds_bo_secret_desk"))
    assert other.status == 404 and other.json()["code"] == "not_found"


def test_proxy_source_has_no_token_handling():
    """P7 in code: the package never reads, hashes or compares the Authorization value."""
    import ast
    from pathlib import Path
    src = Path(__file__).resolve().parent.parent / "src" / "finnproxy"
    for f in src.glob("*.py"):
        tree = ast.parse(f.read_text())
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                assert not [a for a in n.names if a.name.split(".")[0] in ("hashlib", "hmac", "secrets", "base64", "jwt")], f.name
            if isinstance(n, ast.ImportFrom) and n.module:
                assert n.module.split(".")[0] not in ("hashlib", "hmac", "secrets", "base64", "jwt"), f.name
    assert "bearer" not in (src / "server.py").read_text().lower()
