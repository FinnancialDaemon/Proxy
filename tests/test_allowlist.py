"""The allow-list is a literal copy of docs/proxy.md section 4 and every route ID of section 3 is in it."""
import re

from finnproxy import allowlist as al
from specdoc import spec_block_lines, spec_route_table


def norm(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def test_copy_equals_spec_block():
    mine = [norm(x) for x in al.raw_lines()]
    assert mine == [norm(x) for x in spec_block_lines()]


def test_counts_46_routes_43_get_3_post():
    routes = al.ROUTES
    assert len(routes) == 46
    assert sum(r.method == "GET" for r in routes) == 43
    assert sum(r.method == "POST" for r in routes) == 3


def test_route_ids_match_spec_tables_exactly():
    spec = spec_route_table()
    assert len(spec) == 46
    mine = {r.id: (r.method, r.template()) for r in al.ROUTES}
    assert mine == spec


def test_route_ids_unique_and_prefix_letters_match():
    ids = [r.id for r in al.ROUTES]
    assert len(set(ids)) == 46
    for r in al.ROUTES:
        assert al.PREFIX_BY_ID[r.id[:2]] == r.prefix


def test_post_caps():
    caps = {r.id: r.body_cap for r in al.ROUTES if r.method == "POST"}
    assert caps == {"SC9": 256, "EH5": 1024, "DS2": 256}
    assert all(r.body_cap is None for r in al.ROUTES if r.method == "GET")


def test_only_seven_health_routes_public_and_list_rules():
    assert sorted(r.id for r in al.ROUTES if r.public) == ["DF1", "DS1", "EH1", "NF1", "PD1", "RG1", "SC1"]
    assert sorted(r.id for r in al.ROUTES if r.list_names) == ["DF8", "NF8"]
    assert sorted(r.id for r in al.ROUTES if r.inspect_list) == ["NF2", "NF3"]


def test_predictor_is_read_only_four_routes_under_its_own_prefix():
    pd = [r for r in al.ROUTES if r.prefix == "/predictor"]
    assert [(r.id, r.method, r.template()) for r in pd] == [
        ("PD1", "GET", "/predictor/v1/health"), ("PD2", "GET", "/predictor/v1/scores"),
        ("PD3", "GET", "/predictor/v1/scores/{thesis_id}"), ("PD4", "GET", "/predictor/v1/models")]
    assert al.PREFIX_BY_ID["PD"] == "/predictor" and len(al.PREFIXES) == 7
