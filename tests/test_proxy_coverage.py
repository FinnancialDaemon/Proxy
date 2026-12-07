"""P10 end to end: public lists cross, the index/levels/sources are refused, the `list` parameter rule, start-up refusals."""
import pytest

from cfgfix import conf, to_toml
from finnproxy import config as cfgmod
from finnproxy.errors import ConfigError
from finnproxy.server import ProxyServer


@pytest.fixture
def st(stack):
    return stack()


@pytest.mark.parametrize("svc", ["datafeeder", "newsfeeder"])
def test_public_lists_cross_others_refused(st, svc):
    for n in ("universe", "priority", "benchmarks"):
        assert st.proxy.get(f"/{svc}/v1/lists/{n}").status == 200
    for bad in ("private", "watch", "Universe", "universe/", "%75niverse", "universe%00", ""):
        assert st.proxy.get(f"/{svc}/v1/lists/{bad}").status == 403
    assert len(st.seen()[svc]) == 3


@pytest.mark.parametrize("target", ["/datafeeder/v1/lists", "/newsfeeder/v1/lists", "/datafeeder/v1/levels", "/newsfeeder/v1/sources"])
def test_index_levels_sources_refused(st, target):
    r = st.proxy.get(target)
    assert r.status == 403 and r.json()["code"] == "route_not_allowed" and st.seen() == {}


@pytest.mark.parametrize("route", ["/newsfeeder/v1/news", "/newsfeeder/v1/tickers/NVDA/news"])
def test_list_parameter_rule_end_to_end(st, route):
    assert st.proxy.get(route + "?list=universe").status == 200
    for q in ("list=private", "l%69st=private", "list=universe&list=private", "list="):
        assert st.proxy.get(route + "?" + q).status == 403
    assert len(st.seen()["newsfeeder"]) == 1


def write_cfg(tmp_path, c):
    p = tmp_path / "proxy.toml"
    p.write_text(to_toml(c))
    return p


def test_start_refused_without_coverage_mode_or_with_other_modes(tmp_path):
    for over in ({"coverage.mode": None}, {"coverage.mode": "all"}, {"coverage.mode": "derived"}):
        with pytest.raises(ConfigError, match="coverage"):
            cfgmod.load(write_cfg(tmp_path, conf(**over)))
    c = conf()
    del c["coverage"]
    with pytest.raises(ConfigError, match="coverage.mode"):
        cfgmod.load(write_cfg(tmp_path, c))


def test_serve_command_refuses_to_start_without_coverage_mode(tmp_path, capsys):
    from finnproxy import cli
    home = tmp_path / "home"
    home.mkdir()
    (home / "proxy.toml").write_text(to_toml(conf(**{"coverage.mode": None})))
    assert cli.main(["--home", str(home), "serve"]) == 4
    assert "coverage.mode" in capsys.readouterr().err
