import pytest

from cfgfix import BASE, conf, to_toml
from finnproxy import config as cfg
from finnproxy.errors import ConfigError


def load(c, tmp_path):
    p = tmp_path / "proxy.toml"
    p.write_text(to_toml(c))
    return cfg.load(p)


def required_keys():
    return [f"{s}.{k}" for s, kv in BASE.items() for k in kv if f"{s}.{k}" not in ("upstreams.newsfeeder",)]


def test_valid_config_loads(tmp_path):
    c = load(conf(), tmp_path)
    assert c.listen_port == 8443 and c.coverage_mode == "curated"
    assert c.upstreams["datafeeder"] == ("127.0.0.1", 8703)
    assert c.limits["per_ip_burst"] == 500


@pytest.mark.parametrize("key", required_keys())
def test_every_missing_key_stops_the_start_and_names_it(tmp_path, key):
    with pytest.raises(ConfigError) as e:
        load(conf(**{key: None}), tmp_path)
    assert key in str(e.value)


def test_missing_section_names_all_its_keys(tmp_path):
    c = conf()
    del c["limits"]
    with pytest.raises(ConfigError) as e:
        load(c, tmp_path)
    for k in BASE["limits"]:
        assert f"limits.{k}" in str(e.value)


def test_newsfeeder_may_be_omitted(tmp_path):
    c = load(conf(**{"upstreams.newsfeeder": None}), tmp_path)
    assert "newsfeeder" not in c.upstreams


@pytest.mark.parametrize("mode", ["all", "derived", "", "Curated", 1])
def test_coverage_mode_other_than_curated_is_refused(tmp_path, mode):
    with pytest.raises(ConfigError, match="coverage.mode"):
        load(conf(**{"coverage.mode": mode}), tmp_path)


def test_public_lists_must_be_the_three(tmp_path):
    with pytest.raises(ConfigError, match="public_lists"):
        load(conf(**{"coverage.public_lists": ["universe", "watch"]}), tmp_path)


@pytest.mark.parametrize("addr", ["0.0.0.0", "::", "8.8.8.8", "203.0.113.5", "example.com", "", "2001:db8::1", "100.128.0.1", "172.32.0.1", "224.0.0.1"])
def test_non_private_listen_addresses_refused(tmp_path, addr):
    with pytest.raises(ConfigError, match="listen.address"):
        load(conf(**{"listen.address": addr}), tmp_path)


@pytest.mark.parametrize("addr", ["127.0.0.1", "::1", "10.8.0.1", "172.16.0.9", "172.31.255.1", "192.168.1.5", "100.64.0.1",
                                  "100.127.255.254", "fd12:3456::1", "fe80::1"])
def test_private_listen_addresses_accepted(tmp_path, addr):
    assert load(conf(**{"listen.address": addr}), tmp_path).listen_address == addr


@pytest.mark.parametrize("port", [0, 80, 443, 1023, 65536, "8443", True])
def test_port_must_be_1024_or_more(tmp_path, port):
    with pytest.raises(ConfigError, match="listen.port"):
        load(conf(**{"listen.port": port}), tmp_path)


@pytest.mark.parametrize("val", ["10.0.0.5:8703", "example.com:8703", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:99999"])
def test_upstreams_are_loopback_host_port(tmp_path, val):
    with pytest.raises(ConfigError, match="upstreams.datafeeder"):
        load(conf(**{"upstreams.datafeeder": val}), tmp_path)


def test_unknown_key_and_unknown_upstream_refused(tmp_path):
    with pytest.raises(ConfigError, match="limits.per_ip_burts"):
        load(conf(**{"limits.per_ip_burts": 3}), tmp_path)
    with pytest.raises(ConfigError, match="upstreams.admin"):
        load(conf(**{"upstreams.admin": "127.0.0.1:9000"}), tmp_path)


@pytest.mark.parametrize("key,val", [("limits.per_ip_burst", 0), ("limits.per_ip_burst", -1), ("limits.per_ip_burst", "5"),
                                     ("limits.per_ip_burst", True), ("timeouts.read_headers_s", 0), ("timeouts.read_body_s", "x"),
                                     ("limits.query_bytes", 1.5)])
def test_numbers_must_be_positive_numbers(tmp_path, key, val):
    with pytest.raises(ConfigError, match=key):
        load(conf(**{key: val}), tmp_path)


def test_auth_failure_threshold_must_stay_below_service_lockout_of_10(tmp_path):
    with pytest.raises(ConfigError, match="per_ip_auth_failures_per_minute"):
        load(conf(**{"limits.per_ip_auth_failures_per_minute": 10}), tmp_path)
    load(conf(**{"limits.per_ip_auth_failures_per_minute": 9}), tmp_path)


def test_min_version_and_server_names(tmp_path):
    with pytest.raises(ConfigError, match="tls.min_version"):
        load(conf(**{"tls.min_version": "1.1"}), tmp_path)
    with pytest.raises(ConfigError, match="listen.server_names"):
        load(conf(**{"listen.server_names": []}), tmp_path)


def test_stats_file_must_be_a_plain_name(tmp_path):
    with pytest.raises(ConfigError, match="runtime.stats_file"):
        load(conf(**{"runtime.stats_file": "../x.json"}), tmp_path)


def test_home_chain(monkeypatch, tmp_path):
    monkeypatch.delenv("FINNPROXY_HOME", raising=False)
    monkeypatch.delenv("FINDAEMON_HOME", raising=False)
    assert cfg.proxy_home(None).name == ".finnproxy"
    monkeypatch.setenv("FINDAEMON_HOME", str(tmp_path))
    assert cfg.proxy_home(None) == tmp_path / "proxy"
    monkeypatch.setenv("FINNPROXY_HOME", str(tmp_path / "x"))
    assert cfg.proxy_home(None) == tmp_path / "x"
    assert cfg.proxy_home(str(tmp_path / "y")) == tmp_path / "y"


def test_config_file_missing_is_a_clear_error(tmp_path):
    with pytest.raises(ConfigError, match="proxy.toml"):
        cfg.load(tmp_path / "proxy.toml")


def test_secrets_never_in_this_file_no_token_keys(tmp_path):
    with pytest.raises(ConfigError, match="token"):
        load(conf(**{"limits.token": "df_x"}), tmp_path)
