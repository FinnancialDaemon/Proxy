"""proxy.toml: every value that is a decision is REQUIRED, with no default in code (RULES D2).

A missing key stops the start with a message naming it. Secrets are not in this file (the TLS key is a separate file, by path).

    FINNPROXY_HOME, else $FINDAEMON_HOME/proxy, else ~/.finnproxy      (--home DIR overrides)
      proxy.toml        configuration (no secret)
      secrets/          certificate and key (key mode 600)
      run/              finnproxy.pid, stats.json
"""
from __future__ import annotations

import ipaddress
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

from . import allowlist as al
from .errors import ConfigError

CONFIG_NAME = "proxy.toml"
SERVICE_LOCKOUT = 10          # the services' own failed-token lockout (EventHub): the Proxy's threshold must stay below it
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")]
UPSTREAM_NAMES = ("datafeeder", "newsfeeder", "screener", "eventhub", "desk", "registrar", "predictor")
OPTIONAL = {"upstreams.newsfeeder", "tls.client_ca_file"}

# kind: pint (positive int), pnum (positive number), str, strs (non-empty list of str)
SCHEMA = {
    "listen": {"address": "str", "port": "port", "server_names": "strs"},
    "tls": {"cert_file": "str", "key_file": "str", "min_version": "str", "client_ca_file": "str"},
    "upstreams": {n: "str" for n in UPSTREAM_NAMES},
    "coverage": {"mode": "str", "public_lists": "strs"},
    "limits": {k: "pint" for k in (
        "per_ip_requests_per_minute", "per_ip_burst", "per_ip_auth_failures_per_minute", "auth_failure_window_s",
        "max_connections_total", "max_connections_per_ip", "max_streams_total", "max_streams_per_ip",
        "header_bytes", "request_line_bytes", "query_bytes")},
    "timeouts": {k: "pnum" for k in (
        "read_headers_s", "read_body_s", "upstream_connect_s", "upstream_response_s", "sse_write_timeout_s",
        "sse_upstream_silence_s")},
    "runtime": {"stats_file": "str"},
}


@dataclass(frozen=True)
class Config:
    path: Path
    listen_address: str
    listen_port: int
    server_names: tuple[str, ...]
    cert_file: str
    key_file: str
    min_version: str
    client_ca_file: str | None
    upstreams: dict[str, tuple[str, int]]
    coverage_mode: str
    limits: dict[str, int]
    timeouts: dict[str, float]
    stats_file: str


def proxy_home(arg: str | None = None) -> Path:
    if arg:
        return Path(arg).expanduser().absolute()
    raw = os.environ.get("FINNPROXY_HOME")
    if raw:
        return Path(raw).expanduser().absolute()
    base = os.environ.get("FINDAEMON_HOME")
    if base:
        return (Path(base).expanduser() / "proxy").absolute()
    return (Path.home() / ".finnproxy").absolute()


def is_private_address(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if ip.is_unspecified or ip.is_multicast:
        return False
    return any(ip in net for net in PRIVATE_NETS if ip.version == net.version)


def _is_num(v, integer: bool) -> bool:
    if isinstance(v, bool):
        return False
    return isinstance(v, int) if integer else isinstance(v, (int, float))


def _hostport(key: str, v) -> tuple[str, int]:
    if not isinstance(v, str) or v.count(":") < 1:
        raise ConfigError(f"{key} must be a loopback 'host:port', for example 127.0.0.1:8703")
    host, _, port = v.rpartition(":")
    host = host.strip("[]")
    try:
        ip = ipaddress.ip_address(host)
        p = int(port)
    except ValueError:
        raise ConfigError(f"{key} must be a loopback 'host:port' with an IP literal and a numeric port") from None
    if not ip.is_loopback:
        raise ConfigError(f"{key} must be a loopback address: the Proxy reaches only services on this machine")
    if not 1 <= p <= 65535:
        raise ConfigError(f"{key}: port out of range")
    return host, p


def load(path: Path) -> Config:
    path = Path(path)
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"{CONFIG_NAME} not found: {path}") from None
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"{CONFIG_NAME} cannot be read: {type(e).__name__}") from None
    unknown = []
    for sec, kv in raw.items():
        if sec not in SCHEMA or not isinstance(kv, dict):
            unknown.append(sec)
            continue
        unknown += [f"{sec}.{k}" for k in kv if k not in SCHEMA[sec]]
    if unknown:
        raise ConfigError("unknown key(s): " + ", ".join(sorted(unknown)))
    missing = [f"{s}.{k}" for s, keys in SCHEMA.items() for k in keys
               if f"{s}.{k}" not in OPTIONAL and k not in raw.get(s, {})]
    if missing:
        raise ConfigError("required setting(s) missing (no defaults; they are the owner's decisions): " + ", ".join(missing))
    for s, keys in SCHEMA.items():
        for k, kind in keys.items():
            if k not in raw.get(s, {}):
                continue
            v, name = raw[s][k], f"{s}.{k}"
            ok = {"pint": _is_num(v, True) and v > 0, "pnum": _is_num(v, False) and v > 0,
                  "port": _is_num(v, True) and 1024 <= v <= 65535,
                  "str": isinstance(v, str) and v != "",
                  "strs": isinstance(v, list) and bool(v) and all(isinstance(x, str) and x for x in v)}[kind]
            if not ok:
                hint = {"port": "an integer from 1024 to 65535", "pint": "a positive integer", "pnum": "a positive number",
                        "str": "a non-empty string", "strs": "a non-empty list of strings"}[kind]
                raise ConfigError(f"{name} must be {hint}")
    lis, tls, cov = raw["listen"], raw["tls"], raw["coverage"]
    if not is_private_address(lis["address"]):
        raise ConfigError("listen.address must be one private IP (loopback, 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, "
                          "fe80::/10); wildcard, public and host names are refused (P4)")
    if tls["min_version"] not in ("1.2", "1.3"):
        raise ConfigError('tls.min_version must be "1.2" or "1.3"')
    if cov["mode"] != "curated":
        raise ConfigError('coverage.mode must be "curated" (the only value defined in v2.0); it has no default')
    if set(cov["public_lists"]) != set(al.PUBLIC_LISTS):
        raise ConfigError("coverage.public_lists must be exactly: " + ", ".join(al.PUBLIC_LISTS))
    lim = raw["limits"]
    if lim["per_ip_auth_failures_per_minute"] >= SERVICE_LOCKOUT:
        raise ConfigError(f"limits.per_ip_auth_failures_per_minute must stay below the services' own lockout of {SERVICE_LOCKOUT}")
    stats = raw["runtime"]["stats_file"]
    if "/" in stats or "\\" in stats or stats.startswith("."):
        raise ConfigError("runtime.stats_file must be a plain file name (it lives in <home>/run)")
    ups = {k: _hostport(f"upstreams.{k}", v) for k, v in raw["upstreams"].items()}
    return Config(path, lis["address"], lis["port"], tuple(lis["server_names"]), tls["cert_file"], tls["key_file"],
                  tls["min_version"], tls.get("client_ca_file"), ups, cov["mode"], dict(lim), dict(raw["timeouts"]), stats)
