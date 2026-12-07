"""A complete proxy.toml for tests. Every number here is a TEST value, not a recommendation."""
import copy

BASE = {
    "listen": {"address": "127.0.0.1", "port": 8443, "server_names": ["localhost", "127.0.0.1"]},
    "tls": {"cert_file": "/x/hub.crt", "key_file": "/x/hub.key", "min_version": "1.2"},
    "upstreams": {"datafeeder": "127.0.0.1:8703", "newsfeeder": "127.0.0.1:8701", "screener": "127.0.0.1:8705",
                  "eventhub": "127.0.0.1:8704", "desk": "127.0.0.1:8706", "registrar": "127.0.0.1:8707",
                  "predictor": "127.0.0.1:8708"},
    "coverage": {"mode": "curated", "public_lists": ["universe", "priority", "benchmarks"]},
    "limits": {"per_ip_requests_per_minute": 6000, "per_ip_burst": 500, "per_ip_auth_failures_per_minute": 5,
               "auth_failure_window_s": 60, "max_connections_total": 100, "max_connections_per_ip": 50,
               "max_streams_total": 4, "max_streams_per_ip": 2, "header_bytes": 8192, "request_line_bytes": 4096,
               "query_bytes": 2048},
    "timeouts": {"read_headers_s": 5, "read_body_s": 5, "upstream_connect_s": 2, "upstream_response_s": 5,
                 "sse_write_timeout_s": 1, "sse_upstream_silence_s": 1},
    "runtime": {"stats_file": "stats.json"},
}


def conf(**over):
    """BASE with dotted overrides: conf(**{"limits.per_ip_burst": 3, "upstreams.newsfeeder": None}); None removes the key."""
    c = copy.deepcopy(BASE)
    for k, v in over.items():
        sec, _, key = k.partition(".")
        if v is None:
            c[sec].pop(key, None)
            if not c[sec]:
                del c[sec]
        else:
            c.setdefault(sec, {})[key] = v
    return c


def _val(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, list):
        return "[" + ", ".join(_val(x) for x in v) + "]"
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def to_toml(c) -> str:
    out = []
    for sec, kv in c.items():
        out.append(f"[{sec}]")
        out += [f"{k} = {_val(v)}" for k, v in kv.items()]
        out.append("")
    return "\n".join(out)
