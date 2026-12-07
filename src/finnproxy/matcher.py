"""Request target to route: the normative algorithm of docs/server/proxy.md section 4.2 plus the P10 `list` rule. Pure, no I/O.

The decision is taken on the raw string that is forwarded unchanged (the upstreams match the raw path too), and is only ever
stricter than the upstream's own patterns.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import allowlist as al
from .allowlist import Route

_PATH_OK = re.compile(r"^[A-Za-z0-9\-._~!$&'()*+,;=:@^/%]*\Z")
_PERCENT_OK = {"3a", "5e", "3d"}
_QUERY_OK = re.compile(r"^[\x21-\x7e]*\Z")        # printable ASCII only, no space, no control character
_HEX2 = re.compile(r"^[0-9A-Fa-f]{2}")


@dataclass(frozen=True)
class Match:
    route: Route
    upstream_target: str       # '/v1/...' plus '?query' exactly as received, prefix stripped


@dataclass(frozen=True)
class Refusal:
    status: int
    code: str


def _refuse_403() -> Refusal:
    return Refusal(403, "route_not_allowed")


def _decode_strict(text: str) -> str | None:
    """Percent-decode one name or value; None on a malformed escape, bad UTF-8, a NUL or a control character.
    A '+' stays '+' (it is not a space here)."""
    out = bytearray()
    i = 0
    raw = text.encode("ascii")
    while i < len(raw):
        if raw[i] == 0x25:  # %
            m = _HEX2.match(text[i + 1:i + 3])
            if not m:
                return None
            out.append(int(m.group(0), 16))
            i += 3
        else:
            out.append(raw[i])
            i += 1
    try:
        s = out.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in s):
        return None
    return s


def list_rule_ok(raw_query: str) -> bool:
    """P10: every `list` parameter (name after decoding, split on '&' only) must name a public list, exact and case-sensitive."""
    for param in raw_query.split("&"):
        if not param:
            continue
        name, _, value = param.partition("=")
        dn, dv = _decode_strict(name), _decode_strict(value)
        if dn is None or dv is None:
            return False
        if dn == "list" and dv not in al.PUBLIC_LISTS:
            return False
    return True


def decide(method: str, target: str, *, request_line_bytes: int, query_bytes: int) -> Match | Refusal:
    if method not in ("GET", "POST"):
        return _refuse_403()
    if not target.startswith("/"):
        return Refusal(400, "bad_request")
    if len(target) > request_line_bytes:
        return Refusal(400, "bad_request")
    raw_path, has_q, raw_query = target.partition("?")
    if not _PATH_OK.match(raw_path) or "#" in target or ";" in raw_path or "//" in raw_path or "\\" in raw_path:
        return _refuse_403()
    for m in re.finditer("%", raw_path):
        if raw_path[m.start() + 1:m.start() + 3].lower() not in _PERCENT_OK:
            return _refuse_403()
    segments = raw_path.split("/")[1:]
    if any(s in ("", ".", "..") for s in segments):
        return _refuse_403()
    prefix = "/" + segments[0]
    if prefix not in al.PREFIXES:
        return Refusal(404, "not_found")
    if len(raw_query) > query_bytes or not _QUERY_OK.match(raw_query):
        return Refusal(400, "bad_request")
    rest = segments[1:]
    for route in al.ROUTES:
        if route.prefix == prefix and route.matches(method, rest):
            if route.inspect_list and not list_rule_ok(raw_query):
                return _refuse_403()
            up = raw_path[len(prefix):] + (has_q + raw_query if has_q else "")
            return Match(route, up)
    return _refuse_403()
