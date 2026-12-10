"""Proxy-originated errors: status, code and one fixed sentence each (docs/proxy.md section 6 rule 7, docs/server/proxy.md section 9).

A reason never echoes the path, query, header, token or address (P8).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

ERRORS = {
    "route_not_allowed": (403, "this route is not on the allow-list"),
    "not_found": (404, "unknown prefix or host"),
    "upstream_unavailable": (502, "the service is not answering"),
    "body_not_allowed": (413, "request body not allowed or over the cap of this route"),
    "bad_request": (400, "malformed request"),
    "rate_limited": (429, "too many requests from this address"),
    "too_many_streams": (429, "too many open streams"),
    "internal_error": (500, "internal error"),
}


class ProxyRefusal(Exception):
    def __init__(self, code: str, status: int | None = None):
        super().__init__(code)
        self.code = code
        self.status = status if status is not None else ERRORS[code][0]


def error_body(code: str, now: datetime | None = None) -> bytes:
    now = now or datetime.now(timezone.utc)
    body = {"code": code, "reason": ERRORS[code][1], "rule": "proxy",
            "as_of": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
    return json.dumps(body, separators=(",", ":")).encode()


class ConfigError(Exception):
    """A configuration problem. The message names the key (or file) and never holds a secret."""
