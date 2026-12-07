"""The only way the Proxy logs (P8). No access log. Nothing derived from a path, query, header, token, body or address is ever
logged, at any level: an event is a fixed code from VOCAB plus optionally a prefix name and a route ID, both from closed sets.
"""
from __future__ import annotations

import logging

from . import allowlist as al

LOG = logging.getLogger("finnproxy")
VOCAB = frozenset({
    "started", "stopped", "reload_ok", "reload_failed", "stats_write_failed", "internal_error",
    "upstream_connect_failed", "upstream_timeout", "upstream_bad_response",
})
_PREFIX_NAMES = frozenset(p.lstrip("/") for p in al.PREFIXES)
_ROUTE_IDS = frozenset(r.id for r in al.ROUTES)


def log_event(code: str, prefix: str | None = None, route: str | None = None) -> None:
    if code not in VOCAB or (prefix is not None and prefix not in _PREFIX_NAMES) or (route is not None and route not in _ROUTE_IDS):
        raise ValueError("not in the fixed log vocabulary")
    msg = code + (f" prefix={prefix}" if prefix else "") + (f" route={route}" if route else "")
    LOG.warning(msg)
