"""What is forwarded and how (docs/server/proxy.md section 4.3): pure helpers for the request headers and the upstream response head."""
from __future__ import annotations

import re

from . import allowlist as al
from .errors import ProxyRefusal

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "trailers",
              "transfer-encoding", "upgrade", "proxy-connection"}
DROP_RESPONSE = HOP_BY_HOP | {"server"}
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_STATUS = re.compile(r"^HTTP/1\.[01] ([0-9]{3})(?: ([\x20-\x7e]*))?\Z")
MAX_HEAD = 65536


class BadUpstream(Exception):
    """The upstream answered something the Proxy will not relay (reported as 502 upstream_unavailable)."""


def request_headers(items: list[tuple[str, str]], route: al.Route) -> list[tuple[str, str]]:
    """Only Authorization, Accept, Content-Type (the three POSTs), Last-Event-ID (EH2). Everything else is dropped.
    A duplicate of any of them (Accept excepted, which is joined) or a line break inside a value is a bad request."""
    allowed = {"authorization", "accept"}
    if route.body_cap is not None:
        allowed.add("content-type")
    if route.id == al.STREAM_ID:
        allowed.add("last-event-id")
    out: dict[str, str] = {}
    for name, value in items:
        n = name.lower()
        if n not in allowed:
            continue
        if "\r" in value or "\n" in value:
            raise ProxyRefusal("bad_request")
        if n in out:
            if n != "accept":
                raise ProxyRefusal("bad_request")
            out[n] = out[n] + ", " + value
        else:
            out[n] = value
    canon = {"authorization": "Authorization", "accept": "Accept", "content-type": "Content-Type", "last-event-id": "Last-Event-ID"}
    return [(canon[k], v) for k, v in out.items()]


def build_request(method: str, upstream_target: str, host: str, port: int, headers: list[tuple[str, str]], body: bytes | None) -> bytes:
    host_hdr = f"[{host}]" if ":" in host else host
    lines = [f"{method} {upstream_target} HTTP/1.1", f"Host: {host_hdr}:{port}"]
    lines += [f"{k}: {v}" for k, v in headers]
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b"")


def parse_head(head: bytes) -> tuple[int, str, list[tuple[str, str]]]:
    """Status, reason and the kept response headers. Raises BadUpstream for anything the Proxy will not relay."""
    try:
        text = head.decode("latin-1")
    except Exception:
        raise BadUpstream from None
    lines = text.split("\r\n")
    m = _STATUS.match(lines[0])
    if not m:
        raise BadUpstream
    status = int(m.group(1))
    if status < 200 or status > 599:
        raise BadUpstream
    kept = []
    for ln in lines[1:]:
        if not ln:
            continue
        name, sep, value = ln.partition(":")
        if not sep or not _TOKEN.match(name) or "\n" in value or "\r" in value:
            raise BadUpstream
        n = name.lower()
        if n == "transfer-encoding":
            raise BadUpstream           # the loopback daemons never chunk; the Proxy will not guess a framing
        if n in DROP_RESPONSE:
            continue
        kept.append((name, value.strip()))
    return status, m.group(2) or "", kept


def content_length(headers: list[tuple[str, str]]) -> int | None:
    vals = [v for k, v in headers if k.lower() == "content-length"]
    if not vals:
        return None
    if len(set(vals)) != 1 or not vals[0].isdigit():
        raise BadUpstream
    return int(vals[0])


def response_head(status: int, reason: str, headers: list[tuple[str, str]], chunked: bool) -> bytes:
    lines = [f"HTTP/1.1 {status} {reason}"] + [f"{k}: {v}" for k, v in headers] + ["Connection: close"]
    if chunked:
        lines.append("Transfer-Encoding: chunked")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def chunk(data: bytes) -> bytes:
    return b"%x\r\n" % len(data) + data + b"\r\n"


LAST_CHUNK = b"0\r\n\r\n"
