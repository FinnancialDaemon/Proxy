"""The allow-list: `allowlist.txt` is a literal copy of docs/proxy.md section 4 (a test compares them); this module parses it.

Not owner-editable at runtime: changing it is a blueprint revision (P2, P5). Route IDs are the ones of docs/proxy.md section 3,
assigned here in file order (a test compares IDs, methods and paths with the spec tables).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources

PREFIX_BY_ID = {"DF": "/datafeeder", "NF": "/newsfeeder", "SC": "/screener", "EH": "/eventhub", "DS": "/desk", "RG": "/registrar", "PD": "/predictor"}
PREFIXES = tuple(PREFIX_BY_ID.values())
PUBLIC_LISTS = ("universe", "priority", "benchmarks")

# IDs in the order of the lines of the allow-list (EH3 precedes EH2 there).
_IDS = (
    "DF1 DF2 DF3 DF4 DF5 DF6 DF8 DF10 DF11 DF12 "
    "NF1 NF2 NF3 NF4 NF5 NF8 NF9 "
    "SC1 SC2 SC3 SC4 SC5 SC6 SC7 SC8 SC9 "
    "EH1 EH3 EH2 EH4 EH5 EH6 "
    "DS1 DS2 DS3 "
    "RG1 RG2 RG3 RG4 RG5 RG6 RG7 "
    "PD1 PD2 PD3 PD4"
).split()
_INSPECT_LIST = {"NF2", "NF3"}
STREAM_ID = "EH2"

_LINE = re.compile(r"^(GET|POST)\s+(\S.*?)(?:\s+body <= (\d+) (bytes|KiB))?$")
_PLACEHOLDER = re.compile(r"^\{([a-z_]+)(?:\s*∈\s*(.+))?\}$")

SYMBOL_RE = re.compile(r"^[A-Za-z0-9_.^=:-]{1,40}\Z")
NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}\Z")
THESIS_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
UUID_RE = re.compile(r"^[0-9a-f-]{36}\Z")
NEWS_ID_RE = re.compile(r"^[0-9]{1,11}\Z")
IDEA_RE = re.compile(r"^i_[0-9a-f]{16}\Z")
_VALIDATORS = {
    ("symbol"): SYMBOL_RE, ("name"): NAME_RE, ("thesis_id"): THESIS_RE, ("idea_id"): IDEA_RE,
}
_ESCAPES = {"%3a": ":", "%5e": "^", "%3d": "="}   # the only escapes a segment may carry (futures symbols)


@dataclass(frozen=True)
class Seg:
    literal: str | None            # None for a placeholder
    name: str | None = None
    names: tuple[str, ...] = ()    # `{name ∈ a, b}` value rule


@dataclass(frozen=True)
class Route:
    id: str
    method: str
    prefix: str
    segments: tuple[Seg, ...]
    body_cap: int | None
    public: bool
    list_names: tuple[str, ...]
    inspect_list: bool

    def template(self) -> str:
        parts = [s.literal if s.literal is not None else "{" + s.name + "}" for s in self.segments]
        return self.prefix + "/" + "/".join(parts)

    def matches(self, method: str, rest: list[str]) -> bool:
        if method != self.method or len(rest) != len(self.segments):
            return False
        for seg, raw in zip(self.segments, rest):
            if seg.literal is not None:
                if raw != seg.literal:
                    return False
                continue
            val = decode_segment(raw)
            if val is None:
                return False
            if seg.names:
                if val not in seg.names:
                    return False
                continue
            if seg.name == "id":
                rx = UUID_RE if self.prefix == "/desk" else NEWS_ID_RE
            else:
                rx = _VALIDATORS[seg.name]
            if not rx.match(val):
                return False
        return True


def decode_segment(raw: str) -> str | None:
    """Decode only %3A, %5E, %3D (any case); any other %XX was already refused earlier, so a stray % here is a miss."""
    out, i = [], 0
    while i < len(raw):
        ch = raw[i]
        if ch == "%":
            rep = _ESCAPES.get(raw[i:i + 3].lower())
            if rep is None:
                return None
            out.append(rep)
            i += 3
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def raw_lines() -> list[str]:
    text = resources.files("finnproxy").joinpath("allowlist.txt").read_text(encoding="utf-8")
    return [ln for ln in text.splitlines() if ln.strip()]


def _parse() -> tuple[Route, ...]:
    lines = raw_lines()
    if len(lines) != len(_IDS):
        raise RuntimeError(f"allowlist.txt has {len(lines)} lines, expected {len(_IDS)}")
    routes = []
    for rid, line in zip(_IDS, lines):
        m = _LINE.match(line.strip())
        if not m:
            raise RuntimeError(f"unparsable allow-list line for {rid}")
        method, path, num, unit = m.groups()
        cap = int(num) * (1024 if unit == "KiB" else 1) if num else None
        chunks = path.lstrip("/").split("/")
        # a `{name ∈ a, b}` placeholder contains '/'-free text but spaces, so split on '/' is safe
        prefix = "/" + chunks[0]
        segs = []
        for c in chunks[1:]:
            pm = _PLACEHOLDER.match(c)
            if pm:
                names = tuple(n.strip() for n in pm.group(2).split(",")) if pm.group(2) else ()
                segs.append(Seg(None, pm.group(1), names))
            else:
                segs.append(Seg(c))
        routes.append(Route(rid, method, prefix, tuple(segs), cap, path.endswith("/v1/health"),
                            tuple(n for s in segs for n in s.names), rid in _INSPECT_LIST))
        if PREFIX_BY_ID[rid[:2]] != prefix:
            raise RuntimeError(f"route {rid} is under {prefix}")
    for r in routes:
        for n in r.list_names:
            assert n in PUBLIC_LISTS
    return tuple(routes)


ROUTES: tuple[Route, ...] = _parse()
BY_ID = {r.id: r for r in ROUTES}
