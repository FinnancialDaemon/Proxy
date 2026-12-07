"""Reads Blueprints/docs/proxy.md (the spec) for the completeness tests. Tests that need it skip when the repo is absent."""
import os
import re
from pathlib import Path

import pytest

BLUEPRINTS = Path(os.environ.get("BLUEPRINTS_DIR", Path(__file__).resolve().parents[2] / "Blueprints"))
PROXY_MD = BLUEPRINTS / "docs" / "proxy.md"
PREFIX_OF = {"DF": "/datafeeder", "NF": "/newsfeeder", "SC": "/screener", "EH": "/eventhub", "DS": "/desk", "RG": "/registrar", "PD": "/predictor"}


def spec_text() -> str:
    if not PROXY_MD.is_file():
        pytest.skip(f"spec not found: {PROXY_MD}")
    text = PROXY_MD.read_text(encoding="utf-8")
    if "/predictor/v1/" not in text:
        pytest.skip("spec is older than v0.4: it does not list the Predictor routes yet (design.md v2.1 P2, IF-B8)")
    return text


def spec_block_lines() -> list[str]:
    """The non-blank lines of the fenced block of section 4."""
    text = spec_text()
    sec = text.split("## 4. Canonical allow-list", 1)[1].split("## 5.", 1)[0]
    block = sec.split("```", 2)[1]
    return [ln for ln in block.splitlines() if ln.strip()]


def spec_route_table() -> dict[str, tuple[str, str]]:
    """Section 3: route ID -> (METHOD, '/prefix/v1/...') with the `{name ∈ ...}` rule stripped."""
    text = spec_text()
    sec = text.split("## 3. The interface", 1)[1].split("## 4.", 1)[0]
    out = {}
    for m in re.finditer(r"^\| ([A-Z]{2}\d+) \| `(GET|POST) (/v1[^`]*)`", sec, re.M):
        rid, method, path = m.groups()
        out[rid] = (method, PREFIX_OF[rid[:2]] + path)
    return out
