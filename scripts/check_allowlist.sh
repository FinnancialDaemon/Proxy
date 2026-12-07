#!/usr/bin/env bash
# Release check: the packaged allow-list must equal the fenced block of docs/proxy.md section 4 (blank lines and spacing ignored).
#   scripts/check_allowlist.sh BLUEPRINTS_DIR
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 BLUEPRINTS_DIR" >&2; exit 2; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export BLUEPRINTS_DIR="$1"
exec "$ROOT/.venv/bin/pytest" -q "$ROOT/tests/test_allowlist.py"
