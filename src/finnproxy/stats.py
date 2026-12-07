"""Counters kept in memory and flushed to run/stats.json: the Proxy's only observability, local file, no network interface (P9).
No address, path, header or token: requests by prefix and status class, refusal counts, open streams, certificate expiry."""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path


class Stats:
    def __init__(self, open_streams, cert_days):
        self._open_streams, self._cert_days = open_streams, cert_days
        self._lock = threading.Lock()
        self._req: dict[str, dict[str, int]] = {}
        self._c = {"route_not_allowed": 0, "rate_limited": 0, "too_many_streams": 0, "upstream_errors": 0}

    def request(self, prefix: str | None, status: int) -> None:
        cls = f"{status // 100}xx"
        with self._lock:
            d = self._req.setdefault(prefix or "unknown", {})
            d[cls] = d.get(cls, 0) + 1

    def refusal(self, code: str) -> None:
        if code in self._c:
            with self._lock:
                self._c[code] += 1

    def upstream_error(self) -> None:
        with self._lock:
            self._c["upstream_errors"] += 1

    def snapshot(self) -> dict:
        with self._lock:
            out = {"requests": {k: dict(v) for k, v in self._req.items()}, **self._c}
        out["open_streams"] = self._open_streams()
        out["cert_expiry_days"] = self._cert_days()
        out["written_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return out

    def write(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(self.snapshot(), fh)
        os.replace(tmp, path)
