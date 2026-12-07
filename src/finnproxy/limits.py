"""Per-source-address limits, in memory only, keyed by peer IP, never written, cleared on restart (docs/server/proxy.md section 8).

All thresholds come from the config (owner numbers); nothing here has a default. The Proxy cannot see tokens (P7), so there is
no per-user limit (O3).
"""
from __future__ import annotations

import math
import threading
import time


class RateLimiter:
    """Token bucket per address: capacity `burst`, refilled at `per_minute`/60 tokens a second."""

    def __init__(self, per_minute: float, burst: int, clock=time.monotonic):
        self.rate = per_minute / 60.0
        self.burst = burst
        self.clock = clock
        self._b: dict[str, tuple[float, float]] = {}     # ip -> (tokens, last)
        self._lock = threading.Lock()
        self._next_prune = 0.0

    def allow(self, ip: str) -> tuple[bool, int]:
        now = self.clock()
        with self._lock:
            self._prune(now)
            tokens, last = self._b.get(ip, (float(self.burst), now))
            tokens = min(float(self.burst), tokens + (now - last) * self.rate)
            if tokens >= 1.0:
                self._b[ip] = (tokens - 1.0, now)
                return True, 0
            self._b[ip] = (tokens, now)
            return False, max(1, math.ceil((1.0 - tokens) / self.rate))

    def _prune(self, now: float) -> None:
        if now < self._next_prune:
            return
        self._next_prune = now + 60.0
        full_after = self.burst / self.rate
        for ip in [k for k, (t, last) in self._b.items() if now - last > full_after]:
            del self._b[ip]

    def size(self) -> int:
        return len(self._b)


class AuthLockout:
    """P11: after `threshold` upstream 401s from one address inside `window_s`, stop forwarding that address for the rest of
    the window. Fixed window per address, opened by its first 401. Holds counts and times only: no token, path or body."""

    def __init__(self, threshold: int, window_s: float, clock=time.monotonic):
        self.threshold = threshold
        self.window_s = window_s
        self.clock = clock
        self._state: dict[str, tuple[float, int]] = {}      # ip -> (window start, failures)
        self._lock = threading.Lock()
        self._next_prune = 0.0

    def note_401(self, ip: str) -> None:
        now = self.clock()
        with self._lock:
            start, n = self._state.get(ip, (now, 0))
            if now - start >= self.window_s:
                start, n = now, 0
            self._state[ip] = (start, n + 1)

    def blocked(self, ip: str) -> int:
        """Seconds left in the block (a whole number, at least 1), or 0 when the address may be forwarded."""
        now = self.clock()
        with self._lock:
            self._prune(now)
            start, n = self._state.get(ip, (now, 0))
            left = start + self.window_s - now
            if n >= self.threshold and left > 0:
                return max(1, math.ceil(left))
            return 0

    def _prune(self, now: float) -> None:
        if now < self._next_prune:
            return
        self._next_prune = now + 60.0
        for ip in [k for k, (s, _) in self._state.items() if now - s >= self.window_s]:
            del self._state[ip]


class Counters:
    """Open connections or streams: a total and a per-address cap, checked and taken in one step."""

    def __init__(self, total: int, per_ip: int):
        self.total, self.per_ip = total, per_ip
        self._n = 0
        self._by: dict[str, int] = {}
        self._lock = threading.Lock()

    def admit(self, ip: str) -> bool:
        with self._lock:
            if self._n >= self.total or self._by.get(ip, 0) >= self.per_ip:
                return False
            self._n += 1
            self._by[ip] = self._by.get(ip, 0) + 1
            return True

    def release(self, ip: str) -> None:
        with self._lock:
            if self._by.get(ip, 0) <= 0:
                return
            self._n -= 1
            self._by[ip] -= 1
            if self._by[ip] == 0:
                del self._by[ip]

    def total_open(self) -> int:
        return self._n

    def size(self) -> int:
        return len(self._by)
