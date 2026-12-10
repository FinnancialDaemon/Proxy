from finnproxy.limits import AuthLockout, Counters, RateLimiter


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_token_bucket_burst_then_rate():
    c = Clock()
    rl = RateLimiter(per_minute=60, burst=3, clock=c)
    assert [rl.allow("a")[0] for _ in range(3)] == [True, True, True]
    ok, retry = rl.allow("a")
    assert not ok and retry == 1
    c.t += 1.0
    assert rl.allow("a")[0] and not rl.allow("a")[0]
    c.t += 600
    assert [rl.allow("a")[0] for _ in range(3)] == [True] * 3 and not rl.allow("a")[0]  # capped at burst


def test_token_bucket_is_per_address():
    c = Clock()
    rl = RateLimiter(per_minute=60, burst=1, clock=c)
    assert rl.allow("a")[0] and not rl.allow("a")[0]
    assert rl.allow("b")[0]


def test_retry_after_is_whole_seconds_at_least_one():
    c = Clock()
    rl = RateLimiter(per_minute=30, burst=1, clock=c)
    rl.allow("a")
    assert rl.allow("a") == (False, 2)


def test_stale_entries_are_dropped():
    c = Clock()
    rl = RateLimiter(per_minute=60, burst=1, clock=c)
    for i in range(50):
        rl.allow(f"ip{i}")
    c.t += 3600
    rl.allow("fresh")
    assert rl.size() <= 2


def test_lockout_blocks_after_threshold_for_rest_of_window():
    c = Clock()
    lo = AuthLockout(threshold=5, window_s=60, clock=c)
    for i in range(4):
        lo.note_401("a")
        assert lo.blocked("a") == 0
    c.t += 10
    lo.note_401("a")                      # the 5th within the window
    assert lo.blocked("a") == 50          # rest of the window, whole seconds
    c.t += 49
    assert lo.blocked("a") == 1
    c.t += 1.5
    assert lo.blocked("a") == 0           # window over: forwarding resumes


def test_lockout_other_address_unaffected():
    lo = AuthLockout(threshold=5, window_s=60, clock=Clock())
    for _ in range(5):
        lo.note_401("a")
    assert lo.blocked("a") > 0 and lo.blocked("b") == 0
    lo.note_401("b")
    assert lo.blocked("b") == 0


def test_lockout_failures_outside_window_do_not_add_up():
    c = Clock()
    lo = AuthLockout(threshold=3, window_s=60, clock=c)
    lo.note_401("a"); lo.note_401("a")
    c.t += 61
    lo.note_401("a"); lo.note_401("a")
    assert lo.blocked("a") == 0
    lo.note_401("a")
    assert lo.blocked("a") > 0


def test_lockout_keeps_nothing_but_counts_and_times():
    lo = AuthLockout(threshold=2, window_s=60, clock=Clock())
    lo.note_401("a")
    for k, v in lo.__dict__.items():
        assert k in ("clock", "_lock") or isinstance(v, (int, float, dict))
    assert all(isinstance(x, tuple) for x in lo._state.values())


def test_counters_total_and_per_ip_caps():
    k = Counters(total=3, per_ip=2)
    assert k.admit("a") and k.admit("a") and not k.admit("a")     # per-ip cap
    assert k.admit("b") and not k.admit("c")                        # total cap
    k.release("a")
    assert k.admit("c")
    assert k.total_open() == 3
    for ip in ("a", "b", "c"):
        k.release(ip)
    k.release("a")
    assert k.total_open() == 0 and k.size() == 0
