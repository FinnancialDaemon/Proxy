"""SSE (EH2, P6): flushed as it arrives, survives idle, dead peers are detected, stream caps, slots released.
Timers are scaled down (silence 1 s instead of 45 s, heartbeat 0.1 s instead of 15 s): the logic, not the wall clock, is tested."""
import threading
import time

import pytest

from harness import wait_for

REQ = b"GET /eventhub/v1/events/stream HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer eh_x\r\n\r\n"


def open_stream(st):
    s = st.proxy.connect()
    s.settimeout(8)
    s.sendall(REQ)
    return s


def read_until(s, needle: bytes, timeout=8.0) -> bytes:
    buf, end = b"", time.time() + timeout
    while needle not in buf and time.time() < end:
        try:
            d = s.recv(65536)
        except TimeoutError:
            break
        if not d:
            break
        buf += d
    return buf


def test_each_event_reaches_the_client_before_the_next_is_written(stack):
    st = stack()
    gate = threading.Event()

    def script(w, req):
        w.write(b": connected\n\n")
        w.write(b"id: 1\ndata: {\"n\":1}\n\n")
        w.flush()
        gate.wait(8)
        w.write(b"id: 2\ndata: {\"n\":2}\n\n")
        w.flush()

    st.ups["eventhub"].stream_script = script
    s = open_stream(st)
    first = read_until(s, b"id: 1")
    assert b"200" in first.split(b"\r\n")[0] and b"text/event-stream" in first and b"Transfer-Encoding: chunked" in first
    assert b"id: 2" not in first                      # event 2 is not written yet, so event 1 was not held back
    gate.set()
    assert b"id: 2" in read_until(s, b"id: 2")
    s.close()


def test_survives_idle_with_heartbeats_only(stack):
    st = stack(**{"timeouts.sse_upstream_silence_s": 1})

    def script(w, req):
        w.write(b": connected\n\n")
        for _ in range(25):                 # 2.5 s of heartbeats: longer than the silence timer (scaled 75 s vs 45 s)
            time.sleep(0.1)
            w.write(b": heartbeat\n\n")
            w.flush()
        w.write(b"id: 9\ndata: {}\n\n")

    st.ups["eventhub"].stream_script = script
    s = open_stream(st)
    buf = read_until(s, b"id: 9", timeout=8)
    assert buf.count(b": heartbeat") == 25 and b"id: 9" in buf
    s.close()


def test_upstream_silent_too_long_is_closed(stack):
    st = stack(**{"timeouts.sse_upstream_silence_s": 1})
    st.ups["eventhub"].stream_script = lambda w, req: (w.write(b": connected\n\n"), w.flush(), time.sleep(6))
    s = open_stream(st)
    t0 = time.time()
    buf = b""
    while True:
        d = s.recv(65536)
        if not d:
            break
        buf += d
    assert time.time() - t0 < 4.5 and b": connected" in buf
    s.close()


def test_dead_client_that_stops_reading_is_detected_and_upstream_closed(stack):
    st = stack(**{"timeouts.sse_write_timeout_s": 1})
    result = {}

    def script(w, req):
        w.write(b": connected\n\n")
        w.flush()
        chunk = b"data: " + b"x" * 60000 + b"\n\n"
        t0 = time.time()
        try:
            while time.time() - t0 < 20:
                w.write(chunk)
                w.flush()
        except OSError:
            result["closed_after"] = time.time() - t0
            return
        result["never_closed"] = True

    st.ups["eventhub"].stream_script = script
    s = open_stream(st)           # never reads
    assert wait_for(lambda: "closed_after" in result or "never_closed" in result, timeout=20)
    assert "closed_after" in result and result["closed_after"] < 15
    s.close()
    assert wait_for(lambda: st.proxy.server.rt.streams.total_open() == 0)


def test_client_going_away_releases_the_slot_and_closes_upstream(stack):
    st = stack()
    result = {}

    def script(w, req):
        w.write(b": connected\n\n")
        w.flush()
        t0 = time.time()
        try:
            while time.time() - t0 < 10:
                time.sleep(0.05)
                w.write(b": heartbeat\n\n")
                w.flush()
        except OSError:
            result["closed_after"] = time.time() - t0

    st.ups["eventhub"].stream_script = script
    s = open_stream(st)
    read_until(s, b": connected")
    assert st.proxy.server.rt.streams.total_open() == 1
    s.close()
    assert wait_for(lambda: "closed_after" in result, timeout=6)
    assert wait_for(lambda: st.proxy.server.rt.streams.total_open() == 0)


def hold(w, req):
    w.write(b": connected\n\n")
    w.flush()
    time.sleep(4)


def test_per_address_stream_cap_is_429_too_many_streams(stack):
    st = stack(**{"limits.max_streams_per_ip": 2, "limits.max_streams_total": 4})
    st.ups["eventhub"].stream_script = hold
    a, b = open_stream(st), open_stream(st)
    read_until(a, b": connected"); read_until(b, b": connected")
    r = st.proxy.get("/eventhub/v1/events/stream", headers={"Authorization": "Bearer eh_x"})
    assert r.status == 429 and r.json()["code"] == "too_many_streams"
    a.close()
    assert wait_for(lambda: st.proxy.server.rt.streams.total_open() <= 1)
    b.close()


def test_total_stream_cap_is_429(stack):
    st = stack(**{"limits.max_streams_per_ip": 5, "limits.max_streams_total": 2})
    st.ups["eventhub"].stream_script = hold
    a, b = open_stream(st), open_stream(st)
    read_until(a, b": connected"); read_until(b, b": connected")
    assert st.proxy.get("/eventhub/v1/events/stream").json()["code"] == "too_many_streams"
    a.close(); b.close()


def test_non_stream_eventhub_routes_do_not_use_stream_slots(stack):
    st = stack(**{"limits.max_streams_per_ip": 1, "limits.max_streams_total": 1})
    st.ups["eventhub"].stream_script = hold
    a = open_stream(st)
    read_until(a, b": connected")
    assert st.proxy.get("/eventhub/v1/events").status == 200
    a.close()


def test_stream_error_status_is_passed_through_as_a_normal_response(stack):
    st = stack()
    st.ups["eventhub"].respond = lambda req: (422, [], b'{"code":"bad_last_event_id"}')
    r = st.proxy.get("/eventhub/v1/events/stream", headers={"Last-Event-ID": "999999"})
    assert r.status == 422 and r.body == b'{"code":"bad_last_event_id"}'
    assert st.proxy.server.rt.streams.total_open() == 0
