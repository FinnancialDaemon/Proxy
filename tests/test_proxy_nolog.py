"""P8: no path, query string, header, token, host or address appears in any log, stderr, stdout or the stats file."""
import json
import logging
import sys

from harness import Stack

M = "MarkerQx7Zk"


def drive(st):
    p = st.proxy
    auth = {"Authorization": f"Bearer tok_{M}"}
    p.get(f"/datafeeder/v1/bars/{M}?timeframe=1d&q={M}", headers=auth)          # allowed
    p.get(f"/datafeeder/v1/{M}", headers=auth)                                  # 403
    p.get(f"/{M}/v1/health", headers=auth)                                      # 404
    p.get("/datafeeder/v1/symbols", host=f"{M}.example", headers=auth)          # unknown host
    p.get(f"/datafeeder/v1/symbols?{M}=" + "a" * 3000, headers=auth)            # 400
    p.raw(f"GET /{M} HTTP/1.1\r\nHost: {M}\r\nCookie: {M}\r\nX-{M}: {M}\r\n\r\n".encode())
    p.request("POST", "/desk/v1/submissions", body=(M * 100).encode(), headers=auth)    # 413
    p.request("POST", "/desk/v1/submissions", body=f'{{"symbol":"{M}"}}'.encode(), headers=auth)
    p.get(f"/newsfeeder/v1/news?list={M}", headers=auth)                         # 403 by the list rule
    st.ups["screener"].stop()
    p.get(f"/screener/v1/ideas/{M}", headers=auth)
    p.get(f"/screener/v1/ideas?ticker={M}", headers=auth)                       # 502 upstream down
    st.ups["eventhub"].respond = lambda req: (401, [], b"{}")
    for _ in range(7):
        p.get(f"/eventhub/v1/events?subject={M}", headers=auth)                  # 401s then 429
    import socket
    s = socket.create_connection(("127.0.0.1", p.port), timeout=3)              # plaintext
    s.sendall(f"GET /{M} HTTP/1.1\r\nHost: {M}\r\n\r\n".encode())
    s.close()


def test_nothing_derived_from_a_request_is_logged_anywhere(tmp_path, capfd):
    records = []

    class Cap(logging.Handler):
        def emit(self, record):
            records.append(self.format(record))

    root = logging.getLogger()
    h = Cap(level=logging.NOTSET)
    old = root.level
    root.addHandler(h)
    root.setLevel(logging.NOTSET)
    logging.getLogger("finnproxy").setLevel(logging.NOTSET)
    st = Stack(tmp_path)
    try:
        drive(st)
        stats = tmp_path / "stats.json"
        st.proxy.server.stats.write(stats)
        stats_text = stats.read_text()
    finally:
        st.stop()
        root.removeHandler(h)
        root.setLevel(old)
    out, err = capfd.readouterr()
    blob = "\n".join(records) + out + err + stats_text
    assert M not in blob and "tok_" not in blob and "Bearer" not in blob
    assert "127.0.0.1" not in blob and "/v1/" not in blob
    assert "upstream_connect_failed prefix=screener route=SC3" in records or any("upstream_connect_failed" in r for r in records)
    for r in records:        # everything that was logged is one of the fixed events
        assert r.split()[0] in {"upstream_connect_failed", "upstream_timeout", "upstream_bad_response", "internal_error",
                                "reload_ok", "reload_failed", "started", "stopped", "stats_write_failed"}, r
    json.loads(stats_text)


def test_no_access_log_for_ordinary_successful_requests(tmp_path, caplog, capfd):
    st = Stack(tmp_path)
    try:
        with caplog.at_level(logging.DEBUG):
            for _ in range(5):
                st.proxy.get(f"/datafeeder/v1/bars/{M}", headers={"Authorization": f"Bearer {M}"})
    finally:
        st.stop()
    out, err = capfd.readouterr()
    assert [r for r in caplog.records if r.name.startswith("finnproxy")] == [] and M not in out + err


def test_python_logging_default_handlers_of_http_server_are_silenced():
    from finnproxy.server import Handler
    assert Handler.log_message is Handler.log_request is Handler.log_error
    assert sys.modules["finnproxy.server"].Handler.send_error is not __import__("http.server").server.BaseHTTPRequestHandler.send_error
