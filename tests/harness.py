"""Fake upstream daemons (loopback http.server threads) and a running Proxy over TLS with a test CA. Offline."""
from __future__ import annotations

import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cfgfix import conf, to_toml
from finnproxy import config as cfgmod
from finnproxy.server import ProxyServer
from pki import shared_pki

NAMES = ["datafeeder", "newsfeeder", "screener", "eventhub", "desk", "registrar", "predictor"]


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class FakeUpstream:
    """Answers like the real daemons: HTTP/1.0 style, closes after each response, JSON errors.

    `tokens` maps a token string to (user, service); when set, every route except /v1/health needs a token of THIS service
    (401 `unauthorized` otherwise), like the real services. `respond` may override the answer: fn(req) -> (status, headers, body)."""

    def __init__(self, name: str, tokens: dict | None = None):
        self.name, self.tokens = name, tokens
        self.requests: list[dict] = []
        self.respond = None
        self.stream_script = None       # fn(wfile, req) for GET .../events/stream
        self.lock = threading.Lock()
        me = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):
                pass

            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                req = {"method": self.command, "target": self.path, "headers": [(k, v) for k, v in self.headers.items()],
                       "body": body, "auth": self.headers.get("Authorization")}
                with me.lock:
                    me.requests.append(req)
                path = self.path.split("?")[0]
                if me.stream_script and path == "/v1/events/stream":
                    self.send_response(200)
                    for k, v in [("Content-Type", "text/event-stream"), ("Cache-Control", "no-store"), ("X-Accel-Buffering", "no")]:
                        self.send_header(k, v)
                    self.end_headers()
                    try:
                        me.stream_script(self.wfile, req)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                    return
                if me.respond:
                    st, hd, bd = me.respond(req)
                elif me.tokens is not None and path != "/v1/health" and not me._ok(req["auth"]):
                    st, hd, bd = 401, [], json.dumps({"code": "unauthorized", "reason": "bad token"}).encode()
                else:
                    st, hd, bd = 200, [], json.dumps({"service": me.name, "path": self.path}).encode()
                self.send_response(st)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(bd)))
                self.send_header("Cache-Control", "no-store")
                for k, v in hd:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(bd)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _go

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def _ok(self, auth):
        if not auth or not auth.startswith("Bearer "):
            return False
        t = self.tokens.get(auth[7:])
        return bool(t) and t[1] == self.name

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Resp:
    def __init__(self, raw: bytes):
        head, _, self.body = raw.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        self.status = int(lines[0].split()[1]) if lines and lines[0] else 0
        self.headers = [tuple(x.split(":", 1)) for x in lines[1:]]
        self.headers = [(k.strip(), v.strip()) for k, v in self.headers]
        self.raw = raw

    def header(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v

    def json(self):
        return json.loads(self.body)


class ProxyHarness:
    def __init__(self, tmp_path, ups: dict[str, FakeUpstream], pki=None, **over):
        self.tmp = tmp_path
        self.crt, self.key, self.ca = pki or shared_pki()
        self.port = free_port()
        c = conf(**{"listen.port": self.port, "tls.cert_file": str(self.crt), "tls.key_file": str(self.key), **over})
        for n, u in ups.items():
            if over.get(f"upstreams.{n}", "x") is not None:
                c["upstreams"][n] = f"127.0.0.1:{u.port}"
        for n in NAMES:
            if n not in ups and over.get(f"upstreams.{n}", "x") is not None:
                c["upstreams"][n] = f"127.0.0.1:{free_port()}"      # nothing listens there
        self.conf = c
        self.cfg_path = tmp_path / "proxy.toml"
        self.cfg_path.write_text(to_toml(c))
        self.server = ProxyServer(cfgmod.load(self.cfg_path), cfg_path=self.cfg_path)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def ctx(self):
        c = ssl.create_default_context(cafile=str(self.ca))
        c.set_alpn_protocols(["http/1.1"])
        return c

    def connect(self, timeout=10):
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
        return self.ctx().wrap_socket(raw, server_hostname="localhost")

    def raw(self, data: bytes, timeout=10) -> Resp:
        """Send raw bytes over TLS, read until the server closes."""
        s = self.connect(timeout)
        try:
            s.sendall(data)
            buf = b""
            while True:
                try:
                    d = s.recv(65536)
                except (ssl.SSLError, ConnectionError, TimeoutError, OSError):
                    break
                if not d:
                    break
                buf += d
            return Resp(buf)
        finally:
            s.close()

    def request(self, method, target, headers=None, body=None, host="localhost", extra_raw=b"") -> Resp:
        h = {"Host": host}
        h.update(headers or {})
        if body is not None:
            h["Content-Length"] = str(len(body))
        head = f"{method} {target} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        return self.raw(head.encode("latin-1") + (body or b"") + extra_raw)

    def get(self, target, **kw) -> Resp:
        return self.request("GET", target, **kw)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class Stack:
    """Six fake upstreams plus a Proxy."""

    def __init__(self, tmp_path, tokens=None, pki=None, **over):
        self.ups = {n: FakeUpstream(n, tokens) for n in NAMES}
        self.proxy = ProxyHarness(tmp_path, self.ups, pki=pki, **over)

    def seen(self):
        return {n: [(r["method"], r["target"]) for r in u.requests] for n, u in self.ups.items() if u.requests}

    def stop(self):
        self.proxy.stop()
        for u in self.ups.values():
            u.stop()


def wait_for(cond, timeout=5.0, step=0.02):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return False
