"""The Proxy server: one TLS listener, an allow-list, no token handling, no access log.

Stdlib threads (ThreadingHTTPServer pattern of the sibling daemons) instead of asyncio plus `h11`: the owner has not approved the
dependency (PENDING-DEP, see README). HTTP/1.1 requests, one request per connection, `Connection: close` both ways.
"""
from __future__ import annotations

import http.client
import select
import socket
import ssl
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import allowlist as al
from . import config as cfgmod
from . import forward as fw
from . import tlsctx
from .errors import ConfigError, ProxyRefusal, error_body
from .limits import AuthLockout, Counters, RateLimiter
from .logsafe import log_event
from .matcher import Match, Refusal, decide
from .stats import Stats

MAX_LINE = 65536


class Runtime:
    """What a reload swaps: the config, the TLS context and the address limiters."""

    def __init__(self, cfg: cfgmod.Config, ctx: ssl.SSLContext, old: "Runtime | None" = None):
        self.cfg, self.ctx = cfg, ctx
        lim = cfg.limits
        self.rate = RateLimiter(lim["per_ip_requests_per_minute"], lim["per_ip_burst"])
        self.lockout = AuthLockout(lim["per_ip_auth_failures_per_minute"], lim["auth_failure_window_s"])
        if old is None:
            self.conns = Counters(lim["max_connections_total"], lim["max_connections_per_ip"])
            self.streams = Counters(lim["max_streams_total"], lim["max_streams_per_ip"])
        else:   # live counts must survive a reload
            self.conns, self.streams = old.conns, old.streams
            self.conns.total, self.conns.per_ip = lim["max_connections_total"], lim["max_connections_per_ip"]
            self.streams.total, self.streams.per_ip = lim["max_streams_total"], lim["max_streams_per_ip"]
        self.names = tuple(n.lower() for n in cfg.server_names)


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, cfg: cfgmod.Config, cfg_path: Path | None = None):
        self.cfg_path = cfg_path
        self.rt = Runtime(cfg, tlsctx.build_context(cfg))
        self.address_family = socket.AF_INET6 if ":" in cfg.listen_address else socket.AF_INET
        self._counted: dict[int, str] = {}
        self._clock = threading.Lock()
        self.stats = Stats(open_streams=lambda: self.rt.streams.total_open(), cert_days=lambda: tlsctx.expiry_days(self.rt.cfg.cert_file))
        super().__init__((cfg.listen_address, cfg.listen_port), Handler)

    # --- connections -------------------------------------------------------------------------------------------------
    def get_request(self):
        sock, addr = self.socket.accept()
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPALIVE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
                if hasattr(socket, opt):
                    sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
        except OSError:
            pass
        return self.rt.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def verify_request(self, request, client_address) -> bool:
        """Total cap: the connection is closed before TLS completes. The per-address cap is answered 429 after the handshake."""
        rt, ip = self.rt, client_address[0]
        with self._clock:
            if rt.conns.total_open() >= rt.conns.total:
                return False
            if rt.conns.admit(ip):
                self._counted[id(request)] = ip
            else:
                request.over_ip_cap = True      # type: ignore[attr-defined]
        return True

    def shutdown_request(self, request):
        with self._clock:
            ip = self._counted.pop(id(request), None)
        if ip is not None:
            self.rt.conns.release(ip)
        super().shutdown_request(request)

    def handle_error(self, request, client_address):
        try:
            log_event("internal_error")
        except Exception:
            pass

    # --- reload ------------------------------------------------------------------------------------------------------
    def reload(self) -> bool:
        """SIGHUP: re-read the config and the certificate pair. A failed reload keeps the old ones and logs one line."""
        try:
            if self.cfg_path is None:
                raise ConfigError("no config path")
            cfg = cfgmod.load(self.cfg_path)
            if (cfg.listen_address, cfg.listen_port) != (self.rt.cfg.listen_address, self.rt.cfg.listen_port):
                raise ConfigError("listen address and port cannot change on reload")
            self.rt = Runtime(cfg, tlsctx.build_context(cfg), old=self.rt)
        except Exception:
            log_event("reload_failed")
            return False
        log_event("reload_ok")
        return True


class Handler(BaseHTTPRequestHandler):
    server_version = "finnproxy"
    protocol_version = "HTTP/1.1"
    server: ProxyServer

    # --- no logging of any request detail (P8) ------------------------------------------------------------------------
    def log_message(self, *a):
        pass

    log_request = log_error = log_message

    def send_error(self, code, message=None, explain=None):
        self._refuse("bad_request")

    def handle_expect_100(self):
        return True     # never answer 100 Continue; the Expect header is refused below

    # --- connection setup -------------------------------------------------------------------------------------------
    def setup(self):
        self.rt = self.server.rt
        self.connection = self.request
        self.ip = self.client_address[0]
        self.rfile = None
        self.hs_ok = False
        t = self.rt.cfg.timeouts
        try:
            self.connection.settimeout(t["read_headers_s"])
            self.connection.do_handshake()
            self.hs_ok = True
            self.rfile = self.connection.makefile("rb", -1)
        except (ssl.SSLError, OSError):
            pass        # plaintext or a bad handshake: dropped without any HTTP answer

    def finish(self):
        try:
            if self.rfile:
                self.rfile.close()
        except OSError:
            pass

    def handle(self):
        self.close_connection = True
        if not self.hs_ok:
            return
        try:
            self._one()
        except (ConnectionError, TimeoutError, ssl.SSLError, OSError):
            pass
        except Exception:
            try:
                log_event("internal_error")
                self._refuse("internal_error")
            except Exception:
                pass

    # --- responses ----------------------------------------------------------------------------------------------------
    def _send(self, data: bytes) -> None:
        self.connection.settimeout(self.rt.cfg.timeouts["sse_write_timeout_s"])
        self.connection.sendall(data)

    def _refuse(self, code: str, status: int | None = None, retry_after: int | None = None, prefix: str | None = None) -> None:
        from .errors import ERRORS
        status = status or ERRORS[code][0]
        body = error_body(code)
        head = [f"HTTP/1.1 {status} {HTTPStatus(status).phrase}", "Content-Type: application/json", f"Content-Length: {len(body)}",
                "Cache-Control: no-store", "Connection: close"]
        if retry_after:
            head.append(f"Retry-After: {retry_after}")
        try:
            self._send(("\r\n".join(head) + "\r\n\r\n").encode() + body)
        finally:
            self.server.stats.request(prefix, status)
            self.server.stats.refusal(code)

    # --- one request --------------------------------------------------------------------------------------------------
    def _one(self) -> None:
        rt, cfg = self.rt, self.rt.cfg
        lim = cfg.limits
        self.raw_requestline = self.rfile.readline(MAX_LINE + 1)
        if not self.raw_requestline:
            return
        if len(self.raw_requestline) > MAX_LINE:
            return self._refuse("bad_request")
        if not self.parse_request():
            return          # send_error already answered
        parts = self.requestline.split(" ")
        if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
            return self._refuse("bad_request")
        method, target = parts[0], parts[1]
        hdrs = list(self.headers.items())
        # 0. framing and size
        names = [k.lower() for k, _ in hdrs]
        if "transfer-encoding" in names or "expect" in names or names.count("host") > 1:
            return self._refuse("bad_request")
        cls = [v for k, v in hdrs if k.lower() == "content-length"]
        if len(cls) > 1 or (cls and not cls[0].strip().isdigit()):
            return self._refuse("bad_request")
        clen = int(cls[0]) if cls else None
        if sum(len(k) + len(v) + 4 for k, v in hdrs) + len(self.raw_requestline) > lim["header_bytes"]:
            return self._refuse("bad_request")
        host = self.headers.get("Host", "")
        hname = (host.rsplit(":", 1)[0] if not host.endswith("]") and ":" in host else host).strip("[]").lower()
        if not host or hname not in rt.names:
            return self._refuse("not_found")
        # 1-4. method, target, prefix, route, query
        d = decide(method, target, request_line_bytes=lim["request_line_bytes"], query_bytes=lim["query_bytes"])
        if isinstance(d, Refusal):
            return self._refuse(d.code, d.status)
        route: al.Route = d.route
        prefix_name = route.prefix.lstrip("/")
        # 5. body
        if route.body_cap is None:
            if clen:
                return self._refuse("body_not_allowed", prefix=prefix_name)
        elif not clen or clen > route.body_cap:
            return self._refuse("body_not_allowed", prefix=prefix_name)
        # 6. limits
        if getattr(self.request, "over_ip_cap", False):
            return self._refuse("rate_limited", retry_after=1, prefix=prefix_name)
        ok, retry = rt.rate.allow(self.ip)
        if not ok:
            return self._refuse("rate_limited", retry_after=retry, prefix=prefix_name)
        wait = rt.lockout.blocked(self.ip)
        if wait:
            return self._refuse("rate_limited", retry_after=wait, prefix=prefix_name)
        try:
            fwd_headers = fw.request_headers(hdrs, route)
        except ProxyRefusal as e:
            return self._refuse(e.code, prefix=prefix_name)
        body = None
        if route.body_cap is not None:
            self.connection.settimeout(cfg.timeouts["read_body_s"])
            try:
                body = self.rfile.read(clen)
            except (TimeoutError, OSError):
                body = b""
            if len(body) != clen:
                return self._refuse("bad_request", prefix=prefix_name)
        stream = route.id == al.STREAM_ID
        if stream and not rt.streams.admit(self.ip):
            return self._refuse("too_many_streams", prefix=prefix_name)
        try:
            self._forward(route, method, d, fwd_headers, body, stream)
        finally:
            if stream:
                rt.streams.release(self.ip)

    # --- forwarding ---------------------------------------------------------------------------------------------------
    def _forward(self, route: al.Route, method: str, d: Match, headers, body, stream: bool) -> None:
        rt, cfg = self.rt, self.rt.cfg
        t = cfg.timeouts
        prefix_name = route.prefix.lstrip("/")
        host, port = cfg.upstreams.get(prefix_name, (None, None))
        if host is None:
            return self._refuse("not_found")
        try:
            up = socket.create_connection((host, port), timeout=t["upstream_connect_s"])
        except socket.timeout:
            log_event("upstream_timeout", prefix=prefix_name, route=route.id)
            self.server.stats.upstream_error()
            return self._refuse("upstream_unavailable", 504, prefix=prefix_name)
        except OSError:
            log_event("upstream_connect_failed", prefix=prefix_name, route=route.id)
            self.server.stats.upstream_error()
            return self._refuse("upstream_unavailable", 502, prefix=prefix_name)
        try:
            up.settimeout(t["upstream_response_s"])
            try:
                up.sendall(fw.build_request(method, d.upstream_target, host, port, headers, body))
                buf = b""
                while b"\r\n\r\n" not in buf:
                    if len(buf) > fw.MAX_HEAD:
                        raise fw.BadUpstream
                    chunk = up.recv(65536)
                    if not chunk:
                        raise fw.BadUpstream
                    buf += chunk
                head, _, rest = buf.partition(b"\r\n\r\n")
                status, reason, kept = fw.parse_head(head)
                clen = fw.content_length(kept)
            except socket.timeout:
                log_event("upstream_timeout", prefix=prefix_name, route=route.id)
                self.server.stats.upstream_error()
                return self._refuse("upstream_unavailable", 504, prefix=prefix_name)
            except (fw.BadUpstream, OSError):
                log_event("upstream_bad_response", prefix=prefix_name, route=route.id)
                self.server.stats.upstream_error()
                return self._refuse("upstream_unavailable", 502, prefix=prefix_name)
            if status == 401:
                rt.lockout.note_401(self.ip)
            self.server.stats.request(prefix_name, status)
            chunked = clen is None and status not in (204, 304)
            self._send(fw.response_head(status, reason, kept, chunked))
            sse = stream and status == 200
            self._pump(up, rest, clen, chunked, sse)
        finally:
            try:
                up.close()
            except OSError:
                pass

    def _pump(self, up: socket.socket, first: bytes, clen: int | None, chunked: bool, sse: bool) -> None:
        t = self.rt.cfg.timeouts
        sent = 0
        conn = self.connection

        def out(data: bytes) -> None:
            if data:
                self._send(fw.chunk(data) if chunked else data)

        if clen is not None:
            first = first[:clen]
        out(first)
        sent += len(first)
        last_data = time.monotonic()
        try:
            while clen is None or sent < clen:
                if sse:
                    r, _, _ = select.select([up, conn], [], [], 0.25)
                    if conn in r or (hasattr(conn, "pending") and conn.pending()):
                        try:
                            if not conn.recv(1024):
                                return
                        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, TimeoutError):
                            pass
                    if up not in r:
                        if time.monotonic() - last_data > t["sse_upstream_silence_s"]:
                            return
                        continue
                else:
                    up.settimeout(t["upstream_response_s"])
                data = up.recv(65536)
                if not data:
                    break
                last_data = time.monotonic()
                if clen is not None:
                    data = data[:clen - sent]
                out(data)
                sent += len(data)
            if chunked:
                self._send(fw.LAST_CHUNK)
        except (TimeoutError, ssl.SSLError, OSError):
            return          # the client or the upstream went away; both ends are closed by the caller
