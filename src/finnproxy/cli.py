"""finnproxy [--home DIR] serve | start | stop | status | reload | config check

Exit codes: 0 done, 1 a check failed or the listener could not start, 2 usage, 3 not running, 4 configuration refused.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import config as cfgmod
from . import tlsctx
from .errors import ConfigError
from .logsafe import log_event

STATS_EVERY_S = 10


def _paths(home: Path) -> tuple[Path, Path, Path]:
    return home / cfgmod.CONFIG_NAME, home / "run" / "finnproxy.pid", home / "run"


def _err(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)


def _load(home: Path):
    cfg_path, _, _ = _paths(home)
    cfg = cfgmod.load(cfg_path)
    return cfg_path, cfg


def _pid(home: Path) -> int | None:
    try:
        pid = int(_paths(home)[1].read_text().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def cmd_serve(home: Path) -> int:
    import logging
    from .server import ProxyServer
    logging.basicConfig(level=logging.WARNING, format="%(message)s", stream=sys.stderr)
    try:
        cfg_path, cfg = _load(home)
        server = ProxyServer(cfg, cfg_path=cfg_path)
    except ConfigError as e:
        _err(str(e))
        return 4
    except OSError as e:
        _err(f"cannot listen: {e.strerror or type(e).__name__}")
        return 1
    _, pidfile, run = _paths(home)
    run.mkdir(parents=True, exist_ok=True)
    fd = os.open(pidfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(str(os.getpid()))
    stats_path = run / cfg.stats_file
    stop = threading.Event()

    def flusher():
        while not stop.wait(STATS_EVERY_S):
            _flush(server, run)

    def on_term(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    def on_hup(signum, frame):
        threading.Thread(target=server.reload, daemon=True).start()

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    signal.signal(signal.SIGHUP, on_hup)
    threading.Thread(target=flusher, daemon=True).start()
    log_event("started")
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        stop.set()
        _flush(server, run)
        server.server_close()
        try:
            pidfile.unlink()
        except OSError:
            pass
        log_event("stopped")
    return 0


def _flush(server, run: Path) -> None:
    try:
        server.stats.write(run / server.rt.cfg.stats_file)
    except Exception:
        try:
            log_event("stats_write_failed")
        except Exception:
            pass


def _health(host: str, port: int) -> bool:
    """GET /v1/health on a loopback upstream, no token: the one call the process makes outside a request."""
    try:
        with socket.create_connection((host, port), timeout=3) as s:
            s.settimeout(3)
            s.sendall(f"GET /v1/health HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
            data = s.recv(64)
        return data.startswith(b"HTTP/1.") and data.split(b" ", 2)[1:2] == [b"200"]
    except (OSError, IndexError):
        return False


def cmd_config_check(home: Path) -> int:
    try:
        _, cfg = _load(home)
        tlsctx.build_context(cfg)
    except ConfigError as e:
        _err(str(e))
        return 4
    bad = 0
    print(f"config: ok ({cfg.path})")
    print("tls: certificate and key load and match; key file mode 600")
    days = tlsctx.expiry_days(cfg.cert_file)
    if days is None:
        print("certificate expiry: could not be read (warning)")
    elif days < 0:
        print(f"certificate expiry: EXPIRED {-days} day(s) ago")
        bad += 1
    elif days < 30:
        print(f"certificate expiry: {days} day(s) left (warning: renew within 30 days)")
    else:
        print(f"certificate expiry: {days} day(s) left")
    for name in cfgmod.UPSTREAM_NAMES:
        if name not in cfg.upstreams:
            print(f"upstream {name}: not configured (its prefix answers 404)")
            continue
        ok = _health(*cfg.upstreams[name])
        print(f"upstream {name}: {'ok' if ok else 'FAILED (no 200 from GET /v1/health)'}")
        bad += 0 if ok else 1
    return 1 if bad else 0


def cmd_status(home: Path) -> int:
    pid = _pid(home)
    if pid is None:
        print("not running")
        return 3
    print(f"running (pid {pid})")
    _, _, run = _paths(home)
    stats = None
    for f in sorted(run.glob("*.json")):
        try:
            stats = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
    if stats:
        print(json.dumps(stats, indent=2, sort_keys=True))
    return 0


def cmd_signal(home: Path, sig: int) -> int:
    pid = _pid(home)
    if pid is None:
        _err("not running (no live pid file)")
        return 3
    os.kill(pid, sig)
    return 0


def cmd_start(home: Path) -> int:
    if _pid(home) is not None:
        _err("already running")
        return 1
    try:
        _load(home)
    except ConfigError as e:
        _err(str(e))
        return 4
    subprocess.Popen([sys.executable, "-m", "finnproxy", "--home", str(home), "serve"], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    for _ in range(50):
        time.sleep(0.1)
        if _pid(home) is not None:
            print("started")
            return 0
    _err("did not start; run `finnproxy serve` in the foreground to see why")
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="finnproxy", description="Proxy (S6): the Server's one TLS listener")
    ap.add_argument("--home", help="data home (default: FINNPROXY_HOME, else $FINDAEMON_HOME/proxy, else ~/.finnproxy)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c, h in (("serve", "run in the foreground"), ("start", "run in the background"), ("stop", "SIGTERM the running process"),
                 ("status", "running state and counters"), ("reload", "SIGHUP: reload config and certificate")):
        sub.add_parser(c, help=h)
    cc = sub.add_parser("config", help="configuration commands")
    cc.add_argument("action", choices=["check"])
    ns = ap.parse_args(argv)
    home = cfgmod.proxy_home(ns.home)
    if ns.cmd == "serve":
        return cmd_serve(home)
    if ns.cmd == "start":
        return cmd_start(home)
    if ns.cmd == "stop":
        return cmd_signal(home, signal.SIGTERM)
    if ns.cmd == "reload":
        return cmd_signal(home, signal.SIGHUP)
    if ns.cmd == "status":
        return cmd_status(home)
    return cmd_config_check(home)
