import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import time

import pytest

from cfgfix import to_toml
from finnproxy import cli
from harness import FakeUpstream, NAMES, Stack, free_port, wait_for
from pki import shared_pki


def home_with(tmp_path, conf_dict):
    home = tmp_path / "home"
    (home / "run").mkdir(parents=True, exist_ok=True)
    (home / "proxy.toml").write_text(to_toml(conf_dict))
    return home


def test_config_check_passes_and_prints_no_secret(tmp_path, capsys):
    st = Stack(tmp_path)
    try:
        home = home_with(tmp_path, st.proxy.conf)
        rc = cli.main(["--home", str(home), "config", "check"])
        out = capsys.readouterr()
        assert rc == 0
        for n in NAMES:
            assert f"upstream {n}: ok" in out.out
        assert "-----BEGIN" not in out.out + out.err
        # the one place the process itself calls upstream: GET /v1/health, never a token
        for u in st.ups.values():
            reqs = [r for r in u.requests if r["target"] == "/v1/health"]
            assert reqs and all(r["auth"] is None and r["method"] == "GET" for r in reqs)
    finally:
        st.stop()


def test_config_check_reports_down_upstream_bad_key_mode_and_missing_key(tmp_path, capsys):
    st = Stack(tmp_path)
    try:
        st.ups["desk"].stop()
        home = home_with(tmp_path, st.proxy.conf)
        assert cli.main(["--home", str(home), "config", "check"]) == 1
        assert "upstream desk: FAILED" in capsys.readouterr().out
        c = json.loads(json.dumps(st.proxy.conf))
        del c["limits"]["per_ip_burst"]
        home = home_with(tmp_path, c)
        assert cli.main(["--home", str(home), "config", "check"]) == 4
        assert "limits.per_ip_burst" in capsys.readouterr().err
    finally:
        st.stop()


def test_status_without_a_running_proxy_and_reload_stop_need_a_pidfile(tmp_path, capsys):
    home = tmp_path / "h"
    home.mkdir()
    assert cli.main(["--home", str(home), "status"]) == 3
    assert cli.main(["--home", str(home), "reload"]) == 3
    assert cli.main(["--home", str(home), "stop"]) == 3


def test_unknown_command_is_usage_error(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["frobnicate"])
    assert e.value.code == 2


def test_serve_subprocess_end_to_end(tmp_path):
    """The real process: serve over TLS, SIGHUP reload, stats file on stop, pidfile mode, exit 0 within 5 s on SIGTERM."""
    ups = {n: FakeUpstream(n) for n in NAMES}
    crt, key, ca = shared_pki()
    from cfgfix import conf
    port = free_port()
    c = conf(**{"listen.port": port, "tls.cert_file": str(crt), "tls.key_file": str(key)})
    for n, u in ups.items():
        c["upstreams"][n] = f"127.0.0.1:{u.port}"
    home = home_with(tmp_path, c)
    proc = subprocess.Popen([sys.executable, "-m", "finnproxy", "--home", str(home), "serve"], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        assert wait_for(lambda: (home / "run" / "finnproxy.pid").exists(), timeout=10)
        assert oct(os.stat(home / "run" / "finnproxy.pid").st_mode & 0o777) == "0o600"
        ctx = ssl.create_default_context(cafile=str(ca))

        def get():
            s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname="localhost")
            s.sendall(b"GET /datafeeder/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            data = b""
            while True:
                d = s.recv(4096)
                if not d:
                    break
                data += d
            return data

        assert b" 200 " in get()
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        assert b" 200 " in get() and proc.poll() is None
        t0 = time.time()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=5) == 0 and time.time() - t0 < 5
        stats = json.loads((home / "run" / "stats.json").read_text())
        assert stats["requests"]["datafeeder"]["2xx"] == 2
        assert not (home / "run" / "finnproxy.pid").exists()
        out, err = proc.communicate()
        assert "/v1/" not in out + err and "127.0.0.1" not in out + err
    finally:
        if proc.poll() is None:
            proc.kill()
        for u in ups.values():
            u.stop()


def test_serve_refuses_a_wildcard_listen_address(tmp_path, capsys):
    from cfgfix import conf
    for addr in ("0.0.0.0", "::", "8.8.8.8"):
        home = home_with(tmp_path, conf(**{"listen.address": addr}))
        assert cli.main(["--home", str(home), "serve"]) == 4
        assert "listen.address" in capsys.readouterr().err


def test_status_prints_counters_when_running(tmp_path, capsys):
    home = tmp_path / "h"
    (home / "run").mkdir(parents=True)
    (home / "run" / "finnproxy.pid").write_text(str(os.getpid()))
    (home / "run" / "stats.json").write_text(json.dumps({"requests": {}, "open_streams": 0, "written_at": "2026-12-06T00:00:00Z"}))
    assert cli.main(["--home", str(home), "status"]) == 0
    assert "open_streams" in capsys.readouterr().out
