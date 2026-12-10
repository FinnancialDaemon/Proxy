import os
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*args):
    return subprocess.run(["bash", str(ROOT / args[0]), *args[1:]], capture_output=True, text=True)


def test_setup_creates_dirs_with_modes_and_writes_no_file(tmp_path):
    h = tmp_path / "home"
    r = run("setup.sh", "--home", str(h))
    assert r.returncode == 0, r.stderr
    assert stat.S_IMODE(os.stat(h).st_mode) == 0o750 and stat.S_IMODE(os.stat(h / "secrets").st_mode) == 0o700
    assert sorted(p.name for p in h.iterdir()) == ["run", "secrets"] and not list((h / "secrets").iterdir())
    assert "every value is yours" in r.stdout.lower() or "EVERY value is yours" in r.stdout


def test_setup_dry_run_and_bad_option(tmp_path):
    h = tmp_path / "x"
    assert run("setup.sh", "--home", str(h), "--dry-run").returncode == 0 and not h.exists()
    assert run("setup.sh", "--bogus").returncode == 2


def test_install_dry_run_uses_the_lock_and_no_sudo():
    r = run("install.sh", "--dry-run")
    assert r.returncode == 0 and "requirements.lock" in r.stdout and "sudo" not in r.stdout.replace("never uses sudo", "")


def test_unit_template_follows_infrasetup_conventions_and_sets_no_network_default():
    t = (ROOT / "deploy" / "systemd" / "findaemon-proxy.service").read_text()
    for needle in ("PartOf=findaemon.target", "ExecStart=@CODE_DIR@/Proxy/.venv/bin/finnproxy --home @FINDAEMON_HOME@/proxy serve",
                   "ReadWritePaths=@FINDAEMON_HOME@/proxy", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
                   "IPAddressDeny=any", "IPAddressAllow=localhost @PROXY_ALLOW_NETWORKS@", "CapabilityBoundingSet=\n",
                   "NoNewPrivileges=yes", "WantedBy=findaemon.target"):
        assert needle in t, needle
    for u in ("eventhub", "datafeeder", "newsfeeder", "screener", "registrar-hub", "desk", "predictor"):
        assert f"findaemon-{u}.service" in t.split("\n")[8] or f"findaemon-{u}.service" in t
