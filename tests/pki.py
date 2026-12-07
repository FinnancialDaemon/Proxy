"""A throw-away private CA and leaf certificates for tests, made with the openssl CLI (tests skip when it is missing)."""
import shutil
import subprocess
from pathlib import Path

import pytest


def _run(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_pki(d: Path, leaf="hub", days=2, cn="localhost"):
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI not available")
    d.mkdir(parents=True, exist_ok=True)
    if not (d / "ca.crt").exists():
        _run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=test-ca",
             "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE", cwd=d)
    _run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{leaf}.key", "-out", f"{leaf}.csr", "-subj", f"/CN={cn}", cwd=d)
    (d / f"{leaf}.ext").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
    _run("x509", "-req", "-in", f"{leaf}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", f"{leaf}.crt",
         "-days", str(days), "-extfile", f"{leaf}.ext", cwd=d)
    (d / f"{leaf}.key").chmod(0o600)
    return d / f"{leaf}.crt", d / f"{leaf}.key", d / "ca.crt"


_SHARED = None


def shared_pki():
    """One CA and leaf per test process (read-only use)."""
    global _SHARED
    if _SHARED is None:
        import tempfile
        _SHARED = make_pki(Path(tempfile.mkdtemp(prefix="finnproxy-pki-")))
    return _SHARED
