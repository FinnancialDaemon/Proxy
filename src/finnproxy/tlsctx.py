"""TLS only (P3): the server context. Library default cipher policy (no custom list), tickets off, compression off, ALPN http/1.1."""
from __future__ import annotations

import os
import ssl
import stat
import time

from .config import Config
from .errors import ConfigError


def check_key_file(path: str) -> None:
    try:
        st = os.lstat(path)
    except OSError:
        raise ConfigError("tls.key_file is missing or unreadable") from None
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError("tls.key_file must be a regular file (no symlink)")
    if stat.S_IMODE(st.st_mode) != 0o600:
        raise ConfigError(f"tls.key_file must be mode 600: chmod 600 {path}")
    if st.st_uid != os.geteuid():
        raise ConfigError("tls.key_file must be owned by the user the Proxy runs as")


def build_context(cfg: Config) -> ssl.SSLContext:
    if not os.path.isfile(cfg.cert_file):
        raise ConfigError("tls.cert_file is missing")
    check_key_file(cfg.key_file)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if cfg.min_version == "1.3" else ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_TICKET | ssl.OP_NO_COMPRESSION
    ctx.set_alpn_protocols(["http/1.1"])
    try:
        ctx.load_cert_chain(cfg.cert_file, cfg.key_file)
    except (ssl.SSLError, OSError):
        raise ConfigError("the certificate and key cannot be loaded or do not match") from None
    if cfg.client_ca_file:
        try:
            ctx.load_verify_locations(cfg.client_ca_file)
        except (ssl.SSLError, OSError):
            raise ConfigError("tls.client_ca_file cannot be loaded") from None
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def expiry_days(cert_file: str) -> int | None:
    """Whole days until the leaf certificate expires (negative when expired); None when it cannot be read."""
    try:
        info = ssl._ssl._test_decode_cert(cert_file)
        return int((ssl.cert_time_to_seconds(info["notAfter"]) - time.time()) // 86400)
    except Exception:
        return None
