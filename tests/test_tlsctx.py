import os
import ssl

import pytest

from cfgfix import conf, to_toml
from finnproxy import config as cfgmod
from finnproxy import tlsctx
from finnproxy.errors import ConfigError
from pki import make_pki


def cfg_for(tmp_path, crt, key, **over):
    p = tmp_path / "proxy.toml"
    p.write_text(to_toml(conf(**{"tls.cert_file": str(crt), "tls.key_file": str(key), **over})))
    return cfgmod.load(p)


def test_builds_context_with_policy(tmp_path):
    crt, key, _ = make_pki(tmp_path / "pki")
    ctx = tlsctx.build_context(cfg_for(tmp_path, crt, key))
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.options & ssl.OP_NO_TICKET and ctx.options & ssl.OP_NO_COMPRESSION
    assert cfg_for(tmp_path, crt, key, **{"tls.min_version": "1.3"}) and \
        tlsctx.build_context(cfg_for(tmp_path, crt, key, **{"tls.min_version": "1.3"})).minimum_version == ssl.TLSVersion.TLSv1_3


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o660, 0o400, 0o700])
def test_key_file_must_be_mode_600(tmp_path, mode):
    crt, key, _ = make_pki(tmp_path / "pki")
    key.chmod(mode)
    with pytest.raises(ConfigError, match="mode 600"):
        tlsctx.build_context(cfg_for(tmp_path, crt, key))


def test_missing_files_and_mismatched_pair(tmp_path):
    crt, key, _ = make_pki(tmp_path / "pki")
    with pytest.raises(ConfigError, match="tls.cert_file"):
        tlsctx.build_context(cfg_for(tmp_path, tmp_path / "nope.crt", key))
    with pytest.raises(ConfigError, match="tls.key_file"):
        tlsctx.build_context(cfg_for(tmp_path, crt, tmp_path / "nope.key"))
    crt2, key2, _ = make_pki(tmp_path / "pki", leaf="other")
    with pytest.raises(ConfigError, match="do not match|cannot be loaded"):
        tlsctx.build_context(cfg_for(tmp_path, crt, key2))


def test_key_symlink_and_foreign_owner_refused(tmp_path):
    crt, key, _ = make_pki(tmp_path / "pki")
    link = tmp_path / "link.key"
    link.symlink_to(key)
    with pytest.raises(ConfigError, match="regular file"):
        tlsctx.build_context(cfg_for(tmp_path, crt, link))
    if os.geteuid() != 0:
        real = os.geteuid
        try:
            os.geteuid = lambda: real() + 1   # the file now looks foreign
            with pytest.raises(ConfigError, match="owned by"):
                tlsctx.check_key_file(str(key))
        finally:
            os.geteuid = real


def test_expiry_days(tmp_path):
    crt, key, _ = make_pki(tmp_path / "pki", days=2)
    d = tlsctx.expiry_days(str(crt))
    assert d is not None and 1 <= d <= 2


def test_client_ca_requires_client_certificates(tmp_path):
    crt, key, ca = make_pki(tmp_path / "pki")
    ctx = tlsctx.build_context(cfg_for(tmp_path, crt, key, **{"tls.client_ca_file": str(ca)}))
    assert ctx.verify_mode == ssl.CERT_REQUIRED
