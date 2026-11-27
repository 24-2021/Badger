import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import api_proxy, pure_x509


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes only")
def test_ca_private_keys_are_owner_only(tmp_path):
    ca = api_proxy.CertificateAuthority(str(tmp_path))
    for name in ("badger-ca.key", "leaf-shared.key"):
        mode = stat.S_IMODE(os.stat(tmp_path / name).st_mode)
        assert mode == 0o600, f"{name} has mode {oct(mode)}"
    assert ca.cert_der


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes only")
def test_write_key_creates_file_with_0600_even_under_open_umask(tmp_path):
    key = pure_x509.generate_rsa_key(1024)
    path = tmp_path / "k.key"
    old = os.umask(0)
    try:
        api_proxy._write_key(str(path), key)
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes only")
def test_write_key_tightens_existing_loose_file(tmp_path):
    key = pure_x509.generate_rsa_key(1024)
    path = tmp_path / "k.key"
    path.write_bytes(b"old")
    os.chmod(path, 0o644)
    api_proxy._write_key(str(path), key)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert b"PRIVATE KEY" in path.read_bytes()
