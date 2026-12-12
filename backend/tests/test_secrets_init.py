import base64
import os
import stat
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509 import DNSName
from cryptography.x509.verification import PolicyBuilder, Store

from app.services.secrets_init import OPTIONAL_DIRS, generate, initial_credentials, set_secret


def test_generate_creates_core_secrets_and_is_idempotent(tmp_path: Path) -> None:
    created = generate(tmp_path)
    for name in ("app/master.key", "bootstrap/admin_password", "db-superuser/password", "db-owner/password", "db-runtime/password"):
        assert name in created
    assert len(base64.b64decode((tmp_path / "app/master.key").read_text())) == 32
    for directory in OPTIONAL_DIRS:
        assert (tmp_path / directory).is_dir()
    before = (tmp_path / "bootstrap/admin_password").read_text()
    assert generate(tmp_path) == []
    assert (tmp_path / "bootstrap/admin_password").read_text() == before


def test_https_certificate_covers_localhost(tmp_path: Path) -> None:
    generate(tmp_path)
    cert = x509.load_pem_x509_certificate((tmp_path / "tls/server.crt").read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in san.get_values_for_type(x509.DNSName)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_files_are_group_readable_only(tmp_path: Path) -> None:
    generate(tmp_path)
    assert stat.S_IMODE((tmp_path / "app/master.key").stat().st_mode) == 0o440


def test_dev_directory_and_initial_credentials(tmp_path: Path) -> None:
    generate(tmp_path, dev_directory=True)
    assert (tmp_path / "ldap-dev/config.cfg").exists()
    assert (tmp_path / "ldap/bind_password").exists()
    text = initial_credentials(tmp_path)
    assert (tmp_path / "bootstrap/admin_password").read_text() in text
    assert "alice" in text


def test_dev_ldap_certificate_passes_strict_verification(tmp_path: Path) -> None:
    generate(tmp_path, dev_directory=True)
    ca = x509.load_pem_x509_certificate((tmp_path / "ca/dev-ca.crt").read_bytes())
    leaf = x509.load_pem_x509_certificate((tmp_path / "ldap-dev/server.crt").read_bytes())
    verifier = PolicyBuilder().store(Store([ca])).build_server_verifier(DNSName("ldap"))
    chain = verifier.verify(leaf, [])
    assert chain[-1] == ca


def test_set_secret_allowlist_and_replace(tmp_path: Path) -> None:
    generate(tmp_path)
    set_secret(tmp_path, "oidc/client_secret", b"s3cret")
    assert (tmp_path / "oidc/client_secret").read_bytes() == b"s3cret"
    with pytest.raises(FileExistsError):
        set_secret(tmp_path, "oidc/client_secret", b"other")
    set_secret(tmp_path, "oidc/client_secret", b"other", replace=True)
    assert (tmp_path / "oidc/client_secret").read_bytes() == b"other"
    with pytest.raises(ValueError):
        set_secret(tmp_path, "app/master.key", b"x")
    with pytest.raises(ValueError):
        set_secret(tmp_path, "../escape", b"x")
    with pytest.raises(ValueError):
        set_secret(tmp_path, "llm/api_key", b"  \n")
