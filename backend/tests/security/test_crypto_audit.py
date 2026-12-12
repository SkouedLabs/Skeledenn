"""Column encryption, blind index, password hashing, secrets, audit chain integrity."""

import pytest
from sqlalchemy import select, text

from app.core import crypto
from app.core.secrets import SecretError, read_secret
from app.core.security import digest_token, hash_password, password_problems, verify_password
from app.models import AuditEvent
from app.services import audit, users
from tests.conftest import PASSWORD


def test_seal_round_trip_and_context_binding() -> None:
    sealed = crypto.seal("secret value", "users.email:1")
    assert sealed.startswith(crypto.PREFIX) and "secret value" not in sealed
    assert crypto.open_sealed(sealed, "users.email:1") == "secret value"
    with pytest.raises(crypto.CryptoError):
        crypto.open_sealed(sealed, "users.email:2")  # copied to another row
    with pytest.raises(crypto.CryptoError):
        crypto.open_sealed(sealed, "users.email:1", purpose="oidc-flow")  # other key
    assert crypto.seal("x", "c") != crypto.seal("x", "c")  # random nonce


def test_tampered_ciphertext_is_refused() -> None:
    sealed = crypto.seal("secret value", "ctx")
    tampered = sealed[:-6] + ("A" if sealed[-6] != "A" else "B") + sealed[-5:]
    with pytest.raises(crypto.CryptoError):
        crypto.open_sealed(tampered, "ctx")


def test_short_master_key_refused() -> None:
    with pytest.raises(crypto.CryptoError):
        crypto.set_master_key(b"short")


def test_email_is_encrypted_in_the_database(session) -> None:  # type: ignore[no-untyped-def]
    user = users.create_local(session, "carol", PASSWORD, email="Carol@Example.org")
    session.commit()
    raw = session.execute(text("SELECT email_enc, email_index FROM users")).one()
    assert "carol@example.org" not in raw[0].lower() and "carol" not in raw[1]
    assert users.get_email(user) == "carol@example.org"
    assert raw[1] == crypto.blind_index(users.EMAIL_INDEX_CONTEXT, "carol@example.org")


def test_password_hashing_and_policy() -> None:
    stored = hash_password(PASSWORD)
    assert stored.startswith("$argon2id$")
    assert verify_password(stored, PASSWORD) == (True, False)
    assert verify_password(stored, PASSWORD + "x")[0] is False
    assert password_problems("short")
    assert password_problems("password1234")  # deny-list
    assert password_problems("alice-is-the-best-user", "alice")
    assert password_problems(PASSWORD) == []
    assert digest_token("a") != "a" and len(digest_token("a")) == 64


def test_plain_secret_refused_in_production(monkeypatch, settings) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("BACKEND_LDAP_BIND_PASSWORD", "value")
    assert read_secret("LDAP_BIND_PASSWORD") == "value"
    settings(environment="production")
    with pytest.raises(SecretError):
        read_secret("LDAP_BIND_PASSWORD")


def test_secret_read_from_file(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "secret"
    path.write_text("from-file\n", encoding="utf-8")
    monkeypatch.setenv("BACKEND_LDAP_BIND_PASSWORD_FILE", str(path))
    assert read_secret("LDAP_BIND_PASSWORD") == "from-file"


def _events(session, n: int) -> None:  # type: ignore[no-untyped-def]
    for i in range(n):
        audit.record(session, "test.event", "success", actor_name=f"u{i}")
    session.commit()


def test_audit_chain_verifies(session) -> None:  # type: ignore[no-untyped-def]
    _events(session, 5)
    report = audit.verify_chain(session)
    assert report.ok and report.events == 5


@pytest.mark.parametrize(
    "tamper",
    [
        "UPDATE audit_events SET outcome = 'failure' WHERE id = 3",
        "DELETE FROM audit_events WHERE id = 3",
        "UPDATE audit_events SET details = '{\"forged\": true}' WHERE id = 2",
    ],
)
def test_audit_chain_detects_tampering(session, tamper: str) -> None:  # type: ignore[no-untyped-def]
    _events(session, 5)
    session.execute(text(tamper))
    session.commit()
    session.expire_all()
    report = audit.verify_chain(session)
    assert not report.ok and report.first_broken_id in (2, 3, 4)


def test_audit_mac_needs_the_master_key(session) -> None:  # type: ignore[no-untyped-def]
    _events(session, 2)
    import secrets

    crypto.set_master_key(secrets.token_bytes(32))  # another installation's key
    session.expire_all()
    assert not audit.verify_chain(session).ok
    assert session.scalar(select(AuditEvent.id).limit(1)) is not None
