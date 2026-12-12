"""SSRF checks on outbound URLs, first administrator bootstrap, admin safeguards."""

import socket
from typing import Any

import pytest
from sqlalchemy import select

from app.core import outbound
from app.models import User
from app.services.bootstrap import BootstrapError, ensure_admin
from tests.conftest import PASSWORD, login, make_user, new_client


def resolving_to(monkeypatch, address: str) -> None:  # type: ignore[no-untyped-def]
    family = socket.AF_INET6 if ":" in address else socket.AF_INET

    def fake(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        return [(family, socket.SOCK_STREAM, 6, "", (address, port))]

    monkeypatch.setattr(outbound.socket, "getaddrinfo", fake)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://x", "https://user:pw@idp.example/", "https:///nohost"])
def test_bad_urls_refused(url: str) -> None:
    with pytest.raises(outbound.OutboundError):
        outbound.validate_outbound_url(url)


@pytest.mark.parametrize("address", ["10.0.0.5", "127.0.0.1", "192.168.1.1", "::1", "fc00::1"])
def test_private_addresses_refused_by_default(monkeypatch, address: str) -> None:  # type: ignore[no-untyped-def]
    resolving_to(monkeypatch, address)
    with pytest.raises(outbound.OutboundError):
        outbound.validate_outbound_url("https://internal.example/")
    assert outbound.validate_outbound_url("https://internal.example/", allow_private=True)


@pytest.mark.parametrize("address", ["169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "0.0.0.0"])  # noqa: S104
def test_metadata_and_link_local_always_refused(monkeypatch, address: str) -> None:  # type: ignore[no-untyped-def]
    resolving_to(monkeypatch, address)
    with pytest.raises(outbound.OutboundError):
        outbound.validate_outbound_url("https://metadata.example/", allow_private=True)


def test_public_address_allowed(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    resolving_to(monkeypatch, "93.184.215.14")
    assert outbound.validate_outbound_url("https://idp.example/x") == "https://idp.example/x"


def test_outbound_client_never_follows_redirects() -> None:
    with outbound.client() as http:
        assert http.follow_redirects is False


def test_bootstrap_requires_a_strong_secret(session, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BootstrapError, match="empty"):
        ensure_admin(session)
    monkeypatch.setenv("BACKEND_BOOTSTRAP_ADMIN_PASSWORD", "admin")
    with pytest.raises(BootstrapError, match="rejected"):
        ensure_admin(session)


def test_bootstrap_creates_one_admin_who_must_change_password(session, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("BACKEND_BOOTSTRAP_ADMIN_PASSWORD", PASSWORD)
    ensure_admin(session)
    ensure_admin(session)  # idempotent
    session.commit()
    admins = session.scalars(select(User).where(User.role == "admin")).all()
    assert len(admins) == 1 and admins[0].must_change_password


def test_last_admin_cannot_be_removed(client) -> None:  # type: ignore[no-untyped-def]
    make_user("root", role="admin")
    other = make_user("root2", role="admin")
    login(client, "root")
    assert client.patch(f"/api/v1/admin/users/{other.id}", json={"role": "user"}).status_code == 200
    me = client.get("/api/v1/auth/me").json()["user"]["id"]
    assert client.patch(f"/api/v1/admin/users/{me}", json={"disabled": True}).status_code == 409


def test_admin_creates_user_idempotently_without_storing_the_password(client, session) -> None:  # type: ignore[no-untyped-def]
    make_user("root", role="admin")
    login(client, "root")
    body = {"username": "newbie", "password": "a fresh passphrase 2026", "role": "user"}
    first = client.post("/api/v1/admin/users", json=body, headers={"Idempotency-Key": "create-newbie-1"})
    again = client.post("/api/v1/admin/users", json=body, headers={"Idempotency-Key": "create-newbie-1"})
    assert first.status_code == again.status_code == 201
    assert again.headers.get("Idempotent-Replayed") == "true"
    from app.models import IdempotencyRecord

    stored = session.scalars(select(IdempotencyRecord)).all()
    assert len(stored) == 1 and "fresh passphrase" not in str(stored[0].response_body)
    newbie = new_client()
    assert login(newbie, "newbie", body["password"]).json()["pending"] == ["password_change"]
