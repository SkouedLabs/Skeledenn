"""LDAP: bind-search-bind against an in-memory directory (ldap3 MOCK_SYNC), injection, empty password."""

from typing import Any

import pytest
from ldap3 import MOCK_SYNC, Connection, Server

from app.services import auth as auth_service
from app.services.ldap import LdapAuthenticator
from tests.conftest import login

BASE = "dc=example,dc=org"
SERVICE_DN = f"cn=svc,{BASE}"
ADMINS = f"cn=app-admins,ou=groups,{BASE}"
USERS = f"cn=app-users,ou=groups,{BASE}"


@pytest.fixture
def directory(settings, monkeypatch) -> dict[str, Any]:  # type: ignore[no-untyped-def]
    settings(
        ldap_enabled=True,
        ldap_server_url="ldaps://ldap.test",
        ldap_bind_dn=SERVICE_DN,
        ldap_base_dn=BASE,
        ldap_admin_group=ADMINS,
        ldap_allowed_group=USERS,
    )
    monkeypatch.setenv("BACKEND_LDAP_BIND_PASSWORD", "service-password")
    server = Server("fake")  # MOCK_SYNC keeps the directory on the Server object
    calls: dict[str, Any] = {"binds": []}

    def connect(user: str | None, password: str | None) -> Connection:
        calls["binds"].append(user)
        conn = Connection(server, user=user, password=password, client_strategy=MOCK_SYNC)
        if not calls.get("seeded"):
            calls["seeded"] = True
            conn.strategy.add_entry(SERVICE_DN, {"userPassword": "service-password", "objectClass": "person"})
            for uid, groups in (("alice", [ADMINS]), ("bob", [USERS]), ("eve", [])):
                conn.strategy.add_entry(
                    f"uid={uid},ou=people,{BASE}",
                    {
                        "uid": uid,
                        "cn": uid.title(),
                        "mail": f"{uid}@example.org",
                        "userPassword": f"{uid}-password-123",
                        "objectClass": "person",
                        "memberOf": groups,
                    },
                )
        return conn

    monkeypatch.setattr(LdapAuthenticator, "__init__", _patched_init(connect))
    return calls


def _patched_init(connect):  # type: ignore[no-untyped-def]
    original = LdapAuthenticator.__init__

    def init(self, settings=None, connect_factory=None) -> None:  # type: ignore[no-untyped-def]
        original(self, settings, connect)

    return init


def test_ldap_login_maps_groups_to_roles(client, directory) -> None:  # type: ignore[no-untyped-def]
    admin = login(client, "alice", "alice-password-123")
    assert admin.status_code == 200, admin.text
    assert admin.json()["user"]["role"] == "admin" and admin.json()["user"]["source"] == "ldap"
    client.post("/api/v1/auth/logout")
    assert login(client, "bob", "bob-password-123").json()["user"]["role"] == "user"


def test_wrong_password_and_group_filter(client, directory) -> None:  # type: ignore[no-untyped-def]
    assert login(client, "bob", "wrong").status_code == 401
    assert login(client, "eve", "eve-password-123").status_code == 401  # not in the allowed group


def test_empty_password_never_reaches_the_directory(directory) -> None:  # type: ignore[no-untyped-def]
    assert LdapAuthenticator().authenticate("alice", "") is None
    assert directory["binds"] == []


def test_filter_injection_is_escaped(directory) -> None:  # type: ignore[no-untyped-def]
    assert LdapAuthenticator().authenticate("*", "alice-password-123") is None
    assert LdapAuthenticator().authenticate("alice)(uid=*", "alice-password-123") is None


def test_ldap_password_change_refused(client, directory) -> None:  # type: ignore[no-untyped-def]
    login(client, "bob", "bob-password-123")
    response = client.post(
        "/api/v1/account/password", json={"current_password": "bob-password-123", "new_password": "another passphrase 42"}
    )
    assert response.status_code in (400, 409)


def test_plain_ldap_url_refused(settings) -> None:  # type: ignore[no-untyped-def]
    settings(ldap_enabled=True, ldap_server_url="http://ldap.test")
    with pytest.raises(auth_service.AppError):
        LdapAuthenticator()._tls_connection(None, None)
