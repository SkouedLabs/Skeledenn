"""Local login, sessions, enumeration, throttling, pending steps, CSRF."""

from datetime import timedelta

from sqlalchemy import select

from app.core.db import session_factory, utcnow
from app.models import AuditEvent, UserSession
from app.services.sessions import COOKIE
from tests.conftest import PASSWORD, login, make_user, new_client


def with_token(token: str):  # type: ignore[no-untyped-def]
    other = new_client()
    other.cookies.set(COOKIE, token)
    return other


def test_login_sets_a_hardened_session_cookie(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    response = login(client)
    assert response.status_code == 200
    assert response.json()["user"]["username"] == "alice"
    cookie = response.headers["set-cookie"].lower()
    assert cookie.startswith(COOKIE.lower() + "=")
    for attribute in ("httponly", "secure", "samesite=lax", "path=/"):
        assert attribute in cookie
    assert "domain=" not in cookie
    assert client.get("/api/v1/account/sessions").status_code == 200


def test_session_token_is_stored_as_a_digest(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    token = client.cookies[COOKIE]
    with session_factory()() as s:
        stored = s.scalars(select(UserSession.token_digest)).all()
    assert stored and token not in stored


def test_wrong_password_and_unknown_user_look_the_same(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    wrong = login(client, "alice", "wrong password here")
    unknown = login(client, "nobody", "wrong password here")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["error"]["code"] == unknown.json()["error"]["code"]
    assert wrong.json()["error"]["message"] == unknown.json()["error"]["message"]


def test_failed_login_is_audited_despite_the_error(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client, "alice", "wrong password here")
    with session_factory()() as s:
        events = s.scalars(select(AuditEvent).where(AuditEvent.action == "auth.login")).all()
    assert [(e.outcome, e.actor_name) for e in events] == [("failure", "alice")]
    assert "wrong password" not in str(events[0].details)


def test_login_is_throttled_per_account(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    for _ in range(5):
        assert login(client, "alice", "wrong password here").status_code == 401
    blocked = login(client)  # even the right password
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_disabled_account_cannot_log_in(client) -> None:  # type: ignore[no-untyped-def]
    make_user(disabled=True)
    assert login(client).status_code == 401


def test_logout_revokes_the_session_server_side(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    token = client.cookies[COOKIE]
    assert client.post("/api/v1/auth/logout").status_code == 204
    assert with_token(token).get("/api/v1/account/sessions").status_code == 401


def test_new_login_replaces_the_previous_session(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    first = client.cookies[COOKIE]
    login(client)
    second = client.cookies[COOKIE]
    assert first != second
    assert with_token(first).get("/api/v1/account/sessions").status_code == 401


def test_idle_session_expires(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    with session_factory()() as s:
        for row in s.scalars(select(UserSession)):
            row.last_seen_at = utcnow() - timedelta(hours=2)
        s.commit()
    assert client.get("/api/v1/account/sessions").status_code == 401


def test_pending_password_change_blocks_everything_else(client) -> None:  # type: ignore[no-untyped-def]
    make_user(must_change_password=True)
    me = login(client).json()
    assert me["pending"] == ["password_change"]
    blocked = client.get("/api/v1/account/sessions")
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "password_change_required"
    weak = client.post("/api/v1/account/password", json={"current_password": PASSWORD, "new_password": "short"})
    assert weak.status_code == 422
    changed = client.post("/api/v1/account/password", json={"current_password": PASSWORD, "new_password": "a much better passphrase 42"})
    assert changed.status_code == 204
    assert client.get("/api/v1/account/sessions").status_code == 200


def test_user_cannot_reach_admin_routes_and_denial_is_audited(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    response = client.get("/api/v1/admin/users")
    assert response.status_code == 403
    with session_factory()() as s:
        denied = s.scalars(select(AuditEvent).where(AuditEvent.action == "authz.denied")).all()
    assert len(denied) == 1 and denied[0].details == {"permission": "users:read"}


def test_csrf_header_required_for_cookie_requests(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    response = client.post("/api/v1/auth/logout", headers={"X-Requested-With": ""})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"


def test_foreign_origin_refused(client) -> None:  # type: ignore[no-untyped-def]
    response = client.post("/api/v1/auth/login", json={}, headers={"Origin": "https://evil.example"})
    assert response.status_code == 403


def test_errors_do_not_echo_input(client) -> None:  # type: ignore[no-untyped-def]
    response = client.post("/api/v1/auth/login", json={"username": "x", "password": "p", "extra": "<script>"})
    assert response.status_code == 422
    assert "<script>" not in response.text


def test_body_size_limit(client) -> None:  # type: ignore[no-untyped-def]
    response = client.post("/api/v1/auth/login", content=b"x" * 70000, headers={"Content-Type": "application/json"})
    assert response.status_code == 413
