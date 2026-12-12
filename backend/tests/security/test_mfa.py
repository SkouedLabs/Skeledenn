"""TOTP enrolment, MFA login step, token rotation, replay refusal."""

from app.services import totp
from app.services.sessions import COOKIE
from tests.conftest import login, make_user


def enrol(client) -> str:  # type: ignore[no-untyped-def]
    secret = client.post("/api/v1/account/mfa/setup").json()["secret"]
    code = totp.code_at(secret, totp.current_step() - 1)  # previous step: leaves the current one usable
    assert client.post("/api/v1/account/mfa/enable", json={"code": code}).status_code == 204
    return secret


def test_mfa_login_flow(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    secret = enrol(client)
    client.post("/api/v1/auth/logout")

    assert login(client).json() == {"authenticated": True, "stage": "mfa"}
    pending_token = client.cookies[COOKIE]
    blocked = client.get("/api/v1/account/sessions")
    assert blocked.status_code == 401 and blocked.json()["error"]["code"] == "mfa_required"

    assert client.post("/api/v1/auth/mfa", json={"code": "000000"}).status_code == 401
    code = totp.code_at(secret, totp.current_step())
    assert client.post("/api/v1/auth/mfa", json={"code": code}).status_code == 200
    assert client.cookies[COOKIE] != pending_token  # rotated once privileged
    assert client.get("/api/v1/account/sessions").status_code == 200

    # The same code cannot open a second session.
    client.post("/api/v1/auth/logout")
    login(client)
    assert client.post("/api/v1/auth/mfa", json={"code": code}).status_code == 401


def test_totp_secret_is_encrypted_at_rest(client, session) -> None:  # type: ignore[no-untyped-def]
    user = make_user()
    login(client)
    secret = enrol(client)
    session.expire_all()
    from app.models import User

    stored = session.get(User, user.id)
    assert stored.totp_secret_enc.startswith("enc:v1:")
    assert secret not in stored.totp_secret_enc


def test_totp_replay_and_window() -> None:
    secret = totp.new_secret()
    step = totp.current_step()
    assert totp.verify(secret, totp.code_at(secret, step), None) == step
    assert totp.verify(secret, totp.code_at(secret, step), step) is None
    assert totp.verify(secret, totp.code_at(secret, step - 5), None) is None
    assert totp.verify(secret, "12345", None) is None


def test_admin_mfa_enforced_blocks_admin_until_enrolled(client, settings) -> None:  # type: ignore[no-untyped-def]
    settings(admin_mfa_enforced=True)
    make_user("root", role="admin")
    assert login(client, "root").json()["pending"] == ["mfa_enrollment"]
    blocked = client.get("/api/v1/admin/users")
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "mfa_enrollment_required"
    enrol(client)
    assert client.get("/api/v1/admin/users").status_code == 200
    refused = client.post("/api/v1/account/mfa/disable", json={"code": "000000"})
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "mfa_required_for_admins"


def test_admin_mfa_not_enforced_for_plain_users(client, settings) -> None:  # type: ignore[no-untyped-def]
    settings(admin_mfa_enforced=True)
    make_user()
    assert login(client).json()["pending"] == []
