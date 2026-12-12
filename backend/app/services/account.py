"""Self-service account operations: password, TOTP enrolment, API keys, sessions."""

from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.core import crypto
from app.core.config import get_settings
from app.core.db import utcnow
from app.core.errors import AppError
from app.core.security import new_api_key, verify_password
from app.models import ApiKey, User
from app.repositories import api_keys as keys_repo
from app.repositories import sessions as sessions_repo
from app.services import audit, totp
from app.services.rbac import API_KEY_SCOPES, Principal, permissions_for
from app.services.throttle import throttle
from app.services.users import set_password

ISSUER = "Skeledenn"


def change_password(db: Session, p: Principal, current: str, new: str) -> None:
    user = p.user
    keys = [f"user:{user.username.lower()}"]
    throttle.check(keys)
    ok, _ = verify_password(user.password_hash or "", current) if user.password_hash else (False, False)
    if not ok:
        throttle.fail(keys)
        audit.record_and_commit(db, "account.password_change", "failure", actor=user, ip=p.ip)
        raise AppError(400, "invalid_current_password", "The current password is incorrect.")
    if current == new:
        raise AppError(422, "password_unchanged", "The new password must differ from the current one.")
    set_password(db, user, new)
    # Other sessions may belong to whoever knew the old password.
    sessions_repo.remove_for_user(db, user.id, keep_id=p.session.id if p.session else None)
    audit.record(db, "account.password_change", "success", actor=user, ip=p.ip)


def _totp_secret(user: User, pending: bool) -> str | None:
    value = user.totp_pending_enc if pending else user.totp_secret_enc
    return crypto.open_sealed(value, f"users.totp:{user.id}") if value else None


def mfa_setup(db: Session, p: Principal) -> dict[str, str]:
    user = p.user
    if user.source == "oidc":
        raise AppError(409, "external_account", "Second factor is managed by your identity provider.")
    if user.mfa_enabled:
        raise AppError(409, "mfa_already_enabled", "MFA is already enabled. Disable it first.")
    secret = totp.new_secret()
    user.totp_pending_enc = crypto.seal(secret, f"users.totp:{user.id}")
    db.flush()
    return {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, user.username, ISSUER)}


def mfa_enable(db: Session, p: Principal, code: str) -> None:
    user = p.user
    secret = _totp_secret(user, pending=True)
    if secret is None:
        raise AppError(409, "mfa_setup_required", "Start the MFA setup first.")
    step = totp.verify(secret, code, None)
    if step is None:
        audit.record_and_commit(db, "account.mfa_enable", "failure", actor=user, ip=p.ip)
        raise AppError(400, "invalid_code", "Invalid code. Check the time on your device.")
    user.totp_secret_enc, user.totp_pending_enc, user.totp_last_step = user.totp_pending_enc, None, step
    audit.record(db, "account.mfa_enable", "success", actor=user, ip=p.ip)


def mfa_disable(db: Session, p: Principal, code: str) -> None:
    user = p.user
    if get_settings().admin_mfa_enforced and user.role == "admin":
        raise AppError(403, "mfa_required_for_admins", "MFA is mandatory for administrators.")
    secret = _totp_secret(user, pending=False)
    if secret is None:
        raise AppError(409, "mfa_not_enabled", "MFA is not enabled.")
    step = totp.verify(secret, code, user.totp_last_step)
    if step is None:
        audit.record_and_commit(db, "account.mfa_disable", "failure", actor=user, ip=p.ip)
        raise AppError(400, "invalid_code", "Invalid or already used code.")
    user.totp_secret_enc, user.totp_pending_enc, user.totp_last_step = None, None, None
    audit.record(db, "account.mfa_disable", "success", actor=user, ip=p.ip)


def create_api_key(db: Session, p: Principal, name: str, scopes: list[str], days: int) -> dict[str, Any]:
    if p.via_api_key:
        raise AppError(403, "forbidden", "An API key cannot create other API keys.")
    wanted = set(scopes)
    allowed = API_KEY_SCOPES & permissions_for(p.user.role)
    if not wanted or not wanted <= allowed:
        raise AppError(422, "invalid_scopes", "Allowed scopes: " + ", ".join(sorted(allowed)) + ".")
    token, digest = new_api_key()
    key = keys_repo.add(
        db,
        ApiKey(
            user_id=p.user.id,
            name=name,
            hint=token[:10],
            token_digest=digest,
            scopes=sorted(wanted),
            expires_at=utcnow() + timedelta(days=days),
        ),
    )
    audit.record(db, "account.api_key_create", "success", actor=p.user, ip=p.ip, target=key.id, details={"scopes": key.scopes})
    return {**api_key_dict(key), "token": token}


def revoke_api_key(db: Session, p: Principal, key_id: str) -> None:
    key = keys_repo.get_owned(db, p.user.id, key_id)
    if key is None:
        raise AppError(404, "not_found", "Not found.")  # another user's key: same answer as a missing one
    key.revoked_at = key.revoked_at or utcnow()
    audit.record(db, "account.api_key_revoke", "success", actor=p.user, ip=p.ip, target=key.id)


def api_key_dict(key: ApiKey) -> dict[str, Any]:
    return {
        "id": key.id,
        "name": key.name,
        "hint": key.hint,
        "scopes": key.scopes,
        "created_at": key.created_at.isoformat(),
        "expires_at": key.expires_at.isoformat() if key.expires_at else None,
        "last_used_at": key.last_used_at.isoformat() if key.last_used_at else None,
        "revoked": key.revoked_at is not None,
    }
