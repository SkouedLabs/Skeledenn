"""Login orchestration: local password, LDAP, OIDC; MFA step; pending requirements.

Every failure returns the same message and spends the same password-hashing time, whether the
account exists or not (no user enumeration). Failures are throttled per account and per address.
"""

from dataclasses import dataclass
from typing import Any

from fastapi import Response
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.config import get_settings
from app.core.db import utcnow
from app.core.errors import AppError
from app.core.security import MAX_PASSWORD_LENGTH, burn_verification, hash_password, verify_password
from app.models import User, UserSession
from app.repositories import users as users_repo
from app.services import audit, sessions, totp
from app.services.ldap import LdapAuthenticator
from app.services.rbac import permissions_for
from app.services.throttle import throttle
from app.services.users import ExternalIdentity, to_dict, upsert_external


def _invalid() -> AppError:
    return AppError(401, "invalid_credentials", "Invalid username or password.")


@dataclass
class LoginOutcome:
    user: User
    method: str
    token: str
    session: UserSession


def _fail(db: Session, username: str, ip: str, keys: list[str], reason: str) -> AppError:
    throttle.fail(keys)
    audit.record_and_commit(db, "auth.login", "failure", actor_name=username[:64], ip=ip, details={"reason": reason})
    return _invalid()


def authenticate_password(db: Session, username: str, password: str, ip: str) -> tuple[User, str]:
    username = username.strip()
    keys = [f"user:{username.lower()}", f"ip:{ip}"]
    throttle.check(keys)
    if not username or not password or len(password) > MAX_PASSWORD_LENGTH or len(username) > 64:
        burn_verification(password[:MAX_PASSWORD_LENGTH] or "x")
        raise _fail(db, username, ip, keys, "malformed")
    user = users_repo.by_username(db, username)
    if user is not None and user.source == "local":
        ok, needs_rehash = verify_password(user.password_hash, password) if user.password_hash else (False, False)
        if not user.password_hash:
            burn_verification(password)
        if not ok or user.disabled:
            raise _fail(db, username, ip, keys, "bad_password" if not ok else "disabled")
        if needs_rehash:
            user.password_hash = hash_password(password)
        throttle.reset(keys[0])
        return user, "local"
    if (user is None or user.source == "ldap") and get_settings().ldap_enabled:
        identity = LdapAuthenticator().authenticate(username, password)
        if identity is None:
            raise _fail(db, username, ip, keys, "ldap_rejected")
        user = upsert_external(db, identity)
        if user.disabled:
            raise _fail(db, username, ip, keys, "disabled")
        throttle.reset(keys[0])
        return user, "ldap"
    burn_verification(password)
    raise _fail(db, username, ip, keys, "unknown_or_external")


def external_login(db: Session, identity: ExternalIdentity, ip: str) -> User:
    user = upsert_external(db, identity)
    if user.disabled:
        audit.record_and_commit(
            db, "auth.login", "failure", actor_name=user.username, ip=ip, details={"reason": "disabled", "method": identity.source}
        )
        raise AppError(403, "account_disabled", "This account is disabled.")
    return user


def open_session(db: Session, response: Response, user: User, method: str, ip: str, user_agent: str) -> LoginOutcome:
    # SSO users rely on the identity provider for their second factor.
    stage = "mfa" if user.mfa_enabled and method != "oidc" else "active"
    token, session = sessions.create(db, user, method, stage, ip, user_agent)
    sessions.set_cookie(response, token)
    if stage == "active":
        user.last_login_at = utcnow()
    audit.record(db, "auth.login", "success" if stage == "active" else "mfa_pending", actor=user, ip=ip, details={"method": method})
    return LoginOutcome(user, method, token, session)


def verify_mfa_step(db: Session, response: Response, session: UserSession, user: User, code: str, ip: str) -> None:
    keys = [f"mfa:{user.id}"]
    throttle.check(keys)
    if not user.totp_secret_enc:
        raise AppError(409, "mfa_not_enabled", "MFA is not enabled for this account.")
    secret = crypto.open_sealed(user.totp_secret_enc, f"users.totp:{user.id}")
    step = totp.verify(secret, code, user.totp_last_step)
    if step is None:
        throttle.fail(keys)
        audit.record_and_commit(db, "auth.mfa", "failure", actor=user, ip=ip)
        raise AppError(401, "invalid_code", "Invalid or already used code.")
    throttle.reset(keys[0])
    user.totp_last_step = step
    session.stage = "active"
    user.last_login_at = utcnow()
    sessions.set_cookie(response, sessions.rotate(db, session))  # new token once privileged
    audit.record(db, "auth.mfa", "success", actor=user, ip=ip)


def pending_requirements(user: User) -> list[str]:
    pending = []
    if user.must_change_password and user.source == "local":
        pending.append("password_change")
    if get_settings().admin_mfa_enforced and user.role == "admin" and user.source != "oidc" and not user.mfa_enabled:
        pending.append("mfa_enrollment")
    return pending


def describe(user: User, session: UserSession | None) -> dict[str, Any]:
    return {
        "authenticated": True,
        "stage": session.stage if session else "active",
        "auth_method": session.auth_method if session else "api_key",
        "pending": pending_requirements(user),
        "permissions": sorted(permissions_for(user.role)),
        "user": to_dict(user),
    }
