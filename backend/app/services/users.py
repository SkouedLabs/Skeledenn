"""User accounts: local creation, external identities (LDAP, OIDC), roles, encrypted email."""

import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.core import crypto
from app.core.db import utcnow
from app.core.errors import AppError
from app.core.security import hash_password, password_problems
from app.models import User
from app.repositories import users as repo
from app.services.rbac import ROLES

USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")
EMAIL_INDEX_CONTEXT = "users.email"


@dataclass
class ExternalIdentity:
    source: str  # ldap | oidc
    external_id: str
    username: str
    display_name: str = ""
    email: str = ""
    groups: list[str] = field(default_factory=list)
    role: str = "user"


def check_username(username: str) -> str:
    if not USERNAME.match(username):
        raise AppError(422, "invalid_username", "Username: 2 to 64 characters, letters, digits, '.', '_', '@' or '-'.")
    return username


def check_password(password: str, username: str) -> None:
    problems = password_problems(password, username)
    if problems:
        raise AppError(422, "weak_password", "Password rejected: " + "; ".join(problems) + ".")


def set_email(user: User, email: str | None) -> None:
    if not email:
        user.email_enc, user.email_index = None, None
        return
    normalised = email.strip().lower()
    user.email_enc = crypto.seal(normalised, f"users.email:{user.id}")
    user.email_index = crypto.blind_index(EMAIL_INDEX_CONTEXT, normalised)


def get_email(user: User) -> str | None:
    return crypto.open_sealed(user.email_enc, f"users.email:{user.id}") if user.email_enc else None


def create_local(
    db: Session,
    username: str,
    password: str,
    role: str = "user",
    display_name: str = "",
    email: str | None = None,
    must_change_password: bool = True,
) -> User:
    check_username(username)
    if role not in ROLES:
        raise AppError(422, "invalid_role", "Unknown role.")
    if repo.by_username(db, username):
        raise AppError(409, "username_taken", "This username is already used.")
    check_password(password, username)
    user = User(
        username=username,
        display_name=display_name or username,
        source="local",
        password_hash=hash_password(password),
        role=role,
        must_change_password=must_change_password,
        password_changed_at=utcnow(),
    )
    repo.add(db, user)  # id assigned: needed as encryption context
    set_email(user, email)
    db.flush()
    return user


def set_password(db: Session, user: User, password: str, must_change: bool = False) -> None:
    if user.source != "local":
        raise AppError(409, "external_account", "The password of this account is managed by its identity provider.")
    check_password(password, user.username)
    user.password_hash = hash_password(password)
    user.must_change_password = must_change
    user.password_changed_at = utcnow()
    db.flush()


def upsert_external(db: Session, identity: ExternalIdentity) -> User:
    """Create or update an LDAP/OIDC account. Never merges with an account from another source."""
    user = repo.by_external(db, identity.source, identity.external_id)
    if user is None:
        check_username(identity.username)
        if repo.by_username(db, identity.username):
            # Same username, different origin: refuse rather than take over the existing account.
            raise AppError(409, "account_conflict", "An account with this username already exists. Contact an administrator.")
        user = repo.add(db, User(username=identity.username, source=identity.source, external_id=identity.external_id))
    user.display_name = (identity.display_name or identity.username)[:128]
    user.role = identity.role  # the directory is the source of truth for roles, at every login
    set_email(user, identity.email or None)
    db.flush()
    return user


def role_from_groups(groups: list[str], admin_group: str) -> str:
    if admin_group and admin_group.lower() in {g.lower() for g in groups}:
        return "admin"
    return "user"


def to_dict(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "email": get_email(user),
        "source": user.source,
        "role": user.role,
        "disabled": user.disabled,
        "mfa_enabled": user.mfa_enabled,
        "must_change_password": user.must_change_password,
        "created_at": user.created_at.isoformat(),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
    }
