"""Server-side sessions in a __Host- cookie (HttpOnly, Secure, SameSite=Lax, Path=/, no Domain).

Idle and absolute timeouts are enforced on the server; admins get shorter ones. The token is rotated
when the session gains privileges (after the MFA step), which defeats session fixation.
"""

from datetime import timedelta

from fastapi import Response
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import utcnow
from app.core.security import digest_token, new_token
from app.models import User, UserSession
from app.repositories import sessions as repo
from app.repositories import users as users_repo

COOKIE = "__Host-session"
_TOUCH_SECONDS = 60


def _limits(user: User) -> tuple[timedelta, timedelta]:
    s = get_settings()
    if user.role == "admin":
        return timedelta(minutes=s.admin_session_idle_minutes), timedelta(hours=s.admin_session_absolute_hours)
    return timedelta(minutes=s.session_idle_minutes), timedelta(hours=s.session_absolute_hours)


def create(db: Session, user: User, method: str, stage: str, ip: str, user_agent: str) -> tuple[str, UserSession]:
    token, digest = new_token()
    _, absolute = _limits(user)
    now = utcnow()
    session = UserSession(
        token_digest=digest,
        user_id=user.id,
        auth_method=method,
        stage=stage,
        created_at=now,
        last_seen_at=now,
        expires_at=now + absolute,
        ip=ip[:45],
        user_agent=user_agent[:256],
    )
    return token, repo.add(db, session)


def resolve(db: Session, token: str) -> tuple[UserSession, User] | None:
    if not token or len(token) > 128:
        return None
    session = repo.by_digest(db, digest_token(token))
    if session is None:
        return None
    user = users_repo.get(db, session.user_id)
    now = utcnow()
    if user is None or user.disabled:
        repo.remove(db, session)
        return None
    idle, _ = _limits(user)
    if now >= session.expires_at or now - session.last_seen_at > idle:
        repo.remove(db, session)
        return None
    if (now - session.last_seen_at).total_seconds() > _TOUCH_SECONDS:
        session.last_seen_at = now
    return session, user


def rotate(db: Session, session: UserSession) -> str:
    token, digest = new_token()
    session.token_digest = digest
    session.last_seen_at = utcnow()
    db.flush()
    return token


def set_cookie(response: Response, token: str) -> None:
    response.set_cookie(COOKIE, token, httponly=True, secure=True, samesite="lax", path="/")


def clear_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")


def to_dict(session: UserSession, current_id: str | None) -> dict[str, object]:
    return {
        "id": session.id,
        "auth_method": session.auth_method,
        "created_at": session.created_at.isoformat(),
        "last_seen_at": session.last_seen_at.isoformat(),
        "expires_at": session.expires_at.isoformat(),
        "ip": session.ip,
        "user_agent": session.user_agent,
        "current": session.id == current_id,
    }
