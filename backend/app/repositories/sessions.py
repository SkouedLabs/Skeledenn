from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import UserSession


def by_digest(db: Session, digest: str) -> UserSession | None:
    return db.scalar(select(UserSession).where(UserSession.token_digest == digest))


def for_user(db: Session, user_id: str) -> list[UserSession]:
    return list(db.scalars(select(UserSession).where(UserSession.user_id == user_id).order_by(UserSession.created_at.desc())))


def get_owned(db: Session, user_id: str, session_id: str) -> UserSession | None:
    return db.scalar(select(UserSession).where(UserSession.id == session_id, UserSession.user_id == user_id))


def add(db: Session, session: UserSession) -> UserSession:
    db.add(session)
    db.flush()
    return session


def remove(db: Session, session: UserSession) -> None:
    db.delete(session)
    db.flush()


def remove_for_user(db: Session, user_id: str, keep_id: str | None = None) -> int:
    stmt = delete(UserSession).where(UserSession.user_id == user_id)
    if keep_id:
        stmt = stmt.where(UserSession.id != keep_id)
    return db.execute(stmt).rowcount or 0  # type: ignore[attr-defined]


def remove_expired(db: Session, now: datetime) -> int:
    return db.execute(delete(UserSession).where(UserSession.expires_at < now)).rowcount or 0  # type: ignore[attr-defined]
