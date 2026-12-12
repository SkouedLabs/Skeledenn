from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import User


def get(db: Session, user_id: str) -> User | None:
    return db.get(User, user_id)


def by_username(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.username) == username.lower()))


def by_external(db: Session, source: str, external_id: str) -> User | None:
    return db.scalar(select(User).where(User.source == source, User.external_id == external_id))


def by_email_index(db: Session, index: str) -> User | None:
    return db.scalar(select(User).where(User.email_index == index))


def list_all(db: Session, limit: int = 200, offset: int = 0) -> list[User]:
    return list(db.scalars(select(User).order_by(User.username).limit(limit).offset(offset)))


def count_active_admins(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.disabled.is_(False))) or 0


def add(db: Session, user: User) -> User:
    db.add(user)
    db.flush()
    return user
