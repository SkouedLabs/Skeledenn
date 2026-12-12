from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ApiKey


def by_digest(db: Session, digest: str) -> ApiKey | None:
    return db.scalar(select(ApiKey).where(ApiKey.token_digest == digest))


def for_user(db: Session, user_id: str) -> list[ApiKey]:
    return list(db.scalars(select(ApiKey).where(ApiKey.user_id == user_id).order_by(ApiKey.created_at.desc())))


def get_owned(db: Session, user_id: str, key_id: str) -> ApiKey | None:
    return db.scalar(select(ApiKey).where(ApiKey.id == key_id, ApiKey.user_id == user_id))


def add(db: Session, key: ApiKey) -> ApiKey:
    db.add(key)
    db.flush()
    return key
