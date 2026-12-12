from datetime import datetime

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.models import IdempotencyRecord


def get(db: Session, user_id: str, key: str) -> IdempotencyRecord | None:
    return db.get(IdempotencyRecord, (user_id, key))


def add(db: Session, record: IdempotencyRecord) -> None:
    db.add(record)
    db.flush()


def purge_before(db: Session, cutoff: datetime) -> int:
    return db.execute(delete(IdempotencyRecord).where(IdempotencyRecord.created_at < cutoff)).rowcount or 0  # type: ignore[attr-defined]
