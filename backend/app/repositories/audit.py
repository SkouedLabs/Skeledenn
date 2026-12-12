from collections.abc import Iterator

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditEvent


def lock_chain(db: Session) -> None:
    """Serialise appends so two concurrent writers cannot fork the chain (PostgreSQL only)."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(724100)"))


def last(db: Session) -> AuditEvent | None:
    return db.scalar(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1))


def add(db: Session, event: AuditEvent) -> AuditEvent:
    db.add(event)
    db.flush()
    return event


def recent(db: Session, limit: int = 100, action: str | None = None) -> list[AuditEvent]:
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    return list(db.scalars(stmt))


def iterate(db: Session, batch: int = 500) -> Iterator[AuditEvent]:
    last_id = 0
    while True:
        rows = list(db.scalars(select(AuditEvent).where(AuditEvent.id > last_id).order_by(AuditEvent.id).limit(batch)))
        if not rows:
            return
        yield from rows
        last_id = rows[-1].id
