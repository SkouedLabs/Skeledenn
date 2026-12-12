"""Append-only, hash-chained audit trail (see app/models/audit.py)."""

import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.core import crypto
from app.core.db import utcnow
from app.core.request_context import current_request_id
from app.models import AuditEvent, User
from app.repositories import audit as repo

GENESIS = "0" * 64
_PURPOSE = "audit-chain"


def _mac(event: AuditEvent) -> str:
    payload = {
        "ts": event.ts.isoformat(),
        "actor_id": event.actor_id,
        "actor_name": event.actor_name,
        "action": event.action,
        "target": event.target,
        "outcome": event.outcome,
        "ip": event.ip,
        "request_id": event.request_id,
        "details": event.details,
        "prev_hash": event.prev_hash,
    }
    return crypto.keyed_hash(_PURPOSE, json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def record(
    db: Session,
    action: str,
    outcome: str,
    *,
    actor: User | None = None,
    actor_name: str = "",
    target: str = "",
    ip: str = "",
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append an event in the current transaction (it commits or rolls back with the change)."""
    repo.lock_chain(db)
    previous = repo.last(db)
    event = AuditEvent(
        ts=utcnow(),
        actor_id=actor.id if actor else "",
        actor_name=(actor.username if actor else actor_name)[:64],
        action=action,
        target=target[:128],
        outcome=outcome,
        ip=ip[:45],
        request_id=current_request_id()[:36],
        details=details or {},
        prev_hash=previous.hash if previous else GENESIS,
    )
    event.hash = _mac(event)
    return repo.add(db, event)


def record_and_commit(db: Session, action: str, outcome: str, **kwargs: Any) -> None:
    """For failures and denials: the event must survive the error response that follows."""
    db.rollback()
    record(db, action, outcome, **kwargs)
    db.commit()


@dataclass
class ChainReport:
    ok: bool
    events: int
    first_broken_id: int | None
    last_hash: str


def verify_chain(db: Session) -> ChainReport:
    expected_prev = GENESIS
    count = 0
    for event in repo.iterate(db):
        if event.prev_hash != expected_prev or event.hash != _mac(event):
            return ChainReport(False, count, event.id, expected_prev)
        expected_prev = event.hash
        count += 1
    return ChainReport(True, count, None, expected_prev)


def to_dict(event: AuditEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "ts": event.ts.isoformat(),
        "actor": event.actor_name,
        "action": event.action,
        "target": event.target,
        "outcome": event.outcome,
        "ip": event.ip,
        "request_id": event.request_id,
        "details": event.details,
    }
