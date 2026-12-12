"""Idempotency-Key for create requests.

The client sends a random key per logical operation. Same key and same body: the stored response is
replayed and nothing is created twice (network retry, double click). Same key with another body: 422.
Records are kept 24 hours.
"""

import hashlib
import json
import re
from datetime import timedelta
from typing import Any

from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.errors import AppError
from app.models import IdempotencyRecord
from app.repositories import idempotency as repo

_KEY = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
RETENTION = timedelta(hours=24)


def _request_hash(scope: str, payload: Any) -> str:
    return hashlib.sha256((scope + "\0" + json.dumps(payload, sort_keys=True, default=str)).encode()).hexdigest()


def check_key(key: str) -> str:
    if not _KEY.match(key or ""):
        raise AppError(400, "invalid_idempotency_key", "Idempotency-Key must be 8 to 128 characters: letters, digits, - or _.")
    return key


def replay(db: Session, user_id: str, key: str, scope: str, payload: Any) -> JSONResponse | None:
    record = repo.get(db, user_id, check_key(key))
    if record is None:
        return None
    if utcnow() - record.created_at > RETENTION:
        db.delete(record)
        db.flush()
        return None
    if record.request_hash != _request_hash(scope, payload):
        raise AppError(422, "idempotency_key_reused", "This Idempotency-Key was already used for a different request.")
    return JSONResponse(record.response_body, status_code=record.status_code, headers={"Idempotent-Replayed": "true"})


def store(db: Session, user_id: str, key: str, scope: str, payload: Any, status: int, body: dict[str, Any]) -> None:
    repo.add(
        db,
        IdempotencyRecord(user_id=user_id, key=key, request_hash=_request_hash(scope, payload), status_code=status, response_body=body),
    )
