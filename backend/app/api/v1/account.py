from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Response
from fastapi.responses import JSONResponse

from app.api.deps import DB, require
from app.core.errors import AppError
from app.repositories import api_keys as keys_repo
from app.repositories import sessions as sessions_repo
from app.schemas import ApiKeyIn, CodeIn, PasswordChangeIn
from app.services import account, audit, idempotency
from app.services import sessions as sessions_service
from app.services.rbac import Principal

router = APIRouter(prefix="/account", tags=["account"])


@router.post("/password", status_code=204)
def change_password(body: PasswordChangeIn, db: DB, p: Annotated[Principal, Depends(require("account:password"))]) -> Response:
    account.change_password(db, p, body.current_password, body.new_password)
    return Response(status_code=204)


@router.post("/mfa/setup")
def mfa_setup(db: DB, p: Annotated[Principal, Depends(require("account:mfa"))]) -> dict[str, str]:
    return account.mfa_setup(db, p)


@router.post("/mfa/enable", status_code=204)
def mfa_enable(body: CodeIn, db: DB, p: Annotated[Principal, Depends(require("account:mfa"))]) -> Response:
    account.mfa_enable(db, p, body.code)
    return Response(status_code=204)


@router.post("/mfa/disable", status_code=204)
def mfa_disable(body: CodeIn, db: DB, p: Annotated[Principal, Depends(require("account:write"))]) -> Response:
    account.mfa_disable(db, p, body.code)
    return Response(status_code=204)


@router.get("/sessions")
def list_sessions(db: DB, p: Annotated[Principal, Depends(require("account:read"))]) -> list[dict[str, Any]]:
    current = p.session.id if p.session else None
    return [sessions_service.to_dict(s, current) for s in sessions_repo.for_user(db, p.user.id)]


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(session_id: str, db: DB, p: Annotated[Principal, Depends(require("account:write"))]) -> Response:
    session = sessions_repo.get_owned(db, p.user.id, session_id[:36])
    if session is None:
        raise AppError(404, "not_found", "Not found.")
    sessions_repo.remove(db, session)
    audit.record(db, "account.session_revoke", "success", actor=p.user, ip=p.ip, target=session_id)
    return Response(status_code=204)


@router.get("/api-keys")
def list_api_keys(db: DB, p: Annotated[Principal, Depends(require("account:read"))]) -> list[dict[str, Any]]:
    return [account.api_key_dict(k) for k in keys_repo.for_user(db, p.user.id)]


@router.post("/api-keys", status_code=201)
def create_api_key(
    body: ApiKeyIn,
    db: DB,
    p: Annotated[Principal, Depends(require("account:write"))],
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key")],
) -> Any:
    payload = body.model_dump()
    replayed = idempotency.replay(db, p.user.id, idempotency_key, "POST /account/api-keys", payload)
    if replayed:
        # The secret is shown once: a replay returns the metadata, not the token again.
        return replayed
    created = account.create_api_key(db, p, body.name, body.scopes, body.days)
    stored = {k: v for k, v in created.items() if k != "token"}
    idempotency.store(db, p.user.id, idempotency_key, "POST /account/api-keys", payload, 201, stored)
    return JSONResponse(created, status_code=201)


@router.delete("/api-keys/{key_id}", status_code=204)
def revoke_api_key(key_id: str, db: DB, p: Annotated[Principal, Depends(require("account:write"))]) -> Response:
    account.revoke_api_key(db, p, key_id[:36])
    return Response(status_code=204)
