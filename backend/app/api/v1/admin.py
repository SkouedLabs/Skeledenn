from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query, Response
from fastapi.responses import JSONResponse

from app.api.deps import DB, require
from app.core import crypto
from app.core.config import get_settings
from app.core.errors import AppError
from app.repositories import audit as audit_repo
from app.repositories import sessions as sessions_repo
from app.repositories import users as users_repo
from app.schemas import UserCreateIn, UserUpdateIn
from app.services import audit, idempotency, users
from app.services.rbac import Principal

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/users")
def list_users(
    db: DB,
    _: Annotated[Principal, Depends(require("users:read"))],
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[dict[str, Any]]:
    return [users.to_dict(u) for u in users_repo.list_all(db, limit, offset)]


@router.post("/users", status_code=201)
def create_user(
    body: UserCreateIn,
    db: DB,
    p: Annotated[Principal, Depends(require("users:write"))],
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key")],
) -> Any:
    # The password stays out of the stored request fingerprint (a fast hash of it would be crackable).
    payload = body.model_dump(exclude={"password"})
    replayed = idempotency.replay(db, p.user.id, idempotency_key, "POST /admin/users", payload)
    if replayed:
        return replayed
    user = users.create_local(db, body.username, body.password, body.role, body.display_name, body.email, must_change_password=True)
    audit.record(db, "admin.user_create", "success", actor=p.user, ip=p.ip, target=user.id, details={"role": user.role})
    body_out = users.to_dict(user)
    idempotency.store(db, p.user.id, idempotency_key, "POST /admin/users", payload, 201, body_out)
    return JSONResponse(body_out, status_code=201)


@router.patch("/users/{user_id}")
def update_user(user_id: str, body: UserUpdateIn, db: DB, p: Annotated[Principal, Depends(require("users:write"))]) -> dict[str, Any]:
    user = users_repo.get(db, user_id[:36])
    if user is None:
        raise AppError(404, "not_found", "Not found.")
    if user.id == p.user.id:
        raise AppError(409, "self_change", "You cannot change your own role or status.")
    changes: dict[str, Any] = {}
    if body.role is not None and body.role != user.role:
        if user.source != "local":
            raise AppError(409, "external_role", "The role of this account comes from its identity provider groups.")
        changes["role"] = body.role
        user.role = body.role
    if body.disabled is not None and body.disabled != user.disabled:
        changes["disabled"] = body.disabled
        user.disabled = body.disabled
        if body.disabled:
            sessions_repo.remove_for_user(db, user.id)
    db.flush()
    if users_repo.count_active_admins(db) == 0:
        raise AppError(409, "last_admin", "At least one active administrator must remain.")
    if changes:
        audit.record(db, "admin.user_update", "success", actor=p.user, ip=p.ip, target=user.id, details=changes)
    return users.to_dict(user)


@router.post("/users/{user_id}/reset-mfa", status_code=204)
def reset_mfa(user_id: str, db: DB, p: Annotated[Principal, Depends(require("users:write"))]) -> Response:
    user = users_repo.get(db, user_id[:36])
    if user is None:
        raise AppError(404, "not_found", "Not found.")
    user.totp_secret_enc, user.totp_pending_enc, user.totp_last_step = None, None, None
    sessions_repo.remove_for_user(db, user.id)
    audit.record(db, "admin.mfa_reset", "success", actor=p.user, ip=p.ip, target=user.id)
    return Response(status_code=204)


@router.get("/audit")
def audit_events(
    db: DB,
    _: Annotated[Principal, Depends(require("audit:read"))],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    action: Annotated[str | None, Query(max_length=64)] = None,
) -> list[dict[str, Any]]:
    return [audit.to_dict(e) for e in audit_repo.recent(db, limit, action)]


@router.get("/audit/verify")
def audit_verify(db: DB, _: Annotated[Principal, Depends(require("audit:read"))]) -> dict[str, Any]:
    report = audit.verify_chain(db)
    return {"ok": report.ok, "events": report.events, "first_broken_id": report.first_broken_id, "last_hash": report.last_hash}


@router.get("/system")
def system(_: Annotated[Principal, Depends(require("system:read"))]) -> dict[str, Any]:
    s = get_settings()
    return {
        "environment": s.environment,
        "crypto_self_test": crypto.self_test(),
        "admin_mfa_enforced": s.admin_mfa_enforced,
        "oidc": {"enabled": s.oidc_enabled, "issuer": s.oidc_issuer, "client_id": s.oidc_client_id},
        "ldap": {"enabled": s.ldap_enabled, "server": s.ldap_server_url, "base_dn": s.ldap_base_dn},
        "llm": {"provider": s.llm_provider, "model": s.llm_model, "agent_enabled": s.assistant_agent_enabled},
        "mcp": {"enabled": s.mcp_enabled, "admin_enabled": s.mcp_admin_enabled},
    }
