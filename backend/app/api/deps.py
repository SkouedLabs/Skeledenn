"""Authentication and authorization dependencies.

Every route declares exactly one permission with `dependencies=[Depends(require("..."))]` or by
taking `p: Principal = Depends(require("..."))`. app.main refuses to start if a route has none.
"""

from collections.abc import Callable
from datetime import timedelta
from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db, utcnow
from app.core.errors import AppError
from app.core.request_context import set_user_id
from app.core.security import digest_token
from app.repositories import api_keys as keys_repo
from app.repositories import users as users_repo
from app.services import audit, sessions
from app.services.auth import pending_requirements
from app.services.rbac import PENDING_ALLOWED, Principal, permissions_for

# One alias for the whole app: the same session per request, committed before the response is sent.
DB = Annotated[Session, Depends(get_db, scope="function")]

PUBLIC = "public"
MFA_STEP = "mfa_step"  # a session waiting for its second factor


def client_ip(request: Request) -> str:
    """Client address. X-Forwarded-For is trusted only for the configured number of proxies."""
    count = get_settings().trusted_proxy_count
    if count > 0:
        forwarded = [part.strip() for part in request.headers.get("x-forwarded-for", "").split(",") if part.strip()]
        if len(forwarded) >= count:
            return forwarded[-count][:45]
    return (request.client.host if request.client else "")[:45]


def _from_api_key(db: Session, token: str, ip: str) -> Principal:
    key = keys_repo.by_digest(db, digest_token(token))
    now = utcnow()
    if key is None or key.revoked_at or (key.expires_at and key.expires_at < now):
        raise AppError(401, "invalid_api_key", "Invalid or expired API key.")
    user = users_repo.get(db, key.user_id)
    if user is None or user.disabled:
        raise AppError(401, "invalid_api_key", "Invalid or expired API key.")
    if key.last_used_at is None or now - key.last_used_at > timedelta(minutes=1):
        key.last_used_at = now
    return Principal(user=user, ip=ip, api_key=key, permissions=permissions_for(user.role) & frozenset(key.scopes))


def resolve_principal(request: Request, db: Session) -> Principal | None:
    ip = client_ip(request)
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return _from_api_key(db, auth[7:].strip(), ip)
    token = request.cookies.get(sessions.COOKIE)
    if not token:
        return None
    resolved = sessions.resolve(db, token)
    if resolved is None:
        return None
    session, user = resolved
    return Principal(user=user, ip=ip, session=session, permissions=permissions_for(user.role))


def require(permission: str) -> Callable[..., Any]:
    def dependency(request: Request, db: DB) -> Principal | None:
        if permission == PUBLIC:
            try:
                principal = resolve_principal(request, db)
            except AppError:
                principal = None
            request.state.user_id = principal.user.id if principal else "-"
            return principal
        principal = resolve_principal(request, db)
        if principal is None:
            raise AppError(401, "unauthenticated", "Authentication required.")
        request.state.user_id = principal.user.id
        set_user_id(principal.user.id)
        if permission == MFA_STEP:
            if principal.session is None or principal.session.stage != "mfa":
                raise AppError(409, "no_mfa_pending", "No second factor is expected for this session.")
            return principal
        if principal.session is not None and principal.session.stage == "mfa":
            raise AppError(401, "mfa_required", "Second factor required.")
        pending = pending_requirements(principal.user) if principal.session else []
        if pending and permission not in PENDING_ALLOWED:
            raise AppError(403, f"{pending[0]}_required", "Complete the pending account step first.")
        if not principal.can(permission):
            audit.record_and_commit(
                db,
                "authz.denied",
                "denied",
                actor=principal.user,
                ip=principal.ip,
                target=f"{request.method} {request.url.path}"[:128],
                details={"permission": permission},
            )
            raise AppError(403, "forbidden", "You are not allowed to do this.")
        return principal

    dependency.permission = permission  # type: ignore[attr-defined]
    return dependency


def declared_permission(route: Any) -> list[str]:
    """Permissions declared on a route (used by the startup check and the tests)."""
    found: list[str] = []

    def walk(dependant: Any) -> None:
        for dep in dependant.dependencies:
            if hasattr(dep.call, "permission"):
                found.append(dep.call.permission)
            walk(dep)

    walk(route.dependant)
    return found
