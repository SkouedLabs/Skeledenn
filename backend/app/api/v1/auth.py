import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import RedirectResponse

from app.api.deps import DB, MFA_STEP, PUBLIC, client_ip, require
from app.core.config import get_settings
from app.core.errors import AppError
from app.repositories import sessions as sessions_repo
from app.schemas import CodeIn, LoginIn
from app.services import audit, auth, oidc, sessions
from app.services.rbac import Principal

router = APIRouter(prefix="/auth", tags=["auth"])
log = logging.getLogger("app.auth")


def _providers() -> dict[str, bool]:
    s = get_settings()
    return {"local": True, "ldap": s.ldap_enabled, "oidc": s.oidc_enabled}


@router.get("/me")
def me(p: Annotated[Principal | None, Depends(require(PUBLIC))]) -> dict[str, Any]:
    if p is None:
        return {"authenticated": False, "providers": _providers()}
    if p.session is not None and p.session.stage == "mfa":
        return {"authenticated": True, "stage": "mfa", "providers": _providers()}
    return {**auth.describe(p.user, p.session), "providers": _providers()}


@router.post("/login")
def login(
    body: LoginIn,
    request: Request,
    response: Response,
    db: DB,
    p: Annotated[Principal | None, Depends(require(PUBLIC))],
) -> dict[str, Any]:
    ip = client_ip(request)
    if p is not None and p.session is not None:
        sessions_repo.remove(db, p.session)  # never reuse a session across logins (fixation)
    user, method = auth.authenticate_password(db, body.username, body.password, ip)
    outcome = auth.open_session(db, response, user, method, ip, request.headers.get("user-agent", ""))
    if outcome.session.stage == "mfa":
        return {"authenticated": True, "stage": "mfa"}
    return auth.describe(user, outcome.session)


@router.post("/mfa")
def mfa(body: CodeIn, request: Request, response: Response, db: DB, p: Annotated[Principal, Depends(require(MFA_STEP))]) -> dict[str, Any]:
    if p.session is None:  # require(MFA_STEP) already guarantees a session; keeps the check explicit
        raise AppError(409, "no_mfa_pending", "No second factor is expected for this session.")
    auth.verify_mfa_step(db, response, p.session, p.user, body.code, client_ip(request))
    return auth.describe(p.user, p.session)


@router.post("/logout", status_code=204)
def logout(request: Request, db: DB, p: Annotated[Principal | None, Depends(require(PUBLIC))]) -> Response:
    response = Response(status_code=204)
    if p is not None and p.session is not None:
        sessions_repo.remove(db, p.session)
        audit.record(db, "auth.logout", "success", actor=p.user, ip=client_ip(request))
    sessions.clear_cookie(response)
    return response


@router.get("/oidc/login", dependencies=[Depends(require(PUBLIC))])
def oidc_login(next: Annotated[str, Query(max_length=512)] = "/") -> RedirectResponse:
    if not get_settings().oidc_enabled:
        raise AppError(404, "not_found", "Single sign-on is not enabled.")
    url, flow_cookie = oidc.get_client().start(next)
    response = RedirectResponse(url, status_code=302)
    response.set_cookie(oidc.FLOW_COOKIE, flow_cookie, max_age=oidc.FLOW_TTL_SECONDS, httponly=True, secure=True, samesite="lax", path="/")
    return response


@router.get("/oidc/callback", dependencies=[Depends(require(PUBLIC))])
def oidc_callback(
    request: Request,
    db: DB,
    code: Annotated[str, Query(max_length=2048)] = "",
    state: Annotated[str, Query(max_length=512)] = "",
    error: Annotated[str, Query(max_length=128)] = "",
) -> RedirectResponse:
    if not get_settings().oidc_enabled:
        raise AppError(404, "not_found", "Single sign-on is not enabled.")
    ip = client_ip(request)
    try:
        if error:
            raise oidc.OidcError(f"provider returned error {error}")
        identity, next_path = oidc.get_client().finish(code, state, request.cookies.get(oidc.FLOW_COOKIE))
        user = auth.external_login(db, identity, ip)
    except AppError as e:
        reason = getattr(e, "reason", e.code)
        log.warning("oidc login failed", extra={"reason": reason})
        audit.record_and_commit(db, "auth.login", "failure", actor_name="(oidc)", ip=ip, details={"method": "oidc", "reason": reason[:120]})
        failed = RedirectResponse("/login?error=sso_failed", status_code=302)
        failed.delete_cookie(oidc.FLOW_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return failed
    response = RedirectResponse(next_path, status_code=302)
    response.delete_cookie(oidc.FLOW_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    auth.open_session(db, response, user, "oidc", ip, request.headers.get("user-agent", ""))
    return response
