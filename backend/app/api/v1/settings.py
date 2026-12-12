from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends

from app.api.deps import DB, require
from app.core.errors import AppError
from app.services import audit, settings_store
from app.services.ldap import LdapAuthenticator
from app.services.rbac import Principal

router = APIRouter(prefix="/admin/settings", tags=["settings"])


@router.get("")
def read_settings(db: DB, _: Annotated[Principal, Depends(require("settings:read"))]) -> dict[str, dict[str, Any]]:
    return settings_store.view(db)


@router.put("/{section}")
def write_settings(
    section: str,
    db: DB,
    p: Annotated[Principal, Depends(require("settings:write"))],
    body: Annotated[dict[str, Any], Body()],
) -> dict[str, Any]:
    changed = settings_store.save(db, section, body, p.user.username)
    # Field names only: values (and above all secrets) never reach the audit trail.
    audit.record(db, f"settings.{section}", "success", actor=p.user, ip=p.ip, target=section, details={"changed": changed})
    return settings_store.view(db)[section]


@router.post("/ldap/test")
def test_ldap(db: DB, p: Annotated[Principal, Depends(require("settings:write"))]) -> dict[str, Any]:
    if not settings_store.view(db)["ldap"]["server_url"]:
        raise AppError(409, "not_configured", "LDAP is not configured.")
    steps = LdapAuthenticator().test()
    audit.record(db, "settings.ldap_test", "success" if all(s.ok for s in steps) else "failure", actor=p.user, ip=p.ip, target="ldap")
    return {"steps": [{"name": s.name, "ok": s.ok, "detail": s.detail} for s in steps]}
