"""Tools shared by the assistant agent and the MCP endpoints.

A tool runs in-process with the rights of the calling user, never with rights of its own: the
permission is checked again at call time, whatever the model or the MCP client asked for. Every call
is audited. Arguments are validated against the tool's schema before the handler runs.

To add a tool: write a handler, register a Tool with the narrowest permission. Mark it destructive if
it changes data: destructive tools require "confirm": true, are never given to the assistant, and are
exposed on the admin MCP endpoint only.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.errors import AppError
from app.repositories import api_keys as api_keys_repo
from app.repositories import audit as audit_repo
from app.repositories import sessions as sessions_repo
from app.repositories import users as users_repo
from app.services import audit
from app.services.rbac import Principal


class ToolError(Exception):
    """Error reported to the model or the MCP client (message safe to show)."""


Handler = Callable[[Principal, Session, dict[str, Any]], Any]


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    permission: str
    handler: Handler
    properties: dict[str, dict[str, Any]] = field(default_factory=dict)
    required: tuple[str, ...] = ()
    destructive: bool = False
    admin: bool = False  # exposed on /mcp/admin instead of /mcp

    def input_schema(self) -> dict[str, Any]:
        props = dict(self.properties)
        required = list(self.required)
        if self.destructive:
            props["confirm"] = {"type": "boolean", "description": "Must be true to perform the change."}
            required.append("confirm")
        return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


_TYPES: dict[str, type | tuple[type, ...]] = {"string": str, "integer": int, "boolean": bool}


def validate_arguments(tool: Tool, args: Any) -> dict[str, Any]:
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    schema = tool.input_schema()
    for name in args:
        if name not in schema["properties"]:
            raise ToolError(f"unknown argument: {name}")
    for name in schema["required"]:
        if name not in args:
            raise ToolError(f"missing argument: {name}")
    for name, value in args.items():
        spec = schema["properties"][name]
        expected = _TYPES[spec["type"]]
        if not isinstance(value, expected) or (spec["type"] == "integer" and isinstance(value, bool)):
            raise ToolError(f"argument {name} must be {spec['type']}")
        if spec["type"] == "string" and len(str(value)) > spec.get("maxLength", 256):
            raise ToolError(f"argument {name} is too long")
        if spec["type"] == "integer" and not spec.get("minimum", 0) <= value <= spec.get("maximum", 1000):
            raise ToolError(f"argument {name} is out of range")
    if tool.destructive and args.get("confirm") is not True:
        raise ToolError("this tool changes data: call it again with confirm=true")
    return args


# --- handlers -------------------------------------------------------------------------------


def _whoami(p: Principal, db: Session, args: dict[str, Any]) -> Any:
    u = p.user
    return {"username": u.username, "display_name": u.display_name, "role": u.role, "source": u.source, "mfa_enabled": u.mfa_enabled}


def _server_time(p: Principal, db: Session, args: dict[str, Any]) -> Any:
    return {"utc": utcnow().isoformat()}


def _my_sessions(p: Principal, db: Session, args: dict[str, Any]) -> Any:
    return [
        {"created_at": s.created_at.isoformat(), "last_seen_at": s.last_seen_at.isoformat(), "method": s.auth_method, "ip": s.ip}
        for s in sessions_repo.for_user(db, p.user.id)
    ]


def _my_api_keys(p: Principal, db: Session, args: dict[str, Any]) -> Any:
    return [
        {"name": k.name, "hint": k.hint, "scopes": k.scopes, "revoked": k.revoked_at is not None}
        for k in api_keys_repo.for_user(db, p.user.id)
    ]


def _list_users(p: Principal, db: Session, args: dict[str, Any]) -> Any:
    return [
        {"username": u.username, "role": u.role, "source": u.source, "disabled": u.disabled, "mfa_enabled": u.mfa_enabled}
        for u in users_repo.list_all(db, limit=args.get("limit", 50))
    ]


def _audit_tail(p: Principal, db: Session, args: dict[str, Any]) -> Any:
    return [audit.to_dict(e) for e in audit_repo.recent(db, limit=args.get("limit", 20))]


def _verify_chain(p: Principal, db: Session, args: dict[str, Any]) -> Any:
    report = audit.verify_chain(db)
    return {"ok": report.ok, "events": report.events, "first_broken_id": report.first_broken_id}


def _set_user_disabled(p: Principal, db: Session, args: dict[str, Any]) -> Any:
    user = users_repo.by_username(db, args["username"])
    if user is None:
        raise ToolError("no such user")
    if user.id == p.user.id:
        raise ToolError("you cannot disable your own account")
    user.disabled = args["disabled"]
    if user.disabled:
        sessions_repo.remove_for_user(db, user.id)
    return {"username": user.username, "disabled": user.disabled}


_LIMIT = {"type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum number of entries."}

TOOLS: dict[str, Tool] = {
    t.name: t
    for t in [
        Tool("whoami", "Identity, role and authentication source of the current user.", "account:read", _whoami),
        Tool("server_time", "Current server time (UTC).", "account:read", _server_time),
        Tool("list_my_sessions", "Active sessions of the current user.", "account:read", _my_sessions),
        Tool("list_my_api_keys", "API keys of the current user (never the secret value).", "account:read", _my_api_keys),
        Tool("list_users", "List user accounts.", "users:read", _list_users, {"limit": _LIMIT}, admin=True),
        Tool("audit_tail", "Most recent audit events.", "audit:read", _audit_tail, {"limit": _LIMIT}, admin=True),
        Tool("verify_audit_chain", "Check the integrity of the audit chain.", "audit:read", _verify_chain, admin=True),
        Tool(
            "set_user_disabled",
            "Disable or re-enable a user account. Disabling ends its sessions.",
            "users:write",
            _set_user_disabled,
            {"username": {"type": "string", "maxLength": 64}, "disabled": {"type": "boolean"}},
            ("username", "disabled"),
            destructive=True,
            admin=True,
        ),
    ]
}


def available(principal: Principal, *, admin: bool | None = None, include_destructive: bool = False) -> list[Tool]:
    return [
        t
        for t in TOOLS.values()
        if principal.can(t.permission) and (admin is None or t.admin == admin) and (include_destructive or not t.destructive)
    ]


def call(principal: Principal, db: Session, tool: Tool, args: Any, channel: str) -> Any:
    """Run a tool for a principal. Raises ToolError for anything the caller may see."""
    if not principal.can(tool.permission):
        audit.record(db, "tool.call", "denied", actor=principal.user, ip=principal.ip, target=tool.name, details={"channel": channel})
        raise ToolError("permission denied")
    try:
        clean = validate_arguments(tool, args)
        result = tool.handler(principal, db, clean)
    except ToolError as e:
        audit.record(
            db,
            "tool.call",
            "failure",
            actor=principal.user,
            ip=principal.ip,
            target=tool.name,
            details={"channel": channel, "error": str(e)},
        )
        raise
    except AppError as e:
        raise ToolError(e.message) from e
    audit.record(
        db,
        "tool.call",
        "success",
        actor=principal.user,
        ip=principal.ip,
        target=tool.name,
        details={"channel": channel, "destructive": tool.destructive},
    )
    return result
