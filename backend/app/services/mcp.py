"""Model Context Protocol server, JSON-RPC 2.0 over HTTP POST (streamable HTTP, no SSE stream).

Two endpoints share this code:
- /mcp: tools for the key's owner (scope mcp:use);
- /mcp/admin: administration tools (scope mcp:admin), disabled unless BACKEND_MCP_ADMIN_ENABLED=true.
Authentication is an API key (Authorization: Bearer). Each call goes through tools.call (RBAC + audit).
"""

import json
from typing import Any

from sqlalchemy.orm import Session

from app.services import tools as registry
from app.services.rbac import Principal

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
SERVER_INFO = {"name": "skeledenn", "version": "0.1.0"}

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _result(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _tools(principal: Principal, admin: bool) -> dict[str, registry.Tool]:
    return {t.name: t for t in registry.available(principal, admin=admin, include_destructive=admin)}


def handle(principal: Principal, db: Session, message: Any, admin: bool) -> dict[str, Any] | None:
    """Handle one JSON-RPC message. Returns None for notifications."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return _error(None, INVALID_REQUEST, "invalid request")
    msg_id = message.get("id")
    method = message["method"]
    params = message.get("params") or {}
    if "id" not in message:
        return None  # notification (notifications/initialized...)
    if not isinstance(params, dict):
        return _error(msg_id, INVALID_PARAMS, "params must be an object")

    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        return _result(msg_id, {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": SERVER_INFO})
    if method == "ping":
        return _result(msg_id, {})
    if method == "tools/list":
        listed = [
            {
                "name": t.name,
                "description": t.description,
                "inputSchema": t.input_schema(),
                "annotations": {"readOnlyHint": not t.destructive, "destructiveHint": t.destructive},
            }
            for t in _tools(principal, admin).values()
        ]
        return _result(msg_id, {"tools": listed})
    if method == "tools/call":
        tool = _tools(principal, admin).get(str(params.get("name")))
        if tool is None:
            return _error(msg_id, INVALID_PARAMS, "unknown tool")
        try:
            output = registry.call(principal, db, tool, params.get("arguments") or {}, "mcp-admin" if admin else "mcp")
        except registry.ToolError as e:
            return _result(msg_id, {"content": [{"type": "text", "text": str(e)}], "isError": True})
        return _result(
            msg_id,
            {
                "content": [{"type": "text", "text": json.dumps(output, default=str)}],
                "structuredContent": {"result": output},
                "isError": False,
            },
        )
    return _error(msg_id, METHOD_NOT_FOUND, "method not found")
