"""API keys (scopes, idempotency, IDOR) and the MCP endpoints."""

from typing import Any

from sqlalchemy import select

from app.core.db import session_factory
from app.models import ApiKey, AuditEvent
from tests.conftest import login, make_user, new_client

INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}


def create_key(client, scopes: list[str], key: str = "idem-key-0001") -> Any:  # type: ignore[no-untyped-def]
    return client.post("/api/v1/account/api-keys", json={"name": "test", "scopes": scopes}, headers={"Idempotency-Key": key})


def bearer(token: str) -> Any:
    c = new_client()
    c.headers.pop("X-Requested-With")  # API clients do not need it without a session cookie
    c.headers["Authorization"] = f"Bearer {token}"
    return c


def rpc(c, method: str, params: dict[str, Any] | None = None, path: str = "/mcp") -> Any:  # type: ignore[no-untyped-def]
    return c.post(path, json={"jsonrpc": "2.0", "id": 7, "method": method, "params": params or {}})


def test_api_key_shown_once_and_stored_as_digest(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    created = create_key(client, ["mcp:use"])
    assert created.status_code == 201
    token = created.json()["token"]
    assert token.startswith("sat_")
    with session_factory()() as s:
        assert token not in s.scalars(select(ApiKey.token_digest)).all()
    assert all("token" not in k for k in client.get("/api/v1/account/api-keys").json())


def test_idempotent_creation(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    first = create_key(client, ["mcp:use"])
    replay = create_key(client, ["mcp:use"])
    assert replay.status_code == 201 and replay.headers["Idempotent-Replayed"] == "true"
    assert replay.json()["id"] == first.json()["id"] and "token" not in replay.json()
    assert len(client.get("/api/v1/account/api-keys").json()) == 1
    assert create_key(client, ["account:read"]).status_code == 422  # same key, other body
    assert create_key(client, ["mcp:use"], key="bad key!").status_code == 400
    missing = client.post("/api/v1/account/api-keys", json={"name": "x", "scopes": ["mcp:use"]})
    assert missing.status_code == 422


def test_key_scopes_cannot_exceed_role(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    assert create_key(client, ["mcp:admin"]).status_code == 422
    assert create_key(client, ["users:write"], key="idem-key-0002").status_code == 422


def test_cannot_revoke_another_users_key(client) -> None:  # type: ignore[no-untyped-def]
    make_user("alice")
    make_user("bob")
    login(client, "alice")
    key_id = create_key(client, ["mcp:use"]).json()["id"]
    bob = new_client()
    login(bob, "bob")
    assert bob.delete(f"/api/v1/account/api-keys/{key_id}").status_code == 404
    assert client.delete(f"/api/v1/account/api-keys/{key_id}").status_code == 204


def test_mcp_user_flow(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    mcp = bearer(create_key(client, ["mcp:use"]).json()["token"])

    init = mcp.post("/mcp", json=INIT).json()["result"]
    assert init["protocolVersion"] == "2025-06-18"
    assert mcp.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202

    tools = {t["name"] for t in rpc(mcp, "tools/list").json()["result"]["tools"]}
    assert "whoami" in tools
    assert not tools & {"list_users", "set_user_disabled", "audit_tail"}

    whoami = rpc(mcp, "tools/call", {"name": "whoami", "arguments": {}}).json()["result"]
    assert whoami["isError"] is False and whoami["structuredContent"]["result"]["username"] == "alice"
    assert rpc(mcp, "tools/call", {"name": "list_users", "arguments": {}}).json()["error"]["message"] == "unknown tool"
    bad_args = rpc(mcp, "tools/call", {"name": "whoami", "arguments": {"x": 1}}).json()["result"]
    assert bad_args["isError"] is True

    with session_factory()() as s:
        calls = s.scalars(select(AuditEvent).where(AuditEvent.action == "tool.call")).all()
    assert [(c.target, c.outcome) for c in calls] == [("whoami", "success"), ("whoami", "failure")]


def test_mcp_refusals(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    assert client.post("/mcp", json=INIT).status_code == 401  # a browser session is not enough
    no_scope = bearer(create_key(client, ["account:read"]).json()["token"])
    assert no_scope.post("/mcp", json=INIT).status_code == 403
    mcp = bearer(create_key(client, ["mcp:use"], key="idem-key-0002").json()["token"])
    assert mcp.post("/mcp/admin", json=INIT).status_code == 403
    assert mcp.post("/mcp", content=b"{not json").status_code == 400
    assert mcp.post("/mcp", json=[INIT]).status_code == 400
    assert mcp.post("/mcp", json=INIT, headers={"Origin": "https://evil.example"}).status_code == 403
    assert bearer("sat_invalid").post("/mcp", json=INIT).status_code == 401


def test_revoked_key_stops_working(client) -> None:  # type: ignore[no-untyped-def]
    make_user()
    login(client)
    created = create_key(client, ["mcp:use"]).json()
    mcp = bearer(created["token"])
    assert mcp.post("/mcp", json=INIT).status_code == 200
    client.delete(f"/api/v1/account/api-keys/{created['id']}")
    assert mcp.post("/mcp", json=INIT).status_code == 401


def test_mcp_admin(client, settings) -> None:  # type: ignore[no-untyped-def]
    make_user("root", role="admin")
    make_user("bob")
    login(client, "root")
    mcp = bearer(create_key(client, ["mcp:admin"]).json()["token"])
    assert mcp.post("/mcp/admin", json=INIT).status_code == 404  # disabled by default

    settings(mcp_admin_enabled=True)
    tools = {t["name"]: t for t in rpc(mcp, "tools/list", path="/mcp/admin").json()["result"]["tools"]}
    assert tools["set_user_disabled"]["annotations"]["destructiveHint"] is True
    unconfirmed = rpc(mcp, "tools/call", {"name": "set_user_disabled", "arguments": {"username": "bob", "disabled": True}}, "/mcp/admin")
    assert unconfirmed.json()["result"]["isError"] is True
    args = {"username": "bob", "disabled": True, "confirm": True}
    done = rpc(mcp, "tools/call", {"name": "set_user_disabled", "arguments": args}, "/mcp/admin").json()["result"]
    assert done["isError"] is False
    assert login(new_client(), "bob").status_code == 401
    self_disable = {"username": "root", "disabled": True, "confirm": True}
    assert rpc(mcp, "tools/call", {"name": "set_user_disabled", "arguments": self_disable}, "/mcp/admin").json()["result"]["isError"]
