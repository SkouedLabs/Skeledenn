"""Roles, permissions and the authenticated principal.

Deny by default: every route declares one permission (app/api/deps.py: require). A route without a
declaration makes the application refuse to start.

Special permissions:
- "public": no authentication (health, login, OIDC redirects).
- "session": any authenticated user, even one who still has to change their password or enrol MFA.
- "account:password" / "account:mfa": allowed while those pending steps are not done.
"""

from dataclasses import dataclass, field, replace

from app.models import ApiKey, User, UserSession

USER_PERMISSIONS = frozenset({"session", "account:read", "account:write", "account:password", "account:mfa", "assistant:use", "mcp:use"})
ADMIN_PERMISSIONS = USER_PERMISSIONS | {
    "users:read",
    "users:write",
    "audit:read",
    "system:read",
    "settings:read",
    "settings:write",
    "mcp:admin",
}
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {"user": USER_PERMISSIONS, "admin": ADMIN_PERMISSIONS}
ROLES = tuple(ROLE_PERMISSIONS)

# What an API key may be granted. A key never exceeds its owner's role.
API_KEY_SCOPES = frozenset({"account:read", "assistant:use", "mcp:use", "mcp:admin"})
PENDING_ALLOWED = frozenset({"session", "account:password", "account:mfa"})

# Tool permissions an MCP scope unlocks on its own endpoint, still capped by the owner's role.
# The scope gates the channel; these grants apply to tool calls on that channel only, so an
# "mcp:admin" key cannot call the admin REST API.
MCP_TOOL_PERMISSIONS: dict[str, frozenset[str]] = {
    "mcp:use": frozenset({"account:read"}),
    "mcp:admin": frozenset({"account:read", "users:read", "users:write", "audit:read", "system:read"}),
}


def permissions_for(role: str) -> frozenset[str]:
    return ROLE_PERMISSIONS.get(role, frozenset())


@dataclass
class Principal:
    user: User
    ip: str
    session: UserSession | None = None
    api_key: ApiKey | None = None
    permissions: frozenset[str] = field(default_factory=frozenset)

    @property
    def via_api_key(self) -> bool:
        return self.api_key is not None

    def can(self, permission: str) -> bool:
        return permission in self.permissions

    def for_mcp(self, scope: str) -> Principal:
        """Principal used for tool calls on an MCP endpoint guarded by `scope`."""
        return replace(self, permissions=permissions_for(self.user.role) & MCP_TOOL_PERMISSIONS[scope])
