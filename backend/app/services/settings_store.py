"""Settings an administrator edits from the UI.

Environment variables stay the initial defaults. A section saved from the UI is stored in the
database and overrides them; secret fields are sealed with AES-GCM and are never returned: the API
only says whether one is set. Overrides live in this process, which is why the API runs as a
single process (see docs/progress.md before adding workers).
"""

import ssl
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy.orm import Session

from app.core import config, crypto
from app.core.db import utcnow
from app.core.errors import AppError
from app.core.secrets import read_secret
from app.models import AppSetting
from app.repositories import app_settings as repo

PURPOSE = "app-settings"


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SecuritySettings(_Section):
    admin_mfa_enforced: bool = False
    session_idle_minutes: int = Field(30, ge=1, le=1440)
    session_absolute_hours: int = Field(12, ge=1, le=720)
    admin_session_idle_minutes: int = Field(60, ge=1, le=1440)
    admin_session_absolute_hours: int = Field(8, ge=1, le=720)


class OidcSettings(_Section):
    enabled: bool = False
    issuer: str = Field("", max_length=512)
    client_id: str = Field("", max_length=256)
    client_secret: str = Field("", max_length=1024)
    scopes: str = Field("openid profile email", max_length=256)
    username_claim: str = Field("preferred_username", max_length=64)
    name_claim: str = Field("name", max_length=64)
    email_claim: str = Field("email", max_length=64)
    groups_claim: str = Field("groups", max_length=64)
    admin_group: str = Field("", max_length=256)
    allowed_group: str = Field("", max_length=256)
    ca_file: str = Field("", max_length=512)
    browser_base_url: str = Field("", max_length=512)

    @model_validator(mode="after")
    def _complete(self) -> OidcSettings:
        if self.enabled and not (self.issuer and self.client_id):
            raise ValueError("OIDC needs an issuer and a client id before it can be enabled")
        return self


class LdapSettings(_Section):
    enabled: bool = False
    server_url: str = Field("", max_length=512)
    ca_file: str = Field("", max_length=512)
    bind_dn: str = Field("", max_length=512)
    bind_password: str = Field("", max_length=1024)
    base_dn: str = Field("", max_length=512)
    user_filter: str = Field("(&(objectClass=person)(uid={username}))", max_length=512)
    username_attr: str = Field("uid", max_length=64)
    display_name_attr: str = Field("cn", max_length=64)
    email_attr: str = Field("mail", max_length=64)
    admin_group: str = Field("", max_length=512)
    allowed_group: str = Field("", max_length=512)
    timeout_seconds: int = Field(5, ge=1, le=60)

    @model_validator(mode="after")
    def _complete(self) -> LdapSettings:
        if self.enabled and not (self.server_url and self.base_dn and self.bind_dn):
            raise ValueError("LDAP needs a server URL, a bind DN and a base DN before it can be enabled")
        if "{username}" not in self.user_filter:
            raise ValueError("The user filter must contain {username}")
        return self


class LlmSettings(_Section):
    provider: Literal["none", "ollama", "openai"] = "none"
    base_url: str = Field("", max_length=512)
    model: str = Field("", max_length=256)
    ca_file: str = Field("", max_length=512)
    timeout_seconds: float = Field(60.0, ge=1, le=600)
    api_key: str = Field("", max_length=4096)

    @model_validator(mode="after")
    def _complete(self) -> LlmSettings:
        if self.provider != "none" and not (self.base_url and self.model):
            raise ValueError("The language model needs a server URL and a model name")
        return self


class AssistantSettings(_Section):
    agent_enabled: bool = False


class McpSettings(_Section):
    enabled: bool = True
    admin_enabled: bool = False


def _origin(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc or parts.path not in ("", "/") or parts.query:
        raise ValueError("Use an http or https origin such as https://app.example.com")
    return f"{parts.scheme}://{parts.netloc}"


def _trusted_pem(pem: str) -> None:
    if "-----BEGIN CERTIFICATE-----" not in pem:
        raise ValueError("The trusted root must be PEM-encoded certificates")
    try:
        ssl.create_default_context().load_verify_locations(cadata=pem)
    except ssl.SSLError as e:
        raise ValueError("The trusted root is not a valid certificate") from e


class NetworkSettings(_Section):
    public_url: str = Field("http://localhost:8080", max_length=512)
    allowed_origins: list[str] = Field(default_factory=lambda: ["http://localhost:8080"], max_length=32)
    trusted_proxy_count: int = Field(0, ge=0, le=5)
    max_body_bytes: int = Field(65536, ge=1024, le=16 * 1024 * 1024)
    allow_private_egress: bool = False
    ca_bundle_pem: str = Field("", max_length=65536)

    @model_validator(mode="after")
    def _consistent(self) -> NetworkSettings:
        public = _origin(self.public_url)
        self.allowed_origins = [_origin(origin) for origin in self.allowed_origins]
        if public not in self.allowed_origins:
            raise ValueError("The public URL origin must be listed in the allowed origins")
        if self.ca_bundle_pem:
            _trusted_pem(self.ca_bundle_pem)
        return self


# Section name -> (model, prefix of the matching Settings fields, secret fields)
SECTIONS: dict[str, tuple[type[_Section], str, frozenset[str]]] = {
    "security": (SecuritySettings, "", frozenset()),
    "network": (NetworkSettings, "", frozenset()),
    "oidc": (OidcSettings, "oidc_", frozenset({"client_secret"})),
    "ldap": (LdapSettings, "ldap_", frozenset({"bind_password"})),
    "llm": (LlmSettings, "llm_", frozenset({"api_key"})),
    "assistant": (AssistantSettings, "assistant_", frozenset()),
    "mcp": (McpSettings, "mcp_", frozenset()),
}

_secrets: dict[tuple[str, str], str] = {}
_ENV_SECRETS = {
    ("oidc", "client_secret"): ("OIDC_CLIENT_SECRET", "oidc/client_secret"),
    ("ldap", "bind_password"): ("LDAP_BIND_PASSWORD", "ldap/bind_password"),
    ("llm", "api_key"): ("LLM_API_KEY", "llm/api_key"),
}


def reset() -> None:
    _secrets.clear()


def secret(section: str, field: str) -> str | None:
    """The saved secret when there is one, otherwise the file or environment secret."""
    saved = _secrets.get((section, field))
    if saved:
        return saved
    name, default_file = _ENV_SECRETS[(section, field)]
    return read_secret(name, default_file)


def _context(section: str, field: str) -> str:
    return f"app_settings:{section}.{field}"


def _defaults(section: str) -> dict[str, Any]:
    model, prefix, secret_fields = SECTIONS[section]
    current = config.get_settings()
    return {name: getattr(current, prefix + name) for name in model.model_fields if name not in secret_fields}


def load(db: Session) -> None:
    """Apply every saved section on top of the environment (startup and after each save)."""
    overrides: dict[str, Any] = {}
    _secrets.clear()
    for row in repo.all_rows(db):
        if row.key not in SECTIONS:
            continue
        _, prefix, secret_fields = SECTIONS[row.key]
        for name, value in row.value.items():
            if name in secret_fields:
                if value:
                    _secrets[(row.key, name)] = crypto.open_sealed(value, _context(row.key, name), PURPOSE)
            else:
                overrides[prefix + name] = value
    config.set_overrides(overrides)


def view(db: Session) -> dict[str, dict[str, Any]]:
    """Every section as the UI shows it: effective values, secrets reduced to a `<field>_set` flag."""
    saved = {row.key: row for row in repo.all_rows(db)}
    out: dict[str, dict[str, Any]] = {}
    for section, (_, _, secret_fields) in SECTIONS.items():
        values = _defaults(section)
        for field in secret_fields:
            values[f"{field}_set"] = bool(secret(section, field))
        row = saved.get(section)
        values["_updated_by"] = row.updated_by if row else ""
        values["_updated_at"] = row.updated_at.isoformat() if row else None
        out[section] = values
    return out


def _merge(section: str, incoming: dict[str, Any]) -> dict[str, Any]:
    """An empty secret keeps the stored one; `<field>_clear: true` removes it."""
    _, _, secret_fields = SECTIONS[section]
    merged = dict(incoming)
    for field in secret_fields:
        clear = merged.pop(f"{field}_clear", False) is True
        if clear:
            merged[field] = ""
        elif not merged.get(field):
            merged[field] = _secrets.get((section, field), "")
    return merged


def save(db: Session, section: str, incoming: dict[str, Any], username: str) -> list[str]:
    """Validate and store a section, returning the names of the fields that changed."""
    if section not in SECTIONS:
        raise AppError(404, "not_found", "Not found.")
    model, _, secret_fields = SECTIONS[section]
    before = _defaults(section) | {f: _secrets.get((section, f), "") for f in secret_fields}
    try:
        parsed = model.model_validate(_merge(section, incoming))
    except ValidationError as e:
        problem = e.errors()[0]
        field = ".".join(str(part) for part in problem["loc"]) or section
        raise AppError(422, "invalid_settings", f"{field}: {problem['msg'].removeprefix('Value error, ')}") from e
    values = parsed.model_dump()
    changed = sorted(name for name, value in values.items() if value != before.get(name))
    stored = {
        name: (crypto.seal(value, _context(section, name), PURPOSE) if value else "") if name in secret_fields else value
        for name, value in values.items()
    }
    row = repo.get(db, section)
    if row is None:
        repo.add(db, AppSetting(key=section, value=stored, updated_by=username[:64]))
    else:
        row.value = stored
        row.updated_by = username[:64]
        row.updated_at = utcnow()
    db.flush()
    load(db)
    return changed
