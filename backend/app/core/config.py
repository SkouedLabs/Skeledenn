"""Runtime configuration, read from environment variables in one place.

Secrets are not read here: see app/core/secrets.py.
"""

from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="BACKEND_", extra="ignore")

    environment: Literal["development", "production"] = "development"
    public_url: str = "http://localhost:8080"
    allowed_origins: list[str] = Field(default_factory=lambda: ["http://localhost:8080"])
    secrets_dir: Path = Path("/run/secrets")
    trusted_proxy_count: int = 0
    max_body_bytes: int = 65536
    openapi_enabled: bool = False
    allow_private_egress: bool = False
    ca_bundle_pem: str = ""

    db_host: str = "db"
    db_port: int = 5432
    db_name: str = "app"
    db_user: str = "app_runtime"
    db_owner_user: str = "app_owner"
    db_sslmode: str = "prefer"

    bootstrap_admin_username: str = "admin"
    admin_mfa_enforced: bool = False
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    admin_session_idle_minutes: int = 60
    admin_session_absolute_hours: int = 8

    oidc_enabled: bool = False
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_scopes: str = "openid profile email"
    oidc_username_claim: str = "preferred_username"
    oidc_name_claim: str = "name"
    oidc_email_claim: str = "email"
    oidc_groups_claim: str = "groups"
    oidc_admin_group: str = ""
    oidc_allowed_group: str = ""
    oidc_ca_file: str = ""
    oidc_browser_base_url: str = ""

    ldap_enabled: bool = False
    ldap_server_url: str = ""
    ldap_ca_file: str = ""
    ldap_bind_dn: str = ""
    ldap_base_dn: str = ""
    ldap_user_filter: str = "(&(objectClass=person)(uid={username}))"
    ldap_username_attr: str = "uid"
    ldap_display_name_attr: str = "cn"
    ldap_email_attr: str = "mail"
    ldap_admin_group: str = ""
    ldap_allowed_group: str = ""
    ldap_timeout_seconds: int = 5

    llm_provider: Literal["none", "ollama", "openai"] = "none"
    llm_base_url: str = ""
    llm_model: str = ""
    llm_ca_file: str = ""
    llm_timeout_seconds: float = 60.0
    assistant_agent_enabled: bool = False

    mcp_enabled: bool = True
    mcp_admin_enabled: bool = False

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


_overrides: dict[str, Any] = {}


@lru_cache
def get_settings() -> Settings:
    """Environment values, overlaid with the settings an administrator saved from the UI."""
    base = Settings()
    return base.model_copy(update=_overrides) if _overrides else base


def set_overrides(values: dict[str, Any]) -> None:
    """Replace the saved overrides (see services/settings_store.py) and rebuild the cached settings."""
    _overrides.clear()
    _overrides.update(values)
    get_settings.cache_clear()
