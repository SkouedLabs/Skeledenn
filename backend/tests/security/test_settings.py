"""Settings edited from the UI: admin-only, secrets sealed and masked, overrides applied."""

from app.core import db
from app.core.config import get_settings
from app.models import AppSetting
from app.services import settings_store
from tests.conftest import login, make_user

URL = "/api/v1/admin/settings"
OIDC = {"enabled": True, "issuer": "https://idp.example.com", "client_id": "app", "client_secret": "s3cret-value"}


def admin(client) -> None:  # type: ignore[no-untyped-def]
    make_user("root", role="admin")
    assert login(client, "root").status_code == 200


def test_settings_are_admin_only(client) -> None:  # type: ignore[no-untyped-def]
    assert client.get(URL).status_code == 401
    make_user()
    login(client)
    assert client.get(URL).status_code == 403
    assert client.put(f"{URL}/oidc", json=OIDC).status_code == 403


def test_save_applies_override_and_masks_secret(client) -> None:  # type: ignore[no-untyped-def]
    admin(client)
    response = client.put(f"{URL}/oidc", json=OIDC)
    assert response.status_code == 200
    body = response.json()
    assert body["client_secret_set"] is True and "client_secret" not in body
    assert "s3cret-value" not in client.get(URL).text
    assert get_settings().oidc_enabled and get_settings().oidc_client_id == "app"
    assert settings_store.secret("oidc", "client_secret") == "s3cret-value"


def test_secret_is_sealed_in_database_and_audit_has_no_values(client) -> None:  # type: ignore[no-untyped-def]
    admin(client)
    client.put(f"{URL}/oidc", json=OIDC)
    with db.session_factory()() as s:
        stored = s.get(AppSetting, "oidc")
        assert stored is not None and stored.value["client_secret"]
        assert "s3cret-value" not in str(stored.value)
    audit = client.get("/api/v1/admin/audit").text
    assert "settings.oidc" in audit and "s3cret-value" not in audit


def test_empty_secret_keeps_and_clear_removes(client) -> None:  # type: ignore[no-untyped-def]
    admin(client)
    client.put(f"{URL}/oidc", json=OIDC)
    client.put(f"{URL}/oidc", json={**OIDC, "client_secret": "", "scopes": "openid"})
    assert settings_store.secret("oidc", "client_secret") == "s3cret-value"
    assert get_settings().oidc_scopes == "openid"
    cleared = client.put(f"{URL}/oidc", json={**OIDC, "client_secret": "", "client_secret_clear": True})
    assert cleared.json()["client_secret_set"] is False


def test_invalid_settings_are_refused_readably(client) -> None:  # type: ignore[no-untyped-def]
    admin(client)
    r = client.put(f"{URL}/oidc", json={"enabled": True})
    assert r.status_code == 422 and "issuer" in r.json()["error"]["message"].lower()
    assert client.put(f"{URL}/security", json={"session_idle_minutes": 0}).status_code == 422
    assert client.put(f"{URL}/ldap", json={"user_filter": "(uid=x)"}).status_code == 422
    assert client.put(f"{URL}/unknown", json={}).status_code == 404
    assert client.put(f"{URL}/oidc", json={"nope": 1}).status_code == 422
    assert get_settings().oidc_enabled is False


def test_saved_settings_are_loaded_at_startup(client) -> None:  # type: ignore[no-untyped-def]
    admin(client)
    client.put(f"{URL}/security", json={"session_idle_minutes": 5})
    from app.core.config import set_overrides

    set_overrides({})
    assert get_settings().session_idle_minutes == 30
    with db.session_factory()() as s:
        settings_store.load(s)
    assert get_settings().session_idle_minutes == 5


def test_llm_and_mcp_settings_apply_and_seal_key(client) -> None:  # type: ignore[no-untyped-def]
    admin(client)
    llm = {"provider": "openai", "base_url": "https://llm.example.com", "model": "m1", "api_key": "llm-key-value"}
    assert client.put(f"{URL}/llm", json=llm).status_code == 200
    assert client.put(f"{URL}/mcp", json={"enabled": False}).status_code == 200
    assert get_settings().llm_provider == "openai" and get_settings().llm_model == "m1"
    assert get_settings().mcp_enabled is False
    assert settings_store.secret("llm", "api_key") == "llm-key-value"
    body = client.get(URL).text
    assert "llm-key-value" not in body and '"api_key_set":true' in body.replace(" ", "")
    assert client.put(f"{URL}/llm", json={"provider": "ollama", "base_url": ""}).status_code == 422


def test_network_rejects_public_url_outside_allowed_origins(client) -> None:  # type: ignore[no-untyped-def]
    admin(client)
    body = {"public_url": "https://app.example.com", "allowed_origins": ["https://other.example.com"]}
    response = client.put(f"{URL}/network", json=body)
    assert response.status_code == 422
    assert "allowed origins" in response.json()["error"]["message"]


def test_network_saves_routing_and_rejects_bad_trusted_root(client) -> None:  # type: ignore[no-untyped-def]
    admin(client)
    body = {
        "public_url": "https://app.example.com",
        "allowed_origins": ["https://app.example.com"],
        "trusted_proxy_count": 1,
        "max_body_bytes": 131072,
        "ca_bundle_pem": "-----BEGIN CERTIFICATE-----\nnot-a-certificate\n-----END CERTIFICATE-----\n",
    }
    assert client.put(f"{URL}/network", json=body).status_code == 422
    body["ca_bundle_pem"] = ""
    assert client.put(f"{URL}/network", json=body).status_code == 200
    assert get_settings().public_url == "https://app.example.com"
    assert get_settings().trusted_proxy_count == 1
