"""OIDC: code flow with PKCE/state/nonce against a fake provider, ID token validation, open redirect."""

import base64
import hashlib
import json
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.services import oidc
from tests.conftest import make_user, new_client

ISSUER = "https://idp.test"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWK = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())), "kid": "k1", "use": "sig"}


def id_token(nonce: str, **overrides: Any) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": "app",
        "sub": "u-123",
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "preferred_username": "dave",
        "name": "Dave",
        "email": "dave@example.org",
        "groups": ["app-admins"],
    }
    claims.update(overrides)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, KEY, algorithm="RS256", headers={"kid": "k1"})


class FakeIdp:
    def __init__(self) -> None:
        self.nonce = ""
        self.token_overrides: dict[str, Any] = {}
        self.token_requests: list[dict[str, list[str]]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "jwks_uri": f"{ISSUER}/jwks",
                },
            )
        if path == "/jwks":
            return httpx.Response(200, json={"keys": [JWK]})
        if path == "/token":
            self.token_requests.append(parse_qs(request.content.decode()))
            return httpx.Response(200, json={"id_token": id_token(**{"nonce": self.nonce, **self.token_overrides})})
        return httpx.Response(404)


@pytest.fixture
def idp(settings, monkeypatch) -> FakeIdp:  # type: ignore[no-untyped-def]
    settings(oidc_enabled=True, oidc_issuer=ISSUER, oidc_client_id="app", oidc_admin_group="app-admins")
    fake = FakeIdp()
    monkeypatch.setattr(oidc, "validate_outbound_url", lambda url, *a, **k: url)
    monkeypatch.setattr(oidc, "client", lambda *a, **k: httpx.Client(transport=httpx.MockTransport(fake.handler)))
    monkeypatch.setattr(oidc, "_client", None)
    return fake


def start(client, idp: FakeIdp, next_path: str = "/admin") -> dict[str, str]:  # type: ignore[no-untyped-def]
    response = client.get("/api/v1/auth/oidc/login", params={"next": next_path}, follow_redirects=False)
    assert response.status_code == 302
    query = {k: v[0] for k, v in parse_qs(urlsplit(response.headers["location"]).query).items()}
    idp.nonce = query["nonce"]
    assert query["code_challenge_method"] == "S256"
    return query


def callback(client, state: str) -> httpx.Response:  # type: ignore[no-untyped-def]
    return client.get("/api/v1/auth/oidc/callback", params={"code": "the-code", "state": state}, follow_redirects=False)


def test_full_flow_creates_an_admin_session(client, idp) -> None:  # type: ignore[no-untyped-def]
    query = start(client, idp)
    response = callback(client, query["state"])
    assert response.status_code == 302 and response.headers["location"] == "/admin"
    verifier = idp.token_requests[0]["code_verifier"][0]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert challenge == query["code_challenge"]
    me = client.get("/api/v1/auth/me").json()
    assert me["user"]["source"] == "oidc" and me["user"]["role"] == "admin"
    assert me["user"]["email"] == "dave@example.org"


def test_state_mismatch_fails(client, idp) -> None:  # type: ignore[no-untyped-def]
    start(client, idp)
    assert callback(client, "forged-state").headers["location"] == "/login?error=sso_failed"
    assert client.get("/api/v1/auth/me").json()["authenticated"] is False


def test_callback_from_another_browser_fails(client, idp) -> None:  # type: ignore[no-untyped-def]
    query = start(client, idp)
    assert callback(new_client(), query["state"]).headers["location"] == "/login?error=sso_failed"


def test_nonce_mismatch_fails(client, idp) -> None:  # type: ignore[no-untyped-def]
    query = start(client, idp)
    idp.token_overrides = {"nonce": "replayed"}
    assert callback(client, query["state"]).headers["location"] == "/login?error=sso_failed"


def test_sso_cannot_take_over_a_local_account(client, idp) -> None:  # type: ignore[no-untyped-def]
    make_user("dave")
    query = start(client, idp)
    assert callback(client, query["state"]).headers["location"] == "/login?error=sso_failed"


def test_disabled_when_not_configured(client) -> None:  # type: ignore[no-untyped-def]
    assert client.get("/api/v1/auth/oidc/login", follow_redirects=False).status_code == 404


@pytest.mark.parametrize(
    "overrides",
    [{"aud": "other-app"}, {"iss": "https://evil.test"}, {"exp": int(time.time()) - 3600}, {"sub": None}],
)
def test_id_token_claims_are_checked(idp, overrides: dict[str, Any]) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(oidc.OidcError):
        oidc.get_client().validate_id_token(id_token("n", **overrides), "n")


def test_unsigned_or_symmetric_tokens_refused(idp) -> None:  # type: ignore[no-untyped-def]
    claims = jwt.decode(id_token("n"), options={"verify_signature": False})
    unsigned = jwt.encode(claims, None, algorithm="none")  # type: ignore[arg-type]
    symmetric = jwt.encode(claims, "x" * 32, algorithm="HS256", headers={"kid": "k1"})
    for token in (unsigned, symmetric):
        with pytest.raises(oidc.OidcError):
            oidc.get_client().validate_id_token(token, "n")


def test_token_signed_by_another_key_refused(idp) -> None:  # type: ignore[no-untyped-def]
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    claims = jwt.decode(id_token("n"), options={"verify_signature": False})
    forged = jwt.encode(claims, other, algorithm="RS256", headers={"kid": "k1"})
    with pytest.raises(oidc.OidcError):
        oidc.get_client().validate_id_token(forged, "n")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/admin?tab=users", "/admin?tab=users"),
        ("https://evil.example/", "/"),
        ("//evil.example/", "/"),
        ("/\\evil.example", "/"),
        ("javascript:alert(1)", "/"),
        ("", "/"),
    ],
)
def test_safe_next(value: str, expected: str) -> None:
    assert oidc.safe_next(value) == expected
