"""OpenID Connect, authorization code flow with PKCE (S256), state and nonce.

- state, nonce and the PKCE verifier travel in a short-lived encrypted cookie (__Host-oidc): no server
  state, and a callback from another browser fails.
- The ID token is checked: signature against the provider's JWKS (asymmetric algorithms only, keys
  refreshed once on an unknown kid), iss, aud, azp, exp, iat, nonce.
- Every endpoint from the discovery document goes through the SSRF check.
"""

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

import jwt

from app.core import crypto
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.outbound import client, validate_outbound_url
from app.services import settings_store
from app.services.users import ExternalIdentity, role_from_groups

FLOW_COOKIE = "__Host-oidc"
FLOW_TTL_SECONDS = 600
_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
_CACHE_SECONDS = 3600


class OidcError(AppError):
    def __init__(self, reason: str) -> None:
        super().__init__(400, "oidc_failed", "Single sign-on failed.")
        self.reason = reason  # logged, never returned


def safe_next(value: str | None) -> str:
    """Only a local absolute path: no scheme, no host, no //, no backslash (open redirect)."""
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return "/"
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return "/"
    return urlunsplit(("", "", parts.path, parts.query, "")) or "/"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class OidcClient:
    def __init__(self, settings: Settings | None = None) -> None:
        self.s = settings or get_settings()
        self._discovery: tuple[float, dict[str, Any]] | None = None
        self._jwks: tuple[float, dict[str, Any]] | None = None

    @property
    def redirect_uri(self) -> str:
        return self.s.public_url.rstrip("/") + "/api/v1/auth/oidc/callback"

    def _get_json(self, url: str) -> dict[str, Any]:
        validate_outbound_url(url)
        with client(self.s.oidc_ca_file) as http:
            response = http.get(url, headers={"Accept": "application/json"})
        if response.status_code != 200:
            raise OidcError(f"GET {urlsplit(url).path} returned {response.status_code}")
        data = response.json()
        if not isinstance(data, dict):
            raise OidcError("non-object JSON")
        return data

    def discovery(self) -> dict[str, Any]:
        if self._discovery and time.monotonic() - self._discovery[0] < _CACHE_SECONDS:
            return self._discovery[1]
        issuer = self.s.oidc_issuer.rstrip("/")
        if self.s.is_production and not issuer.startswith("https://"):
            raise OidcError("issuer must use https in production")
        doc = self._get_json(issuer + "/.well-known/openid-configuration")
        if doc.get("issuer", "").rstrip("/") != issuer:
            raise OidcError("discovery issuer mismatch")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not isinstance(doc.get(key), str):
                raise OidcError(f"discovery has no {key}")
        self._discovery = (time.monotonic(), doc)
        return doc

    def jwks(self, refresh: bool = False) -> dict[str, Any]:
        if not refresh and self._jwks and time.monotonic() - self._jwks[0] < _CACHE_SECONDS:
            return self._jwks[1]
        keys = self._get_json(self.discovery()["jwks_uri"])
        self._jwks = (time.monotonic(), keys)
        return keys

    def start(self, next_path: str) -> tuple[str, str]:
        """Return (authorization URL, sealed flow cookie value)."""
        state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        endpoint = self.discovery()["authorization_endpoint"]
        if self.s.oidc_browser_base_url:
            # Development only: the provider is reached by another name from the browser than from the backend.
            parts = urlsplit(endpoint)
            base = urlsplit(self.s.oidc_browser_base_url)
            endpoint = urlunsplit((base.scheme, base.netloc, parts.path, parts.query, ""))
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.s.oidc_client_id,
                "redirect_uri": self.redirect_uri,
                "scope": self.s.oidc_scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        flow = {"state": state, "nonce": nonce, "verifier": verifier, "next": safe_next(next_path), "exp": time.time() + FLOW_TTL_SECONDS}
        cookie = crypto.seal(json.dumps(flow), "oidc-flow", purpose="oidc-flow")
        return f"{endpoint}?{query}", cookie

    def finish(self, code: str, state: str, cookie: str | None) -> tuple[ExternalIdentity, str]:
        """Validate the callback; return (identity, next path)."""
        if not cookie:
            raise OidcError("missing flow cookie")
        try:
            flow = json.loads(crypto.open_sealed(cookie, "oidc-flow", purpose="oidc-flow"))
        except (crypto.CryptoError, ValueError) as e:
            raise OidcError("invalid flow cookie") from e
        if time.time() > float(flow.get("exp", 0)):
            raise OidcError("flow expired")
        if not state or not hmac.compare_digest(str(flow["state"]), state):
            raise OidcError("state mismatch")
        if not code or len(code) > 2048:
            raise OidcError("missing code")
        claims = self._exchange(code, flow["verifier"], flow["nonce"])
        return self._identity(claims), flow["next"]

    def _exchange(self, code: str, verifier: str, nonce: str) -> dict[str, Any]:
        token_endpoint = self.discovery()["token_endpoint"]
        validate_outbound_url(token_endpoint)
        secret = settings_store.secret("oidc", "client_secret") or ""
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri, "code_verifier": verifier}
        with client(self.s.oidc_ca_file) as http:
            response = http.post(token_endpoint, data=data, auth=(self.s.oidc_client_id, secret))
        if response.status_code != 200:
            raise OidcError(f"token endpoint returned {response.status_code}")
        id_token = response.json().get("id_token")
        if not isinstance(id_token, str):
            raise OidcError("no id_token")
        return self.validate_id_token(id_token, nonce)

    def _signing_key(self, token: str) -> jwt.PyJWK:
        header = jwt.get_unverified_header(token)
        if header.get("alg") not in _ALGORITHMS:
            raise OidcError("id_token algorithm not allowed")
        kid = header.get("kid")
        for refresh in (False, True):
            for jwk in self.jwks(refresh=refresh).get("keys", []):
                if kid is None or jwk.get("kid") == kid:
                    return jwt.PyJWK(jwk, algorithm=header["alg"])
        raise OidcError("unknown signing key")

    def validate_id_token(self, token: str, nonce: str) -> dict[str, Any]:
        try:
            key = self._signing_key(token)
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=_ALGORITHMS,
                audience=self.s.oidc_client_id,
                issuer=self.discovery()["issuer"],
                leeway=60,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as e:
            raise OidcError(f"id_token rejected: {type(e).__name__}") from e
        if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OidcError("nonce mismatch")
        aud = claims["aud"]
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.s.oidc_client_id:
            raise OidcError("azp mismatch")
        return claims

    def _identity(self, claims: dict[str, Any]) -> ExternalIdentity:
        groups = claims.get(self.s.oidc_groups_claim) or []
        if isinstance(groups, str):
            groups = [groups]
        groups = [str(g) for g in groups]
        if self.s.oidc_allowed_group and self.s.oidc_allowed_group not in groups and self.s.oidc_admin_group not in groups:
            raise OidcError("user not in allowed group")
        username = str(claims.get(self.s.oidc_username_claim) or claims["sub"])
        return ExternalIdentity(
            source="oidc",
            external_id=f"{claims['iss']}|{claims['sub']}"[:512],
            username=username[:64],
            display_name=str(claims.get(self.s.oidc_name_claim) or ""),
            email=str(claims.get(self.s.oidc_email_claim) or ""),
            groups=groups,
            role=role_from_groups(groups, self.s.oidc_admin_group),
        )


_client: OidcClient | None = None


def get_client() -> OidcClient:
    global _client
    if _client is None or _client.s is not get_settings():
        _client = OidcClient()
    return _client
