"""Outbound HTTP: URL validation against SSRF, and a client with TLS verification always on.

Every URL the backend calls (OIDC endpoints, LLM server) goes through validate_outbound_url:
- scheme http or https only, no credentials in the URL;
- the host is resolved, and every address must be public unless BACKEND_ALLOW_PRIVATE_EGRESS=true
  (needed for an on-premise identity provider or LLM server: an explicit operator decision);
- link-local and cloud metadata addresses are refused even then.
Redirects are not followed: a redirect would bypass the check.
"""

import ipaddress
import socket
import ssl
from urllib.parse import urlsplit

import httpx

from app.core.config import get_settings
from app.core.errors import AppError

_ALWAYS_BLOCKED = [
    ipaddress.ip_network("169.254.0.0/16"),  # link-local, cloud metadata
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba metadata
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 metadata
]


class OutboundError(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(502, "upstream_refused", message)


def validate_outbound_url(url: str, allow_private: bool | None = None) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise OutboundError("Outbound URL must use http or https.")
    if parts.username or parts.password:
        raise OutboundError("Outbound URL must not contain credentials.")
    if not parts.hostname:
        raise OutboundError("Outbound URL has no host.")
    if allow_private is None:
        allow_private = get_settings().allow_private_egress
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    except socket.gaierror as e:
        raise OutboundError("Outbound host cannot be resolved.") from e
    for info in infos:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped  # ::ffff:169.254.169.254 is the metadata address too
        if any(address in net for net in _ALWAYS_BLOCKED):
            raise OutboundError("Outbound address is not allowed.")
        if not address.is_global and not allow_private:
            raise OutboundError("Outbound address is private; set BACKEND_ALLOW_PRIVATE_EGRESS=true to allow it.")
    return url


def tls_context(ca_file: str = "") -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=ca_file or None)
    if pem := get_settings().ca_bundle_pem:
        context.load_verify_locations(cadata=pem)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def client(ca_file: str = "", timeout: float = 10.0) -> httpx.Client:
    return httpx.Client(verify=tls_context(ca_file), timeout=timeout, follow_redirects=False, trust_env=True)
