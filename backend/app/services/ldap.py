"""LDAP authentication over TLS only (ldaps:// or ldap:// with StartTLS), certificate always verified.

Flow: bind with the service account, search the user with an escaped filter, bind as the user with
the submitted password, read groups from memberOf, map groups to a role.
An empty password is refused before any network call: many directories accept it as an anonymous
bind, which would authenticate anyone.
"""

import logging
import ssl
from collections.abc import Callable
from dataclasses import dataclass

from ldap3 import NONE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.services import settings_store
from app.services.users import ExternalIdentity, role_from_groups

log = logging.getLogger("app.ldap")


class DirectoryUnavailable(AppError):
    def __init__(self) -> None:
        super().__init__(503, "directory_unavailable", "The directory server cannot be reached. Try again later.")


@dataclass
class TestStep:
    name: str
    ok: bool
    detail: str = ""


ConnectionFactory = Callable[[str | None, str | None], Connection]


class LdapAuthenticator:
    def __init__(self, settings: Settings | None = None, connect: ConnectionFactory | None = None) -> None:
        self.s = settings or get_settings()
        self._connect = connect or self._tls_connection

    def _tls_connection(self, user: str | None, password: str | None) -> Connection:
        url = self.s.ldap_server_url
        if not url.startswith(("ldaps://", "ldap://")):
            raise AppError(500, "ldap_misconfigured", "LDAP server URL must start with ldaps:// or ldap://.")
        tls = Tls(
            validate=ssl.CERT_REQUIRED,
            version=ssl.PROTOCOL_TLS_CLIENT,
            ca_certs_file=self.s.ldap_ca_file or None,
            ca_certs_data=self.s.ca_bundle_pem or None,
        )
        server = Server(url, use_ssl=url.startswith("ldaps://"), tls=tls, get_info=NONE, connect_timeout=self.s.ldap_timeout_seconds)
        conn = Connection(server, user=user, password=password, receive_timeout=self.s.ldap_timeout_seconds, raise_exceptions=False)
        conn.open()
        if url.startswith("ldap://") and not conn.start_tls():
            raise AppError(503, "ldap_starttls_failed", "StartTLS negotiation with the directory failed.")
        return conn

    def _service_bind(self) -> Connection:
        password = settings_store.secret("ldap", "bind_password")
        if not self.s.ldap_bind_dn or not password:
            raise AppError(500, "ldap_misconfigured", "LDAP service account is not configured.")
        conn = self._connect(self.s.ldap_bind_dn, password)
        if not conn.bind():
            raise AppError(503, "ldap_service_bind_failed", "The directory refused the service account.")
        return conn

    def _find(self, conn: Connection, username: str) -> tuple[str, dict[str, list[str]]] | None:
        flt = self.s.ldap_user_filter.replace("{username}", escape_filter_chars(username))
        attrs = [self.s.ldap_username_attr, self.s.ldap_display_name_attr, self.s.ldap_email_attr, "memberOf"]
        conn.search(self.s.ldap_base_dn, flt, search_scope=SUBTREE, attributes=attrs, size_limit=2)
        if len(conn.entries) != 1:  # none, or ambiguous: refuse
            return None
        entry = conn.entries[0]
        values = {a: [str(v) for v in entry[a].values] if a in entry else [] for a in attrs}
        return entry.entry_dn, values

    def authenticate(self, username: str, password: str) -> ExternalIdentity | None:
        if not self.s.ldap_enabled or not username or not password:
            return None
        try:
            service = self._service_bind()
            try:
                found = self._find(service, username)
            finally:
                service.unbind()
            if found is None:
                return None
            dn, attrs = found
            user_conn = self._connect(dn, password)
            try:
                if not user_conn.bind():
                    return None
            finally:
                user_conn.unbind()
        except LDAPException as e:
            log.warning("ldap error", extra={"error_type": type(e).__name__})
            raise DirectoryUnavailable() from e
        groups = attrs.get("memberOf", [])
        if (
            self.s.ldap_allowed_group
            and self.s.ldap_allowed_group.lower() not in {g.lower() for g in groups}
            and not (self.s.ldap_admin_group and self.s.ldap_admin_group.lower() in {g.lower() for g in groups})
        ):
            return None

        def first(name: str) -> str:
            return str((attrs.get(name) or [""])[0])

        return ExternalIdentity(
            source="ldap",
            external_id=dn.lower(),
            username=first(self.s.ldap_username_attr) or username,
            display_name=first(self.s.ldap_display_name_attr),
            email=first(self.s.ldap_email_attr),
            groups=groups,
            role=role_from_groups(groups, self.s.ldap_admin_group),
        )

    def test(self, username: str = "", password: str = "") -> list[TestStep]:
        """Step-by-step diagnosis for the operator (CLI). Never returns the password."""
        steps: list[TestStep] = []
        try:
            service = self._service_bind()
            steps.append(TestStep("tls connection and service bind", True))
        except (AppError, LDAPException) as e:
            steps.append(TestStep("tls connection and service bind", False, str(getattr(e, "message", type(e).__name__))))
            return steps
        if username:
            found = self._find(service, username)
            steps.append(TestStep("user search", found is not None, found[0] if found else "no single match"))
            if found and password:
                conn = self._connect(found[0], password)
                steps.append(TestStep("user bind", bool(conn.bind())))
                conn.unbind()
            if found:
                steps.append(TestStep("groups", True, ", ".join(found[1].get("memberOf", [])) or "none"))
        service.unbind()
        return steps
