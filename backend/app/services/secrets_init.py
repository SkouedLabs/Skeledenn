"""Secret generation, run by the `init` container before anything else (network disabled).

Writes into the secrets volume, never overwrites an existing file (idempotent), files 0440 so the
containers sharing group 10001 can read them. Layout (each directory is mounted only where needed):

  app/master.key            master key, base64 (backend)
  bootstrap/admin_password  first administrator password, must be changed at first login (backend)
  db-superuser/password     postgres superuser, used by the db container only (db)
  db-owner/password         schema owner, migrations only (db, migrate)
  db-runtime/password       runtime role, DML only (db, backend)
  tls/server.crt|key        self-signed HTTPS certificate for the bundled nginx (localhost);
                            replace it, or terminate TLS on the host reverse proxy, in production

With --dev-directory, also a test LDAPS directory (GLAuth) and its private CA:
  ca/dev-ca.crt             CA certificate trusted by the backend for LDAPS
  ldap-dev/server.crt|key   LDAPS server certificate (hostname "ldap")
  ldap-dev/config.cfg       GLAuth configuration (random passwords, SHA-256 hashed)
  ldap-dev/demo-users.txt   demo accounts and their passwords
  ldap/bind_password        service account password used by the backend

The directories ca/, ldap/, llm/ and oidc/ always exist (possibly empty) so they can be mounted
one by one; an operator fills them with `secret-set` (see set_secret).
"""

import base64
import datetime
import hashlib
import ipaddress
import os
import secrets
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

FILE_MODE = 0o440
DIR_MODE = 0o750


def _write(root: Path, relative: str, content: bytes | str) -> bool:
    path = root / relative
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, DIR_MODE)
    data = content.encode() if isinstance(content, str) else content
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, FILE_MODE)
    return True


def _password() -> str:
    return secrets.token_urlsafe(24)


def generate(root: Path, dev_directory: bool = False) -> list[str]:
    created = []
    for relative, value in (
        ("app/master.key", base64.b64encode(secrets.token_bytes(32)).decode()),
        ("bootstrap/admin_password", _password()),
        ("db-superuser/password", _password()),
        ("db-owner/password", _password()),
        ("db-runtime/password", _password()),
    ):
        if _write(root, relative, value):
            created.append(relative)
    if not (root / "tls/server.key").exists():
        created += _https_certificate(root)
    if dev_directory and not (root / "ldap-dev/config.cfg").exists():
        created += _dev_directory(root)
    for directory in OPTIONAL_DIRS:
        (root / directory).mkdir(parents=True, exist_ok=True)
        os.chmod(root / directory, DIR_MODE)
    return created


# Secrets an operator may provide after the first start (written by `python -m app.cli secret-set`).
SETTABLE = ("oidc/client_secret", "llm/api_key", "ldap/bind_password", "ca/ldap-ca.crt", "ca/oidc-ca.crt", "ca/llm-ca.crt")
OPTIONAL_DIRS = ("ca", "ldap", "llm", "oidc")


def set_secret(root: Path, relative: str, value: bytes, replace: bool = False) -> None:
    if relative not in SETTABLE:
        raise ValueError(f"not a settable secret; choose one of: {', '.join(SETTABLE)}")
    if not value.strip():
        raise ValueError("empty value")
    path = root / relative
    if path.exists():
        if not replace:
            raise FileExistsError(f"{relative} exists; use --replace")
        os.chmod(path, 0o600)
        path.unlink()
    _write(root, relative, value)


def initial_credentials(root: Path) -> str:
    """Text shown to the operator once: bootstrap admin password and demo directory accounts."""
    lines = []
    admin = root / "bootstrap/admin_password"
    if admin.exists():
        lines.append(f"Bootstrap administrator password (change it at first login): {admin.read_text().strip()}")
    demo = root / "ldap-dev/demo-users.txt"
    if demo.exists():
        lines.append(demo.read_text().rstrip())
    return "\n".join(lines) or "no initial credentials found"


def _cert(
    subject: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: x509.Name | None,
    issuer_key: ec.EllipticCurvePrivateKey,
    ca: bool,
    extra_names: tuple[x509.GeneralName, ...] = (),
) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer or name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825 if not ca else 3650))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        # Key identifiers: required by strict X.509 verification (Python >= 3.13 default context).
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if ca:
        builder = builder.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        builder = builder.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(subject), *extra_names]), critical=False)
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _https_certificate(root: Path) -> list[str]:
    key = ec.generate_private_key(ec.SECP256R1())
    names = (x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.IPAddress(ipaddress.ip_address("::1")))
    cert = _cert("localhost", key, None, key, ca=False, extra_names=names)
    files = {"tls/server.crt": _pem(cert), "tls/server.key": _key_pem(key)}
    return [relative for relative, content in files.items() if _write(root, relative, content)]


def _dev_directory(root: Path) -> list[str]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert("Skeledenn dev CA", ca_key, None, ca_key, ca=True)
    server_key = ec.generate_private_key(ec.SECP256R1())
    server = _cert("ldap", server_key, ca.subject, ca_key, ca=False)
    passwords = {"svc-app": _password(), "alice": _password(), "bob": _password()}
    sha = {k: hashlib.sha256(v.encode()).hexdigest() for k, v in passwords.items()}
    config = f"""[ldap]
  enabled = false
[ldaps]
  enabled = true
  listen = "0.0.0.0:6360"
  cert = "/run/app-secrets/ldap-dev/server.crt"
  key = "/run/app-secrets/ldap-dev/server.key"
[backend]
  datastore = "config"
  baseDN = "dc=example,dc=org"
  nameformat = "cn"
  groupformat = "ou"
[behaviors]
  IgnoreCapabilities = false
  LimitFailedBinds = true
  NumberOfFailedBinds = 5
  PeriodOfFailedBinds = 30
  BlockFailedBindsFor = 60
[[users]]
  name = "svc-app"
  uidnumber = 5000
  primarygroup = 5500
  passsha256 = "{sha["svc-app"]}"
  [[users.capabilities]]
    action = "search"
    object = "*"
[[users]]
  name = "alice"
  givenname = "Alice"
  sn = "Admin"
  mail = "alice@example.org"
  uidnumber = 5001
  primarygroup = 5501
  passsha256 = "{sha["alice"]}"
[[users]]
  name = "bob"
  givenname = "Bob"
  sn = "User"
  mail = "bob@example.org"
  uidnumber = 5002
  primarygroup = 5502
  passsha256 = "{sha["bob"]}"
[[groups]]
  name = "svcaccts"
  gidnumber = 5500
[[groups]]
  name = "app-admins"
  gidnumber = 5501
[[groups]]
  name = "app-users"
  gidnumber = 5502
"""
    key_pem = _key_pem(server_key)
    demo = "Demo LDAP accounts (development directory only)\n" + "".join(f"  {name}: {passwords[name]}\n" for name in ("alice", "bob"))
    files: dict[str, bytes | str] = {
        "ca/dev-ca.crt": _pem(ca),
        "ldap-dev/server.crt": _pem(server),
        "ldap-dev/server.key": key_pem,
        "ldap-dev/config.cfg": config,
        "ldap-dev/demo-users.txt": demo,
        "ldap/bind_password": passwords["svc-app"],
    }
    return [relative for relative, content in files.items() if _write(root, relative, content)]
