"""Column-level encryption and keyed indexes.

- Values: AES-256-GCM. The data key is derived (HKDF-SHA256) from the master key, once per purpose,
  so a key never serves two uses. The context (for example "users.email:<id>") is authenticated as
  associated data: a ciphertext copied to another row or column fails to decrypt.
- Lookups: HMAC-SHA256 "blind index". It allows an exact match or a uniqueness constraint on an
  encrypted field without storing the value in clear. Encrypted columns cannot be searched otherwise.
- The master key is never stored in the database. Losing it makes every encrypted value unreadable.
"""

import base64
import hashlib
import hmac
import secrets
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.secrets import require_secret

PREFIX = "enc:v1:"
MIN_MASTER_BYTES = 32
COLUMN_PURPOSE = "column-encryption"
_master: bytes | None = None


class CryptoError(RuntimeError):
    """Encryption, decryption or key problem. Never carries the plaintext."""


def set_master_key(material: bytes) -> None:
    global _master
    if len(material) < MIN_MASTER_BYTES:
        raise CryptoError(f"master key too short ({len(material)} bytes, minimum {MIN_MASTER_BYTES})")
    _master = material
    _derive.cache_clear()


def master_key() -> bytes:
    if _master is None:
        encoded = require_secret("MASTER_KEY", "app/master.key")
        try:
            set_master_key(base64.b64decode(encoded, validate=True))
        except ValueError as e:
            raise CryptoError("master key is not valid base64") from e
    if _master is None:
        raise CryptoError("master key unavailable")
    return _master


@lru_cache(maxsize=16)
def _derive(purpose: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"secure-app-template/v1",
        info=purpose.encode(),
    ).derive(master_key())


def seal(value: str, context: str, purpose: str = COLUMN_PURPOSE) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_derive(purpose)).encrypt(nonce, value.encode("utf-8"), context.encode("utf-8"))
    return PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")


def open_sealed(token: str, context: str, purpose: str = COLUMN_PURPOSE) -> str:
    if not token.startswith(PREFIX):
        raise CryptoError("value is not an encrypted envelope")
    try:
        raw = base64.b64decode(token[len(PREFIX) :], validate=True)
        plaintext = AESGCM(_derive(purpose)).decrypt(raw[:12], raw[12:], context.encode("utf-8"))
    except (ValueError, InvalidTag) as e:
        raise CryptoError("encrypted value cannot be authenticated for this context") from e
    return plaintext.decode("utf-8")


def keyed_hash(purpose: str, data: bytes) -> str:
    return hmac.new(_derive(purpose), data, hashlib.sha256).hexdigest()


def blind_index(context: str, value: str) -> str:
    return "h:" + keyed_hash("blind-index", f"{context}\0{value}".encode())


def self_test() -> bool:
    """Round trip and context binding check, shown on the admin system page."""
    sealed = seal("self-test", "self-test:a")
    if open_sealed(sealed, "self-test:a") != "self-test":
        return False
    try:
        open_sealed(sealed, "self-test:b")
    except CryptoError:
        return True
    return False
