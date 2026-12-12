"""Password hashing, password policy and opaque tokens.

Passwords: Argon2id with the RFC 9106 minimum parameters (19 MiB, t=2, p=1), rehashed on login when
the parameters change. Policy follows NIST SP 800-63B: length rules, no composition rules, and a
rejection list.

Tokens (sessions, API keys): 256 bits of randomness, stored only as SHA3-256 digests. A fast hash is
appropriate for high-entropy values and allows a constant-time lookup by digest.
"""

import hashlib
import secrets
from functools import lru_cache
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
API_KEY_PREFIX = "sat_"
_COMMON_PASSWORDS = Path(__file__).with_name("common_passwords.txt")


@lru_cache(maxsize=1)
def _hasher() -> PasswordHasher:
    return PasswordHasher(time_cost=2, memory_cost=19 * 1024, parallelism=1, hash_len=32, salt_len=16, type=Type.ID)


def hash_password(password: str) -> str:
    return _hasher().hash(password)


def verify_password(stored_hash: str, password: str) -> tuple[bool, bool]:
    """Return (valid, needs_rehash)."""
    try:
        _hasher().verify(stored_hash, password)
    except VerifyMismatchError, VerificationError, InvalidHashError:
        return False, False
    return True, _hasher().check_needs_rehash(stored_hash)


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return hash_password(secrets.token_urlsafe(24))


def burn_verification(password: str) -> None:
    """Spend the time of a real verification when the account does not exist (no user enumeration by timing)."""
    verify_password(_dummy_hash(), password)


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset[str]:
    return frozenset(line.strip().lower() for line in _COMMON_PASSWORDS.read_text(encoding="utf-8").splitlines() if line.strip())


def password_problems(password: str, username: str = "") -> list[str]:
    problems: list[str] = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"at most {MAX_PASSWORD_LENGTH} characters")
    if password.lower() in _common_passwords():
        problems.append("not one of the most common passwords")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    return problems


def new_token() -> tuple[str, str]:
    """Return (token given to the client once, digest stored)."""
    token = secrets.token_urlsafe(32)
    return token, digest_token(token)


def new_api_key() -> tuple[str, str]:
    token = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return token, digest_token(token)


def digest_token(token: str) -> str:
    return hashlib.sha3_256(token.encode("utf-8")).hexdigest()
