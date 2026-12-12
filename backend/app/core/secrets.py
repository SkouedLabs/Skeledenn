"""Secret values: files first, environment variables only in development.

Lookup order for a secret named NAME:
1. BACKEND_<NAME>_FILE: path of a file holding the value (Docker secret, required in production)
2. <secrets_dir>/<default_file>: written by `python -m app.cli secrets init`
3. BACKEND_<NAME>: the value itself, refused in production
"""

import os
from pathlib import Path

from app.core.config import get_settings


class SecretError(RuntimeError):
    """A secret is missing, unreadable or supplied in a forbidden way."""


def read_secret(name: str, default_file: str | None = None) -> str | None:
    settings = get_settings()
    file_var = os.environ.get(f"BACKEND_{name}_FILE")
    if file_var:
        return _read_file(Path(file_var), name)
    if default_file:
        path = settings.secrets_dir / default_file
        if path.is_file():
            return _read_file(path, name)
    value = os.environ.get(f"BACKEND_{name}")
    if value:
        if settings.is_production:
            raise SecretError(f"BACKEND_{name} holds a plain value; use BACKEND_{name}_FILE in production")
        return value
    return None


def require_secret(name: str, default_file: str | None = None) -> str:
    value = read_secret(name, default_file)
    if not value:
        raise SecretError(f"secret {name} is not set (see docs/security or run: python -m app.cli secrets init)")
    return value


def _read_file(path: Path, name: str) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as e:
        raise SecretError(f"cannot read secret {name} from {path}") from e
