"""First administrator, created at startup when no administrator exists.

The password comes from the BOOTSTRAP_ADMIN_PASSWORD secret. Startup fails if it is missing or does
not meet the password policy: there is no default password. The account must change its password at
first login. Once an administrator exists, the secret is ignored and can be removed.
"""

import logging

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.secrets import read_secret
from app.core.security import password_problems
from app.repositories import users as repo
from app.services import audit
from app.services.users import create_local

log = logging.getLogger("app.bootstrap")


class BootstrapError(RuntimeError):
    pass


def ensure_admin(db: Session) -> None:
    if repo.count_active_admins(db) > 0:
        return
    username = get_settings().bootstrap_admin_username
    password = read_secret("BOOTSTRAP_ADMIN_PASSWORD", "bootstrap/admin_password") or ""
    if not password:
        raise BootstrapError("no administrator exists and BOOTSTRAP_ADMIN_PASSWORD is empty")
    problems = password_problems(password, username)
    if problems:
        raise BootstrapError("bootstrap admin password rejected: " + "; ".join(problems))
    if repo.by_username(db, username):
        raise BootstrapError(f"user {username!r} exists but is not an active administrator; use the CLI")
    user = create_local(db, username, password, role="admin", must_change_password=True)
    audit.record(db, "bootstrap.admin_created", "success", actor=user)
    log.info("bootstrap administrator created", extra={"username": username})
