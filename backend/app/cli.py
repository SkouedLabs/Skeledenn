"""Administration commands: python -m app.cli <command> --help

Passwords are read from stdin (--password-stdin), never from the command line (visible in the
process list and the shell history).
"""

import argparse
import getpass
import json
import sys
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING

from app.core.config import get_settings

if TYPE_CHECKING:
    from sqlalchemy.orm import Session


def _password(args: argparse.Namespace, prompt: str = "Password: ") -> str:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    if not sys.stdin.isatty():
        sys.exit("use --password-stdin when stdin is not a terminal")
    return getpass.getpass(prompt)


def cmd_secrets_init(args: argparse.Namespace) -> None:
    from app.services.secrets_init import generate

    created = generate(Path(args.dir or get_settings().secrets_dir), dev_directory=args.dev_directory)
    print("created: " + (", ".join(created) if created else "nothing (all secrets already exist)"))


def cmd_secret_set(args: argparse.Namespace) -> None:
    from app.services.secrets_init import set_secret

    if sys.stdin.isatty():
        sys.exit("pipe the secret on stdin, e.g. ... secret-set oidc/client_secret < client_secret.txt")
    value = sys.stdin.buffer.read()
    try:
        set_secret(Path(get_settings().secrets_dir), args.name, value, replace=args.replace)
    except (ValueError, FileExistsError) as e:
        sys.exit(str(e))
    print(f"{args.name} written; restart the backend to use it")


def cmd_show_initial_credentials(args: argparse.Namespace) -> None:
    from app.services.secrets_init import initial_credentials

    print(initial_credentials(Path(get_settings().secrets_dir)))


def cmd_migrate(args: argparse.Namespace) -> None:
    from alembic import command
    from alembic.config import Config

    config = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    command.upgrade(config, "head")


def _db() -> Session:
    from app.core.db import session_factory

    return session_factory()()


def cmd_admin_create(args: argparse.Namespace) -> None:
    from app.services import audit
    from app.services.users import create_local

    password = _password(args)
    with _db() as db:
        user = create_local(db, args.username, password, role=args.role, must_change_password=not args.no_change_required)
        audit.record(db, "cli.user_create", "success", actor_name="cli", target=user.id, details={"role": args.role})
        db.commit()
    print(f"created {args.role} {args.username}")


def _user(db, username: str):  # type: ignore[no-untyped-def]
    from app.repositories import users as repo

    user = repo.by_username(db, username)
    if user is None:
        sys.exit(f"no such user: {username}")
    return user


def cmd_admin_set_password(args: argparse.Namespace) -> None:
    from app.repositories import sessions as sessions_repo
    from app.services import audit
    from app.services.users import set_password

    password = _password(args, "New password: ")
    with _db() as db:
        user = _user(db, args.username)
        set_password(db, user, password, must_change=not args.no_change_required)
        sessions_repo.remove_for_user(db, user.id)
        audit.record(db, "cli.password_reset", "success", actor_name="cli", target=user.id)
        db.commit()
    print(f"password set for {args.username}; existing sessions closed")


def cmd_admin_reset_mfa(args: argparse.Namespace) -> None:
    from app.repositories import sessions as sessions_repo
    from app.services import audit

    with _db() as db:
        user = _user(db, args.username)
        user.totp_secret_enc, user.totp_pending_enc, user.totp_last_step = None, None, None
        sessions_repo.remove_for_user(db, user.id)
        audit.record(db, "cli.mfa_reset", "success", actor_name="cli", target=user.id)
        db.commit()
    print(f"MFA reset for {args.username}")


def cmd_audit_verify(args: argparse.Namespace) -> None:
    from app.services.audit import verify_chain

    with _db() as db:
        report = verify_chain(db)
    print(json.dumps(report.__dict__))
    sys.exit(0 if report.ok else 1)


def cmd_ldap_test(args: argparse.Namespace) -> None:
    from app.services.ldap import LdapAuthenticator

    password = _password(args) if args.password_stdin or args.with_password else ""
    for step in LdapAuthenticator().test(args.username or "", password):
        print(f"[{'ok' if step.ok else 'FAIL'}] {step.name} {step.detail}")


def cmd_healthcheck(args: argparse.Namespace) -> None:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/api/v1/health/live", timeout=3) as r:
            sys.exit(0 if r.status == 200 else 1)
    except OSError:
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(required=True)

    p = sub.add_parser("secrets-init", help="generate missing secrets (init container)")
    p.add_argument("--dir")
    p.add_argument("--dev-directory", action="store_true", help="also generate the test LDAPS directory")
    p.set_defaults(func=cmd_secrets_init)

    p = sub.add_parser("secret-set", help="write an operator-provided secret read from stdin")
    p.add_argument("name", help="e.g. oidc/client_secret, llm/api_key, ca/ldap-ca.crt")
    p.add_argument("--replace", action="store_true")
    p.set_defaults(func=cmd_secret_set)

    sub.add_parser("show-initial-credentials", help="print the bootstrap admin and demo passwords").set_defaults(
        func=cmd_show_initial_credentials
    )

    sub.add_parser("migrate", help="apply database migrations (owner role)").set_defaults(func=cmd_migrate)

    p = sub.add_parser("admin-create", help="create a local user")
    p.add_argument("--username", required=True)
    p.add_argument("--role", choices=["user", "admin"], default="user")
    p.add_argument("--password-stdin", action="store_true")
    p.add_argument("--no-change-required", action="store_true")
    p.set_defaults(func=cmd_admin_create)

    p = sub.add_parser("admin-set-password", help="reset a local password")
    p.add_argument("--username", required=True)
    p.add_argument("--password-stdin", action="store_true")
    p.add_argument("--no-change-required", action="store_true")
    p.set_defaults(func=cmd_admin_set_password)

    p = sub.add_parser("admin-reset-mfa", help="remove the TOTP of an account")
    p.add_argument("--username", required=True)
    p.set_defaults(func=cmd_admin_reset_mfa)

    sub.add_parser("audit-verify", help="check the audit chain").set_defaults(func=cmd_audit_verify)

    p = sub.add_parser("ldap-test", help="diagnose the LDAP configuration step by step")
    p.add_argument("--username")
    p.add_argument("--password-stdin", action="store_true")
    p.add_argument("--with-password", action="store_true", help="prompt for the user's password")
    p.set_defaults(func=cmd_ldap_test)

    sub.add_parser("healthcheck", help="container healthcheck").set_defaults(func=cmd_healthcheck)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
