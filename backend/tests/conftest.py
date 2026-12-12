"""Test fixtures: SQLite in memory, a random master key, no network.

Each test gets an empty database, empty throttling counters and default settings. Use `settings`
to change a setting for one test (it sets the BACKEND_* variable and reloads the settings).
"""

import os
import secrets
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

os.environ["BACKEND_ENVIRONMENT"] = "development"
os.environ["BACKEND_SECRETS_DIR"] = os.path.join(os.path.dirname(__file__), "no-secrets-here")
os.environ["BACKEND_ALLOWED_ORIGINS"] = '["https://testserver"]'

from app.core import crypto, db
from app.core.config import get_settings, set_overrides
from app.main import create_app
from app.models import User
from app.services import settings_store, users
from app.services.llm import provider
from app.services.throttle import throttle

PASSWORD = "correct horse battery staple"
XHR = {"X-Requested-With": "XMLHttpRequest"}


@pytest.fixture(autouse=True)
def _isolation(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    crypto.set_master_key(secrets.token_bytes(32))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    db.Base.metadata.create_all(engine)
    db.configure(engine)
    throttle.clear()
    set_overrides({})
    settings_store.reset()
    provider.set_provider(None)
    yield
    provider.set_provider(None)
    get_settings.cache_clear()
    engine.dispose()


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Any:
    def apply(**values: Any) -> None:
        for name, value in values.items():
            monkeypatch.setenv(f"BACKEND_{name.upper()}", str(value).lower() if isinstance(value, bool) else str(value))
        get_settings.cache_clear()

    return apply


@pytest.fixture
def session() -> Iterator[Session]:
    with db.session_factory()() as s:
        yield s


@pytest.fixture
def client() -> Iterator[TestClient]:
    # https: the session cookie is Secure and __Host- prefixed.
    with TestClient(create_app(run_lifespan=False), base_url="https://testserver", headers=XHR) as c:
        yield c


def make_user(username: str = "alice", role: str = "user", password: str = PASSWORD, **fields: Any) -> User:
    with db.session_factory()() as s:
        user = users.create_local(s, username, password, role=role, must_change_password=fields.pop("must_change_password", False))
        for key, value in fields.items():
            setattr(user, key, value)
        s.commit()
        return user


def login(client: TestClient, username: str = "alice", password: str = PASSWORD) -> Any:
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


def new_client() -> TestClient:
    return TestClient(create_app(run_lifespan=False), base_url="https://testserver", headers=XHR)
