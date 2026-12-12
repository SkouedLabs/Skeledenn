"""Database engine and session factory.

The application connects with the runtime role (DML only). Migrations run with the owner role
(see migrations/env.py). Neither password is ever in an environment variable: both come from files.
"""

from collections.abc import Iterator
from datetime import UTC, datetime
from functools import lru_cache

from sqlalchemy import DateTime, Engine, create_engine
from sqlalchemy.engine import URL
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.types import TypeDecorator

from app.core.config import get_settings
from app.core.secrets import require_secret


class Base(DeclarativeBase):
    pass


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-aware datetime that always comes back as UTC (also on SQLite, used by the tests)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: object) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime refused: use datetime.now(UTC)")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: object) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def utcnow() -> datetime:
    return datetime.now(UTC)


def database_url(owner: bool = False) -> URL:
    s = get_settings()
    if owner:
        user, password = s.db_owner_user, require_secret("DB_OWNER_PASSWORD", "db-owner/password")
    else:
        user, password = s.db_user, require_secret("DB_PASSWORD", "db-runtime/password")
    return URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=s.db_host,
        port=s.db_port,
        database=s.db_name,
        query={"sslmode": s.db_sslmode, "application_name": "backend"},
    )


_engine: Engine | None = None
_factory: sessionmaker[Session] | None = None


def configure(engine: Engine) -> None:
    """Install an engine (the tests install an SQLite one)."""
    global _engine, _factory
    _engine = engine
    _factory = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


@lru_cache(maxsize=1)
def _default_engine() -> Engine:
    return create_engine(database_url(), pool_pre_ping=True, pool_size=5, max_overflow=5)


def engine() -> Engine:
    if _engine is None:
        configure(_default_engine())
    if _engine is None:
        raise RuntimeError("database engine not configured")
    return _engine


def session_factory() -> sessionmaker[Session]:
    engine()
    if _factory is None:
        raise RuntimeError("database session factory not configured")
    return _factory


def get_db() -> Iterator[Session]:
    db = session_factory()()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
