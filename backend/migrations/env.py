"""Migrations run with the schema owner role (python -m app.cli migrate), never with the runtime role."""

from alembic import context
from sqlalchemy import create_engine

import app.models  # noqa: F401  (registers the tables)
from app.core.db import Base, database_url

target_metadata = Base.metadata


def run() -> None:
    engine = create_engine(database_url(owner=True))
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


run()
