"""Settings edited from the admin UI.

Revision ID: 0002
"""

import sqlalchemy as sa
from alembic import op

from app.core.config import get_settings

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "app_settings",
        sa.Column("key", sa.String(32), primary_key=True),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("updated_by", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    runtime = get_settings().db_user
    if op.get_bind().dialect.name == "postgresql" and runtime.replace("_", "").isalnum():
        op.execute(
            f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{runtime}') THEN "
            f"GRANT SELECT, INSERT, UPDATE ON app_settings TO {runtime}; END IF; END $$"
        )


def downgrade() -> None:
    op.drop_table("app_settings")
