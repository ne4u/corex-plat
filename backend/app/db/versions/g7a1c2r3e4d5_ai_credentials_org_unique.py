"""ai_credentials_org_unique

Revision ID: g7a1c2r3e4d5
Revises: f6b7c8d9e0a1
Create Date: 2026-12-19 00:00:00.000000

The (scope, user_id, provider) constraint treats NULL user_ids as distinct,
so org credentials (user_id NULL) get a partial unique index. Existing
duplicates keep the oldest row.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "g7a1c2r3e4d5"
down_revision: str | Sequence[str] | None = "f6b7c8d9e0a1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        sa.text(
            "DELETE FROM ai_credentials WHERE user_id IS NULL AND id NOT IN ("
            "SELECT min_id FROM (SELECT MIN(id) AS min_id FROM ai_credentials "
            "WHERE user_id IS NULL GROUP BY scope, provider) AS keep)"
        )
    )
    op.create_index(
        "uq_ai_credentials_org_provider",
        "ai_credentials",
        ["scope", "provider"],
        unique=True,
        postgresql_where=sa.text("user_id IS NULL"),
        sqlite_where=sa.text("user_id IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_ai_credentials_org_provider", table_name="ai_credentials")
