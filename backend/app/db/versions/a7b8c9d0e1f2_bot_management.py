"""bot management: security_rules.challenge_mode, verified_bots

Revision ID: a7b8c9d0e1f2
Revises: f6a7b8c9d0e1
Create Date: 2026-12-18 12:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "a7b8c9d0e1f2"
down_revision: str | Sequence[str] | None = "f6a7b8c9d0e1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "security_rules",
        sa.Column("challenge_mode", sa.String(), nullable=False, server_default="captcha"),
    )
    op.create_table(
        "verified_bots",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("slug", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("category", sa.String(), nullable=False, server_default="custom"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("user_agent_patterns", sa.JSON(), nullable=False),
        sa.Column("rdns_suffixes", sa.JSON(), nullable=False),
        sa.Column("feed_catalog_ids", sa.JSON(), nullable=False),
        sa.Column("signature_agents", sa.JSON(), nullable=False),
        sa.Column("source", sa.String(), nullable=False, server_default="custom"),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_verified_bots_id", "verified_bots", ["id"])
    op.create_index("ix_verified_bots_slug", "verified_bots", ["slug"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_verified_bots_slug", table_name="verified_bots")
    op.drop_index("ix_verified_bots_id", table_name="verified_bots")
    op.drop_table("verified_bots")
    op.drop_column("security_rules", "challenge_mode")
