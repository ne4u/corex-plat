"""page_protect_exclusions

Revision ID: e5x6c7l8u9d0
Revises: d4u5r6l7k8e9
Create Date: 2026-12-19 00:00:04.000000

URL exclusion rules (exact, starts with, ends with, contains, wildcard, domain)
that keep matching assets out of the Page Protect inventory.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e5x6c7l8u9d0"
down_revision: str | Sequence[str] | None = "d4u5r6l7k8e9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create page_protect_exclusions."""
    op.create_table(
        "page_protect_exclusions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("match_type", sa.String(), nullable=False),
        sa.Column("pattern", sa.String(), nullable=False),
        sa.Column("resource_type", sa.String(), nullable=True),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("note", sa.String(), nullable=True),
        sa.Column("created_by", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_page_protect_exclusions_id"), "page_protect_exclusions", ["id"], unique=False)
    op.create_index(op.f("ix_page_protect_exclusions_pattern"), "page_protect_exclusions", ["pattern"], unique=False)


def downgrade() -> None:
    """Drop page_protect_exclusions."""
    op.drop_index(op.f("ix_page_protect_exclusions_pattern"), table_name="page_protect_exclusions")
    op.drop_index(op.f("ix_page_protect_exclusions_id"), table_name="page_protect_exclusions")
    op.drop_table("page_protect_exclusions")
