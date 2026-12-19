"""page_protect_domain_rules

Revision ID: c3d4m5r6l7s8
Revises: b2p3s4a5n6l7
Create Date: 2026-12-19 00:00:02.000000

Domain classification rules for Page Protect script analysis. Built-in rows
are synced from code at startup, so this migration only creates the table.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c3d4m5r6l7s8"
down_revision: str | Sequence[str] | None = "b2p3s4a5n6l7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "page_protect_domain_rules",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("pattern", sa.String(), nullable=False),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("category", sa.String(), nullable=False),
        sa.Column("trust", sa.String(), nullable=False, server_default="neutral"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source", "pattern", name="uq_pp_domain_rule_source_pattern"),
    )
    op.create_index("ix_page_protect_domain_rules_id", "page_protect_domain_rules", ["id"])
    op.create_index("ix_page_protect_domain_rules_pattern", "page_protect_domain_rules", ["pattern"])
    op.create_index("ix_page_protect_domain_rules_source", "page_protect_domain_rules", ["source"])


def downgrade() -> None:
    op.drop_index("ix_page_protect_domain_rules_source", table_name="page_protect_domain_rules")
    op.drop_index("ix_page_protect_domain_rules_pattern", table_name="page_protect_domain_rules")
    op.drop_index("ix_page_protect_domain_rules_id", table_name="page_protect_domain_rules")
    op.drop_table("page_protect_domain_rules")
