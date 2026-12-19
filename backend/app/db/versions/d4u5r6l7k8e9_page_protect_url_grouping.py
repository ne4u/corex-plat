"""page_protect_url_grouping

Revision ID: d4u5r6l7k8e9
Revises: c3d4m5r6l7s8
Create Date: 2026-12-19 00:00:03.000000

Group dynamic URLs (cache-busters, bundler content hashes) under one
inventory row: adds ``url_key``/``variant_count``/``last_variant_at`` to
page_protect_scripts and a capped per-script variants table. Existing rows are
left untouched; ``POST /page-protect/scripts/consolidate`` merges them.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d4u5r6l7k8e9"
down_revision: str | Sequence[str] | None = "c3d4m5r6l7s8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add grouping columns and the variants table."""
    with op.batch_alter_table("page_protect_scripts", schema=None) as batch_op:
        batch_op.add_column(sa.Column("url_key", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("variant_count", sa.Integer(), nullable=False, server_default="1"))
        batch_op.add_column(sa.Column("last_variant_at", sa.DateTime(), nullable=True))
    op.create_index(op.f("ix_page_protect_scripts_url_key"), "page_protect_scripts", ["url_key"], unique=False)

    op.create_table(
        "page_protect_script_variants",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("script_id", sa.Integer(), nullable=False),
        sa.Column("url", sa.String(), nullable=False),
        sa.Column("first_seen", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column("occurrence_count", sa.Integer(), nullable=True),
        sa.Column("last_hash", sa.String(), nullable=True),
        sa.Column("last_hash_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["script_id"], ["page_protect_scripts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("script_id", "url", name="uq_pp_script_variant_url"),
    )
    op.create_index(
        op.f("ix_page_protect_script_variants_id"), "page_protect_script_variants", ["id"], unique=False
    )
    op.create_index(
        op.f("ix_page_protect_script_variants_script_id"), "page_protect_script_variants", ["script_id"], unique=False
    )


def downgrade() -> None:
    """Drop the variants table and grouping columns."""
    op.drop_index(op.f("ix_page_protect_script_variants_script_id"), table_name="page_protect_script_variants")
    op.drop_index(op.f("ix_page_protect_script_variants_id"), table_name="page_protect_script_variants")
    op.drop_table("page_protect_script_variants")
    op.drop_index(op.f("ix_page_protect_scripts_url_key"), table_name="page_protect_scripts")
    with op.batch_alter_table("page_protect_scripts", schema=None) as batch_op:
        batch_op.drop_column("last_variant_at")
        batch_op.drop_column("variant_count")
        batch_op.drop_column("url_key")
