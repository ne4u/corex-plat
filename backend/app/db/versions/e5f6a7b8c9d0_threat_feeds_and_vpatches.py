"""curated threat feed catalog columns and waf virtual-patch state

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-17 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e5f6a7b8c9d0"
down_revision: str | Sequence[str] | None = "d4e5f6a7b8c9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_FEED_COLUMNS = (
    ("catalog_id", sa.String()),
    ("catalog_version", sa.Integer()),
    ("parser", sa.JSON()),
    ("extra_urls", sa.JSON()),
    ("etag", sa.String()),
    ("last_modified", sa.String()),
    ("last_attempt_at", sa.DateTime()),
    ("next_attempt_at", sa.DateTime()),
    ("max_shrink_pct", sa.Integer()),
)


def _table_exists(table_name: str) -> bool:
    from sqlalchemy import inspect

    return table_name in inspect(op.get_bind()).get_table_names()


def _column_exists(table_name: str, column_name: str) -> bool:
    from sqlalchemy import inspect

    return any(c["name"] == column_name for c in inspect(op.get_bind()).get_columns(table_name))


def upgrade() -> None:
    if _table_exists("dynamic_feeds"):
        with op.batch_alter_table("dynamic_feeds", schema=None) as batch_op:
            for name, col_type in _FEED_COLUMNS:
                if not _column_exists("dynamic_feeds", name):
                    batch_op.add_column(sa.Column(name, col_type, nullable=True))
            if not _column_exists("dynamic_feeds", "consecutive_failures"):
                batch_op.add_column(
                    sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default=sa.text("0"))
                )
        from sqlalchemy import inspect

        indexes = {ix["name"] for ix in inspect(op.get_bind()).get_indexes("dynamic_feeds")}
        if "ix_dynamic_feeds_catalog_id" not in indexes:
            op.create_index("ix_dynamic_feeds_catalog_id", "dynamic_feeds", ["catalog_id"])

    if not _table_exists("waf_vpatch_states"):
        op.create_table(
            "waf_vpatch_states",
            sa.Column("pack_id", sa.String(), primary_key=True),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
            sa.Column("mode", sa.String(), nullable=False, server_default="block"),
            sa.Column("excluded_listener_ids", sa.JSON(), nullable=True),
            sa.Column("seen_revision", sa.Integer(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
        )


def downgrade() -> None:
    if _table_exists("waf_vpatch_states"):
        op.drop_table("waf_vpatch_states")
    if _table_exists("dynamic_feeds"):
        from sqlalchemy import inspect

        indexes = {ix["name"] for ix in inspect(op.get_bind()).get_indexes("dynamic_feeds")}
        if "ix_dynamic_feeds_catalog_id" in indexes:
            op.drop_index("ix_dynamic_feeds_catalog_id", table_name="dynamic_feeds")
        with op.batch_alter_table("dynamic_feeds", schema=None) as batch_op:
            for name in [n for n, _ in _FEED_COLUMNS] + ["consecutive_failures"]:
                if _column_exists("dynamic_feeds", name):
                    batch_op.drop_column(name)
