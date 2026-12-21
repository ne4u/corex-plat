"""waf_metrics_unique_id

Revision ID: l2w3a4f5u6i7
Revises: k1f2p3r4s5t6
Create Date: 2026-12-20 00:00:00.000000

Store the request ID on each WAF metric row so the WAF overview can count
distinct attack requests instead of individual rule matches.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "l2w3a4f5u6i7"
down_revision: str | Sequence[str] | None = "k1f2p3r4s5t6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEX = "ix_waf_metrics_unique_id"


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    cols = {c["name"] for c in inspector.get_columns("waf_metrics")}
    if "unique_id" not in cols:
        with op.batch_alter_table("waf_metrics", schema=None) as batch_op:
            batch_op.add_column(sa.Column("unique_id", sa.String(), nullable=True))
    indexes = {ix["name"] for ix in sa.inspect(op.get_bind()).get_indexes("waf_metrics")}
    if _INDEX not in indexes:
        op.create_index(_INDEX, "waf_metrics", ["unique_id"], unique=False)


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if _INDEX in {ix["name"] for ix in inspector.get_indexes("waf_metrics")}:
        op.drop_index(_INDEX, table_name="waf_metrics")
    if "unique_id" in {c["name"] for c in inspector.get_columns("waf_metrics")}:
        with op.batch_alter_table("waf_metrics", schema=None) as batch_op:
            batch_op.drop_column("unique_id")
