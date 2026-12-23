"""business_logic_enumeration

Revision ID: p1e2n3u4m5r6
Revises: o1l2o3g4i5n6
Create Date: 2026-12-22 00:00:00.000000

Rules that limit how many different objects a user may ask for.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "p1e2n3u4m5r6"
down_revision: str | Sequence[str] | None = "o1l2o3g4i5n6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _columns() -> list[sa.Column]:
    return [
        sa.Column("window_seconds", sa.Integer(), nullable=False, server_default="3600"),
        sa.Column("max_objects", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_denied", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("denied_statuses", sa.JSON(), nullable=True),
        sa.Column("denied_location", sa.String(), nullable=True),
        sa.Column("denied_texts", sa.JSON(), nullable=True),
    ]


def _present() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("logic_rules")}


def upgrade() -> None:
    have = _present()
    if missing := [c for c in _columns() if c.name not in have]:
        with op.batch_alter_table("logic_rules", schema=None) as batch_op:
            for column in missing:
                batch_op.add_column(column)


def downgrade() -> None:
    # Rules of this type mean nothing to the previous version.
    op.execute(sa.text("DELETE FROM logic_rules WHERE rule_type = 'enumeration'"))
    have = _present()
    with op.batch_alter_table("logic_rules", schema=None) as batch_op:
        for column in _columns():
            if column.name in have:
                batch_op.drop_column(column.name)
