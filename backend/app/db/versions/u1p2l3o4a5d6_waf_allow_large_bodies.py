"""waf_allow_large_bodies

Revision ID: u1p2l3o4a5d6
Revises: s1r2e3v4o5k6
Create Date: 2026-12-23 00:00:00.000000

A WAF rule can let uploads through that are longer than what the WAF reads.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "u1p2l3o4a5d6"
down_revision: str | Sequence[str] | None = "s1r2e3v4o5k6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("waf_rules", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("allow_large_bodies", sa.Boolean(), nullable=False, server_default=sa.false())
        )
    # Only for the rows that exist: the model has the default for new ones.
    with op.batch_alter_table("waf_rules", schema=None) as batch_op:
        batch_op.alter_column("allow_large_bodies", server_default=None)


def downgrade() -> None:
    with op.batch_alter_table("waf_rules", schema=None) as batch_op:
        batch_op.drop_column("allow_large_bodies")
