"""add rate consistency and algorithm controls

Revision ID: aa11bb22cc33
Revises: g6a7b8c9d0e1
Create Date: 2026-12-01 00:00:00.000000

Adds per-rule controls for HA shared-state rate limiting. ``strict`` rules
use the shared Valkey counter in multi-agent deployments; ``local`` rules
remain deliberately per-agent. ``sliding`` preserves exact trailing-window
semantics while ``gcra`` selects the scalable O(1)-state limiter.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "aa11bb22cc33"
down_revision: str | Sequence[str] | None = "g6a7b8c9d0e1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("rate_limits", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("consistency", sa.String(), nullable=False, server_default="strict")
        )
        batch_op.add_column(
            sa.Column("algorithm", sa.String(), nullable=False, server_default="sliding")
        )

    with op.batch_alter_table("waf_rules", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("rate_consistency", sa.String(), nullable=False, server_default="strict")
        )
        batch_op.add_column(
            sa.Column("rate_algorithm", sa.String(), nullable=False, server_default="sliding")
        )

    # The defaults above exist only to backfill existing rows. Application
    # models/schemas own the default for new rows, as in the cache-tier
    # migration, so remove the persistent database defaults.
    with op.batch_alter_table("rate_limits", schema=None) as batch_op:
        batch_op.alter_column("consistency", server_default=None)
        batch_op.alter_column("algorithm", server_default=None)

    with op.batch_alter_table("waf_rules", schema=None) as batch_op:
        batch_op.alter_column("rate_consistency", server_default=None)
        batch_op.alter_column("rate_algorithm", server_default=None)


def downgrade() -> None:
    with op.batch_alter_table("waf_rules", schema=None) as batch_op:
        batch_op.drop_column("rate_algorithm")
        batch_op.drop_column("rate_consistency")

    with op.batch_alter_table("rate_limits", schema=None) as batch_op:
        batch_op.drop_column("algorithm")
        batch_op.drop_column("consistency")
