"""business_logic_unseen

Revision ID: q1u2n3s4e5e6
Revises: p1e2n3u4m5r6
Create Date: 2026-12-22 00:00:00.000000

Rules that let a user open only what the application has shown them. They use
the columns that are there.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "q1u2n3s4e5e6"
down_revision: str | Sequence[str] | None = "p1e2n3u4m5r6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    # Rules of this type mean nothing to the previous version.
    op.execute(sa.text("DELETE FROM logic_rules WHERE rule_type = 'unseen'"))
