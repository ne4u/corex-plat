"""bot management: security_rules.challenge_mode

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


def downgrade() -> None:
    op.drop_column("security_rules", "challenge_mode")
