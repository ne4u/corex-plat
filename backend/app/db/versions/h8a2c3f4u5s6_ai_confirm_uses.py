"""ai_confirm_uses

Revision ID: h8a2c3f4u5s6
Revises: g7a1c2r3e4d5
Create Date: 2026-12-19 00:00:00.000000

Spent chat confirmation tokens, shared by every worker so a token cannot be
replayed against a different process.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "h8a2c3f4u5s6"
down_revision: str | Sequence[str] | None = "g7a1c2r3e4d5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ai_confirm_uses",
        sa.Column("jti", sa.String(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("jti"),
    )
    op.create_index(op.f("ix_ai_confirm_uses_expires_at"), "ai_confirm_uses", ["expires_at"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_ai_confirm_uses_expires_at"), table_name="ai_confirm_uses")
    op.drop_table("ai_confirm_uses")
