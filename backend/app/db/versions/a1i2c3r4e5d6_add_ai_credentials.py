"""add_ai_credentials

Revision ID: a1i2c3r4e5d6
Revises: a7b8c9d0e1f2
Create Date: 2026-12-19 00:00:00.000000

Bring-your-own-key AI provider credentials. Keys are stored Fernet-encrypted
(``enc:`` prefix) and never returned by the API.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a1i2c3r4e5d6"
down_revision: str | Sequence[str] | None = "a7b8c9d0e1f2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create ai_credentials table."""
    op.create_table(
        "ai_credentials",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("scope", sa.String(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("provider", sa.String(), nullable=False),
        sa.Column("label", sa.String(), nullable=True),
        sa.Column("api_key_enc", sa.String(), nullable=False),
        sa.Column("key_last4", sa.String(), nullable=True),
        sa.Column("base_url", sa.String(), nullable=True),
        sa.Column("default_model", sa.String(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scope", "user_id", "provider", name="uq_ai_credentials_scope_user_provider"),
    )
    op.create_index(op.f("ix_ai_credentials_id"), "ai_credentials", ["id"], unique=False)
    op.create_index(op.f("ix_ai_credentials_user_id"), "ai_credentials", ["user_id"], unique=False)


def downgrade() -> None:
    """Drop ai_credentials table."""
    op.drop_index(op.f("ix_ai_credentials_user_id"), table_name="ai_credentials")
    op.drop_index(op.f("ix_ai_credentials_id"), table_name="ai_credentials")
    op.drop_table("ai_credentials")
