"""credential_revocations

Revision ID: s1r2e3v4o5k6
Revises: r1l2i3m4i5t6
Create Date: 2026-12-23 00:00:00.000000

Revoked identities and sessions, which only Valkey knew before.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "s1r2e3v4o5k6"
down_revision: str | Sequence[str] | None = "r1l2i3m4i5t6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "credential_revocations",
        sa.Column("key", sa.String(), primary_key=True),
        sa.Column("identity_id", sa.Integer(), nullable=True),
        sa.Column("marker", sa.Text(), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_credential_revocations_identity_id", "credential_revocations", ["identity_id"])
    op.create_index("ix_credential_revocations_expires_at", "credential_revocations", ["expires_at"])


def downgrade() -> None:
    op.drop_table("credential_revocations")
