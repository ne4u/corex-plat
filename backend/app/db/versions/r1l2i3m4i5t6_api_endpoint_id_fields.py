"""api_endpoint_id_fields

Revision ID: r1l2i3m4i5t6
Revises: q1u2n3s4e5e6
Create Date: 2026-12-23 00:00:00.000000

Names of the query fields in which an endpoint takes identifiers, for
suggesting business-logic rules.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "r1l2i3m4i5t6"
down_revision: str | Sequence[str] | None = "q1u2n3s4e5e6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("api_endpoints", sa.Column("id_fields", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("api_endpoints", "id_fields")
