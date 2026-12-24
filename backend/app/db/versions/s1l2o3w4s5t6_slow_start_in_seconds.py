"""slow_start_in_seconds

Revision ID: s1l2o3w4s5t6
Revises: u1p2l3o4a5d6
Create Date: 2026-12-24 00:00:00.000000

A server's slow start was in milliseconds, but its form asked for seconds.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "s1l2o3w4s5t6"
down_revision: str | Sequence[str] | None = "u1p2l3o4a5d6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Up to 900, somebody went by the form and wanted seconds. More are the
    # milliseconds that the API and Terraform asked for.
    op.execute(
        "UPDATE servers SET slowstart = CASE WHEN slowstart < 1000 THEN 1 "
        "WHEN slowstart < 900000 THEN slowstart / 1000 ELSE 900 END WHERE slowstart > 900"
    )


def downgrade() -> None:
    op.execute("UPDATE servers SET slowstart = slowstart * 1000 WHERE slowstart > 0")
