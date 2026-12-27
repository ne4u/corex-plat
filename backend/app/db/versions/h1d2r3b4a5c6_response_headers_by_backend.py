"""response headers by backend

Revision ID: h1d2r3b4a5c6
Revises: r1v2w3a4l5r6
Create Date: 2026-12-26 18:00:00.000000

A response header can be for some backends only, as a request header can. Rules
that are limited to listeners keep that limit.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "h1d2r3b4a5c6"
down_revision: str | Sequence[str] | None = "r1v2w3a4l5r6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("response_headers") as batch_op:
        batch_op.add_column(sa.Column("backend_ids", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("response_headers") as batch_op:
        batch_op.drop_column("backend_ids")
