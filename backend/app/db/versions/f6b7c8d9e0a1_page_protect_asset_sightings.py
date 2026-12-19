"""page_protect_asset_sightings

Revision ID: f6b7c8d9e0a1
Revises: e5x6c7l8u9d0
Create Date: 2026-12-19 00:00:05.000000

Record which backends each Page Protect asset was seen on and how many distinct
clients reported it, so policy recommendations can be scoped per backend and
weigh one-off sightings.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "f6b7c8d9e0a1"
down_revision: str | Sequence[str] | None = "e5x6c7l8u9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add backend_names and client_keys to page_protect_scripts."""
    with op.batch_alter_table("page_protect_scripts") as batch:
        batch.add_column(sa.Column("backend_names", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("client_keys", sa.JSON(), nullable=True))


def downgrade() -> None:
    """Drop backend_names and client_keys."""
    with op.batch_alter_table("page_protect_scripts") as batch:
        batch.drop_column("client_keys")
        batch.drop_column("backend_names")
