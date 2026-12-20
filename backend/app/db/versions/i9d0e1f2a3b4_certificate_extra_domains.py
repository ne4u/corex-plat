"""certificate_extra_domains

Revision ID: i9d0e1f2a3b4
Revises: h8a2c3f4u5s6
Create Date: 2026-12-19 00:00:00.000000

Lets a Let's Encrypt certificate request extra SANs, such as the www and apex
pair for one site.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "i9d0e1f2a3b4"
down_revision: str | Sequence[str] | None = "h8a2c3f4u5s6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("certificates", sa.Column("extra_domains", sa.String(), nullable=True))


def downgrade() -> None:
    op.drop_column("certificates", "extra_domains")
