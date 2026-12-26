"""dns_nameserver_changes

Revision ID: n1s2c3h4a5n6
Revises: d1n2s3a4c5c6
Create Date: 2026-12-26 12:00:00.000000

Name servers a domain had at its registrar before coreX replaced them.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "n1s2c3h4a5n6"
down_revision: str | Sequence[str] | None = "d1n2s3a4c5c6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "dns_nameserver_changes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("domain", sa.String(), nullable=False),
        sa.Column("previous", sa.JSON(), nullable=False),
        sa.Column("nameservers", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_dns_nameserver_changes_id"), "dns_nameserver_changes", ["id"], unique=False)
    op.create_index(op.f("ix_dns_nameserver_changes_domain"), "dns_nameserver_changes", ["domain"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_dns_nameserver_changes_domain"), table_name="dns_nameserver_changes")
    op.drop_index(op.f("ix_dns_nameserver_changes_id"), table_name="dns_nameserver_changes")
    op.drop_table("dns_nameserver_changes")
