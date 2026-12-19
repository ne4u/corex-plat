"""page protect client-side hashing

Revision ID: b8c9d0e1f2a3
Revises: a7b8c9d0e1f2
Create Date: 2026-12-19 12:00:00.000000

Adds client-reported hash observations, content-addressed asset bodies,
and the corroborated client hash / mismatch flag on the script inventory.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "b8c9d0e1f2a3"
down_revision: str | Sequence[str] | None = "a7b8c9d0e1f2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("page_protect_scripts") as batch_op:
        batch_op.add_column(sa.Column("client_hash", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("client_hash_at", sa.DateTime(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "client_hash_mismatch",
                sa.Boolean(),
                nullable=True,
                server_default=sa.text("false"),
            )
        )
    op.create_table(
        "page_protect_hash_observations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "script_id",
            sa.Integer(),
            sa.ForeignKey("page_protect_scripts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("hash", sa.String(64), nullable=False),
        sa.Column("reporter_count", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("first_seen", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column("corroborated_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("script_id", "hash", name="uq_pp_hash_obs_script_hash"),
    )
    op.create_index(
        "ix_page_protect_hash_observations_id", "page_protect_hash_observations", ["id"]
    )
    op.create_index(
        "ix_page_protect_hash_observations_script_id",
        "page_protect_hash_observations",
        ["script_id"],
    )
    op.create_index(
        "ix_page_protect_hash_observations_hash", "page_protect_hash_observations", ["hash"]
    )
    op.create_table(
        "page_protect_asset_contents",
        sa.Column("hash", sa.String(64), primary_key=True),
        sa.Column("content", sa.Text(), nullable=True),
        sa.Column("size", sa.Integer(), nullable=True, server_default="0"),
        sa.Column("content_type", sa.String(), nullable=True),
        sa.Column("source", sa.String(), nullable=True, server_default="client"),
        sa.Column("url", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("page_protect_asset_contents")
    op.drop_index("ix_page_protect_hash_observations_hash", "page_protect_hash_observations")
    op.drop_index("ix_page_protect_hash_observations_script_id", "page_protect_hash_observations")
    op.drop_index("ix_page_protect_hash_observations_id", "page_protect_hash_observations")
    op.drop_table("page_protect_hash_observations")
    with op.batch_alter_table("page_protect_scripts") as batch_op:
        batch_op.drop_column("client_hash_mismatch")
        batch_op.drop_column("client_hash_at")
        batch_op.drop_column("client_hash")
