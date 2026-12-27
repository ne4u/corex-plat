"""page protect review, pages and alerts

Revision ID: r1v2w3a4l5r6
Revises: p1s2o3r4d5e6
Create Date: 2026-12-26 12:00:00.000000

New scripts wait for an approval, each script knows the pages that load it, a
changed one keeps the hash it had before, CSP reports say whether the browser
blocked anything, and alerts wait in a table until they are sent. Assets that
are in the inventory already stay without a review status: nobody approved
them, but they are not new either.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "r1v2w3a4l5r6"
down_revision: str | Sequence[str] | None = "p1s2o3r4d5e6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("page_protect_scripts") as batch_op:
        batch_op.add_column(sa.Column("previous_hash", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("review_status", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("reviewed_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("reviewed_by", sa.String(), nullable=True))
        batch_op.create_index("ix_page_protect_scripts_review_status", ["review_status"])
    with op.batch_alter_table("csp_reports") as batch_op:
        batch_op.add_column(sa.Column("disposition", sa.String(), nullable=True))
    op.create_table(
        "page_protect_script_pages",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "script_id",
            sa.Integer(),
            sa.ForeignKey("page_protect_scripts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("page", sa.String(), nullable=False),
        sa.Column("sensitive", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("first_seen", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("script_id", "page", name="uq_pp_script_page"),
    )
    op.create_index("ix_page_protect_script_pages_id", "page_protect_script_pages", ["id"])
    op.create_index("ix_page_protect_script_pages_script_id", "page_protect_script_pages", ["script_id"])
    op.create_table(
        "page_protect_alerts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("type", sa.String(), nullable=False),
        sa.Column("script_id", sa.Integer(), nullable=True),
        sa.Column("url", sa.String(), nullable=False),
        sa.Column("detail", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("sent_at", sa.DateTime(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_attempt_at", sa.DateTime(), nullable=True),
        sa.Column("error", sa.String(), nullable=True),
    )
    for column in ("id", "kind", "script_id", "created_at"):
        op.create_index(f"ix_page_protect_alerts_{column}", "page_protect_alerts", [column])


def downgrade() -> None:
    op.drop_table("page_protect_alerts")
    op.drop_table("page_protect_script_pages")
    with op.batch_alter_table("csp_reports") as batch_op:
        batch_op.drop_column("disposition")
    with op.batch_alter_table("page_protect_scripts") as batch_op:
        batch_op.drop_index("ix_page_protect_scripts_review_status")
        batch_op.drop_column("reviewed_by")
        batch_op.drop_column("reviewed_at")
        batch_op.drop_column("review_status")
        batch_op.drop_column("previous_hash")
