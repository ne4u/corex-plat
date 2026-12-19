"""page_protect_script_analysis

Revision ID: b2p3s4a5n6l7
Revises: a1i2c3r4e5d6
Create Date: 2026-12-19 00:00:01.000000

Per-version script analysis results (category, risk score, behaviors) plus
the latest result copied onto page_protect_scripts for list filtering.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b2p3s4a5n6l7"
down_revision: str | Sequence[str] | None = "a1i2c3r4e5d6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCRIPT_COLUMNS = (
    ("analysis_category", sa.String()),
    ("analysis_risk_score", sa.Integer()),
    ("analysis_risk_level", sa.String()),
    ("analysis_behavior_count", sa.Integer()),
    ("analyzed_at", sa.DateTime()),
)


def upgrade() -> None:
    """Create page_protect_script_analyses and add latest-analysis columns."""
    op.create_table(
        "page_protect_script_analyses",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("script_id", sa.Integer(), nullable=False),
        sa.Column("content_hash", sa.String(), nullable=False),
        sa.Column("content_source", sa.String(), nullable=True),
        sa.Column("status", sa.String(), nullable=True),
        sa.Column("category", sa.String(), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("risk_level", sa.String(), nullable=True),
        sa.Column("behaviors", sa.JSON(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("static_score", sa.Integer(), nullable=True),
        sa.Column("llm_score", sa.Integer(), nullable=True),
        sa.Column("engine", sa.String(), nullable=True),
        sa.Column("provider", sa.String(), nullable=True),
        sa.Column("model", sa.String(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("requested_by", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["script_id"], ["page_protect_scripts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("script_id", "content_hash", name="uq_pp_script_analysis_hash"),
    )
    op.create_index(op.f("ix_page_protect_script_analyses_id"), "page_protect_script_analyses", ["id"], unique=False)
    op.create_index(
        op.f("ix_page_protect_script_analyses_script_id"), "page_protect_script_analyses", ["script_id"], unique=False
    )
    op.create_index(
        op.f("ix_page_protect_script_analyses_status"), "page_protect_script_analyses", ["status"], unique=False
    )

    with op.batch_alter_table("page_protect_scripts", schema=None) as batch_op:
        for name, col_type in _SCRIPT_COLUMNS:
            batch_op.add_column(sa.Column(name, col_type, nullable=True))
    op.create_index(
        op.f("ix_page_protect_scripts_analysis_category"), "page_protect_scripts", ["analysis_category"], unique=False
    )
    op.create_index(
        op.f("ix_page_protect_scripts_analysis_risk_score"), "page_protect_scripts", ["analysis_risk_score"], unique=False
    )


def downgrade() -> None:
    """Drop analysis columns and table."""
    op.drop_index(op.f("ix_page_protect_scripts_analysis_risk_score"), table_name="page_protect_scripts")
    op.drop_index(op.f("ix_page_protect_scripts_analysis_category"), table_name="page_protect_scripts")
    with op.batch_alter_table("page_protect_scripts", schema=None) as batch_op:
        for name, _ in reversed(_SCRIPT_COLUMNS):
            batch_op.drop_column(name)
    op.drop_index(op.f("ix_page_protect_script_analyses_status"), table_name="page_protect_script_analyses")
    op.drop_index(op.f("ix_page_protect_script_analyses_script_id"), table_name="page_protect_script_analyses")
    op.drop_index(op.f("ix_page_protect_script_analyses_id"), table_name="page_protect_script_analyses")
    op.drop_table("page_protect_script_analyses")
