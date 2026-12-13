"""Drop redundant primary-key indexes.

SQLAlchemy ``primary_key=True, index=True`` plus an explicit Alembic
``ix_*_id`` created a second B-tree on the same column as the PK.
Postgres already indexes primary keys.

Revision ID: cc33dd44ee55
Revises: bb22cc33dd44, b0c1d2e3f4a5
Create Date: 2026-12-12 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "cc33dd44ee55"
down_revision: str | Sequence[str] | None = ("bb22cc33dd44", "b0c1d2e3f4a5")
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_index(op.f("ix_metric_snapshots_id"), table_name="metric_snapshots")
    op.drop_index(op.f("ix_waf_metrics_id"), table_name="waf_metrics")
    op.drop_index(op.f("ix_audit_events_id"), table_name="audit_events")


def downgrade() -> None:
    op.create_index(op.f("ix_metric_snapshots_id"), "metric_snapshots", ["id"], unique=False)
    op.create_index(op.f("ix_waf_metrics_id"), "waf_metrics", ["id"], unique=False)
    op.create_index(op.f("ix_audit_events_id"), "audit_events", ["id"], unique=False)
