"""add api discovery tables (api_endpoints, api_findings)

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-12-17 12:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "f6a7b8c9d0e1"
down_revision: str | Sequence[str] | None = "e5f6a7b8c9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "api_endpoints",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("host", sa.String(), nullable=False, server_default=""),
        sa.Column("method", sa.String(), nullable=False),
        sa.Column("path_template", sa.String(), nullable=False),
        sa.Column("listener_id", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("backend_id", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("request_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("denied_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("policy_matched_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status_counts", sa.JSON(), nullable=False),
        sa.Column("auth_counts", sa.JSON(), nullable=False),
        sa.Column("auth_status_counts", sa.JSON(), nullable=False),
        sa.Column("auth_kinds", sa.JSON(), nullable=False),
        sa.Column("content_types", sa.JSON(), nullable=False),
        sa.Column("policy_ids", sa.JSON(), nullable=False),
        sa.Column("on_failure", sa.JSON(), nullable=False),
        sa.Column("pii", sa.JSON(), nullable=False),
        sa.Column("state", sa.String(), nullable=False, server_default="active"),
        sa.Column("first_seen", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column("last_2xx_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint(
            "host", "method", "path_template", "listener_id", "backend_id", name="uq_api_endpoint_key"
        ),
    )
    op.create_index("ix_api_endpoints_id", "api_endpoints", ["id"])
    op.create_index("ix_api_endpoints_last_seen", "api_endpoints", ["last_seen"])

    op.create_table(
        "api_findings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("endpoint_id", sa.Integer(), sa.ForeignKey("api_endpoints.id", ondelete="SET NULL"), nullable=True),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("severity", sa.String(), nullable=False, server_default="medium"),
        sa.Column("subject", sa.String(), nullable=False, server_default=""),
        sa.Column("dedupe_key", sa.String(), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(), nullable=False, server_default="open"),
        sa.Column("first_seen", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column("resolved_at", sa.DateTime(), nullable=True),
        sa.Column("acked_by", sa.String(), nullable=True),
        sa.Column("acked_at", sa.DateTime(), nullable=True),
        sa.Column("ack_note", sa.String(), nullable=True),
        sa.UniqueConstraint("kind", "dedupe_key", name="uq_api_finding_kind_key"),
    )
    op.create_index("ix_api_findings_id", "api_findings", ["id"])
    op.create_index("ix_api_findings_endpoint_id", "api_findings", ["endpoint_id"])
    op.create_index("ix_api_findings_kind", "api_findings", ["kind"])
    op.create_index("ix_api_findings_status", "api_findings", ["status"])


def downgrade() -> None:
    op.drop_table("api_findings")
    op.drop_table("api_endpoints")
