"""business_logic

Revision ID: n1b2l3r4u5l6
Revises: m1g2o3v4a5i6
Create Date: 2026-12-22 00:00:00.000000

Business-logic rules and their events, and the cookie an auth policy may read
its JWT from.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "n1b2l3r4u5l6"
down_revision: str | Sequence[str] | None = "m1g2o3v4a5i6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _columns(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    tables = _tables()
    if "logic_rules" not in tables:
        op.create_table(
            "logic_rules",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("rule_type", sa.String(), nullable=False),
            sa.Column("listener_ids", sa.JSON(), nullable=True),
            sa.Column("backend_ids", sa.JSON(), nullable=True),
            sa.Column("methods", sa.JSON(), nullable=True),
            sa.Column("path", sa.String(), nullable=False),
            sa.Column("conditions", sa.JSON(), nullable=True),
            sa.Column("object_refs", sa.JSON(), nullable=True),
            sa.Column("claim", sa.String(), nullable=True),
            sa.Column("missing_claim", sa.String(), nullable=False),
            sa.Column("ignore_case", sa.Boolean(), nullable=False),
            sa.Column("allowed_values", sa.JSON(), nullable=True),
            sa.Column("exempt_expression", sa.Text(), nullable=True),
            sa.Column("exempt_ast", sa.JSON(), nullable=True),
            sa.Column("action", sa.String(), nullable=False),
            sa.Column("status_code", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
        )
        op.create_index("ix_logic_rules_id", "logic_rules", ["id"])
        op.create_index("ix_logic_rules_name", "logic_rules", ["name"], unique=True)

    if "logic_events" not in tables:
        op.create_table(
            "logic_events",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("captured_at", sa.DateTime(), nullable=True),
            sa.Column("unique_id", sa.String(), nullable=True),
            sa.Column("rule_id", sa.Integer(), nullable=True),
            sa.Column("rule_name", sa.String(), nullable=True),
            sa.Column("action", sa.String(), nullable=True),
            sa.Column("reason", sa.String(), nullable=True),
            sa.Column("identity", sa.String(), nullable=True),
            sa.Column("issuer", sa.String(), nullable=True),
            sa.Column("client_ip", sa.String(), nullable=True),
            sa.Column("method", sa.String(), nullable=True),
            sa.Column("host", sa.String(), nullable=True),
            sa.Column("path", sa.String(), nullable=True),
            sa.Column("source", sa.String(), nullable=True),
            sa.Column("object", sa.String(), nullable=True),
            sa.Column("status", sa.Integer(), nullable=True),
            sa.Column("listener_id", sa.Integer(), nullable=True),
            sa.Column("repeats", sa.Integer(), nullable=True),
        )
        for col in ("id", "captured_at", "unique_id", "rule_id", "identity"):
            op.create_index(f"ix_logic_events_{col}", "logic_events", [col])

    if "auth_policies" in tables and "jwt_cookie" not in _columns("auth_policies"):
        with op.batch_alter_table("auth_policies", schema=None) as batch_op:
            batch_op.add_column(sa.Column("jwt_cookie", sa.String(), nullable=True))


def downgrade() -> None:
    tables = _tables()
    if "auth_policies" in tables and "jwt_cookie" in _columns("auth_policies"):
        with op.batch_alter_table("auth_policies", schema=None) as batch_op:
            batch_op.drop_column("jwt_cookie")
    for table in ("logic_events", "logic_rules"):
        if table in tables:
            op.drop_table(table)
