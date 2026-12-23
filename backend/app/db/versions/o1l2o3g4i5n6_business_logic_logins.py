"""business_logic_logins

Revision ID: o1l2o3g4i5n6
Revises: n1b2l3r4u5l6
Create Date: 2026-12-22 00:00:00.000000

Application logins, and rules that match the logged-in user or require steps
in order.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "o1l2o3g4i5n6"
down_revision: str | Sequence[str] | None = "n1b2l3r4u5l6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _columns(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def _rule_columns() -> list[sa.Column]:
    return [
        sa.Column("login_ids", sa.JSON(), nullable=True),
        sa.Column("steps", sa.JSON(), nullable=True),
        sa.Column("on_unavailable", sa.String(), nullable=False, server_default="allow"),
        sa.Column("ban_seconds", sa.Integer(), nullable=False, server_default="0"),
    ]


def upgrade() -> None:
    if "logic_logins" not in _tables():
        op.create_table(
            "logic_logins",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("listener_ids", sa.JSON(), nullable=True),
            sa.Column("backend_ids", sa.JSON(), nullable=True),
            sa.Column("methods", sa.JSON(), nullable=True),
            sa.Column("path", sa.String(), nullable=False),
            sa.Column("conditions", sa.JSON(), nullable=True),
            sa.Column("username_field", sa.String(), nullable=True),
            sa.Column("session_cookie", sa.String(), nullable=False),
            sa.Column("success_statuses", sa.JSON(), nullable=True),
            sa.Column("success_location", sa.String(), nullable=True),
            sa.Column("remember_seconds", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
        )
        op.create_index("ix_logic_logins_id", "logic_logins", ["id"])
        op.create_index("ix_logic_logins_name", "logic_logins", ["name"], unique=True)

    have = _columns("logic_rules")
    if missing := [c for c in _rule_columns() if c.name not in have]:
        with op.batch_alter_table("logic_rules", schema=None) as batch_op:
            for column in missing:
                batch_op.add_column(column)

    if "login_id" not in _columns("logic_events"):
        with op.batch_alter_table("logic_events", schema=None) as batch_op:
            batch_op.add_column(sa.Column("login_id", sa.Integer(), nullable=True))
            batch_op.add_column(sa.Column("login_rev", sa.String(), nullable=True))
            batch_op.create_index("ix_logic_events_login_id", ["login_id"])


def downgrade() -> None:
    # Rules of the new types mean nothing to the previous version.
    op.execute(sa.text("DELETE FROM logic_rules WHERE rule_type IN ('login_match', 'sequence')"))
    op.execute(sa.text("DELETE FROM logic_events WHERE login_id IS NOT NULL"))
    with op.batch_alter_table("logic_events", schema=None) as batch_op:
        batch_op.drop_index("ix_logic_events_login_id")
        batch_op.drop_column("login_rev")
        batch_op.drop_column("login_id")
    with op.batch_alter_table("logic_rules", schema=None) as batch_op:
        for column in _rule_columns():
            batch_op.drop_column(column.name)
    op.drop_table("logic_logins")
