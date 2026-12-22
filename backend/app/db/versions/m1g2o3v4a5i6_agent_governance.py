"""agent_governance

Revision ID: m1g2o3v4a5i6
Revises: l2w3a4f5u6i7
Create Date: 2026-12-21 00:00:00.000000

Unified API + MCP agent governance. MCP identities and policies become the
shared ``agent_identities`` / ``agent_policies`` tables (existing policies keep
``applies_to = 'mcp'``), identities gain Web Bot Auth keys, scopes and a
delegation depth, and new tables hold scopes, scope bindings, budgets,
approval requests and governance events.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "m1g2o3v4a5i6"
down_revision: str | Sequence[str] | None = "l2w3a4f5u6i7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_IDENTITY_COLUMNS = (
    ("wba_signature_agent", sa.String()),
    ("wba_key_thumbprints", sa.JSON()),
    ("wba_jwks", sa.JSON()),
    ("scopes", sa.JSON()),
    ("max_delegation_depth", sa.Integer()),
)


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _columns(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def _rename(old: str, new: str) -> None:
    tables = _tables()
    if old in tables and new not in tables:
        op.rename_table(old, new)


def upgrade() -> None:
    _rename("mcp_identities", "agent_identities")
    if "agent_identities" in _tables():
        existing = _columns("agent_identities")
        missing = [(n, t) for n, t in _IDENTITY_COLUMNS if n not in existing]
        if missing:
            with op.batch_alter_table("agent_identities", schema=None) as batch_op:
                for name, type_ in missing:
                    batch_op.add_column(sa.Column(name, type_, nullable=True))
        op.execute("UPDATE agent_identities SET max_delegation_depth = 0 WHERE max_delegation_depth IS NULL")

    _rename("mcp_policies", "agent_policies")
    if "agent_policies" in _tables():
        if "applies_to" not in _columns("agent_policies"):
            with op.batch_alter_table("agent_policies", schema=None) as batch_op:
                batch_op.add_column(sa.Column("applies_to", sa.String(), nullable=True))
        op.execute("UPDATE agent_policies SET applies_to = 'mcp' WHERE applies_to IS NULL")
        with op.batch_alter_table("agent_policies", schema=None) as batch_op:
            batch_op.alter_column("team_id", existing_type=sa.Integer(), nullable=True)

    if "mcp_servers" in _tables() and "identity_propagation" not in _columns("mcp_servers"):
        with op.batch_alter_table("mcp_servers", schema=None) as batch_op:
            batch_op.add_column(sa.Column("identity_propagation", sa.String(), nullable=True))

    tables = _tables()
    if "agent_scopes" not in tables:
        op.create_table(
            "agent_scopes",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("team_id", sa.Integer(), sa.ForeignKey("teams.id", ondelete="CASCADE"), nullable=True),
            sa.Column("name", sa.String(), nullable=False, unique=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
        )
        op.create_index("ix_agent_scopes_id", "agent_scopes", ["id"])
        op.create_index("ix_agent_scopes_team_id", "agent_scopes", ["team_id"])

    if "scope_bindings" not in tables:
        op.create_table(
            "scope_bindings",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column(
                "scope_id", sa.Integer(), sa.ForeignKey("agent_scopes.id", ondelete="CASCADE"), nullable=False
            ),
            sa.Column("team_id", sa.Integer(), sa.ForeignKey("teams.id", ondelete="CASCADE"), nullable=True),
            sa.Column("target_kind", sa.String(), nullable=False),
            sa.Column("backend_id", sa.Integer(), sa.ForeignKey("backends.id", ondelete="CASCADE"), nullable=True),
            sa.Column("methods", sa.JSON(), nullable=True),
            sa.Column("path_pattern", sa.String(), nullable=True),
            sa.Column(
                "mcp_server_id", sa.Integer(), sa.ForeignKey("mcp_servers.id", ondelete="CASCADE"), nullable=True
            ),
            sa.Column("tool_glob", sa.String(), nullable=True),
            sa.Column("resource_glob", sa.String(), nullable=True),
            sa.Column("prompt_glob", sa.String(), nullable=True),
            sa.Column("requires_approval", sa.Boolean(), nullable=True),
            sa.Column("cost_units", sa.Integer(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=True),
            sa.Column("source", sa.String(), nullable=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
        )
        op.create_index("ix_scope_bindings_id", "scope_bindings", ["id"])
        op.create_index("ix_scope_bindings_scope_id", "scope_bindings", ["scope_id"])
        op.create_index("ix_scope_bindings_team_id", "scope_bindings", ["team_id"])

    if "agent_budgets" not in tables:
        op.create_table(
            "agent_budgets",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("slug", sa.String(), nullable=False, unique=True),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("team_id", sa.Integer(), sa.ForeignKey("teams.id", ondelete="CASCADE"), nullable=True),
            sa.Column(
                "identity_id",
                sa.Integer(),
                sa.ForeignKey("agent_identities.id", ondelete="CASCADE"),
                nullable=True,
            ),
            sa.Column("applies_to", sa.String(), nullable=True),
            sa.Column("scope", sa.String(), nullable=True),
            sa.Column("metric", sa.String(), nullable=True),
            sa.Column("window", sa.String(), nullable=True),
            sa.Column("limit_value", sa.BigInteger(), nullable=False),
            sa.Column("per", sa.String(), nullable=True),
            sa.Column("on_exceed", sa.String(), nullable=True),
            sa.Column("reserve_estimate", sa.BigInteger(), nullable=True),
            sa.Column("usage_header", sa.String(), nullable=True),
            sa.Column("usage_path", sa.String(), nullable=True),
            sa.Column("fail_open", sa.Boolean(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
        )
        op.create_index("ix_agent_budgets_id", "agent_budgets", ["id"])
        op.create_index("ix_agent_budgets_team_id", "agent_budgets", ["team_id"])

    if "approval_requests" not in tables:
        op.create_table(
            "approval_requests",
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("team_id", sa.Integer(), nullable=True),
            sa.Column("identity_id", sa.Integer(), nullable=True),
            sa.Column("principal_chain", sa.Text(), nullable=True),
            sa.Column("plane", sa.String(), nullable=True),
            sa.Column("target", sa.String(), nullable=True),
            sa.Column("args_hash", sa.String(), nullable=True),
            sa.Column("args_preview", sa.Text(), nullable=True),
            sa.Column("reason", sa.String(), nullable=True),
            sa.Column("status", sa.String(), nullable=True),
            sa.Column("approver", sa.String(), nullable=True),
            sa.Column("decision_note", sa.Text(), nullable=True),
            sa.Column("uses", sa.Integer(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("decided_at", sa.DateTime(), nullable=True),
            sa.Column("expires_at", sa.DateTime(), nullable=True),
        )
        for col in ("team_id", "identity_id", "status", "created_at"):
            op.create_index(f"ix_approval_requests_{col}", "approval_requests", [col])

    if "agent_events" not in tables:
        op.create_table(
            "agent_events",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("captured_at", sa.DateTime(), nullable=True),
            sa.Column("plane", sa.String(), nullable=True),
            sa.Column("unique_id", sa.String(), nullable=True),
            sa.Column("trace_id", sa.String(), nullable=True),
            sa.Column("identity_id", sa.Integer(), nullable=True),
            sa.Column("identity_name", sa.String(), nullable=True),
            sa.Column("team_id", sa.Integer(), nullable=True),
            sa.Column("cred_kind", sa.String(), nullable=True),
            sa.Column("key_id", sa.String(), nullable=True),
            sa.Column("root_subject", sa.String(), nullable=True),
            sa.Column("chain", sa.JSON(), nullable=True),
            sa.Column("target", sa.String(), nullable=True),
            sa.Column("scope", sa.String(), nullable=True),
            sa.Column("decision", sa.String(), nullable=True),
            sa.Column("approval_id", sa.String(), nullable=True),
            sa.Column("budget", sa.JSON(), nullable=True),
            sa.Column("status", sa.Integer(), nullable=True),
            sa.Column("detail", sa.JSON(), nullable=True),
        )
        for col in ("id", "captured_at", "plane", "unique_id", "trace_id", "identity_id", "team_id", "decision"):
            op.create_index(f"ix_agent_events_{col}", "agent_events", [col])


def downgrade() -> None:
    tables = _tables()
    if "mcp_servers" in tables and "identity_propagation" in _columns("mcp_servers"):
        with op.batch_alter_table("mcp_servers", schema=None) as batch_op:
            batch_op.drop_column("identity_propagation")
    for table in ("agent_events", "approval_requests", "agent_budgets", "scope_bindings", "agent_scopes"):
        if table in tables:
            op.drop_table(table)

    if "agent_policies" in tables:
        op.execute("DELETE FROM agent_policies WHERE applies_to <> 'mcp' OR team_id IS NULL")
        with op.batch_alter_table("agent_policies", schema=None) as batch_op:
            batch_op.alter_column("team_id", existing_type=sa.Integer(), nullable=False)
            if "applies_to" in _columns("agent_policies"):
                batch_op.drop_column("applies_to")
    _rename("agent_policies", "mcp_policies")

    if "agent_identities" in tables:
        existing = _columns("agent_identities")
        drop = [n for n, _ in _IDENTITY_COLUMNS if n in existing]
        if drop:
            with op.batch_alter_table("agent_identities", schema=None) as batch_op:
                for name in drop:
                    batch_op.drop_column(name)
    _rename("agent_identities", "mcp_identities")
