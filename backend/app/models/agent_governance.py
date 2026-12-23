"""Unified agent governance: scopes, bindings, budgets, approvals, events.

Identities (`AgentIdentity`) and policies (`AgentPolicy`) live in
``models/mcp.py`` next to the MCP tables they grew out of.
"""

from sqlalchemy import JSON, BigInteger, Boolean, Column, DateTime, ForeignKey, Integer, String, Text

from .base import Base, utcnow


class AgentScope(Base):
    __tablename__ = "agent_scopes"

    id = Column(Integer, primary_key=True, index=True)
    team_id = Column(Integer, ForeignKey("teams.id", ondelete="CASCADE"), nullable=True, index=True)
    name = Column(String, unique=True, nullable=False)  # e.g. billing:write
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow)


class ScopeBinding(Base):
    """Calling the bound HTTP endpoint / MCP tool requires the scope."""

    __tablename__ = "scope_bindings"

    id = Column(Integer, primary_key=True, index=True)
    scope_id = Column(Integer, ForeignKey("agent_scopes.id", ondelete="CASCADE"), nullable=False, index=True)
    team_id = Column(Integer, ForeignKey("teams.id", ondelete="CASCADE"), nullable=True, index=True)
    target_kind = Column(String, nullable=False)  # http | mcp
    backend_id = Column(Integer, ForeignKey("backends.id", ondelete="CASCADE"), nullable=True)
    methods = Column(JSON, nullable=True)  # ["POST", "DELETE"]; empty = any
    path_pattern = Column(String, nullable=True)  # /v1/items/:id, /v1/admin/**
    mcp_server_id = Column(Integer, ForeignKey("mcp_servers.id", ondelete="CASCADE"), nullable=True)
    tool_glob = Column(String, nullable=True)
    resource_glob = Column(String, nullable=True)
    prompt_glob = Column(String, nullable=True)
    requires_approval = Column(Boolean, default=False)
    cost_units = Column(Integer, default=0)
    enabled = Column(Boolean, default=True)
    source = Column(String, default="manual")  # manual | openapi | mcp_annotations
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class AgentBudget(Base):
    __tablename__ = "agent_budgets"

    id = Column(Integer, primary_key=True, index=True)
    slug = Column(String, unique=True, nullable=False)  # expression name: budget.<slug>.remaining_pct
    name = Column(String, nullable=False)
    team_id = Column(Integer, ForeignKey("teams.id", ondelete="CASCADE"), nullable=True, index=True)
    identity_id = Column(Integer, ForeignKey("agent_identities.id", ondelete="CASCADE"), nullable=True)
    applies_to = Column(String, default="both")  # http | mcp | both
    scope = Column(String, nullable=True)  # only calls whose matched scope this covers
    metric = Column(String, default="requests")  # requests | tokens | cost_micros
    window = Column(String, default="day")  # hour | day | month
    limit_value = Column(BigInteger, nullable=False)
    per = Column(String, default="identity")  # identity | team | root
    on_exceed = Column(String, default="block")  # block | require_approval | log
    reserve_estimate = Column(BigInteger, default=0)
    usage_header = Column(String, nullable=True)
    usage_path = Column(String, nullable=True)
    fail_open = Column(Boolean, default=False)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class ApprovalRequest(Base):
    """A pending/decided human approval. Created by a data plane in Valkey and
    mirrored here from the ``cx:gov:appr:new`` stream."""

    __tablename__ = "approval_requests"

    id = Column(String, primary_key=True)  # apr_<time><random>
    team_id = Column(Integer, nullable=True, index=True)
    identity_id = Column(Integer, nullable=True, index=True)
    principal_chain = Column(Text, nullable=True)
    plane = Column(String, nullable=True)  # http | mcp
    target = Column(String, nullable=True)
    args_hash = Column(String, nullable=True)
    args_preview = Column(Text, nullable=True)
    reason = Column(String, nullable=True)
    status = Column(String, default="pending", index=True)  # pending | approved | denied | expired | consumed
    approver = Column(String, nullable=True)
    decision_note = Column(Text, nullable=True)
    uses = Column(Integer, default=1)
    created_at = Column(DateTime, default=utcnow, index=True)
    decided_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)


class AgentEvent(Base):
    """Governance decision from either plane, keyed by principal."""

    __tablename__ = "agent_events"

    id = Column(Integer, primary_key=True, index=True)
    captured_at = Column(DateTime, default=utcnow, index=True)
    plane = Column(String, nullable=True, index=True)  # http | mcp
    unique_id = Column(String, nullable=True, index=True)  # HTTP unique_id / MCP request_id
    trace_id = Column(String, nullable=True, index=True)  # W3C traceparent trace id, joins planes
    identity_id = Column(Integer, nullable=True, index=True)
    identity_name = Column(String, nullable=True)
    team_id = Column(Integer, nullable=True, index=True)
    cred_kind = Column(String, nullable=True)
    key_id = Column(String, nullable=True)
    root_subject = Column(String, nullable=True)
    chain = Column(JSON, nullable=True)
    target = Column(String, nullable=True)
    scope = Column(String, nullable=True)
    decision = Column(String, nullable=True, index=True)
    approval_id = Column(String, nullable=True)
    budget = Column(JSON, nullable=True)
    status = Column(Integer, nullable=True)
    detail = Column(JSON, nullable=True)


class CredentialRevocation(Base):
    """A revoked identity or session (`services/revocations.py`). It outlives
    the identity, so there is no foreign key."""

    __tablename__ = "credential_revocations"

    key = Column(String, primary_key=True)  # identity:<id> | token:<sha256 of the session token>
    identity_id = Column(Integer, nullable=True, index=True)
    marker = Column(Text, nullable=True)  # what the data planes read, for identities
    expires_at = Column(DateTime, nullable=True, index=True)  # for sessions
    created_at = Column(DateTime, default=utcnow)


__all__ = [
    "AgentScope",
    "ScopeBinding",
    "AgentBudget",
    "ApprovalRequest",
    "AgentEvent",
    "CredentialRevocation",
]
