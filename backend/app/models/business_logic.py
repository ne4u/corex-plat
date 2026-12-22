"""Business-logic rules (who may ask for which object) and their events."""

from sqlalchemy import JSON, Boolean, Column, DateTime, Integer, String, Text

from .base import Base, utcnow


class LogicRule(Base):
    """One rule the policy agent checks before risk and security rules.

    ``claim_match`` requires the object identifier found in ``object_refs`` to
    equal a claim of the caller's verified JWT.
    """

    __tablename__ = "logic_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    description = Column(Text, nullable=True)
    enabled = Column(Boolean, default=True, nullable=False)
    rule_type = Column(String, default="claim_match", nullable=False)
    listener_ids = Column(JSON, default=list, nullable=True)  # [] = all
    backend_ids = Column(JSON, default=list, nullable=True)  # [] = all
    methods = Column(JSON, default=list, nullable=True)  # [] = any except OPTIONS
    path = Column(String, nullable=False)  # /users/:id, /invoice.php, /tenants/:tenant/*
    conditions = Column(JSON, default=list, nullable=True)  # [{source, name, value}], all must hold
    object_refs = Column(JSON, default=list, nullable=True)  # [{source, name}], every value is checked
    claim = Column(String, nullable=True)
    missing_claim = Column(String, default="violation", nullable=False)  # violation | ignore
    ignore_case = Column(Boolean, default=False, nullable=False)
    allowed_values = Column(JSON, default=list, nullable=True)  # me, self
    exempt_expression = Column(Text, nullable=True)  # source of truth
    exempt_ast = Column(JSON, nullable=True)  # parsed, re-derived on save
    action = Column(String, default="log", nullable=False)  # log | challenge | block
    status_code = Column(Integer, default=403, nullable=False)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class LogicEvent(Base):
    """A request that broke a rule, read from the policy-agent event log."""

    __tablename__ = "logic_events"

    id = Column(Integer, primary_key=True, index=True)
    captured_at = Column(DateTime, default=utcnow, index=True)
    unique_id = Column(String, nullable=True, index=True)
    rule_id = Column(Integer, nullable=True, index=True)  # no FK: events outlive the rule
    rule_name = Column(String, nullable=True)
    action = Column(String, nullable=True)  # log | challenge | block
    reason = Column(String, nullable=True)  # mismatch | missing_claim | unreadable
    identity = Column(String, nullable=True, index=True)  # jwt:<sub>
    issuer = Column(String, nullable=True)
    client_ip = Column(String, nullable=True)
    method = Column(String, nullable=True)
    host = Column(String, nullable=True)
    path = Column(String, nullable=True)  # without the query string
    source = Column(String, nullable=True)  # query:id
    object = Column(String, nullable=True)
    status = Column(Integer, nullable=True)
    listener_id = Column(Integer, nullable=True)
    repeats = Column(Integer, default=0)  # identical log-only findings left out before this one


__all__ = ["LogicRule", "LogicEvent"]
