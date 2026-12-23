"""Business-logic rules (who may ask for which object, and after what), the
application logins they rely on, and their events."""

from sqlalchemy import JSON, Boolean, Column, DateTime, Integer, String, Text

from .base import Base, utcnow


class LogicLogin(Base):
    """An application's own login form. The policy agent watches it to learn
    which user a session cookie belongs to."""

    __tablename__ = "logic_logins"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    listener_ids = Column(JSON, default=list, nullable=True)  # [] = all
    backend_ids = Column(JSON, default=list, nullable=True)  # [] = all
    methods = Column(JSON, default=lambda: ["POST"], nullable=True)
    path = Column(String, nullable=False)  # /login.php
    conditions = Column(JSON, default=list, nullable=True)  # [{source, name, value}], all must hold
    username_field = Column(String, nullable=True)  # in the query string or the body
    session_cookie = Column(String, nullable=False)  # PHPSESSID
    success_statuses = Column(JSON, default=lambda: [302, 303], nullable=True)
    success_location = Column(String, nullable=True)  # NULL = anywhere but the login page
    remember_seconds = Column(Integer, default=86400, nullable=False)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class LogicRule(Base):
    """One rule the policy agent checks before risk and security rules.

    ``claim_match`` requires the object identifier found in ``object_refs`` to
    equal a claim of the caller's verified JWT, ``login_match`` the username of
    their login. ``sequence`` requires ``steps`` to have been done before.
    ``enumeration`` limits how many different objects a user may ask for,
    ``unseen`` to those that the application has shown them.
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
    login_ids = Column(JSON, default=list, nullable=True)  # LogicLogin ids that count
    steps = Column(JSON, default=list, nullable=True)  # [{kind, within_seconds, ...}]
    window_seconds = Column(Integer, default=3600, nullable=False)  # enumeration, unseen
    max_objects = Column(Integer, default=0, nullable=False)  # enumeration, as the next four; 0 = no limit
    max_denied = Column(Integer, default=0, nullable=False)  # refused by the application; 0 = no limit
    denied_statuses = Column(JSON, default=lambda: [401, 403, 404], nullable=True)
    denied_location = Column(String, nullable=True)  # /error.php?code=403
    denied_texts = Column(JSON, default=list, nullable=True)  # Access denied
    on_unavailable = Column(String, default="allow", nullable=False)  # allow | deny, when Valkey is down
    missing_claim = Column(String, default="violation", nullable=False)  # violation | ignore
    ignore_case = Column(Boolean, default=False, nullable=False)
    allowed_values = Column(JSON, default=list, nullable=True)  # me, self
    exempt_expression = Column(Text, nullable=True)  # source of truth
    exempt_ast = Column(JSON, nullable=True)  # parsed, re-derived on save
    action = Column(String, default="log", nullable=False)  # log | challenge | block
    status_code = Column(Integer, default=403, nullable=False)
    ban_seconds = Column(Integer, default=0, nullable=False)  # block only; 0 = no ban
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class LogicEvent(Base):
    """A request that broke a rule, read from the policy-agent event log. Rows
    with a ``login_id`` instead tell how a login attempt went; the agent writes
    one per login, outcome and minute."""

    __tablename__ = "logic_events"

    id = Column(Integer, primary_key=True, index=True)
    captured_at = Column(DateTime, default=utcnow, index=True)
    unique_id = Column(String, nullable=True, index=True)
    rule_id = Column(Integer, nullable=True, index=True)  # no FK: events outlive the rule
    rule_name = Column(String, nullable=True)
    login_id = Column(Integer, nullable=True, index=True)  # no FK, as above
    login_rev = Column(String, nullable=True)  # the login settings in force at the time
    action = Column(String, nullable=True)  # log | challenge | block
    # mismatch | missing_claim | unreadable | login_required | login_expired |
    # step_missing | too_many_objects | too_many_denied | unavailable | banned;
    # login_* outcomes with a login_id
    reason = Column(String, nullable=True)
    identity = Column(String, nullable=True, index=True)  # jwt:<sub>, login:<username>
    issuer = Column(String, nullable=True)
    client_ip = Column(String, nullable=True)
    method = Column(String, nullable=True)
    host = Column(String, nullable=True)
    path = Column(String, nullable=True)  # without the query string
    source = Column(String, nullable=True)  # query:id, step:2
    object = Column(String, nullable=True)
    status = Column(Integer, nullable=True)
    listener_id = Column(Integer, nullable=True)
    repeats = Column(Integer, default=0)  # identical findings left out before this one


__all__ = ["LogicEvent", "LogicLogin", "LogicRule"]
