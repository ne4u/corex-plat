"""Business-logic rules: validation, bundle section, coverage and events.

The policy agent (``policy-agent/src/modules/logic.rs``) enforces the rules;
its ``"module":"logic"`` log lines come back through the WAF log sampler and
land in ``logic_events``.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.business_logic import LogicEvent, LogicRule
from ..schemas.business_logic import LogicRuleBase, LogicRuleWarning

logger = logging.getLogger(__name__)

RETENTION_DAYS = 30
_ACTIONS = {"pass": "log", "deny": "block", "challenge": "challenge"}


def _truthy(v: Any) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


# ------------------------------------------------------------------
# Rules
# ------------------------------------------------------------------


def enabled_rules(db: Session) -> list[LogicRule]:
    return db.query(LogicRule).filter(LogicRule.enabled.is_(True)).order_by(LogicRule.id).all()


def rule_covers(rule: LogicRule, listener_id: int) -> bool:
    return not rule.listener_ids or listener_id in rule.listener_ids


def reads_body(rule: LogicRule) -> bool:
    return any(p.get("source") in ("form", "param") for p in [*(rule.object_refs or []), *(rule.conditions or [])])


def parse_exemption(db: Session, expression: str | None) -> dict[str, Any] | None:
    """AST of an exemption expression. Raises ValueError.

    The rules run before risk scoring and before the response exists, and a
    field that is not set yet makes ``!=`` true, so such an exemption could
    switch the rule off for everyone.
    """
    from .security_rules import expression_ast_is_response, parse_expression, translate

    if not expression or not expression.strip():
        return None
    ast = parse_expression(expression)
    translate(ast, db)
    if expression_ast_is_response(ast):
        raise ValueError("an exemption cannot use response fields")
    if any(f.startswith("risk.") for f in _fields(ast)):
        raise ValueError("an exemption cannot use risk fields: these rules run before risk scoring")
    return ast


def _fields(ast: Any) -> set[str]:
    if not isinstance(ast, dict):
        return set()
    out = {ast["field"]} if isinstance(ast.get("field"), str) else set()
    for child in [*(ast.get("children") or []), ast.get("child")]:
        out |= _fields(child)
    return out


def rules_exempting_list(db: Session, list_type: str, list_name: str) -> list[LogicRule]:
    """Rules whose exemption reads a security list (blocks its deletion)."""
    from .security_rules import _ast_references_list

    return [
        r
        for r in db.query(LogicRule).all()
        if isinstance(r.exempt_ast, dict) and _ast_references_list(r.exempt_ast, list_type, list_name)
    ]


def bundle_section(db: Session) -> dict[str, Any]:
    """``business_logic`` for the agent. A row the agent would refuse is left
    out: one bad section makes it keep the whole previous bundle."""
    rules = []
    for row in enabled_rules(db):
        try:
            rule = LogicRuleBase.model_validate(row, from_attributes=True)
        except ValidationError as exc:
            logger.error("Business-logic rule %r is invalid and NOT enforced: %s", row.name, exc)
            continue
        if rule.exempt_expression and not isinstance(row.exempt_ast, dict):
            logger.error("Business-logic rule %r has an unparsed exemption; the exemption is not applied", row.name)
        data = rule.model_dump(exclude={"description", "exempt_expression"})
        rules.append({**data, "id": row.id, "exempt_ast": row.exempt_ast})
    return {"rules": rules}


# ------------------------------------------------------------------
# Coverage: what would keep a rule from working
# ------------------------------------------------------------------


def _armor_path_ok(patterns: list[str], path: str) -> bool:
    """Whether API Armor's path patterns include a rule's path, tried with
    sample values for its variable parts. A pattern that does not compile
    counts as a match, as it does in the agent."""
    sample = re.sub(r":[^/]+", "1", path).replace("*", "x")
    for pattern in patterns:
        try:
            if re.search(pattern, sample, re.IGNORECASE):
                return True
        except re.error:
            return True
    return False


def coverage(db: Session, rules: list[LogicRule]) -> dict[int, list[LogicRuleWarning]]:
    """Warnings per rule id.

    - ``no_verified_claims``: listeners (by name) where API Armor verifies no
      JWT, so there is no claim to compare with.
    - ``capture_off``: fingerprint fields the exemption reads that are not
      captured, so the exemption never applies.
    """
    from ..models.api_armor import AuthPolicy
    from ..models.proxy import Listener
    from .security_rules import FINGERPRINT_TOGGLE_FIELDS, fingerprint_capture_on
    from .settings import get_setting

    settings = get_settings()
    armor_on = _truthy(get_setting(db, "api_armor_enabled", str(settings.API_ARMOR_ENABLED)))
    scope = str(get_setting(db, "api_armor_scope", settings.API_ARMOR_SCOPE) or "listener").lower()
    try:
        armor_backends = {
            int(b) for b in json.loads(get_setting(db, "api_armor_backend_ids", settings.API_ARMOR_BACKEND_IDS) or "[]")
        }
    except ValueError, TypeError:
        armor_backends = set()
    try:
        raw_patterns = get_setting(db, "api_armor_path_patterns", settings.API_ARMOR_PATH_PATTERNS)
        armor_paths = [str(p) for p in json.loads(raw_patterns or "[]") if p]
    except ValueError, TypeError:
        armor_paths = []
    policies = [
        p for p in db.query(AuthPolicy).filter(AuthPolicy.enabled.is_(True)).all() if p.auth_type in ("jwt", "both")
    ]
    listeners = [
        listener
        for listener in db.query(Listener).filter(Listener.enabled.is_(True)).order_by(Listener.name).all()
        if (listener.mode or "http") == "http"
    ]
    off_fields = {
        field
        for key, fields in FINGERPRINT_TOGGLE_FIELDS.items()
        if not fingerprint_capture_on(db, key)
        for field in fields
    }

    def verifies(rule: LogicRule, listener: Listener) -> bool:
        backends = set(rule.backend_ids or [])
        if not armor_on:
            return False
        if scope == "listener" and not (listener.options or {}).get("api_armor"):
            return False
        if scope == "backend" and not (backends and backends <= armor_backends):
            return False
        # Backend scope may be narrowed by path; path scope needs a pattern.
        if (scope == "path" or (scope == "backend" and armor_paths)) and not _armor_path_ok(armor_paths, rule.path):
            return False
        return any(
            (not p.listener_ids or listener.id in p.listener_ids)
            and (not p.backend_ids or not backends or backends & set(p.backend_ids))
            for p in policies
        )

    out: dict[int, list[LogicRuleWarning]] = {}
    for rule in rules:
        found = []
        blind = [ln.name for ln in listeners if rule_covers(rule, ln.id) and not verifies(rule, ln)]
        if blind:
            found.append(LogicRuleWarning(code="no_verified_claims", items=blind))
        if dead := sorted(_fields(rule.exempt_ast) & off_fields):
            found.append(LogicRuleWarning(code="capture_off", items=dead))
        out[rule.id] = found
    return out


# ------------------------------------------------------------------
# Events
# ------------------------------------------------------------------


def _s(v: Any, limit: int = 256) -> str | None:
    return None if v is None or v == "" else str(v)[:limit]


def _i(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def event_from_line(line: str) -> LogicEvent | None:
    """A policy-agent business-logic line, or None."""
    try:
        obj = json.loads(line)
    except ValueError, TypeError:
        return None
    if not isinstance(obj, dict) or obj.get("module") != "logic":
        return None
    ts = obj.get("time")
    captured = datetime.fromtimestamp(ts, UTC) if isinstance(ts, (int, float)) and ts > 0 else datetime.now(UTC)
    return LogicEvent(
        captured_at=captured.replace(tzinfo=None),
        unique_id=_s(obj.get("unique_id"), 128),
        rule_id=_i(obj.get("logic_rule_id")),
        rule_name=_s(obj.get("logic_rule")),
        action=_ACTIONS.get(str(obj.get("action")), _s(obj.get("action"), 32)),
        reason=_s(obj.get("reason"), 32),
        identity=_s(obj.get("identity")),
        issuer=_s(obj.get("issuer"), 512),
        client_ip=_s(obj.get("client_ip"), 64),
        method=_s(obj.get("method"), 16),
        host=_s(obj.get("host")),
        # The query string may hold tokens; the identifier is in `object`.
        path=_s(str(obj.get("uri") or "").split("?", 1)[0], 1024),
        source=_s(obj.get("source")),
        object=_s(obj.get("object")),
        status=_i(obj.get("status")) or None,
        listener_id=_i(obj.get("listener_id")),
        repeats=_i(obj.get("repeats")) or 0,
    )


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def prune_events(db: Session, days: int = RETENTION_DAYS) -> int:
    n = (
        db.query(LogicEvent)
        .filter(LogicEvent.captured_at < _now() - timedelta(days=days))
        .delete(synchronize_session=False)
    )
    db.commit()
    return int(n or 0)


def recent_counts(db: Session, hours: int = 24) -> dict[int, int]:
    """Requests per rule id, counting the repeats the agent left out."""
    rows = (
        db.query(LogicEvent.rule_id, func.count(LogicEvent.id), func.sum(LogicEvent.repeats))
        .filter(LogicEvent.captured_at >= _now() - timedelta(hours=hours), LogicEvent.rule_id.isnot(None))
        .group_by(LogicEvent.rule_id)
        .all()
    )
    return {rid: int(n) + int(repeats or 0) for rid, n, repeats in rows}
