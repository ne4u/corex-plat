"""Business-logic rules and the application logins they rely on: validation,
bundle section, coverage and events.

The policy agent (``policy-agent/src/modules/logic.rs``, ``logins.rs`` and
``tally.rs``) enforces the rules; its ``"module":"logic"`` log lines come back through the
WAF log sampler and land in ``logic_events``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.api_armor import AuthPolicy
from ..models.business_logic import LogicEvent, LogicLogin, LogicRule
from ..schemas.business_logic import LogicLoginBase, LogicRuleBase, LogicRuleWarning
from .business_logic_advice import usage_names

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


def rule_covers(rule: LogicRule | LogicLogin, listener_id: int, backend_ids: set[int] | None = None) -> bool:
    """Whether a listener can receive requests the rule (or login) applies to.
    ``backend_ids`` are the backends it routes to, when the caller knows."""
    if rule.listener_ids and listener_id not in rule.listener_ids:
        return False
    return backend_ids is None or not rule.backend_ids or not backend_ids.isdisjoint(rule.backend_ids)


def _in_body(params: list[dict[str, Any]] | None) -> bool:
    return any(p.get("source") in ("form", "param") for p in params or [])


def _request_steps(rule: LogicRule) -> list[dict[str, Any]]:
    return [s for s in rule.steps or [] if s.get("kind") == "request"] if rule.rule_type == "sequence" else []


class Gates:
    """What the agent has to be shown on a listener for these rules."""

    def __init__(self, db: Session):
        self.rules = enabled_rules(db)
        self.logins = db.query(LogicLogin).filter(LogicLogin.enabled.is_(True)).all()

    def _steps(self, listener_id: int) -> list[dict[str, Any]]:
        """Steps may be on another backend than the page they lead to."""
        return [s for r in self.rules if rule_covers(r, listener_id) for s in _request_steps(r)]

    def _logins(self, listener_id: int, backend_ids: set[int]) -> list[LogicLogin]:
        return [login for login in self.logins if rule_covers(login, listener_id, backend_ids)]

    def _reads_pages(self, listener_id: int) -> bool:
        """A page may link to one on another backend."""
        return any(r.rule_type == "unseen" and rule_covers(r, listener_id) for r in self.rules)

    def request_body(self, listener_id: int, backend_ids: set[int]) -> bool:
        return (
            # A page may repeat a link that the form it answers contained.
            self._reads_pages(listener_id)
            or any(
                rule_covers(r, listener_id, backend_ids) and (_in_body(r.object_refs) or _in_body(r.conditions))
                for r in self.rules
            )
            or any(
                login.username_field or _in_body(login.conditions) for login in self._logins(listener_id, backend_ids)
            )
            or any(_in_body(s.get("conditions")) for s in self._steps(listener_id))
        )

    def response(self, listener_id: int, backend_ids: set[int]) -> bool:
        """Held, not tapped: a client may send its next request as soon as it
        has the answer, and by then the login must be on record."""
        return bool(
            self._logins(listener_id, backend_ids)
            or self._steps(listener_id)
            or self._reads_pages(listener_id)
            or any(r.max_denied and rule_covers(r, listener_id, backend_ids) for r in self.rules)
        )


# ------------------------------------------------------------------
# Logins
# ------------------------------------------------------------------


def rules_using(db: Session, login_id: int) -> list[LogicRule]:
    return [r for r in db.query(LogicRule).order_by(LogicRule.id).all() if login_id in (r.login_ids or [])]


def check_logins(db: Session, rule: LogicRuleBase) -> None:
    """Raise ValueError when a rule's logins could never satisfy it, which
    would lock everyone out."""
    rows = {row.id: row for row in db.query(LogicLogin).filter(LogicLogin.id.in_(rule.login_ids)).all()}
    for login_id in rule.login_ids:
        login = rows.get(login_id)
        if login is None:
            raise ValueError(f"login_ids: there is no login {login_id}")
        if rule.enabled and not login.enabled:
            raise ValueError(f"login '{login.name}' is turned off")
        if rule.rule_type == "login_match" and not login.username_field:
            raise ValueError(f"login '{login.name}' has no username field to compare with")


def login_change_breaks(db: Session, login_id: int, login: LogicLoginBase | None) -> str | None:
    """Why a login cannot be changed to ``login`` (or deleted, with None)."""
    for rule in rules_using(db, login_id):
        if login is None:
            return f"rule '{rule.name}' uses this login"
        if rule.enabled and not login.enabled:
            return f"rule '{rule.name}' uses this login; turn the rule off first"
        if rule.rule_type == "login_match" and not login.username_field:
            return f"rule '{rule.name}' compares with this login's username field"
    return None


def login_revision(login: LogicLoginBase) -> str:
    """Names the settings that decide how a login is recognised."""
    settings = login.model_dump(mode="json", exclude={"name", "enabled", "remember_seconds"})
    return hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()[:12]


def logins_seen(db: Session) -> dict[int, dict[str, datetime]]:
    """When each outcome was last reported, per login id. Only outcomes under
    the login's present settings count: earlier ones say nothing about them,
    and agents go on with the earlier ones until the configuration is applied."""
    current = {}
    for row in db.query(LogicLogin).all():
        try:
            current[row.id] = login_revision(LogicLoginBase.model_validate(row, from_attributes=True))
        except ValidationError:
            continue  # Not followed, see bundle_section.
    rows = (
        db.query(LogicEvent.login_id, LogicEvent.login_rev, LogicEvent.reason, func.max(LogicEvent.captured_at))
        .filter(LogicEvent.login_id.isnot(None), LogicEvent.reason.isnot(None))
        .group_by(LogicEvent.login_id, LogicEvent.login_rev, LogicEvent.reason)
        .all()
    )
    out: dict[int, dict[str, datetime]] = {}
    for login_id, rev, reason, at in rows:
        if rev is not None and rev == current.get(login_id):
            out.setdefault(login_id, {})[reason] = at
    return out


def parse_exemption(db: Session, expression: str | None) -> dict[str, Any] | None:
    """AST of an exemption expression. Raises ValueError.

    The rules run before risk scoring and before the response exists, and a
    field that is not set yet makes ``!=`` true, so such an exemption could
    switch the rule off for everyone. A pattern the agent cannot compile is
    refused here because the agent would run the rule without the exemption.
    """
    from .mcp_regex import validate_rust_compatible_regex
    from .security_rules import expression_ast_is_response, parse_expression, translate

    if not expression or not expression.strip():
        return None
    ast = parse_expression(expression)
    translate(ast, db)
    if expression_ast_is_response(ast):
        raise ValueError("an exemption cannot use response fields")
    if any(f.startswith("risk.") for f in _fields(ast)):
        raise ValueError("an exemption cannot use risk fields: these rules run before risk scoring")
    if any(f.startswith(("bola.", "sequence.")) for f in _fields(ast)):
        raise ValueError("an exemption cannot use bola or sequence fields: these rules set them")
    for node in _nodes(ast):
        if node.get("op") in ("~", "!~"):
            error, _ = validate_rust_compatible_regex(str(node.get("value") or ""))
            if error:
                raise ValueError(f"exemption pattern {node.get('value')!r}: {error}")
    return ast


def _nodes(ast: Any) -> Iterator[dict[str, Any]]:
    if isinstance(ast, dict):
        yield ast
        for child in [*(ast.get("children") or []), ast.get("child")]:
            yield from _nodes(child)


def _fields(ast: Any) -> set[str]:
    return {node["field"] for node in _nodes(ast) if isinstance(node.get("field"), str)}


def rules_exempting_list(db: Session, list_type: str, list_name: str) -> list[LogicRule]:
    """Rules whose exemption reads a security list (blocks its deletion)."""
    from .security_rules import _ast_references_list

    return [
        r
        for r in db.query(LogicRule).all()
        if isinstance(r.exempt_ast, dict) and _ast_references_list(r.exempt_ast, list_type, list_name)
    ]


def _hash_key() -> str:
    """Key for the agents' hashes of users and addresses in Valkey. Without it
    a copy of Valkey could be searched for known names."""
    secret = get_settings().SECRET_KEY.encode()
    return hmac.new(secret, b"business-logic:names", hashlib.sha256).hexdigest()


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
        # The agent's schema has no null strings.
        texts = {"claim": rule.claim or "", "denied_location": rule.denied_location or ""}
        usage = {f"{kind}_usage": name for kind, name in usage_names(rule, row.id).items()}
        rules.append({**data, **texts, **usage, "id": row.id, "exempt_ast": row.exempt_ast})

    logins = []
    for row in db.query(LogicLogin).filter(LogicLogin.enabled.is_(True)).order_by(LogicLogin.id).all():
        try:
            login = LogicLoginBase.model_validate(row, from_attributes=True)
        except ValidationError as exc:
            logger.error("Login %r is invalid and NOT followed: %s", row.name, exc)
            continue
        # Forgetting a login sooner than a rule asks for it would turn "too
        # old" into "never happened".
        windows = [
            s["within_seconds"] for r in rules if row.id in r["login_ids"] for s in r["steps"] if s["kind"] == "login"
        ]
        logins.append(
            {
                **login.model_dump(),
                "id": row.id,
                "rev": login_revision(login),
                "username_field": login.username_field or "",
                "success_location": login.success_location or "",
                "remember_seconds": max([login.remember_seconds, *windows]),
            }
        )

    known = {login["id"] for login in logins}
    for rule in [r for r in rules if r["login_ids"] and known.isdisjoint(r["login_ids"])]:
        logger.error("Business-logic rule %r has no working login and is NOT enforced", rule["name"])
        rules.remove(rule)
    return {"rules": rules, "logins": logins, "hash_key": _hash_key()}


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


def _selected_policy(policies: list[AuthPolicy], listener_id: int, backend_id: int | None) -> AuthPolicy | None:
    """The one auth policy the agent applies (``select_policy`` in
    ``armor/mod.rs``): listener-specific, then backend-specific, then global,
    the first of each in bundle order."""

    def rank(p: AuthPolicy) -> int:
        return 0 if p.listener_ids else 1 if p.backend_ids else 2

    matching = [
        p
        for p in policies
        if (not p.listener_ids or listener_id in p.listener_ids) and (not p.backend_ids or backend_id in p.backend_ids)
    ]
    return min(matching, key=rank, default=None)


def coverage(db: Session, rules: list[LogicRule]) -> dict[int, list[LogicRuleWarning]]:
    """Warnings per rule id.

    - ``no_verified_claims``: listeners (by name) where API Armor does not
      verify a JWT for every backend the rule covers, so there may be no claim
      to compare with.
    - ``no_verified_users``: the same, for a rule that counts per user.
    - ``login_not_seen``: logins that never succeeded as far as the agent can
      tell, so a blocking rule would lock everyone out.
    - ``capture_off``: fingerprint fields the exemption reads that are not
      captured, so the exemption never applies.
    """
    from ..models.proxy import BackendRule, Listener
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
    # Same query as the bundle: order decides between equally specific ones.
    policies = db.query(AuthPolicy).filter(AuthPolicy.enabled.is_(True)).all()
    listeners = [
        listener
        for listener in db.query(Listener).filter(Listener.enabled.is_(True)).order_by(Listener.name).all()
        if (listener.mode or "http") == "http"
    ]
    routed = {listener.id: {listener.default_backend_id} - {None} for listener in listeners}
    for route in db.query(BackendRule).filter(BackendRule.enabled.is_(True)).all():
        if route.listener_id in routed:
            routed[route.listener_id].add(route.backend_id)
    off_fields = {
        field
        for key, fields in FINGERPRINT_TOGGLE_FIELDS.items()
        if not fingerprint_capture_on(db, key)
        for field in fields
    }

    def verifies(rule: LogicRule, listener: Listener) -> bool:
        backends = routed[listener.id]
        if rule.backend_ids:
            backends = backends & set(rule.backend_ids)
        if not armor_on:
            return False
        if scope == "listener" and not (listener.options or {}).get("api_armor"):
            return False
        if scope == "backend" and not (backends and backends <= armor_backends):
            return False
        # Backend scope may be narrowed by path; path scope needs a pattern.
        if (scope == "path" or (scope == "backend" and armor_paths)) and not _armor_path_ok(armor_paths, rule.path):
            return False
        chosen = [_selected_policy(policies, listener.id, b) for b in backends or {None}]
        return all(p is not None and (p.auth_type or "jwt") in ("jwt", "both") for p in chosen)

    seen = logins_seen(db)
    names = {row.id: row.name for row in db.query(LogicLogin).order_by(LogicLogin.id).all()}
    out: dict[int, list[LogicRuleWarning]] = {}
    for rule in rules:
        found = []
        counts_tokens = rule.rule_type == "enumeration" and not rule.login_ids
        if counts_tokens or rule.rule_type == "claim_match" or any(s.get("kind") == "token" for s in rule.steps or []):
            blind = [ln.name for ln in listeners if rule_covers(rule, ln.id, routed[ln.id]) and not verifies(rule, ln)]
            if blind:
                code = "no_verified_users" if counts_tokens else "no_verified_claims"
                found.append(LogicRuleWarning(code=code, items=blind))
        # Without a name a login proves the session, not whose it is.
        proofs = {"login_ok"} if rule.rule_type == "login_match" else {"login_ok", "login_no_user"}
        unseen = [names[i] for i in rule.login_ids or [] if i in names and proofs.isdisjoint(seen.get(i, {}))]
        if unseen:
            found.append(LogicRuleWarning(code="login_not_seen", items=unseen))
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
        login_id=_i(obj.get("logic_login_id")),
        login_rev=_s(obj.get("logic_login_rev"), 32),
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
