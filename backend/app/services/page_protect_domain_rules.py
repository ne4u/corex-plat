"""Page Protect domain classification rules.

Three sources share one table:

* ``builtin`` — signatures shipped in code (``BUILTIN_DOMAIN_RULES``), synced on
  startup. Read-only except for ``enabled``.
* ``ai`` — created when LLM analysis classifies a domain no rule covers. They
  only ever set a category (trust is always ``neutral``) so model output read
  from untrusted script content can never lower a risk score. Read-only except
  for ``enabled``.
* ``user`` — fully editable, and always win over the other two.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..models.page_protect import PageProtectDomainRule, PageProtectScript
from .page_protect_analyzer import (
    BUILTIN_DOMAIN_RULES,
    CATEGORIES,
    TRUST_LEVELS,
    DomainRule,
    DomainRuleSet,
    StaticResult,
    _host_of,
    first_party_hosts_from_db,
    is_first_party,
    match_origin,
)

logger = logging.getLogger(__name__)

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# Categories an AI rule may assign. "suspicious"/"unknown" describe content, not a domain.
_AI_RULE_CATEGORIES = frozenset(CATEGORIES) - {"suspicious", "unknown", "first_party"}


class RuleError(ValueError):
    pass


class ReadOnlyRuleError(RuleError):
    pass


def normalize_pattern(raw: str) -> str:
    """Accept ``example.com``, ``*.example.com`` or a URL and return the bare domain."""
    value = (raw or "").strip().lower()
    if "://" in value or "/" in value:
        value = _host_of(value)
    value = value.removeprefix("*.").rstrip(".")
    if not value or len(value) > 253:
        raise RuleError("Enter a domain such as cdn.example.com")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    labels = value.split(".")
    if len(labels) < 2 or not all(_LABEL_RE.match(label) for label in labels):
        raise RuleError("Enter a domain with at least two labels, such as example.com")
    return value


def _validate(category: str, trust: str) -> None:
    if category not in CATEGORIES:
        raise RuleError(f"Unknown category: {category}")
    if trust not in TRUST_LEVELS:
        raise RuleError(f"Unknown trust level: {trust}")


def _to_rule(row: PageProtectDomainRule) -> DomainRule:
    return DomainRule(row.pattern, row.category, row.trust, row.source, row.id)


# ---------------------------------------------------------------------------
# Built-in sync and loading
# ---------------------------------------------------------------------------


def sync_builtin_rules(db: Session) -> int:
    """Make the ``builtin`` rows match the code. Keeps each row's ``enabled`` flag. Returns rows changed."""
    wanted = {r.pattern: r for r in BUILTIN_DOMAIN_RULES}
    existing = {
        row.pattern: row
        for row in db.query(PageProtectDomainRule).filter(PageProtectDomainRule.source == "builtin").all()
    }
    changed = 0
    for pattern, rule in wanted.items():
        row = existing.get(pattern)
        if row is None:
            db.add(
                PageProtectDomainRule(
                    pattern=pattern, source="builtin", category=rule.category, trust=rule.trust, enabled=True
                )
            )
            changed += 1
        elif row.category != rule.category or row.trust != rule.trust:
            row.category, row.trust = rule.category, rule.trust
            changed += 1
    for pattern, row in existing.items():
        if pattern not in wanted:
            db.delete(row)
            changed += 1
    try:
        db.commit()
    except IntegrityError:
        # Another replica synced concurrently.
        db.rollback()
    return changed


def ensure_builtin_rules(db: Session) -> None:
    if not db.query(PageProtectDomainRule.id).filter(PageProtectDomainRule.source == "builtin").first():
        sync_builtin_rules(db)


def load_rule_set(db: Session, *, include_disabled: bool = False) -> DomainRuleSet:
    """Rules for the analyzer. Falls back to the code built-ins if they haven't been synced yet."""
    q = db.query(PageProtectDomainRule)
    if not include_disabled:
        q = q.filter(PageProtectDomainRule.enabled == True)  # noqa: E712
    rows = q.all()
    rules = [_to_rule(r) for r in rows]
    if not any(r.source == "builtin" for r in rows) and not (
        db.query(PageProtectDomainRule.id).filter(PageProtectDomainRule.source == "builtin").first()
    ):
        rules.extend(BUILTIN_DOMAIN_RULES)
    return DomainRuleSet(rules)


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------


def create_user_rule(
    db: Session, *, pattern: str, category: str, trust: str = "neutral", note: str | None = None,
    enabled: bool = True, created_by: str | None = None,
) -> PageProtectDomainRule:
    pattern = normalize_pattern(pattern)
    _validate(category, trust)
    if db.query(PageProtectDomainRule).filter_by(source="user", pattern=pattern).first():
        raise RuleError(f"You already have a rule for {pattern}")
    row = PageProtectDomainRule(
        pattern=pattern, source="user", category=category, trust=trust, note=(note or "").strip() or None,
        enabled=enabled, created_by=created_by,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def update_rule(db: Session, row: PageProtectDomainRule, changes: dict[str, Any]) -> PageProtectDomainRule:
    """Apply ``changes``. Built-in and AI rules only accept ``enabled``."""
    changes = {k: v for k, v in changes.items() if v is not None}
    if row.source != "user":
        content = {k: v for k, v in changes.items() if k != "enabled" and getattr(row, k) != v}
        if content:
            raise ReadOnlyRuleError(
                "Built-in and AI rules are read-only. Disable this rule or add your own rule for the same domain."
            )
    if "pattern" in changes:
        pattern = normalize_pattern(changes["pattern"])
        if pattern != row.pattern and db.query(PageProtectDomainRule).filter_by(source="user", pattern=pattern).first():
            raise RuleError(f"You already have a rule for {pattern}")
        row.pattern = pattern
    category = changes.get("category", row.category)
    trust = changes.get("trust", row.trust)
    _validate(category, trust)
    row.category, row.trust = category, trust
    if "note" in changes:
        row.note = (changes["note"] or "").strip() or None
    if "enabled" in changes:
        row.enabled = bool(changes["enabled"])
    db.commit()
    db.refresh(row)
    return row


def delete_rule(db: Session, row: PageProtectDomainRule) -> None:
    if row.source != "user":
        raise ReadOnlyRuleError("Built-in and AI rules can't be deleted. Disable the rule instead.")
    db.delete(row)
    db.commit()


# ---------------------------------------------------------------------------
# Matching scripts and re-analysis
# ---------------------------------------------------------------------------


def script_ids_matching(db: Session, pattern: str) -> list[int]:
    """Ids of non-ignored scripts whose host matches ``pattern`` (never loads script bodies)."""
    probe = DomainRule(pattern, "unknown")
    rows = db.query(PageProtectScript.id, PageProtectScript.url).filter(PageProtectScript.ignored == False)  # noqa: E712
    return [sid for sid, url in rows if probe.matches(_host_of(url))]


def count_matching(db: Session, pattern: str) -> int:
    return len(script_ids_matching(db, pattern))


def reanalyze_matching(db: Session, pattern: str, *, requested_by: str | None = None) -> int:
    """Queue a fresh analysis of every script on ``pattern`` that has content. Returns how many."""
    from .page_protect_analysis import QUEUE_LOAD_BATCH, queue_analysis

    ids = script_ids_matching(db, normalize_pattern(pattern))
    queued = 0
    for start in range(0, len(ids), QUEUE_LOAD_BATCH):
        batch = (
            db.query(PageProtectScript)
            .filter(
                PageProtectScript.id.in_(ids[start : start + QUEUE_LOAD_BATCH]),
                PageProtectScript.content.isnot(None),
                PageProtectScript.content != "",
            )
        )
        for script in batch:
            queue_analysis(db, script, requested_by=requested_by, force=True)
            queued += 1
        db.commit()
    return queued


def explain_url(db: Session, url: str) -> dict[str, Any]:
    """Explain how a URL would be classified by origin."""
    host = _host_of(url)
    if not host:
        raise RuleError("Enter a URL or domain")
    origin = match_origin(url if "//" in url else f"https://{url}", first_party_hosts_from_db(db), None, load_rule_set(db))
    return {
        "host": host,
        "category": origin.category,
        "vendor": origin.vendor,
        "rule": origin.rule.as_dict() if origin.rule else None,
    }


# ---------------------------------------------------------------------------
# AI rules
# ---------------------------------------------------------------------------


def maybe_create_ai_rule(
    db: Session, script: PageProtectScript, static: StaticResult, llm_category: str | None, *, model: str | None
) -> PageProtectDomainRule | None:
    """Record the LLM's category for a domain no rule covers. Never raises."""
    try:
        host = _host_of(script.url)
        if (
            not host
            or static.origin_category != "unknown"
            or llm_category not in _AI_RULE_CATEGORIES
            or static.critical_floor
            or static.category == "suspicious"
            or static.score >= 50
        ):
            return None
        try:
            ipaddress.ip_address(host)
            return None
        except ValueError:
            pass
        # Respect any existing rule for this host, including disabled ones the user turned off.
        if load_rule_set(db, include_disabled=True).match(host) is not None:
            return None
        if is_first_party(host, first_party_hosts_from_db(db)):
            return None
        row = PageProtectDomainRule(
            pattern=host, source="ai", category=llm_category, trust="neutral", enabled=True,
            note=f"Classified by LLM analysis{f' ({model})' if model else ''} of {script.url}"[:500],
            created_by="ai",
        )
        with db.begin_nested():
            db.add(row)
        return row
    except IntegrityError:
        return None
    except Exception:
        logger.exception("Failed to record AI domain rule for %s", getattr(script, "url", "?"))
        return None
