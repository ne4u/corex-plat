"""Page Protect exclusion rules: keep matching assets out of the inventory.

A rule matches a URL by ``exact``, ``starts_with``, ``ends_with``, ``contains``,
``wildcard`` (``*`` matches any run of characters) or ``domain`` (the host and
its subdomains), optionally for one resource type. Matching is case-insensitive
and a pattern written without a scheme (``cdn.example.com/x/``) also matches
``https://cdn.example.com/x/...``.

Regular expressions are deliberately not offered: the beacon endpoint accepts
URLs from unauthenticated clients, so a user-supplied regex would be a ReDoS
vector against the ingest path. Wildcards cover the same ground without that
risk.

Actions:

* ``drop``   — the asset is never recorded.
* ``ignore`` — it is recorded but flagged ignored (never fetched, never used by
  the CSP recommender), so it stays reviewable.

Manually added assets are never excluded: adding one is an explicit decision.
Excluded assets are also left out of recommended CSP policies, exactly like
ignored assets.
"""

from __future__ import annotations

import fnmatch
import re
import threading
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models.models import (
    PageProtectExclusion,
    PageProtectHashObservation,
    PageProtectScript,
    PageProtectScriptAnalysis,
    PageProtectScriptVariant,
)
from .page_protect_domain_rules import RuleError as _DomainError
from .page_protect_domain_rules import normalize_pattern as normalize_domain

MATCH_TYPES = ("exact", "starts_with", "ends_with", "contains", "wildcard", "domain")
ACTIONS = ("drop", "ignore")
RESOURCE_TYPES = frozenset({"script", "connect", "img", "style", "font", "frame", "object", "other"})
MAX_PATTERN_LEN = 500
MAX_WILDCARDS = 10
MIN_LITERAL_CHARS = 3
_SCHEME_ONLY = frozenset({"http:", "https:", "http://", "https://", "//", "/", "://"})
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://")
_PURGE_CHUNK = 400


class ExclusionError(ValueError):
    pass


def _scheme_less(url: str) -> str:
    return _SCHEME_RE.sub("", url, count=1).removeprefix("//")


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


@dataclass(frozen=True)
class ExclusionRule:
    id: int
    match_type: str
    pattern: str
    resource_type: str | None
    action: str

    def matches(self, url: str, resource_type: str | None = None) -> bool:
        if self.resource_type and (resource_type or "other") != self.resource_type:
            return False
        full = (url or "").lower()
        bare = _scheme_less(full)
        p = self.pattern
        mt = self.match_type
        if mt == "exact":
            return p in (full, bare)
        if mt == "starts_with":
            return full.startswith(p) or bare.startswith(p)
        if mt == "contains":
            return p in full
        if mt == "ends_with":
            no_query = full.split("?", 1)[0].split("#", 1)[0]
            return full.endswith(p) or no_query.endswith(p)
        if mt == "wildcard":
            return fnmatch.fnmatchcase(full, p) or fnmatch.fnmatchcase(bare, p)
        if mt == "domain":
            host = _host_of(full if "://" in full else f"https://{full}")
            return bool(host) and (host == p or host.endswith("." + p))
        return False


def normalize_rule(match_type: str, pattern: str, resource_type: str | None, action: str) -> tuple[str, str | None]:
    """Validate a rule and return (normalized pattern, normalized resource type)."""
    if match_type not in MATCH_TYPES:
        raise ExclusionError(f"Unknown match type: {match_type}")
    if action not in ACTIONS:
        raise ExclusionError(f"Unknown action: {action}")
    if resource_type in ("", None):
        rtype = None
    elif resource_type in RESOURCE_TYPES:
        rtype = resource_type
    else:
        raise ExclusionError(f"Unknown resource type: {resource_type}")
    value = (pattern or "").strip().lower()
    if not value:
        raise ExclusionError("Enter a pattern")
    if len(value) > MAX_PATTERN_LEN:
        raise ExclusionError(f"Pattern is too long (max {MAX_PATTERN_LEN} characters)")
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ExclusionError("Pattern must not contain spaces or control characters")
    if match_type == "domain":
        try:
            return normalize_domain(value), rtype
        except _DomainError as exc:
            raise ExclusionError(str(exc)) from exc
    if value in _SCHEME_ONLY:
        raise ExclusionError("That pattern would match every URL")
    literal = value.replace("*", "")
    if len(literal) < MIN_LITERAL_CHARS:
        raise ExclusionError(f"Pattern needs at least {MIN_LITERAL_CHARS} characters besides wildcards")
    if match_type == "wildcard":
        if value.count("*") > MAX_WILDCARDS:
            raise ExclusionError(f"Use at most {MAX_WILDCARDS} wildcards")
        if "[" in value or "]" in value or "?" in value:
            raise ExclusionError("Only * is supported as a wildcard")
    return value, rtype


# ---------------------------------------------------------------------------
# Loading (cached, invalidated by a cheap per-call signature so every worker agrees)
# ---------------------------------------------------------------------------

_lock = threading.Lock()
_cache: tuple[tuple[Any, ...], tuple[ExclusionRule, ...]] | None = None


def clear_cache() -> None:
    global _cache
    with _lock:
        _cache = None


def _signature(db: Session) -> tuple[Any, ...]:
    count, max_id, max_updated = db.query(
        func.count(PageProtectExclusion.id),
        func.max(PageProtectExclusion.id),
        func.max(PageProtectExclusion.updated_at),
    ).one()
    return (count, max_id, max_updated)


def active_rules(db: Session) -> tuple[ExclusionRule, ...]:
    global _cache
    sig = _signature(db)
    with _lock:
        if _cache and _cache[0] == sig:
            return _cache[1]
    rows = (
        db.query(PageProtectExclusion).filter(PageProtectExclusion.enabled == True).all()  # noqa: E712
    )
    rules = tuple(
        sorted(
            (ExclusionRule(r.id, r.match_type, r.pattern, r.resource_type, r.action) for r in rows),
            key=lambda r: (r.action != "drop", r.id),  # a matching drop rule wins over ignore
        )
    )
    with _lock:
        _cache = (sig, rules)
    return rules


def match_exclusion(db: Session, url: str, resource_type: str | None = None) -> ExclusionRule | None:
    for rule in active_rules(db):
        if rule.matches(url, resource_type):
            return rule
    return None


def is_excluded(rules: tuple[ExclusionRule, ...], script: PageProtectScript) -> bool:
    """Whether a stored row is covered by a rule (manual rows never are)."""
    if (script.source or "").lower() == "manual":
        return False
    return any(r.matches(script.url, script.resource_type) for r in rules)


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------


def _duplicate(db: Session, match_type: str, pattern: str, rtype: str | None, exclude_id: int | None) -> bool:
    q = db.query(PageProtectExclusion.id).filter(
        PageProtectExclusion.match_type == match_type, PageProtectExclusion.pattern == pattern
    )
    q = q.filter(
        PageProtectExclusion.resource_type.is_(None) if rtype is None else PageProtectExclusion.resource_type == rtype
    )
    if exclude_id is not None:
        q = q.filter(PageProtectExclusion.id != exclude_id)
    return q.first() is not None


def create_rule(db: Session, data: dict[str, Any], created_by: str | None) -> PageProtectExclusion:
    match_type = data["match_type"]
    action = data.get("action") or "drop"
    pattern, rtype = normalize_rule(match_type, data["pattern"], data.get("resource_type"), action)
    if _duplicate(db, match_type, pattern, rtype, None):
        raise ExclusionError("An identical exclusion already exists")
    row = PageProtectExclusion(
        match_type=match_type,
        pattern=pattern,
        resource_type=rtype,
        action=action,
        enabled=bool(data.get("enabled", True)),
        note=(data.get("note") or None),
        created_by=created_by,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    clear_cache()
    return row


def update_rule(db: Session, row: PageProtectExclusion, data: dict[str, Any]) -> PageProtectExclusion:
    match_type = data.get("match_type", row.match_type)
    action = data.get("action", row.action)
    pattern, rtype = normalize_rule(
        match_type,
        data.get("pattern", row.pattern),
        data["resource_type"] if "resource_type" in data else row.resource_type,
        action,
    )
    if _duplicate(db, match_type, pattern, rtype, row.id):
        raise ExclusionError("An identical exclusion already exists")
    row.match_type, row.pattern, row.resource_type, row.action = match_type, pattern, rtype, action
    if "enabled" in data and data["enabled"] is not None:
        row.enabled = bool(data["enabled"])
    if "note" in data:
        row.note = data["note"] or None
    db.commit()
    db.refresh(row)
    clear_cache()
    return row


def delete_rule(db: Session, row: PageProtectExclusion) -> None:
    db.delete(row)
    db.commit()
    clear_cache()


def _as_rule(row: PageProtectExclusion) -> ExclusionRule:
    return ExclusionRule(row.id, row.match_type, row.pattern, row.resource_type, row.action)


def explain(db: Session, url: str, resource_type: str | None) -> PageProtectExclusion | None:
    """The enabled rule that would exclude ``url``, if any."""
    rule = match_exclusion(db, url, resource_type)
    return db.get(PageProtectExclusion, rule.id) if rule else None


def counts_by_rule(db: Session, rows: list[PageProtectExclusion]) -> dict[int, int]:
    """Existing (non-manual) inventory rows each rule currently matches, in one pass."""
    rules = [_as_rule(r) for r in rows]
    counts = {r.id: 0 for r in rules}
    if not rules:
        return counts
    q = db.query(PageProtectScript.url, PageProtectScript.resource_type).filter(
        func.coalesce(PageProtectScript.source, "") != "manual"
    )
    for url, rtype in q.yield_per(2000):
        for rule in rules:
            if rule.matches(url, rtype):
                counts[rule.id] += 1
    return counts


def purge_existing(db: Session, dry_run: bool = True) -> dict[str, Any]:
    """Apply the enabled rules to rows already in the inventory.

    ``drop`` rules delete the row (with its analyses and variants); ``ignore``
    rules flag it ignored. Manual rows are kept and counted.
    """
    rules = active_rules(db)
    result: dict[str, Any] = {
        "dry_run": dry_run,
        "matched": 0,
        "removed": 0,
        "ignored": 0,
        "kept_manual": 0,
        "with_change_alerts": 0,
        "examples": [],
    }
    if not rules:
        return result
    to_delete: list[int] = []
    to_ignore: list[int] = []
    cols = (
        PageProtectScript.id,
        PageProtectScript.url,
        PageProtectScript.resource_type,
        PageProtectScript.source,
        PageProtectScript.hash_changed,
        PageProtectScript.ignored,
    )
    variant_urls: dict[int, list[str]] = {}
    for vsid, vurl in db.query(PageProtectScriptVariant.script_id, PageProtectScriptVariant.url).yield_per(2000):
        variant_urls.setdefault(vsid, []).append(vurl)
    for sid, url, rtype, source, changed, ignored in db.query(*cols).yield_per(2000):
        urls = [url, *variant_urls.get(sid, ())]
        rule = next((r for r in rules if any(r.matches(u, rtype) for u in urls)), None)
        if rule is None:
            continue
        if (source or "").lower() == "manual":
            result["kept_manual"] += 1
            continue
        if rule.action == "ignore" and ignored:
            continue  # already in the desired state
        result["matched"] += 1
        if changed:
            result["with_change_alerts"] += 1
        if len(result["examples"]) < 10:
            result["examples"].append(url)
        (to_delete if rule.action == "drop" else to_ignore).append(sid)
    result["removed"] = len(to_delete)
    result["ignored"] = len(to_ignore)
    if dry_run:
        return result
    for i in range(0, len(to_delete), _PURGE_CHUNK):
        chunk = to_delete[i : i + _PURGE_CHUNK]
        db.query(PageProtectScriptAnalysis).filter(PageProtectScriptAnalysis.script_id.in_(chunk)).delete(
            synchronize_session=False
        )
        db.query(PageProtectScriptVariant).filter(PageProtectScriptVariant.script_id.in_(chunk)).delete(
            synchronize_session=False
        )
        db.query(PageProtectHashObservation).filter(PageProtectHashObservation.script_id.in_(chunk)).delete(
            synchronize_session=False
        )
        db.query(PageProtectScript).filter(PageProtectScript.id.in_(chunk)).delete(synchronize_session=False)
        db.commit()
    for i in range(0, len(to_ignore), _PURGE_CHUNK):
        chunk = to_ignore[i : i + _PURGE_CHUNK]
        db.query(PageProtectScript).filter(PageProtectScript.id.in_(chunk)).update(
            {PageProtectScript.ignored: True}, synchronize_session=False
        )
        db.commit()
    return result
