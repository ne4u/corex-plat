"""Group dynamic-URL variants of an asset under one Page Protect inventory row.

``PageProtectScript.url`` is the representative (newest) variant and
``url_key`` the normalized identity (see ``page_protect_urlkey``). Each distinct
raw URL is kept in ``page_protect_script_variants`` (capped) together with the
content hash last seen *for that exact URL*. Change detection is per variant:
a new variant (a new deploy hash, a new cache-buster) establishes its own
baseline silently, while the same URL serving different bytes still raises
``hash_changed``. That keeps deploys out of the alert stream without hiding
tampering of a URL that was already baselined.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import threading
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, defer

from ..models.models import PageProtectScript, PageProtectScriptAnalysis, PageProtectScriptVariant
from .page_protect_analyzer import first_party_hosts_from_db, is_first_party, match_origin
from .page_protect_exclusions import match_exclusion
from .page_protect_pages import REVIEWED_TYPES, merge_pages
from .page_protect_urlkey import normalize_url
from .settings import get_setting

logger = logging.getLogger(__name__)

MAX_VARIANTS_PER_SCRIPT = 25
MAX_BACKENDS_PER_SCRIPT = 50
# Enough to tell "seen by several clients" from "one client"; more adds nothing.
MAX_CLIENT_KEYS_PER_SCRIPT = 5
MAX_NOTES_CHARS = 2000
# Auto-discovered assets of these types are never fetched: they are pixels, API
# endpoints (a GET/POST probe can have side effects) and static fonts.
NON_FETCHED_TYPES = frozenset({"img", "connect", "font"})

_FP_TTL_SECONDS = 60.0
_fp_lock = threading.Lock()
_fp_cache: tuple[float, frozenset[str]] | None = None


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def clear_first_party_cache() -> None:
    global _fp_cache
    with _fp_lock:
        _fp_cache = None


def _first_party_hosts(db: Session) -> frozenset[str]:
    """First-party hosts, cached briefly: ingest runs per CSP report."""
    global _fp_cache
    with _fp_lock:
        if _fp_cache and time.monotonic() - _fp_cache[0] < _FP_TTL_SECONDS:
            return _fp_cache[1]
    hosts = frozenset(first_party_hosts_from_db(db))
    with _fp_lock:
        _fp_cache = (time.monotonic(), hosts)
    return hosts


def grouping_enabled(db: Session) -> bool:
    return str(get_setting(db, "page_protect_group_dynamic_urls", "true")).lower() in ("true", "1", "yes")


def compute_key(db: Session, url: str, resource_type: str | None, *, force: bool = False) -> str:
    """Grouping key for ``url`` (the exact URL when grouping is disabled)."""
    if not force and not grouping_enabled(db):
        return url
    return normalize_url(
        url, resource_type, first_party=lambda host: is_first_party(host, set(_first_party_hosts(db)))
    ).key


def host_of(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Variants
# ---------------------------------------------------------------------------


def get_variant(db: Session, script: PageProtectScript, url: str) -> PageProtectScriptVariant | None:
    return (
        db.query(PageProtectScriptVariant)
        .filter(PageProtectScriptVariant.script_id == script.id, PageProtectScriptVariant.url == url)
        .first()
    )


def ensure_variant(db: Session, script: PageProtectScript, url: str | None = None) -> PageProtectScriptVariant:
    """Get or create the variant row for ``url`` (default: the representative).

    A newly created row for the representative URL inherits the script's current
    hash state, so rows that predate grouping keep their baseline.
    """
    url = url or script.url
    variant = get_variant(db, script, url)
    if variant is not None:
        return variant
    is_current = url == script.url
    variant = PageProtectScriptVariant(
        script_id=script.id,
        url=url,
        first_seen=script.first_seen if is_current else _now(),
        last_seen=script.last_seen if is_current else _now(),
        occurrence_count=(script.occurrence_count or 0) if is_current else 0,
        last_hash=script.last_hash if is_current else None,
        last_hash_at=script.last_hash_at if is_current else None,
    )
    db.add(variant)
    db.flush()
    return variant


def _prune_variants(db: Session, script: PageProtectScript) -> None:
    rows = (
        db.query(PageProtectScriptVariant)
        .filter(PageProtectScriptVariant.script_id == script.id)
        .order_by(PageProtectScriptVariant.last_seen.desc(), PageProtectScriptVariant.id.desc())
        .all()
    )
    if len(rows) <= MAX_VARIANTS_PER_SCRIPT:
        return
    for row in rows[MAX_VARIANTS_PER_SCRIPT:]:
        if row.url != script.url:
            db.delete(row)
    db.flush()


def _new_script(url: str, key: str, resource_type: str, domain: str | None, source: str, now: datetime):
    return PageProtectScript(
        url=url,
        url_key=key,
        resource_type=resource_type,
        domain=domain,
        first_seen=now,
        last_seen=now,
        occurrence_count=1,
        source=source,
        variant_count=1,
        review_status="new" if resource_type in REVIEWED_TYPES else None,
    )


def _is_manual(script: PageProtectScript) -> bool:
    return (script.source or "").lower() == "manual"


def client_key(ip: str | None) -> str | None:
    """Keyed hash of a client IP, so distinct clients can be counted without storing addresses."""
    if not ip:
        return None
    from ..core.config import get_settings

    secret = (get_settings().SECRET_KEY or "").encode()
    return hmac.new(secret, ip.strip().encode(), hashlib.sha256).hexdigest()[:16]


def _add_capped(values: list | None, value: str | None, cap: int) -> list | None:
    """Return a new list with ``value`` added (None when unchanged), keeping at most ``cap`` entries."""
    if not value:
        return None
    current = list(values or [])
    if value in current or len(current) >= cap:
        return None
    return [*current, value]


def record_sighting(script: PageProtectScript, backend_name: str | None, client_ip: str | None) -> None:
    """Remember the backend and (hashed) client that reported ``script``."""
    backends = _add_capped(script.backend_names, backend_name, MAX_BACKENDS_PER_SCRIPT)
    if backends is not None:
        script.backend_names = backends
    clients = _add_capped(script.client_keys, client_key(client_ip), MAX_CLIENT_KEYS_PER_SCRIPT)
    if clients is not None:
        script.client_keys = clients


def upsert_inventory(
    db: Session,
    url: str,
    resource_type: str,
    domain: str | None,
    source: str = "csp",
    *,
    backend_name: str | None = None,
    client_ip: str | None = None,
) -> PageProtectScript | None:
    """Insert or update the inventory row for ``url``, grouping it with its variants.

    Returns None when an exclusion rule with the ``drop`` action covers the URL.
    Rows added manually are never affected by exclusions.
    """
    script, counted = _upsert_inventory(db, url, resource_type, domain, source)
    if script is None:
        return None
    clients_before = len(script.client_keys or [])
    if backend_name or client_ip:
        record_sighting(script, backend_name, client_ip)
        db.flush()
    if counted:
        _alert_first_sighting(db, script, clients_before, client_ip)
    return script


def _alert_first_sighting(db: Session, script: PageProtectScript, clients_before: int, client_ip: str | None) -> None:
    """Alert when a script shows up that nobody has approved.

    One visitor is not enough: extensions and adware add scripts to the pages
    of single visitors. The policy agents do not hand over addresses, so there
    the first sighting has to do. A known-bad domain is always worth a look.
    """
    from .page_protect_alerts import raise_alert

    if script.ignored or _is_manual(script):
        return
    first = script.occurrence_count == 1
    if first:
        from .page_protect_domain_rules import load_rule_set

        origin = match_origin(script.url, set(_first_party_hosts(db)), script.resource_type, load_rule_set(db))
        if origin.rule is not None and origin.rule.trust == "bad" and raise_alert(
            db, "risk", "script.known_bad", script, {"domain_rule": origin.rule.pattern}
        ):
            return
    if script.review_status != "new":
        return
    if (first and not client_ip) or clients_before < 2 <= len(script.client_keys or []):
        raise_alert(db, "new", "script.new", script)


def _reset_for_new_representative(group: PageProtectScript) -> None:
    """Drop state that describes the outgoing URL until the new one is fetched.

    The previous variant's hash and analysis stay on its variant/analysis rows.
    ``first_hash`` and ``hash_changed`` are kept: the group baseline and any
    unresolved alert outlive a deploy until someone reviews or resets them.
    """
    group.hash_checked_at = None
    group.last_hash = None
    group.last_hash_at = None
    group.content = None
    group.client_hash = None
    group.client_hash_at = None
    group.client_hash_mismatch = False
    group.analysis_category = None
    group.analysis_risk_score = None
    group.analysis_risk_level = None
    group.analysis_behavior_count = None
    group.analyzed_at = None


def _upsert_inventory(
    db: Session, url: str, resource_type: str, domain: str | None, source: str
) -> tuple[PageProtectScript | None, bool]:
    """The row for ``url``, and whether this sighting was counted (not for what an exclusion covers)."""
    now = _now()
    key = compute_key(db, url, resource_type)
    excluded = match_exclusion(db, url, resource_type)

    script = db.query(PageProtectScript).filter(PageProtectScript.url == url).first()
    if script is not None:
        if excluded and not _is_manual(script):
            return script, False  # frozen until purged: no further counting or variants
        script.last_seen = now
        script.occurrence_count = (script.occurrence_count or 0) + 1
        if domain and not script.domain:
            script.domain = domain
        if script.url_key is None:
            script.url_key = key
        if (script.variant_count or 1) > 1:
            variant = ensure_variant(db, script, url)
            variant.last_seen = now
            variant.occurrence_count = (variant.occurrence_count or 0) + 1
        db.flush()
        return script, True

    group = None
    if key != url:
        group = db.query(PageProtectScript).filter(PageProtectScript.url_key == key).order_by(PageProtectScript.id).first()
    if group is None:
        if excluded and source != "manual":
            if excluded.action == "drop":
                return None, False
            script = _new_script(url, key, resource_type, domain, source, now)
            script.ignored = True
            db.add(script)
            db.flush()
            return script, False
        script = _new_script(url, key, resource_type, domain, source, now)
        db.add(script)
        db.flush()
        return script, True

    if not _is_manual(group) and (excluded or match_exclusion(db, group.url, group.resource_type)):
        return group, False  # an excluded group stays frozen; a new variant must not replace its URL

    # Another variant of a known asset.
    group.last_seen = now
    group.occurrence_count = (group.occurrence_count or 0) + 1
    existing = get_variant(db, group, url)
    if existing is not None:
        existing.last_seen = now
        existing.occurrence_count = (existing.occurrence_count or 0) + 1
        db.flush()
        return group, True

    ensure_variant(db, group)  # keep the outgoing representative's baseline
    try:
        with db.begin_nested():
            db.add(
                PageProtectScriptVariant(
                    script_id=group.id, url=url, first_seen=now, last_seen=now, occurrence_count=1
                )
            )
    except IntegrityError:  # concurrent insert of the same variant
        return group, True
    group.url = url
    group.variant_count = (group.variant_count or 1) + 1
    group.last_variant_at = now
    _reset_for_new_representative(group)
    db.flush()
    _prune_variants(db, group)
    return group, True


def list_variants(db: Session, script: PageProtectScript) -> list[dict[str, Any]]:
    rows = (
        db.query(PageProtectScriptVariant)
        .filter(PageProtectScriptVariant.script_id == script.id)
        .order_by(PageProtectScriptVariant.first_seen.desc(), PageProtectScriptVariant.id.desc())
        .all()
    )
    out = [
        {
            "url": r.url,
            "first_seen": r.first_seen,
            "last_seen": r.last_seen,
            "occurrence_count": r.occurrence_count or 0,
            "last_hash": r.last_hash,
            "last_hash_at": r.last_hash_at,
            "is_current": r.url == script.url,
        }
        for r in rows
    ]
    if not any(v["is_current"] for v in out):  # row predating grouping: show it as the sole variant
        out.insert(
            0,
            {
                "url": script.url,
                "first_seen": script.first_seen,
                "last_seen": script.last_seen,
                "occurrence_count": script.occurrence_count or 0,
                "last_hash": script.last_hash,
                "last_hash_at": script.last_hash_at,
                "is_current": True,
            },
        )
    return out


# ---------------------------------------------------------------------------
# Consolidating rows that predate grouping
# ---------------------------------------------------------------------------


def _merge_notes(members: list[PageProtectScript]) -> str | None:
    seen: list[str] = []
    for m in members:
        for note in (m.notes or "").splitlines():
            note = note.strip()
            if note and note not in seen:
                seen.append(note)
    return "\n".join(seen)[:MAX_NOTES_CHARS] or None


def consolidate_scripts(db: Session, dry_run: bool = True) -> dict[str, Any]:
    """Recompute every row's key and merge rows that share one.

    The newest row (by ``first_seen``) survives as the representative. Merged
    rows keep their URLs as variants (capped), their analyses move to the
    survivor, counts add up, ``hash_changed`` is OR-ed (alerts are never
    dropped) and ``ignored`` only carries over if every member was ignored.
    """
    rows = db.query(PageProtectScript).options(defer(PageProtectScript.content)).order_by(PageProtectScript.id).all()
    groups: dict[str, list[PageProtectScript]] = {}
    for row in rows:
        groups.setdefault(compute_key(db, row.url, row.resource_type, force=True), []).append(row)

    merged_groups = [(k, m) for k, m in groups.items() if len(m) > 1]
    rows_removed = sum(len(m) - 1 for _, m in merged_groups)
    examples = [
        {"key": k, "count": len(m), "sample_urls": [r.url for r in m[:3]]}
        for k, m in sorted(merged_groups, key=lambda kv: -len(kv[1]))[:10]
    ]
    result = {
        "dry_run": dry_run,
        "rows_before": len(rows),
        "rows_after": len(rows) - rows_removed,
        "groups_merged": len(merged_groups),
        "rows_merged": rows_removed,
        "examples": examples,
    }
    if dry_run:
        return result

    for key, members in groups.items():
        if len(members) == 1:
            if members[0].url_key != key:
                members[0].url_key = key
            continue
        _merge_group(db, key, members)
        db.commit()
    db.commit()
    logger.info("Page Protect consolidation merged %d rows into %d groups", rows_removed, len(merged_groups))
    return result


def _merge_group(db: Session, key: str, members: list[PageProtectScript]) -> None:
    survivor = max(members, key=lambda m: (m.first_seen or datetime.min, m.id))
    newest_first_seen = survivor.first_seen
    others = [m for m in members if m is not survivor]
    other_ids = [m.id for m in others]

    # Variants: one per member URL (plus any the members already tracked), newest kept.
    variants: dict[str, dict[str, Any]] = {}
    for m in members:
        variants[m.url] = {
            "first_seen": m.first_seen,
            "last_seen": m.last_seen,
            "occurrence_count": m.occurrence_count or 0,
            "last_hash": m.last_hash,
            "last_hash_at": m.last_hash_at,
        }
    for v in db.query(PageProtectScriptVariant).filter(PageProtectScriptVariant.script_id.in_([m.id for m in members])):
        if v.url not in variants:
            variants[v.url] = {
                "first_seen": v.first_seen,
                "last_seen": v.last_seen,
                "occurrence_count": v.occurrence_count or 0,
                "last_hash": v.last_hash,
                "last_hash_at": v.last_hash_at,
            }
    db.query(PageProtectScriptVariant).filter(
        PageProtectScriptVariant.script_id.in_([m.id for m in members])
    ).delete(synchronize_session=False)

    newest = sorted(variants.items(), key=lambda kv: kv[1]["last_seen"] or datetime.min, reverse=True)
    keep = dict(newest[:MAX_VARIANTS_PER_SCRIPT])
    keep.setdefault(survivor.url, variants[survivor.url])
    for url, data in keep.items():
        db.add(PageProtectScriptVariant(script_id=survivor.id, url=url, **data))

    # Analyses move to the survivor (a version it already has wins).
    have = {
        h
        for (h,) in db.query(PageProtectScriptAnalysis.content_hash).filter(
            PageProtectScriptAnalysis.script_id == survivor.id
        )
    }
    for analysis in db.query(PageProtectScriptAnalysis).filter(PageProtectScriptAnalysis.script_id.in_(other_ids)):
        if analysis.content_hash in have:
            db.delete(analysis)
        else:
            analysis.script_id = survivor.id
            have.add(analysis.content_hash)
    if survivor.analyzed_at is None:
        analyzed = [m for m in others if m.analyzed_at is not None]
        if analyzed:
            best = max(analyzed, key=lambda m: m.analyzed_at)
            for col in (
                "analysis_category",
                "analysis_risk_score",
                "analysis_risk_level",
                "analysis_behavior_count",
                "analyzed_at",
            ):
                setattr(survivor, col, getattr(best, col))
    db.flush()

    survivor.url_key = key
    survivor.occurrence_count = sum(m.occurrence_count or 0 for m in members)
    survivor.first_seen = min((m.first_seen for m in members if m.first_seen), default=survivor.first_seen)
    survivor.last_seen = max((m.last_seen for m in members if m.last_seen), default=survivor.last_seen)
    survivor.hash_changed = any(bool(m.hash_changed) for m in members)
    for col, cap in (("backend_names", MAX_BACKENDS_PER_SCRIPT), ("client_keys", MAX_CLIENT_KEYS_PER_SCRIPT)):
        merged: list[str] = []
        for m in members:
            for value in getattr(m, col) or []:
                if value not in merged and len(merged) < cap:
                    merged.append(value)
        setattr(survivor, col, merged or None)
    survivor.ignored = all(bool(m.ignored) for m in members)
    # Merging must not hide a script that still waits for its review.
    if any(m.review_status == "new" for m in members):
        survivor.review_status, survivor.reviewed_at, survivor.reviewed_by = "new", None, None
    elif survivor.review_status is None:
        approved = next((m for m in others if m.review_status == "approved"), None)
        if approved is not None:
            for col in ("review_status", "reviewed_at", "reviewed_by"):
                setattr(survivor, col, getattr(approved, col))
    if survivor.previous_hash is None:
        survivor.previous_hash = next((m.previous_hash for m in others if m.previous_hash), None)
    merge_pages(db, survivor.id, other_ids)
    survivor.notes = _merge_notes([survivor, *others])
    if any((m.source or "").lower() == "manual" for m in members):
        survivor.source = "manual"
    survivor.variant_count = len(members)
    survivor.last_variant_at = newest_first_seen
    for m in others:
        db.delete(m)
    db.flush()
