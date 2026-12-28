"""Security risks for the dashboard: what is exposed, unprotected or about to break.

Each check answers from what coreX already stores, with the same rules as the
page that the risk leads to, so that both never disagree. A risk has a machine
``kind`` and the names of what it is about; the UI has the words. All of it is
about the saved configuration, which may not be applied yet.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.api_armor import ApiFinding
from ..models.audit import AuditEvent
from ..models.auth import User
from ..models.base import utcnow
from ..models.page_protect import PageProtectScript
from ..models.proxy import Backend, BackendRule, Certificate, Listener
from ..models.routing import RateLimit
from ..models.security import DynamicFeed
from ..models.waf import WafRule

SEVERITIES = ("critical", "high", "medium", "low")
AREAS = ("waf", "tls", "api", "pages", "lists", "access")
# Names per risk. `count` has all of them.
MAX_ITEMS = 5

# One miss is no news: a feed is asked again soon, and keeps its entries until then.
FEED_FAILURES = 3
FAILED_LOGINS = 20
MANY_FAILED_LOGINS = 100

_OLD_TLS = re.compile(r"\bTLSv1(?:\.[01])?(?![.\d])")


def _risk(
    area: str,
    kind: str,
    severity: str,
    items: Iterable[str | None],
    count: int | None = None,
    item_count: int | None = None,
) -> list[dict[str, Any]]:
    """No risk without anything it is about. ``item_count`` is for one that counts something else than its items."""
    names = [name or "" for name in items]
    total = len(names) if count is None else count
    if not total:
        return []
    shown = list(dict.fromkeys(name for name in names if name))[:MAX_ITEMS]
    return [
        {
            "area": area,
            "kind": kind,
            "severity": severity,
            "count": total,
            "items": shown,
            "item_count": total if item_count is None else item_count,
        }
    ]


def _is_http(listener: Listener) -> bool:
    return (listener.mode or "http") == "http" and listener.protocol != "tcp"


def _routes(db: Session, listeners: list[Listener]) -> dict[int, set[int]]:
    """The backends that each listener can send a request to."""
    routes = {li.id: {li.default_backend_id} if li.default_backend_id else set() for li in listeners}
    for listener_id, backend_id in db.query(BackendRule.listener_id, BackendRule.backend_id).filter(
        BackendRule.enabled.is_(True)
    ):
        if listener_id in routes:
            routes[listener_id].add(backend_id)
    return routes


# ── WAF ─────────────────────────────────────────────────────────────────────


def _has_signatures(rule: WafRule, crs_present: bool) -> bool:
    from .rule_set_downloader import rule_file
    from .waf_directives import _CRS_NAMES

    if (rule.sec_rules or "").strip():
        return True
    if rule.rule_set in _CRS_NAMES:
        return crs_present
    return rule.rule_set == "remote" and bool(rule_file(rule))


def _waf(db: Session, sites: list[Listener]) -> list[dict[str, Any]]:
    from .crs_downloader import get_crs_status
    from .waf_directives import waf_rule_index

    index = waf_rule_index(db)
    crs_present = bool(get_crs_status(db)["files_present"])
    without, empty, detects = [], [], []
    for listener in sites:
        rules = index.rules_for(listener.id)
        # The first one decides, the others only add signatures.
        engine = (rules[0].engine or "On") if rules else "Off"
        if engine == "Off":
            without.append(listener.name)
        elif not any(_has_signatures(rule, crs_present) for rule in rules):
            empty.append(listener.name)
        elif engine == "DetectionOnly" or rules[0].action in ("allow", "log"):
            detects.append(listener.name)

    outdated = [
        rule.name
        for rule in index.enabled_rules
        if rule.rule_set == "remote" and rule.rule_set_last_error and _has_signatures(rule, crs_present)
    ]
    limited = any(rule.rate_enabled for rule in index.enabled_rules) or (
        db.query(RateLimit.id).filter(RateLimit.enabled.is_(True), RateLimit.action.notin_(("allow", "log"))).first()
        is not None
    )
    return [
        *_risk("waf", "listener_without_waf", "high", without),
        *_risk("waf", "waf_without_signatures", "high", empty),
        *_risk("waf", "waf_not_blocking", "medium", detects),
        *_risk("waf", "waf_update_failed", "medium", outdated),
        *_risk("waf", "no_rate_limit", "low", [] if limited else [li.name for li in sites]),
    ]


# ── TLS ─────────────────────────────────────────────────────────────────────


def certificate_level(cert: Certificate, now: datetime) -> str:
    """expired | urgent | soon | ok, as ``certificateExpiry`` in the frontend."""
    from .certificates import _renewal_window

    if not cert.not_after:
        return "ok"
    end = cert.not_after.astimezone(UTC).replace(tzinfo=None) if cert.not_after.tzinfo else cert.not_after
    left = end - now
    window = _renewal_window(cert)
    if left <= timedelta(0):
        return "expired"
    if left <= min(timedelta(days=7), window / 4):
        return "urgent"
    renews = bool(cert.auto_renew) and cert.provider == "letsencrypt"
    # One that renews itself is only worth a warning when that should have worked by now.
    return "soon" if left <= (window * 2 / 3 if renews else window) else "ok"


def _served_certificates(listener: Listener, db: Session) -> list[Certificate]:
    """The attached certificates that visitors can get, as the generator picks them."""
    from .angie import _leaf_key_algorithm, _listener_cert_groups, _listener_cert_records

    records = _listener_cert_records(listener, db)
    if not _is_http(listener):
        # The config has all of them. Angie takes the last one of each key type, even an expired one.
        return list({_leaf_key_algorithm(cert, pem, key): cert for cert, pem, key in records}.values())
    served = {pem for _, pairs in _listener_cert_groups(listener, db) for pem, _ in pairs}
    return [cert for cert, pem, _ in records if pem in served]


def _old_tls(listener: Listener, db: Session) -> bool:
    """Whether it accepts TLS 1.0 or 1.1. The cipher suite decides before the option of the listener."""
    from .angie import _emit_cipher_directives

    line = next((one for one in _emit_cipher_directives(listener, db) if one.startswith("ssl_protocols")), None)
    return bool(_OLD_TLS.search(line or str((listener.options or {}).get("ssl_protocols") or "")))


def _is_loopback(address: str | None) -> bool:
    try:
        return ipaddress.ip_address((address or "").strip("[]")).is_loopback
    except ValueError:
        return address == "localhost"


def _tls(
    db: Session, listeners: list[Listener], sites: list[Listener], routes: dict[int, set[int]]
) -> list[dict[str, Any]]:
    now = utcnow()
    levels: dict[str, dict[int, str]] = {"expired": {}, "urgent": {}, "soon": {}}
    missing, old = [], []
    for listener in listeners:
        if not listener.ssl_enabled:
            continue
        certs = _served_certificates(listener, db)
        if not certs:
            missing.append(listener.name)
            continue
        if _old_tls(listener, db):
            old.append(listener.name)
        for cert in certs:
            level = certificate_level(cert, now)
            if level != "ok":
                levels[level][cert.id] = cert.name

    backends = {b.id: b for b in db.query(Backend).all()}
    # In front of coreX is something else that visitors connect to. It may well use TLS.
    plain = [
        li.name
        for li in sites
        if not li.ssl_enabled
        and not li.proxy_protocol
        and not _is_loopback(li.bind_address)
        and not any(backends[b].restore_client_ip for b in routes[li.id] if b in backends)
    ]
    used = set().union(*routes.values()) if routes else set()
    unverified = [
        b.name
        for b in backends.values()
        if b.id in used and b.upstream_tls_enabled and b.upstream_tls_verify != "required"
    ]
    expiring = {**levels["urgent"], **levels["soon"]}
    return [
        *_risk("tls", "certificate_expired", "critical", levels["expired"].values()),
        *_risk("tls", "tls_without_certificate", "critical", missing),
        *_risk("tls", "certificate_expiring", "high" if levels["urgent"] else "medium", expiring.values()),
        *_risk("tls", "old_tls", "medium", old),
        *_risk("tls", "plain_http", "medium", plain),
        *_risk("tls", "upstream_not_verified", "low", unverified),
    ]


# ── What the other pages have found ─────────────────────────────────────────


def _api(db: Session) -> list[dict[str, Any]] | None:
    from .api_discovery import get_discovery_settings
    from .settings import get_setting

    on = str(get_setting(db, "api_armor_enabled", str(get_settings().API_ARMOR_ENABLED))).lower() in (
        "true",
        "1",
        "yes",
    )
    if not on or not get_discovery_settings(db)["enabled"]:
        return None
    found = (
        db.query(ApiFinding.kind, ApiFinding.severity, ApiFinding.subject)
        .filter(ApiFinding.status == "open", ApiFinding.severity.in_(SEVERITIES[:3]))
        .order_by(ApiFinding.last_seen.desc(), ApiFinding.id.desc())
        .all()
    )

    def risk(kind: str, rows: list[Any]) -> list[dict[str, Any]]:
        rows = sorted(rows, key=lambda row: SEVERITIES.index(row.severity))
        return _risk("api", kind, rows[0].severity, [row.subject for row in rows]) if rows else []

    return [
        *risk("api_data_exposed", [row for row in found if row.kind == "pii_unauth_response"]),
        *risk("api_findings", [row for row in found if row.kind != "pii_unauth_response"]),
    ]


def _pages(db: Session) -> list[dict[str, Any]] | None:
    from .page_protect import is_page_protect_enabled

    if not is_page_protect_enabled(db):
        return None

    def risk(kind: str, severity: str, condition: Any) -> list[dict[str, Any]]:
        q = db.query(PageProtectScript.url).filter(condition, PageProtectScript.ignored.is_(False))
        newest = q.order_by(PageProtectScript.last_seen.desc(), PageProtectScript.id.desc()).limit(MAX_ITEMS)
        return _risk("pages", kind, severity, [url for (url,) in newest], q.count())

    return [
        *risk("script_changed", "high", PageProtectScript.hash_changed.is_(True)),
        *risk("script_high_risk", "high", PageProtectScript.analysis_risk_level.in_(("high", "critical"))),
        *risk("script_new", "low", PageProtectScript.review_status == "new"),
    ]


def _lists(db: Session) -> list[dict[str, Any]] | None:
    feeds = db.query(DynamicFeed).filter(DynamicFeed.enabled.is_(True)).order_by(DynamicFeed.name).all()
    if not feeds:
        return None
    failing = [f.name for f in feeds if f.last_error and (f.consecutive_failures or 0) >= FEED_FAILURES]
    return _risk("lists", "feed_failing", "medium", failing)


def _access(db: Session) -> list[dict[str, Any]]:
    from ..api.deps import MCP_SERVICE_USERNAME

    admins = (
        db.query(User.username)
        .filter(User.role == "admin", User.totp_enabled.isnot(True), User.username != MCP_SERVICE_USERNAME)
        .order_by(User.username)
        .all()
    )
    # 429: more tries than allowed. A 401 can also mean that only the two-factor code is missing, which the
    # audit log does not tell. It stays in: whoever gets that answer knows the password.
    failed = (
        db.query(AuditEvent.ip_address, func.count(AuditEvent.id).label("n"))
        .filter(
            AuditEvent.action == "login",
            AuditEvent.status_code.in_((401, 429)),
            AuditEvent.created_at >= utcnow() - timedelta(hours=24),
        )
        .group_by(AuditEvent.ip_address)
        .order_by(func.count(AuditEvent.id).desc())
        .all()
    )
    total = sum(n for _, n in failed)
    return [
        *_risk("access", "admin_without_2fa", "medium", [name for (name,) in admins]),
        *_risk(
            "access",
            "failed_logins",
            "high" if total >= MANY_FAILED_LOGINS else "medium",
            [ip for ip, _ in failed],
            total if total >= FAILED_LOGINS else 0,
            len(failed),
        ),
    ]


# ── All of them ─────────────────────────────────────────────────────────────


def get_security_risks(db: Session, is_admin: bool = False) -> dict[str, Any]:
    """Open risks, the worst first, and the state of each area.

    An area is ``risk``, ``ok``, or ``off`` where the feature that would find
    risks is not turned on. It is left out if there is nothing to check, or if
    the user may not see it: accounts and sign-ins are for admins.
    """
    from .listener_validation import is_legacy_force_https

    listeners = db.query(Listener).filter(Listener.enabled.is_(True)).order_by(Listener.name).all()
    routes = _routes(db, listeners)
    # Those that visitors get something from, other than a redirect to HTTPS.
    sites = [li for li in listeners if _is_http(li) and routes[li.id] and not is_legacy_force_https(li)]

    found: dict[str, list[dict[str, Any]] | None] = {}
    if sites:
        found["waf"] = _waf(db, sites)
    if listeners:
        found["tls"] = _tls(db, listeners, sites, routes)
    found["api"] = _api(db)
    found["pages"] = _pages(db)
    if (lists := _lists(db)) is not None:
        found["lists"] = lists
    if is_admin:
        found["access"] = _access(db)

    risks = [risk for area in AREAS for risk in found.get(area) or []]
    risks.sort(key=lambda risk: SEVERITIES.index(risk["severity"]))
    return {
        "risks": risks,
        "areas": {area: "off" if of is None else "risk" if of else "ok" for area, of in found.items()},
    }
