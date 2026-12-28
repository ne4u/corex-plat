"""CSP policy recommender.

Builds a policy from the asset inventory and CSP violation reports in the
baseline window (or all data without one), optionally scoped to backends.

Origins are allowlisted per base directive (``script-src``, never
``script-src-elem``, which would override it). An origin is *held back* —
listed for review but left out of the policy — when its domain is known bad,
when one of its assets has a critical risk score, or when every asset seen on
it first appeared after the baseline window closed. Other concerns (high risk,
an unreviewed content change, a single reporting client) keep the origin in
but flag it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func
from sqlalchemy.orm import Session, defer

from ..models.models import Backend, CspReport, PageProtectScript
from .page_protect import (
    _DIRECTIVE_TO_RESOURCE_TYPE,
    _RESOURCE_TYPE_TO_DIRECTIVE,
    _parse_iso,
    base_directive,
    directive_name,
    get_baseline,
)
from .page_protect_grouping import client_key

MIN_DISTINCT_CLIENTS = 2
# The inventory records these as "other", so their origins come from reports only.
REPORT_ONLY_DIRECTIVES = frozenset({"media-src", "worker-src", "manifest-src"})
_KEYWORD_URIS = frozenset(
    {"inline", "eval", "wasm-eval", "data", "blob", "wasm", "trusted-types-sink", "trusted-types-policy"}
)
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_FIXED_ORDER = ("default-src", "base-uri", "form-action", "object-src")
_WARN_LIST_MAX = 5

HOLD_BACK_REASONS = ("known_bad", "critical_risk", "first_seen_after_baseline")
FLAGS = ("high_risk", "suspicious", "unreviewed_change", "single_client", "unverified")


def source_origin(url: str | None, domain: str | None = None) -> str | None:
    """The CSP source expression for ``url``'s origin, keeping its scheme (``wss://host``, ``http://host:8080``)."""
    try:
        parts = urlsplit((url or "").strip())
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if scheme in _DEFAULT_PORTS and host:
        if ":" in host:
            host = f"[{host}]"
        if port and port != _DEFAULT_PORTS[scheme]:
            host = f"{host}:{port}"
        return f"{scheme}://{host}"
    domain = (domain or "").strip().lower()
    if domain and domain != "self" and "/" not in domain and " " not in domain:
        return f"https://{domain}"
    return None


def _host(origin: str) -> str:
    try:
        return (urlsplit(origin).hostname or "").lower()
    except ValueError:
        return ""


def path_of(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


@dataclass
class _Origin:
    directive: str
    origin: str
    occurrence_count: int = 0
    in_window: int = 0
    late: int = 0
    urls: list[str] = field(default_factory=list)
    paths: set[str] = field(default_factory=set)
    clients: set[str] = field(default_factory=set)
    evidence: set[str] = field(default_factory=set)
    flags: set[str] = field(default_factory=set)
    hold: set[str] = field(default_factory=set)
    category: str | None = None
    risk_level: str | None = None
    risk_score: int | None = None
    rule_category: str | None = None
    rule_trust: str | None = None
    manual: bool = False

    def add_url(self, url: str) -> None:
        self.paths.add(path_of(url))
        if url not in self.urls and len(self.urls) < 5:
            self.urls.append(url)

    def note_risk(self, level: str | None, score: int | None, category: str | None) -> None:
        if score is not None and (self.risk_score is None or score > self.risk_score):
            self.risk_score, self.risk_level = score, level
            if category:
                self.category = category
        elif category and not self.category:
            self.category = category


def _name_list(items: list[str]) -> str:
    shown = ", ".join(items[:_WARN_LIST_MAX])
    more = len(items) - _WARN_LIST_MAX
    return f"{shown} and {more} more" if more > 0 else shown


def _order(directives: dict[str, list[str]]) -> dict[str, list[str]]:
    fixed = [d for d in _FIXED_ORDER if d in directives]
    rest = sorted(d for d in directives if d not in _FIXED_ORDER)
    return {d: directives[d] for d in fixed + rest}


def _window(db: Session) -> tuple[str, str, datetime | None, datetime | None]:
    baseline = get_baseline(db)
    start_str, end_str = baseline.get("start", ""), baseline.get("end", "")
    return (
        start_str,
        end_str,
        _parse_iso(start_str) if start_str else None,
        _parse_iso(end_str) if end_str else None,
    )


def recommend_policy(db: Session, backend_ids: list[int] | None = None) -> dict[str, Any]:
    """Recommend a CSP policy. See the module docstring for the selection rules.

    Returns ``directives``, ``warnings``, ``sources`` (per-directive origin
    evidence), ``held_back`` (origins left out, with reasons) and ``summary``.
    ``report-uri`` is not included: the policy's own report path is appended
    when the header is rendered.
    """
    from .page_protect_domain_rules import load_rule_set
    from .page_protect_exclusions import active_rules, is_excluded

    start_str, end_str, start_dt, end_dt = _window(db)
    backend_names: list[str] | None = None
    if backend_ids:
        backend_names = [b.name for b in db.query(Backend).filter(Backend.id.in_(backend_ids)).all()]
    wanted_backends = set(backend_names or [])
    exclusion_rules = active_rules(db)
    domain_rules = load_rule_set(db)

    # --- Violation reports, aggregated in SQL ---
    report_q = db.query(
        CspReport.blocked_uri,
        CspReport.effective_directive,
        CspReport.violated_directive,
        CspReport.client_ip,
        func.count(CspReport.id),
    )
    if start_dt:
        report_q = report_q.filter(CspReport.captured_at >= start_dt)
    if end_dt:
        report_q = report_q.filter(CspReport.captured_at <= end_dt)
    if backend_ids:
        report_q = report_q.filter(CspReport.backend_name.in_(backend_names or []))
    report_groups = report_q.group_by(
        CspReport.blocked_uri, CspReport.effective_directive, CspReport.violated_directive, CspReport.client_ip
    ).all()
    reports_total = sum(n for *_, n in report_groups)
    reported_urls = {uri for uri, *_ in report_groups if uri}

    # --- Inventory ---
    script_q = db.query(PageProtectScript).options(defer(PageProtectScript.content))
    if start_dt:
        # last_seen drifts forward with traffic, so only the lower bound uses it;
        # the upper bound uses first_seen (see below).
        script_q = script_q.filter(PageProtectScript.last_seen >= start_dt)
    scripts = [s for s in script_q.all() if not (exclusion_rules and is_excluded(exclusion_rules, s))]
    ignored_urls = {s.url for s in scripts if s.ignored}

    origins: dict[tuple[str, str], _Origin] = {}
    unknown_backend = 0
    considered = 0

    def entry(directive: str, origin: str) -> _Origin:
        key = (directive, origin)
        if key not in origins:
            item = _Origin(directive, origin)
            rule = domain_rules.match(_host(origin))
            if rule is not None:
                item.rule_category, item.rule_trust = rule.category, rule.trust
                if rule.trust == "bad":
                    item.hold.add("known_bad")
            origins[key] = item
        return origins[key]

    for s in scripts:
        if s.ignored:
            continue
        directive = _RESOURCE_TYPE_TO_DIRECTIVE.get(s.resource_type or "other")
        if not directive:
            continue  # "other": default-src covers it
        manual = (s.source or "").lower() == "manual"
        if wanted_backends and not manual:
            if s.backend_names:
                if not wanted_backends.intersection(s.backend_names):
                    continue
            elif s.url not in reported_urls:
                unknown_backend += 1  # recorded before per-backend tracking
        origin = source_origin(s.url, s.domain)
        if not origin:
            continue
        considered += 1
        item = entry(directive, origin)
        item.add_url(s.url)
        item.manual = item.manual or manual
        # Risk applies to the whole origin even when this asset only appeared after the window.
        item.note_risk(s.analysis_risk_level, s.analysis_risk_score, s.analysis_category)
        if s.analysis_risk_level == "critical":
            item.hold.add("critical_risk")
        elif s.analysis_risk_level == "high":
            item.flags.add("high_risk")
        if s.analysis_category == "suspicious":
            item.flags.add("suspicious")
        if s.hash_changed:
            item.flags.add("unreviewed_change")
        if end_dt and s.first_seen and s.first_seen > end_dt and not manual:
            item.late += 1
            continue
        item.in_window += 1
        item.occurrence_count += s.occurrence_count or 1
        item.evidence.add((s.source or "csp").lower())
        item.clients.update(s.client_keys or [])

    # --- Report evidence and keyword sources ---
    inline: dict[str, int] = {}
    data_dirs: dict[str, int] = {}
    blob_dirs: dict[str, int] = {}
    eval_count = wasm_eval_count = 0
    has_object = False
    for uri, effective, violated, ip, n in report_groups:
        directive = base_directive(directive_name(effective, violated))
        has_object = has_object or directive == "object-src"
        if not uri:
            continue
        if uri in _KEYWORD_URIS:
            if uri == "inline":
                inline[directive] = inline.get(directive, 0) + n
            elif uri == "eval":
                eval_count += n
            elif uri == "wasm-eval":
                wasm_eval_count += n
            elif uri == "data":
                data_dirs[directive] = data_dirs.get(directive, 0) + n
            elif uri == "blob":
                blob_dirs[directive] = blob_dirs.get(directive, 0) + n
            continue
        if uri.startswith("'") or uri in ignored_urls:
            continue
        if exclusion_rules:
            rtype = _DIRECTIVE_TO_RESOURCE_TYPE.get(directive)
            if any(rule.matches(uri, rtype) for rule in exclusion_rules):
                continue
        origin = source_origin(uri)
        if not origin:
            continue
        key = client_key(ip)
        if directive in REPORT_ONLY_DIRECTIVES:
            item = entry(directive, origin)
            item.in_window += 1
            item.occurrence_count += n
            item.evidence.add("csp")
            item.add_url(uri)
            if key:
                item.clients.add(key)
        elif (directive, origin) in origins:
            origins[(directive, origin)].paths.add(path_of(uri))
            if key:
                origins[(directive, origin)].clients.add(key)

    # --- Directives ---
    directives: dict[str, list[str]] = {"default-src": ["'self'"], "base-uri": ["'self'"], "form-action": ["'self'"]}
    warnings: list[str] = []
    sources_detail: dict[str, list[dict[str, Any]]] = {}
    held_back: list[dict[str, Any]] = []
    flagged: dict[str, list[str]] = {f: [] for f in FLAGS}

    if not has_object:
        directives["object-src"] = ["'none'"]
        warnings.append("object-src set to 'none' (no object/embed violations observed)")

    for (directive, origin), item in sorted(origins.items(), key=lambda kv: (kv[0][0], -kv[1].occurrence_count)):
        reasons = sorted(item.hold)
        if item.in_window == 0:
            reasons = sorted({*item.hold, "first_seen_after_baseline"})
        if reasons:
            held_back.append(
                {
                    "directive": directive,
                    "origin": origin,
                    "reasons": reasons,
                    "occurrence_count": item.occurrence_count,
                    "sample_url": item.urls[0] if item.urls else "",
                    "category": item.category or item.rule_category,
                    "risk_level": item.risk_level,
                }
            )
            continue
        clients = len(item.clients)
        if not item.manual:
            if clients == 0:
                item.flags.add("unverified")
            elif clients < MIN_DISTINCT_CLIENTS:
                item.flags.add("single_client")
        for flag in item.flags:
            flagged[flag].append(f"{origin} ({directive})")
        directives.setdefault(directive, ["'self'"])
        if origin not in directives[directive]:
            directives[directive].append(origin)
        sources_detail.setdefault(directive, []).append(
            {
                "origin": origin,
                "occurrence_count": item.occurrence_count,
                "distinct_ips": clients,
                "sample_url": item.urls[0] if item.urls else "",
                "paths": sorted(item.paths),  # for the AI review, not in the API
                "evidence": sorted(item.evidence),
                "flags": sorted(item.flags),
                "category": item.category or item.rule_category,
                "risk_level": item.risk_level,
            }
        )

    def add_keyword(directive: str, keyword: str) -> None:
        directives.setdefault(directive, ["'self'"])
        if keyword not in directives[directive]:
            directives[directive].append(keyword)

    for directive, label in (("script-src", "script"), ("style-src", "style")):
        if inline.get(directive):
            add_keyword(directive, "'unsafe-inline'")
            warnings.append(
                f"'unsafe-inline' added to {directive} ({inline[directive]} inline {label} violations observed)"
            )
    if eval_count:
        add_keyword("script-src", "'unsafe-eval'")
        warnings.append(f"'unsafe-eval' added to script-src ({eval_count} eval violations observed)")
    if wasm_eval_count:
        add_keyword("script-src", "'wasm-unsafe-eval'")
        warnings.append(
            f"'wasm-unsafe-eval' added to script-src ({wasm_eval_count} WebAssembly compile violations observed)"
        )
    for scheme, found in (("data:", data_dirs), ("blob:", blob_dirs)):
        usable = {d: n for d, n in found.items() if d and d != "default-src"}
        for directive in sorted(usable):
            add_keyword(directive, scheme)
        if usable:
            warnings.append(
                f"{scheme} added to {', '.join(sorted(usable))} ({sum(usable.values())} {scheme} URI violations observed)"
            )
        if found.get("default-src") or found.get(""):
            warnings.append(
                f"Some {scheme} violations didn't say which resource type was blocked, so {scheme} was not added for them"
            )

    # --- Warnings ---
    if held_back:
        warnings.insert(
            0,
            f"{len(held_back)} origin(s) were held back from this policy for review: "
            + _name_list([h["origin"] for h in held_back])
            + ". Add one back only if you trust it.",
        )
    flag_text = {
        "high_risk": "High risk per script analysis, review before keeping",
        "suspicious": "Classified as suspicious by script analysis",
        "unreviewed_change": "Content changed and the alert hasn't been reviewed",
        "single_client": "Seen from only one client, which could be a probe or a browser extension",
        "unverified": "No client evidence in this window (recorded before client tracking, or reports were pruned)",
    }
    for flag in FLAGS:
        if flagged[flag]:
            warnings.append(f"{flag_text[flag]}: {_name_list(flagged[flag])}")
    if scripts and reports_total == 0:
        warnings.append(
            "No CSP violation reports in this window, so inline scripts, inline styles and eval can't be detected. "
            "Run this policy in monitor mode and re-run the recommender before enforcing it."
        )
    if unknown_backend:
        warnings.append(
            f"{unknown_backend} asset(s) were recorded before per-backend tracking, so their backend is unknown; "
            "they are included. They are attributed as soon as they are seen again."
        )
    if exclusion_rules:
        warnings.append(
            f"{len(exclusion_rules)} exclusion rule(s) are active: matching assets are not included in this policy. "
            "Add their origins manually if your site needs them, or an enforced policy will block them."
        )
    if not scripts and not reports_total:
        warnings.insert(
            0,
            "No observed data in the selected window. This is a minimal safe policy. "
            "Enable monitoring and let traffic flow to collect data, then re-run the recommender.",
        )

    directives = _order(directives)
    return {
        "directives": directives,
        "warnings": warnings,
        "sources": sources_detail,
        "held_back": held_back,
        "summary": {
            "scripts_analyzed": considered,
            "reports_analyzed": reports_total,
            "baseline_start": start_str,
            "baseline_end": end_str,
            "directives_count": len(directives),
            "backend_filter": backend_names,
            "held_back_count": len(held_back),
        },
    }
