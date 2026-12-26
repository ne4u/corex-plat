"""Risk Scoring engine: Cloudflare-style expression + signed integer points.

A Risk Rule is an ordered rule with a Cloudflare-parity expression and a
signed integer ``points`` value. When a request matches the rule's expression,
the points are added to ``txn.risk.score`` (clamped 0..99). The score is
computed **before** Security Rules so the Security Rules engine can reference
``risk.score`` and ``risk.rules_hit`` in its own expressions.

Architecture (three-phase hybrid):
1. ``lua.risk_capture`` (pure Lua) — derives 10 metadata fields from
   ``txn.req_fp.*`` vars + raw headers + GeoIP, stores in ``txn.risk_fp.*``.
2. Per-rule match flags — Python translates each rule's expression to a
   HAProxy condition and emits ``set-var(txn.risk.match_<id>) bool(1) if {cond}``.
3. ``lua.risk_compute`` (pure Lua) — reads match flags + a generated points
   table (``risk_rules_data.lua``), sums points, clamps to [0,99], sets
   ``txn.risk.score`` and ``txn.risk.rules_hit``.

This module provides:
- Expression validation (reuses ``security_rules.parse_expression`` / ``translate``).
- Category derivation from expression AST fields.
- Score budget enforcement (sum of enabled positive points ≤ 99).
- Baseline seeding (Default ruleset, its rules, and seed security lists).
- Data file writer (``write_risk_rules_data_file``).
"""

import logging
import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from . import security_rules

logger = logging.getLogger(__name__)
settings = get_settings()

# Path to the generated Lua data file (relative to project root, same dir as
# security list files). In Docker, this is /app/data/risk_rules_data.lua.
RISK_RULES_DATA_FILENAME = "risk_rules_data.lua"

# ---------------------------------------------------------------------------
# Category derivation
# ---------------------------------------------------------------------------

# Maps expression field names to risk rule categories.
# The FIRST field reference in the expression (by AST traversal order:
# left-to-right, depth-first) determines the category.
_FIELD_CATEGORIES: dict[str, str] = {
    # Protocol & Transport
    "http.request.version_numeric": "protocol",
    "http.request.version": "protocol",
    "http.request.tls": "protocol",
    "http.request.tls.version": "protocol",
    "http.request.tls.cipher": "protocol",
    "http.request.keep_alive": "protocol",
    "http.request.fingerprint.cipher_count": "protocol",
    "http.request.fingerprint.ext_count": "protocol",
    "http.request.alpn": "protocol",
    # Header Anomalies
    "http.request.fingerprint.header_count": "headers",
    "http.request.fingerprint.header_list": "headers",
    "http.request.user_agent_length": "headers",
    "http.request.headers": "headers",  # bracket field — any header reference
    "http.request.user_agent": "headers",
    "http.request.referer": "headers",
    # Geo & Time
    "http.request.geo_lang_mismatch": "geo",
    "http.request.geoip.timezone_mismatch": "geo",
    "http.request.hour": "geo",
    "ip.geoip.country": "geo",
    "ip.geoip.continent": "geo",
    "ip.geoip.city": "geo",
    "ip.geoip.region": "geo",
    "ip.geoip.timezone": "geo",
    # Behavioral
    "http.request.fingerprint.path_depth": "behavioral",
    "http.request.uri_length": "behavioral",
    "http.request.param_count": "behavioral",
    "http.request.fingerprint.body_depth": "behavioral",
    "http.request.uri.path": "behavioral",
    "http.request.uri": "behavioral",
    "http.request.full_uri": "behavioral",
    "http.request.fingerprint.param_keys": "behavioral",
    "http.request.fingerprint.param_types": "behavioral",
    "http.request.fingerprint.param_lens": "behavioral",
    # Business-logic rules
    "bola.flagged": "behavioral",
    "bola.distinct_objects": "behavioral",
    "sequence.violated": "behavioral",
    # Auth (trust)
    "auth.valid": "trust",
    "auth.type": "trust",
    # List-based (usually used with `in $`)
    "ip.src": "list",
    "ip.geoip.asnum": "list",
    "http.request.ja4": "list",
    # Client fingerprints
    "http.request.ja4h": "protocol",
    "http.request.ja4t": "protocol",
    "http.request.h2fp": "protocol",
    "http.request.h3fp": "protocol",
    # Beacon Trust (Page Protect beacon — trusted IP via stick table)
    "ip.beacon_trusted": "trust",
    # Verified bots
    "bot.verified": "trust",
    "bot.matched": "headers",
    "bot.verification_pending": "trust",
    "bot.slug": "headers",
    "bot.name": "headers",
    "bot.category": "headers",
    "bot.verification_method": "trust",
}

# Valid category values (for validation on create/update).
VALID_CATEGORIES = {"protocol", "headers", "geo", "behavioral", "list", "trust", "custom"}


def _collect_fields(node: dict[str, Any]) -> list[str]:
    """Collect field references from an AST in left-to-right depth-first order."""
    if not isinstance(node, dict):
        return []
    t = node.get("type")
    if t in ("and", "or"):
        fields: list[str] = []
        for child in node.get("children", []):
            fields.extend(_collect_fields(child))
        return fields
    if t == "not":
        return _collect_fields(node.get("child", {}))
    # Leaf nodes
    field = node.get("field")
    if field:
        return [field]
    return []


def _has_in_list(node: dict[str, Any]) -> bool:
    """Check whether the AST contains any in_list leaf node."""
    if not isinstance(node, dict):
        return False
    t = node.get("type")
    if t in ("and", "or"):
        return any(_has_in_list(c) for c in node.get("children", []))
    if t == "not":
        return _has_in_list(node.get("child", {}))
    return t == "in_list"


def derive_category(ast: dict[str, Any] | None, points: int = 0) -> str:
    """Derive a risk rule category from its expression AST and points.

    Rules:
    - If points < 0 → "trust" (negative-point rules are trust signals).
    - If any AST node has type "in_list" → "list" (list-based rules are distinctive).
    - Otherwise, the FIRST field in the expression (by AST traversal order)
      determines the category via _FIELD_CATEGORIES.
    - If no field matches → "custom".
    """
    if points < 0:
        return "trust"
    if ast and _has_in_list(ast):
        return "list"
    if not ast:
        return "custom"
    fields = _collect_fields(ast)
    for field in fields:
        # Check exact match first
        if field in _FIELD_CATEGORIES:
            return _FIELD_CATEGORIES[field]
        # Check bracket field prefix (e.g. http.request.headers["cookie"] → http.request.headers)
        for bracket_field in ("http.request.headers", "http.request.cookies", "auth.claim"):
            if field.startswith(bracket_field):
                return _FIELD_CATEGORIES.get(bracket_field, "custom")
    return "custom"


# ---------------------------------------------------------------------------
# Slug generation + validation
# ---------------------------------------------------------------------------

_SLUG_RE = re.compile(r"^[a-z_][a-z0-9_]*$")


def slugify_ruleset_name(name: str) -> str:
    """Convert a display name to a HAProxy-safe slug.

    Rules:
    - Lowercase
    - Replace spaces/hyphens/special chars with underscores
    - Strip leading/trailing underscores
    - Must match ^[a-z_][a-z0-9_]*$ (valid HAProxy var name segment)
    - If the result would start with a digit, prepend "rs_"
    - If the result is empty, return "ruleset"
    """
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", name).strip("_").lower()
    if not slug:
        return "ruleset"
    if slug[0].isdigit():
        slug = "rs_" + slug
    return slug


def validate_slug(slug: str) -> bool:
    """Check whether a slug is a valid HAProxy var name segment."""
    return bool(_SLUG_RE.match(slug))


# ---------------------------------------------------------------------------
# Ruleset CRUD helpers
# ---------------------------------------------------------------------------


def create_ruleset(
    db: Session,
    name: str,
    description: str | None = None,
) -> Any:
    """Create a new RiskRuleset with an auto-generated unique slug.

    If the slug collides with an existing ruleset, appends _2, _3, etc.
    """
    from ..models.models import RiskRuleset

    base_slug = slugify_ruleset_name(name)
    slug = base_slug
    suffix = 2
    while db.query(RiskRuleset).filter(RiskRuleset.slug == slug).first():
        slug = f"{base_slug}_{suffix}"
        suffix += 1

    max_priority = db.query(RiskRuleset).order_by(RiskRuleset.priority.desc()).first()
    priority = (max_priority.priority + 1) if max_priority else 0

    ruleset = RiskRuleset(
        name=name,
        slug=slug,
        description=description,
        enabled=True,
        priority=priority,
    )
    db.add(ruleset)
    db.commit()
    db.refresh(ruleset)
    return ruleset


def update_ruleset(
    db: Session,
    ruleset_id: int,
    name: str | None = None,
    description: str | None = None,
    enabled: bool | None = None,
) -> Any:
    """Update a RiskRuleset. Regenerates slug if name changes.

    The "default" ruleset's slug is locked and cannot be changed.
    Returns the updated ruleset.
    """
    from ..models.models import RiskRuleset

    ruleset = db.get(RiskRuleset, ruleset_id)
    if not ruleset:
        raise ValueError(f"Ruleset {ruleset_id} not found")

    if name is not None and name != ruleset.name:
        ruleset.name = name
        # Regenerate slug unless this is the default ruleset
        if ruleset.slug != "default":
            new_slug = slugify_ruleset_name(name)
            # Ensure uniqueness (excluding self)
            existing = (
                db.query(RiskRuleset)
                .filter(
                    RiskRuleset.slug == new_slug,
                    RiskRuleset.id != ruleset_id,
                )
                .first()
            )
            if existing:
                raise ValueError(f"Slug '{new_slug}' already in use by another ruleset")
            ruleset.slug = new_slug

    if description is not None:
        ruleset.description = description
    if enabled is not None:
        ruleset.enabled = enabled

    db.commit()
    db.refresh(ruleset)
    return ruleset


def delete_ruleset(db: Session, ruleset_id: int, force: bool = False) -> None:
    """Delete a RiskRuleset. Prevents deletion of the "default" ruleset.

    Cascade deletes all rules in the ruleset.
    """
    from ..models.models import RiskRuleset

    ruleset = db.get(RiskRuleset, ruleset_id)
    if not ruleset:
        raise ValueError(f"Ruleset {ruleset_id} not found")

    if ruleset.slug == "default" and not force:
        raise ValueError("Cannot delete the 'default' ruleset. It is required for backward compatibility.")

    db.delete(ruleset)
    db.commit()


# ---------------------------------------------------------------------------
# Expression validation (reuses security_rules engine)
# ---------------------------------------------------------------------------


def parse_expression(text: str) -> dict[str, Any]:
    """Parse a Cloudflare-style expression string into an AST dict.

    Reuses the security_rules parser so the same field set and boolean fields
    are recognized.
    """
    return security_rules.parse_expression(text)


def validate_expression(text: str, db: Session | None = None) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Validate a risk rule expression.

    Returns (ok, ast, error). Rejects response-phase expressions (all risk
    scoring is request-phase). If db is provided, also resolves list references
    via translate() to catch field/list errors early.
    """
    if not text or not text.strip():
        return True, None, None
    try:
        ast = parse_expression(text)
        if db is not None:
            condition, phase = security_rules.translate(ast, db)
            if phase == "response":
                return False, None, "Risk rules must be request-phase (cannot reference response fields)"
        else:
            # Without db, still check phase by examining the AST
            phase = security_rules._determine_phase(ast)
            if phase == "response":
                return False, None, "Risk rules must be request-phase (cannot reference response fields)"
        return True, ast, None
    except ValueError as e:
        return False, None, str(e)


# ---------------------------------------------------------------------------
# Rule helpers
# ---------------------------------------------------------------------------


def rules_for_listener(db: Session, listener_id: int) -> list[Any]:
    """Return enabled RiskRules matching the given listener, ordered by priority."""
    from ..models.models import RiskRule

    rules = db.query(RiskRule).filter(RiskRule.enabled == True).order_by(RiskRule.priority).all()
    matched = []
    for rule in rules:
        lids = rule.listener_ids or []
        # [] = all listeners
        if not lids or listener_id in lids:
            matched.append(rule)
    return matched


def reorder_rules(db: Session, ordered_ids: list[int]) -> None:
    """Reassign priorities based on the given ordered list of rule IDs."""
    from ..models.models import RiskRule

    for priority, rule_id in enumerate(ordered_ids):
        rule = db.get(RiskRule, rule_id)
        if rule:
            rule.priority = priority
    db.commit()


# ---------------------------------------------------------------------------
# HAProxy emission
# ---------------------------------------------------------------------------

# Characters that could break a HAProxy set-var str() value or inject config.
_LOG_VALUE_RE = re.compile(r"[\r\n;\\\"']")






# ---------------------------------------------------------------------------
# Data file writer
# ---------------------------------------------------------------------------










# ---------------------------------------------------------------------------
# Toggle safety helpers
# ---------------------------------------------------------------------------

# Fields that require req_fp_enabled (set by the Rust haproxy-req-fp module).
_REQ_FP_RISK_FIELDS = {
    "http.request.fingerprint.cipher_count",
    "http.request.fingerprint.ext_count",
    "http.request.user_agent_length",
    "http.request.hour",
    "http.request.uri_length",
    "http.request.param_count",
    "http.request.version_numeric",
    "http.request.keep_alive",
    "http.request.geo_lang_mismatch",
    "http.request.geoip.timezone_mismatch",
    # Also covers fields derived from req_fp subfields
    "http.request.fingerprint.path_depth",
    "http.request.fingerprint.body_depth",
    "http.request.fingerprint.header_count",
    "http.request.fingerprint.header_list",
    "http.request.fingerprint.param_keys",
    "http.request.fingerprint.param_types",
    "http.request.fingerprint.param_lens",
}

# Fields that require ja4_enabled (JA4 Lua script loaded).
_JA4_RISK_FIELDS = {
    "http.request.fingerprint.cipher_count",
    "http.request.fingerprint.ext_count",
    "http.request.ja4",
}

# Fingerprint setting → risk fields that stay empty while it is off.
RISK_FINGERPRINT_TOGGLE_FIELDS: dict[str, set[str]] = {
    "ja4_enabled": _JA4_RISK_FIELDS,
    "ja4h_enabled": {"http.request.ja4h"},
    "ja4t_enabled": {"http.request.ja4t"},
    "h2fp_enabled": {"http.request.h2fp", "http.request.h3fp"},
}


def _ast_references_any_field(node: dict[str, Any], fields: set) -> bool:
    """Check whether an AST node references any of the given fields."""
    if not isinstance(node, dict):
        return False
    t = node.get("type")
    if t in ("and", "or"):
        return any(_ast_references_any_field(c, fields) for c in node.get("children", []))
    if t == "not":
        return _ast_references_any_field(node.get("child", {}), fields)
    field = node.get("field", "")
    if field in fields:
        return True
    # Check bracket field prefixes
    for f in fields:
        if field.startswith(f + "[") or field.startswith(f + "."):
            return True
    return False


def rules_referencing_req_fp(db: Session) -> list[Any]:
    """Return enabled RiskRules referencing txn.risk_fp.* / req_fp-derived fields.

    Used by the req_fp_enabled toggle to auto-disable rules that would produce
    a broken HAProxy config (referencing vars set by the Rust req_fp module).
    """
    from ..models.models import RiskRule

    rules = db.query(RiskRule).filter(RiskRule.enabled == True).all()
    return [r for r in rules if risk_rule_references_req_fp(r)]


def risk_rule_references_req_fp(rule: Any) -> bool:
    ast = rule.expression_ast
    if isinstance(ast, dict) and _ast_references_any_field(ast, _REQ_FP_RISK_FIELDS):
        return True
    # Fall back to scanning the raw expression text
    return isinstance(rule.expression, str) and any(f in rule.expression for f in _REQ_FP_RISK_FIELDS)


def rules_referencing_ja4_fields(db: Session) -> list[Any]:
    """Return enabled RiskRules referencing JA4-derived fields (cipher_count, ext_count, ja4).

    Used by the ja4_enabled toggle to auto-disable rules that would produce
    a broken HAProxy config.
    """
    return rules_referencing_risk_fields(db, _JA4_RISK_FIELDS)


def rules_referencing_risk_fields(db: Session, fields: set[str]) -> list[Any]:
    """Return enabled RiskRules referencing any of `fields`."""
    from ..models.models import RiskRule

    rules = db.query(RiskRule).filter(RiskRule.enabled == True).all()
    return [r for r in rules if risk_rule_references_fields(r, fields)]


def risk_rule_references_fields(rule: Any, fields: set[str]) -> bool:
    from .security_rules import expression_mentions_field

    ast = rule.expression_ast
    if isinstance(ast, dict) and _ast_references_any_field(ast, fields):
        return True
    return isinstance(rule.expression, str) and any(expression_mentions_field(rule.expression, f) for f in fields)


# ---------------------------------------------------------------------------
# Baseline seeding (Default ruleset, its rules, and seed security lists)
# ---------------------------------------------------------------------------

# Baseline rulesets: (name, slug, description)
_BASELINE_RULESETS: list[tuple[str, str, str]] = [
    ("Default", "default", "Default risk scoring ruleset — applies to all traffic types"),
]

# Baseline rules per ruleset: (ruleset_slug, name, expression, points, category, log)
# Points are calibrated to actual risk. The total of matched rules is clamped
# to [0, 99] at runtime by the Lua risk_compute action.
_BASELINE_RULES_BY_RULESET: list[tuple[str, str, str, int, str, bool]] = [
    # === DEFAULT — rules that apply to ALL traffic ===
    ("default", "HTTP/1.0 protocol", "http.request.version_numeric < 11", 5, "protocol", True),
    ("default", "TLS 1.0 or 1.1", 'http.request.tls.version ~ "(?i)TLSv1\\.[01]"', 8, "protocol", True),
    ("default", "High-risk country", "ip.geoip.country in $geo:high_risk_countries", 15, "list", True),
    ("default", "IP in blocklist", "ip.src in $network:ip_blocklist", 85, "list", True),
    ("default", "Datacenter ASN", "ip.geoip.asnum in $asn:datacenter_asns", 10, "list", True),
    ("default", "Known bot JA4", "http.request.ja4 in $ja4:known_bot_ja4", 30, "list", True),
    ("default", "Very deep path", "http.request.fingerprint.path_depth > 8", 8, "behavioral", True),
    ("default", "Long URI", "http.request.uri_length > 1024", 5, "behavioral", True),
    ("default", "High param count", "http.request.param_count > 20", 5, "behavioral", True),
    ("default", "Deep JSON body", "http.request.fingerprint.body_depth > 10", 5, "behavioral", True),
    ("default", "Geo/Lang mismatch", "http.request.geo_lang_mismatch", 8, "geo", True),
    # Trust signals (negative points subtract from score)
    ("default", "Valid auth", 'auth.valid and auth.type != "n"', -15, "trust", True),
    ("default", "Beacon-trusted IP", "ip.beacon_trusted > 0", -15, "trust", True),
    # Verified bots — inert until a Verified Bots entry is enabled.
    ("default", "Verified bot", "bot.verified", -60, "trust", True),
    (
        "default",
        "Claimed bot failed verification",
        "bot.matched and not bot.verified and not bot.verification_pending",
        30,
        "headers",
        True,
    ),
    # JA4H is new signal — seeded off until admins have observed real traffic.
    (
        "default",
        "Known automation JA4H",
        "http.request.ja4h in $ja4:known_bot_ja4h",
        25,
        "list",
        True,
    ),
    # Fingerprint structure — JA4 is on by default; JA4H parks until enabled.
    ("default", "JA4 missing SNI", 'http.request.ja4 ~ "^[tqd][a-z0-9]{2}i"', 10, "protocol", True),
    (
        "default",
        "JA4 ALPN/HTTP version mismatch",
        '(http.request.ja4 ~ "^[^_]+h2_" and http.request.version_numeric < 20) or (http.request.ja4 ~ "^[^_]+01_" and http.request.version_numeric >= 20)',
        15,
        "protocol",
        True,
    ),
    (
        "default",
        "JA4H missing Accept-Language",
        'http.request.ja4h ~ "^[a-z]{2}[0-9]{2}[cn][rn][0-9]{2}0000_"',
        8,
        "protocol",
        True,
    ),
    ("default", "Empty User-Agent", "http.request.user_agent_length = 0", 12, "headers", True),
    ("default", "Sparse request headers", "http.request.fingerprint.header_count < 4", 8, "headers", True),
]

# Seeded but left disabled (opt in after observing traffic).
_BASELINE_DISABLED_RULES = {
    "Known automation JA4H",
    "High-risk country",
    "Geo/Lang mismatch",
}

# Previous seed values. Migration rewrites or disables a row only when
# name, expression, and points still match these defaults.
_PREVIOUS_RISK_DEFAULTS: dict[str, tuple[str, int]] = {
    "High-risk country": ("ip.geoip.country in $geo:high_risk_countries", 15),
    "Datacenter ASN": ("ip.geoip.asnum in $asn:datacenter_asns", 25),
    "Deep path": ("http.request.fingerprint.path_depth > 4", 3),
    "Geo/Lang mismatch": ("http.request.geo_lang_mismatch", 8),
    "Timezone mismatch": ("http.request.geoip.timezone_mismatch", 8),
    "Off-hours request": ("http.request.hour < 5", 3),
    "Valid auth": ("auth.valid", -15),
    "HTTP/2+": ("http.request.version_numeric >= 20", -5),
}
_RETIRED_RISK_DEFAULTS = {"Deep path", "Timezone mismatch", "Off-hours request", "HTTP/2+"}
_PREVIOUS_HIGH_RISK_COUNTRIES = {"RU", "CN", "KP", "IR", "SY", "BY", "VE", "UA"}
_PREVIOUS_DATACENTER_ASNS = {
    "AS14618",
    "AS15169",
    "AS8075",
    "AS16509",
    "AS13335",
    "AS24940",
    "AS14061",
    "AS16276",
    "AS49505",
    "AS63949",
}

# UA family → (UA match regex, UA exclusion regex or "", pseudo-header orders
# over HTTP/2, over HTTP/3 or "" if not known: then only HTTP/2 counts). Where
# versions differ, `|` separates their orders. The order is h2-fp part 4 and
# h3-fp part 5 (before the trailing `|huff`). `[|]` instead of `\|` — the
# expression lexer eats backslashes.
_PSEUDO_ORDER_FAMILIES: list[tuple[str, str, str, str, str]] = [
    ("Chromium", "(Chrome|Chromium|Edg)/", "CriOS|FxiOS|EdgiOS", "m,a,s,p", "m,a,s,p"),
    # Its HTTP/3 library (neqo) has an order of its own.
    ("Firefox", "Firefox/", "FxiOS|Seamonkey", "m,p,a,s", "m,s,a,p"),
    # Up to version 17, and from 18 on.
    (
        "Safari",
        "Version/[0-9.]+ .*Safari/",
        "Chrome|Chromium|CriOS|FxiOS|EdgiOS|Edg/|OPR/|Android",
        "m,s,p,a|m,s,a,p",
        "",
    ),
    # Uses the network stack of iOS, like Safari.
    ("iOS Chrome", "CriOS/", "", "m,s,p,a|m,s,a,p", ""),
    # nghttp and older curl, and curl since it has `Curl_http_req_to_h2`.
    ("curl", "^curl/|nghttp2/", "", "m,p,s,a|m,s,a,p", ""),
]


def _pseudo_order_mismatch_rules() -> list[tuple[str, str, str, int, str, bool]]:
    """One rule per UA family: the claimed browser's h2/h3 pseudo-header order
    differs from what that browser actually sends. HTTP/1.x requests carry
    neither fingerprint, so the non-empty guards keep them unscored."""

    def differs(field: str, orders: str, end: str) -> str:
        order = f"({orders})" if "|" in orders else orders
        return f'({field} ~ "." and not {field} ~ "[|]{order}{end}")'

    rules = []
    for family, ua_re, ua_exclude, h2_orders, h3_orders in _PSEUDO_ORDER_FAMILIES:
        ua = f'http.request.user_agent ~ "{ua_re}"'
        if ua_exclude:
            ua += f' and not http.request.user_agent ~ "{ua_exclude}"'
        mismatch = differs("http.request.h2fp", h2_orders, "$")
        if h3_orders:
            mismatch = f'({mismatch} or {differs("http.request.h3fp", h3_orders, "[|][^|]*$")})'
        rules.append(
            ("default", f"UA/pseudo-header order mismatch: {family}", f"{ua} and {mismatch}", 35, "protocol", True)
        )
    return rules


_BASELINE_RULES_BY_RULESET += _pseudo_order_mismatch_rules()

# Seed security lists: (name, type, description, entries)
_BASELINE_LISTS: list[tuple[str, str, str, list[str]]] = [
    (
        "high_risk_countries",
        "geo",
        "High-risk countries (baseline seed — adjust as needed)",
        ["RU", "CN", "KP", "IR", "SY", "BY", "VE"],
    ),
    (
        "datacenter_asns",
        "asn",
        "Major cloud/hosting provider ASNs (baseline seed)",
        [
            "AS14618",
            "AS15169",
            "AS8075",
            "AS16509",
            "AS24940",
            "AS14061",
            "AS16276",
            "AS49505",
            "AS63949",
        ],
    ),
    (
        "known_bot_ja4",
        "ja4",
        "Known bot/tool JA4 fingerprints (baseline seed — add observed fingerprints)",
        [
            # curl default (TLS 1.3, no SNI, no ALPN)
            "t13d000000_000000000000_000000000000",
            # Python requests default
            "t13d1516h2_8daaf6152771_b186095e22b6",
        ],
    ),
    ("ip_blocklist", "network", "IP blocklist (empty — populate manually or via dynamic feeds)", []),
    (
        "known_bot_ja4h",
        "ja4",
        "Known automation JA4H request fingerprints (empty — add fingerprints observed in logs)",
        [],
    ),
]


def _rule_matches_previous_default(rule: Any, name: str) -> bool:
    previous = _PREVIOUS_RISK_DEFAULTS.get(name)
    return previous is not None and rule.expression == previous[0] and rule.points == previous[1]


def retune_untouched_risk_defaults(db: Session) -> int:
    """Rewrite or disable risk defaults that still match the previous seed.

    Operator-edited rules (changed expression or points) are left alone.
    Only the k1f2p3r4s5t6 migration may call this: after it has run, a row that
    matches an old default can be an operator's choice, such as turning
    "High-risk country" on.
    Returns the number of rules changed.
    """
    from ..models.models import AsnList, AsnListEntry, GeoList, GeoListEntry, RiskRule

    changed = 0
    current = {name: (expression, points) for _, name, expression, points, *_ in _BASELINE_RULES_BY_RULESET}

    for rule in db.query(RiskRule).all():
        if not _rule_matches_previous_default(rule, rule.name):
            continue
        if rule.name in _RETIRED_RISK_DEFAULTS or rule.name in {"High-risk country", "Geo/Lang mismatch"}:
            if rule.enabled:
                rule.enabled = False
                changed += 1
            continue
        expression, points = current[rule.name]
        if rule.expression == expression and rule.points == points:
            continue
        try:
            ast = parse_expression(expression)
        except ValueError:
            ast = None
        rule.expression = expression
        rule.expression_ast = ast
        rule.points = points
        rule.category = derive_category(ast, points)
        changed += 1

    geo = db.query(GeoList).filter(GeoList.name == "high_risk_countries").first()
    if geo is not None:
        values = {entry.value for entry in geo.entries}
        if values == _PREVIOUS_HIGH_RISK_COUNTRIES:
            db.query(GeoListEntry).filter(GeoListEntry.list_id == geo.id, GeoListEntry.value == "UA").delete()
            changed += 1

    asn = db.query(AsnList).filter(AsnList.name == "datacenter_asns").first()
    if asn is not None:
        values = {entry.value for entry in asn.entries}
        if values == _PREVIOUS_DATACENTER_ASNS:
            db.query(AsnListEntry).filter(AsnListEntry.list_id == asn.id, AsnListEntry.value == "AS13335").delete()
            changed += 1

    return changed


@dataclass
class BaselineSeedResult:
    """What one baseline load did. ``skipped_*`` count items that already
    existed; ``disabled_rules`` names the newly created rules that start off,
    so the two never overlap."""

    created_rules: int = 0
    created_lists: int = 0
    created_rulesets: int = 0
    skipped_rules: int = 0
    skipped_lists: int = 0
    skipped_rulesets: int = 0
    disabled_rules: list[str] = field(default_factory=list)

    @property
    def skipped(self) -> int:
        return self.skipped_rules + self.skipped_lists + self.skipped_rulesets


def seed_baseline_rules(db: Session) -> BaselineSeedResult:
    """Create the Default ruleset, its baseline rules and the seed security lists.

    Idempotent: checks ruleset slugs, rule names, and list names before
    creating; whatever already exists is left exactly as it is.
    """
    from ..models.models import (
        AsnList,
        AsnListEntry,
        GeoList,
        GeoListEntry,
        Ja4List,
        Ja4ListEntry,
        NetworkList,
        NetworkListEntry,
        RiskRule,
        RiskRuleset,
    )

    result = BaselineSeedResult()

    # --- Seed rulesets ---
    slug_to_id: dict[str, int] = {}
    for name, slug, description in _BASELINE_RULESETS:
        existing = db.query(RiskRuleset).filter(RiskRuleset.slug == slug).first()
        if existing:
            slug_to_id[slug] = existing.id
            result.skipped_rulesets += 1
            continue
        # Determine priority
        max_priority = db.query(RiskRuleset).order_by(RiskRuleset.priority.desc()).first()
        priority = (max_priority.priority + 1) if max_priority else 0
        ruleset = RiskRuleset(
            name=name,
            slug=slug,
            description=description,
            enabled=True,
            priority=priority,
        )
        db.add(ruleset)
        db.flush()
        slug_to_id[slug] = ruleset.id
        result.created_rulesets += 1

    db.flush()

    # --- Seed security lists ---
    for name, list_type, description, entries in _BASELINE_LISTS:
        if list_type == "geo":
            existing = db.query(GeoList).filter(GeoList.name == name).first()
            if existing:
                result.skipped_lists += 1
                continue
            lst = GeoList(name=name, description=description)
            db.add(lst)
            db.flush()
            for value in entries:
                db.add(GeoListEntry(list_id=lst.id, value=value))
            result.created_lists += 1
        elif list_type == "asn":
            existing = db.query(AsnList).filter(AsnList.name == name).first()
            if existing:
                result.skipped_lists += 1
                continue
            lst = AsnList(name=name, description=description)
            db.add(lst)
            db.flush()
            for value in entries:
                db.add(AsnListEntry(list_id=lst.id, value=value))
            result.created_lists += 1
        elif list_type == "ja4":
            existing = db.query(Ja4List).filter(Ja4List.name == name).first()
            if existing:
                result.skipped_lists += 1
                continue
            lst = Ja4List(name=name, description=description)
            db.add(lst)
            db.flush()
            for value in entries:
                db.add(Ja4ListEntry(list_id=lst.id, value=value))
            result.created_lists += 1
        elif list_type == "network":
            existing = db.query(NetworkList).filter(NetworkList.name == name).first()
            if existing:
                result.skipped_lists += 1
                continue
            lst = NetworkList(name=name, description=description)
            db.add(lst)
            db.flush()
            for value in entries:
                db.add(NetworkListEntry(list_id=lst.id, value=value))
            result.created_lists += 1

    db.flush()

    # --- Seed risk rules per ruleset ---
    existing_names = set(r.name for r in db.query(RiskRule).all())
    new_rules: list[Any] = []

    # Track per-ruleset priority counter
    priority_counters: dict[int, int] = {}
    for rs_id in slug_to_id.values():
        max_pri = db.query(RiskRule).filter(RiskRule.ruleset_id == rs_id).order_by(RiskRule.priority.desc()).first()
        priority_counters[rs_id] = (max_pri.priority + 1) if max_pri else 0

    for ruleset_slug, name, expression, points, category, log in _BASELINE_RULES_BY_RULESET:
        if name in existing_names:
            result.skipped_rules += 1
            continue

        rs_id = slug_to_id.get(ruleset_slug)
        if rs_id is None:
            # Ruleset doesn't exist (shouldn't happen, but defensive)
            result.skipped_rules += 1
            continue

        # Parse expression to get AST
        try:
            ast = parse_expression(expression)
        except ValueError:
            ast = None

        rule = RiskRule(
            name=name,
            expression=expression,
            expression_ast=ast,
            points=points,
            category=category,
            enabled=name not in _BASELINE_DISABLED_RULES,
            priority=priority_counters.get(rs_id, 0),
            log=log,
            ruleset_id=rs_id,
        )
        db.add(rule)
        new_rules.append(rule)
        priority_counters[rs_id] = priority_counters.get(rs_id, 0) + 1
        result.created_rules += 1

    db.flush()
    _park_rules_behind_off_toggles(db, new_rules)
    result.disabled_rules = [r.name for r in new_rules if not r.enabled]
    db.commit()
    return result


def _park_rules_behind_off_toggles(db: Session, rules: list[Any]) -> None:
    """Seeded rules whose fingerprint capture is off start disabled and join
    that toggle's restore list, exactly as if the toggle had been flipped
    after seeding."""
    import json

    from .security_rules import fingerprint_capture_on
    from .settings import get_setting, set_setting

    # Snapshot first: a rule parked by one toggle must still be recorded by
    # every other off toggle it reads, or it is restored too early.
    seeded_on = [r for r in rules if r.enabled]
    for key, fields in RISK_FINGERPRINT_TOGGLE_FIELDS.items():
        if fingerprint_capture_on(db, key):
            continue
        parked = [
            r.id
            for r in seeded_on
            if isinstance(r.expression_ast, dict) and _ast_references_any_field(r.expression_ast, fields)
        ]
        if not parked:
            continue
        for r in rules:
            if r.id in parked:
                r.enabled = False
        store = f"{key.removesuffix('_enabled')}_risk_auto_disabled_rule_ids"
        try:
            prior = json.loads(get_setting(db, store, "[]") or "[]")
        except (json.JSONDecodeError, TypeError):
            prior = []
        set_setting(db, store, json.dumps(sorted(set(prior) | set(parked))))
