"""Policy-agent bundle generation.

Renders the JSON document the Rust policy-agent loads at startup and on
SIGHUP (schema: policy-agent/src/config.rs `PolicyBundle`). Written by
services/angie.py's write_config() in the same apply pass as angie.conf,
so the proxy and the decision plane never disagree about the config
generation.

Sections map to today's artifacts:
    waf_profiles     ← waf_directives.py app directives (one profile per
                       listener + a default), same SecLang content
    security_rules   ← SecurityRule rows (expression_ast + action params)
    lists            ← security list entries (flattened, notes stripped)
    rate_limits      ← rate limit rows → sliding-window configs
    risk             ← risk scoring rules (port of risk_rules_data.lua)
    captcha          ← provider/settings
    transforms       ← resp_transform rules → agent response ops
    business_logic   ← LogicRule rows (object-ownership, enumeration, unseen-object and sequence checks) and
                       the LogicLogin rows they rely on
    health_checks    ← backends with health_check_enabled
    geoip_dbs        ← MMDB paths from settings
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from sqlalchemy.orm import Session

from app.core.config import get_settings, valkey_connection_params
from app.services.agent_governance import build_governance_section
from app.services.business_logic import bundle_section as business_logic_section
from app.services.policy_debug import resolve_debug_token

logger = logging.getLogger(__name__)
settings = get_settings()


def _get_setting(db: Session | None, key: str, default: Any = None) -> Any:
    if db is None:
        return default
    try:
        from app.services.settings import get_setting
        return get_setting(db, key, default)
    except Exception:
        return default


_BUNDLE_VERSION_KEY = "policy_agent_bundle_version"


def current_bundle_version(db: Session | None) -> int:
    """Version stamp of the last applied bundle.

    Persisted in the settings table so it is stable across regenerations —
    the config-status check regenerates the bundle and diffs it against the
    ``.applied`` snapshot, so a wall-clock version would report permanent
    drift. ``angie.write_config`` bumps it via ``set_bundle_version`` after
    the artifacts are durably written.
    """
    raw = _get_setting(db, _BUNDLE_VERSION_KEY, None)
    if raw is not None:
        try:
            return int(str(raw))
        except (TypeError, ValueError):
            return 0
    # Pre-version-persistence installs: adopt the version stamped into the
    # existing .applied snapshot (a wall-clock value) so the next regen
    # doesn't report a spurious version-only diff.
    try:
        from pathlib import Path

        applied = Path(f"{settings.POLICY_AGENT_CONFIG_PATH}.applied")
        if applied.exists():
            return int(json.loads(applied.read_text()).get("version") or 0)
    except Exception:
        pass
    return 0


def set_bundle_version(db: Session, version: int) -> None:
    """Record ``version`` as the applied bundle version (apply path only)."""
    from app.services.settings import set_setting
    set_setting(db, _BUNDLE_VERSION_KEY, str(version))


# ------------------------------------------------------------------
# WAF profiles — one per enabled WafRule listener scope. The directive
# content is the same SecLang waf_directives.py emits; the agent
# compiles each into an independent zentinel-modsec engine.
# ------------------------------------------------------------------

def _waf_profiles(db: Session) -> dict[str, Any]:
    from app.services import vpatch, waf_directives

    profiles: dict[str, Any] = {}
    vpatch_states = vpatch.load_states(db)
    # waf_directives groups rules into per-listener profiles; the SecLang is
    # byte-identical to what coraza-spoa consumed — the agent compiles each
    # into an independent zentinel-modsec engine.
    for listener_id, directives, rules in waf_directives.per_listener_directives(db):
        name = f"listener_{listener_id}" if listener_id is not None else "default"
        profile: dict[str, Any] = {"directives": directives}
        if waf_directives.allows_large_bodies(rules):
            profile["body_prefix"] = waf_directives.INSPECTED_BODY_MAX
        detect_rules = vpatch.detect_rule_ids(vpatch_states, listener_id)
        if detect_rules:
            profile["detect_rules"] = detect_rules
        # The SecLang always denies: the agent turns that into the action of
        # the first rule. Without one it blocks.
        action = (rules[0].action if rules else None) or "block"
        if action != "block":
            profile["action"] = action
            profile["rule_id"] = rules[0].id
            profile["rule_name"] = rules[0].name
            if action in ("redirect", "challenge") and rules[0].redirect_url:
                profile["redirect_url"] = rules[0].redirect_url
        # So does the status of what it denies, which is 403 by default.
        if rules and (rules[0].status_code or 403) != 403:
            profile["status"] = rules[0].status_code
        # Per-profile WAF rate limiting: the first rate-enabled WafRule in
        # scope owns the counter — same "primary = rules[0]" pick the old
        # HAProxy emit made.
        rate_rule = next((r for r in rules if getattr(r, "rate_enabled", False)), None)
        if rate_rule is not None:
            profile["rate_limit"] = {
                "events": rate_rule.rate_events or 100,
                "window_secs": rate_rule.rate_window_seconds or 60,
                "key": rate_rule.rate_key or "src",
                "header": rate_rule.rate_header,
                "action": rate_rule.rate_action or "block",
                "duration_secs": rate_rule.rate_duration_seconds or 0,
                "consistency": rate_rule.rate_consistency or "strict",
                "algorithm": rate_rule.rate_algorithm or "sliding",
            }
        profiles[name] = profile
    if profiles:
        # Listeners without a WAF rule ask for this one, and the agent answers
        # requests for a profile that it does not have with 500.
        profiles.setdefault("default", {"directives": "SecRuleEngine Off"})
    return {
        "profiles": profiles,
        "default_profile": "default" if profiles else None,
    }


# ------------------------------------------------------------------
# Security rules — flatten model rows to the bundle shape.
# ------------------------------------------------------------------

def _security_rules(db: Session) -> list[dict[str, Any]]:
    from app.models.security import SecurityRule

    out: list[dict[str, Any]] = []
    rows = (
        db.query(SecurityRule)
        .order_by(SecurityRule.priority)
        .all()
    )
    # custom_response bodies live in CustomErrorPage rows — resolve to
    # body+content-type here; the agent has no DB access.
    from app.models.logging import CustomErrorPage
    from app.services.security_rules import current_ast

    pages = {p.id: p for p in db.query(CustomErrorPage).all()}
    for r in rows:
        params: dict[str, Any] = {}
        if getattr(r, "redirect_url", None):
            params["url"] = r.redirect_url
        if getattr(r, "redirect_code", None):
            params["code"] = r.redirect_code
        if getattr(r, "error_page_id", None):
            page = pages.get(r.error_page_id)
            if page:
                params["body"] = page.content or ""
                params["content_type"] = page.content_type or "text/html"
        if r.action == "challenge" and getattr(r, "challenge_mode", None) == "pow":
            params["mode"] = "pow"
        out.append({
            "id": r.id,
            "name": r.name,
            "enabled": bool(r.enabled),
            "priority": r.priority,
            "listener_ids": list(r.listener_ids or []),
            "expression_ast": current_ast(r),
            "action": r.action,
            "action_params": params,
            "log": bool(getattr(r, "log", True)),
            "no_log": bool(getattr(r, "no_log", False)),
            "status": getattr(r, "status_code", None) or 403,
        })
    return out


# ------------------------------------------------------------------
# Security lists — flattened entries by kind.
# ------------------------------------------------------------------

def _lists(db: Session) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        from app.models.security import (
            AsnList,
            GeoList,
            Ja4List,
            NetworkList,
            PatternList,
        )
        kinds = (
            (NetworkList, "network", "entries"),
            (AsnList, "asn", "entries"),
            (GeoList, "geo", "entries"),
            (Ja4List, "ja4", "entries"),
            (PatternList, "pattern", "entries"),
        )
        for model, kind, rel in kinds:
            for lst in db.query(model).all():
                entries = []
                for e in getattr(lst, rel, []) or []:
                    val = getattr(e, "value", None) or getattr(e, "entry", None) \
                        or getattr(e, "cidr", None) or getattr(e, "code", None) \
                        or getattr(e, "asn", None) or getattr(e, "ja4", None)
                    if val:
                        entries.append(str(val))
                if kind == "ja4":
                    # A JA4 list may also carry JA4T (TCP SYN) fingerprints;
                    # they never match a TLS JA4, so ship them as their own
                    # kind (used by the XDP guard and `ja4t` list lookups).
                    from app.services.security_lists import is_ja4t_value

                    ja4t = [v for v in entries if is_ja4t_value(v)]
                    entries = [v for v in entries if not is_ja4t_value(v)]
                    if ja4t:
                        out[f"ja4t:{lst.name}"] = {"kind": "ja4t", "name": lst.name, "entries": ja4t}
                out[f"{kind}:{lst.name}"] = {"kind": kind, "name": lst.name, "entries": entries}
    except ImportError:
        pass
    return out


# ------------------------------------------------------------------
# Rate limits — stick-table windows → agent sliding-window configs.
# ------------------------------------------------------------------

def _rate_limits(db: Session) -> list[dict[str, Any]]:
    """Flatten ``RateLimit`` rows into bundle configs.

    ``limit_type`` semantics the agent reproduces (stick-table parity):
      basic         — sliding req-rate window per rate_key
      advanced      — same, gated on an ``expression`` in the syntax of
                      Security Rules (plus the legacy url_path/user_agent
                      scope fields)
      waf           — counter of WAF deny events per rate_key
                      (waf_event_threshold/waf_window_seconds)
      security_rule — counter of requests that a security rule blocks, or
                      answers with a page and a 4xx status, per rate_key
      waf_or_security_rule — both in one counter
      response_code — counter of matching-status responses per rate_key
                      (match_status_code, default 404)
    ``duration_seconds`` (``waf_block_duration`` for waf) > 0 goes on refusing
    or challenging the key for that long after it was over the limit;
    ``action`` allow|block|log|tarpit|challenge.
    """
    import logging

    from app.models.routing import RateLimit
    from app.services.rate_limits import expression_ast
    from app.services.security_rules import agent_compiles

    log = logging.getLogger(__name__)
    out: list[dict[str, Any]] = []
    rows = (
        db.query(RateLimit)
        .order_by(RateLimit.priority, RateLimit.id)
        .all()
    )
    for r in rows:
        if not r.enabled:
            continue
        # advanced gate: the expression as the shared AST; legacy
        # url_path/user_agent scope fields fold in as extra AND'd
        # conditions (same conditions the emit appended).
        gate: dict[str, Any] | None = None
        children: list[dict[str, Any]] = []
        if r.limit_type == "advanced" and r.expression:
            ast = expression_ast(r.expression)
            if ast is None or not agent_compiles(ast, r.name):
                log.warning(
                    "rate limit %r: expression %r not usable — emitting a "
                    "never-true gate (rule will not fire)", r.name, r.expression,
                )
                ast = {"type": "literal", "value": False}
            children.append(ast)
        if r.url_path:
            children.append({
                "type": "compare", "field": "http.request.uri.path",
                "op": "starts_with", "value": r.url_path,
            })
        if r.user_agent:
            children.append({
                "type": "compare", "field": "http.request.user_agent",
                "op": "contains", "value": r.user_agent,
            })
        if len(children) == 1:
            gate = children[0]
        elif children:
            gate = {"type": "and", "children": children}

        out.append({
            "id": r.id,
            "name": r.name,
            # Rows are pre-filtered on enabled; make that explicit because
            # RateLimitCfg::default().enabled is false in the Rust schema.
            "enabled": True,
            "priority": r.priority,
            "limit_type": r.limit_type or "basic",
            "events": r.events or 0,
            "window_secs": r.window_seconds or 60,
            "burst": r.burst or 0,
            "action": r.action or "block",
            "duration_secs": r.duration_seconds or 0,
            "consistency": r.consistency or "strict",
            "algorithm": r.algorithm or "sliding",
            "expression_ast": gate,
            "response_code": r.response_code,
            "match_status_code": r.match_status_code,
            "waf_event_threshold": r.waf_event_threshold or 1,
            "waf_window_secs": r.waf_window_seconds or 60,
            "waf_block_secs": r.waf_block_duration or 0,
            "rate_key": r.rate_key or "src",
            # An empty text is not "none" for the agent: it would look for a
            # header or a method without a name.
            "rate_header": r.rate_header or None,
            "log": bool(r.log if r.log is not None else True),
            "no_log": bool(r.no_log),
            "path_pattern": r.path_pattern or None,
            "method": r.method or None,
            "api_armor_scoped": bool(r.api_armor_scoped),
            "listener_id": r.listener_id,
            "listener_ids": [r.listener_id] if r.listener_id else [],
        })
    return out


def _only_connects(backend: Any, srv: Any) -> bool:
    """Whether the health check of a server only opens a connection.

    Only HTTP servers answer an HTTP request, so one would take healthy PHP,
    gRPC and database servers out. They get one if somebody set it up: another
    port to check, or a path or an answer that differs from the defaults.
    """
    if srv.check_port and srv.check_port != srv.port:
        return False
    if backend.fcgi_app_id or backend.protocol == "fastcgi":
        return True
    # Nor does the agent have the certificate that such a server asks for.
    if backend.upstream_tls_client_certificate_id and not srv.check_ssl:
        return True
    return backend.protocol in ("tcp", "grpc") and not (
        backend.health_check_expect_status
        or backend.health_check_expect_body
        or (backend.health_check_uri or "/") != "/"
    )


def _check_tls(backend: Any, srv: Any) -> tuple[bool, str | None]:
    """Whether the health check of a server uses TLS, and the name it asks for."""
    if srv.check_ssl or not backend.upstream_tls_enabled \
            or (srv.check_port and srv.check_port != srv.port) \
            or backend.upstream_tls_client_certificate_id:
        return bool(srv.check_ssl), srv.check_sni or None
    # An HTTPS server refuses a check over plain HTTP. The name is the one that
    # Angie sends, unless that depends on the visitor.
    name = srv.check_sni or backend.upstream_tls_sni or re.sub(r":\d+$", "", backend.host_header or "")
    return True, name if re.fullmatch(r"[\w.-]+", name) else None


def _health_checks(db: Session) -> list[dict[str, Any]]:
    """Active-check targets — `option httpchk`/`http-check expect` +
    per-server `check inter/rise/fall` parity. HTTP upstreams listed in
    `upstream_control` receive live `peer-down`/`peer-up` CONTROL ops from
    the prober without reloading Angie; stream{} TCP backends fall back to
    `health_sync`."""
    from app.models.proxy import Backend
    from app.services.angie import _safe_name, upstream_allows_peer_control
    from app.services.emit_helpers import hostport

    out: list[dict[str, Any]] = []
    for b in db.query(Backend).filter(Backend.health_check_enabled.is_(True)).all():
        upstream = _safe_name(b.name) if upstream_allows_peer_control(b) else None
        for srv in b.servers:
            if not srv.check:
                continue
            tls, tls_name = _check_tls(b, srv)
            out.append({
                "backend": b.name,
                "server_name": srv.name,
                "upstream": upstream,
                # The server as angie.conf has it. Without `upstream` the agent
                # ignores this, but health_sync finds the server by it.
                "peer": hostport(srv.address, srv.port),
                "address": srv.address,
                "port": srv.check_port or srv.port or 80,
                "connect_only": _only_connects(b, srv),
                "method": b.health_check_method or "GET",
                "url": b.health_check_uri or "/",
                "expect_status": str(b.health_check_expect_status or "200"),
                "expect_body": b.health_check_expect_body or None,
                # per-server inter falls back to the backend interval
                # (default-server inter …ms parity).
                "interval_secs": max(1, (srv.inter or b.health_check_interval or 2000) // 1000),
                "timeout_secs": max(1, (b.timeout_check or 2000) // 1000),
                "fall": srv.fall or 3,
                "rise": srv.rise or 2,
                "ssl": tls,
                "sni": tls_name,
            })
    return out


def _peer_control_upstreams(db: Session) -> list[str]:
    from app.services.angie import peer_control_upstreams

    return peer_control_upstreams(db)


def _truthy(v: Any) -> bool:
    return str(v).lower() in ("true", "1", "yes")


def _nonnegative_u64(v: Any, default: int) -> int:
    """Parse a u64-sized byte cap; invalid legacy settings fall back safely."""
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    if 0 <= n <= 18_446_744_073_709_551_615:
        return n
    return default


def _valkey_url() -> str:
    """valkey://[:password@]host:port/db — captcha_ctx.lua VK_* params."""
    host, port, db, password, username = valkey_connection_params(settings)
    if password or username:
        user = f"{quote(username, safe='')}:" if username else ":"
        auth = f"{user}{quote(password or '', safe='')}@"
    else:
        auth = ""
    hostpart = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"valkey://{auth}{hostpart}:{port}/{db}"


def _shared_state_enabled(db: Session) -> bool:
    """True only for configured HA/multi-agent policy deployments.

    Sentinel by itself is not sufficient: a single policy agent keeps the
    legacy memory-only tables even when Valkey HA exists for other services.
    """
    mode = str(getattr(settings, "POLICY_STATE_SHARED", "auto") or "auto").lower()
    if mode == "never":
        return False
    try:
        from app.services.ha import get_ha_config

        ha = get_ha_config(db)
        return bool(ha.get("ha_enabled")) or int(ha.get("agent_ha_replicas") or 1) > 1
    except Exception:
        return bool(getattr(settings, "HA_ENABLED", False)) or int(getattr(settings, "AGENT_HA_REPLICAS", 1) or 1) > 1


def shared_policy_state_enabled(db: Session) -> bool:
    """Public predicate for services that must avoid conflicting with
    replicated HA policy state."""
    return _shared_state_enabled(db)


def _state_store(db: Session) -> dict[str, Any]:
    """Structured Valkey topology plus shared-policy-state activation.

    ``enabled``/``mode`` govern policy-state sharing only. The Sentinel
    topology is emitted whenever Sentinel is configured, even while policy
    state remains memory-only, so low-volume CAPTCHA/transform clients can
    still discover the current Valkey primary in HA deployments.
    """
    host, port, dbnum, password, username = valkey_connection_params(settings)
    direct: dict[str, Any] = {"host": host, "port": port, "db": dbnum}
    if password:
        direct["password"] = password
    if username:
        direct["username"] = username

    sentinel_cfg: dict[str, Any] | None = None
    try:
        from app.services.ha import get_ha_config

        ha = get_ha_config(db)
        nodes = list(ha.get("valkey_sentinel_hosts") or [])
        if ha.get("valkey_sentinel_enabled") and nodes:
            sentinel_cfg = {
                "master_name": ha.get("valkey_sentinel_service") or "mymaster",
                "nodes": nodes,
                "db": dbnum,
            }
            if password:
                sentinel_cfg["password"] = password
            if username:
                sentinel_cfg["username"] = username
            sentinel_password = getattr(settings, "VALKEY_SENTINEL_PASSWORD", None)
            if sentinel_password:
                sentinel_cfg["sentinel_password"] = sentinel_password
    except Exception:
        sentinel_cfg = None

    enabled = _shared_state_enabled(db)
    mode = "disabled"
    if enabled:
        mode = "sentinel" if sentinel_cfg else "direct"

    return {
        "enabled": enabled,
        "mode": mode,
        "direct": direct,
        "sentinel": sentinel_cfg,
        "connect_timeout_ms": 200,
        "command_timeout_ms": 150,
        "reconcile_interval_secs": 2,
    }


def _risk(db: Session) -> dict[str, Any]:
    """Risk scoring section — risk_rules_data.lua + emit_risk_scoring parity.

    `enabled` mirrors req_fp_enabled (the old emit only ran risk when the
    fingerprint module populated its inputs). Disabled rules are emitted
    too — the agent excludes them from both evaluation and total_enabled,
    exactly like the Lua compute loop.
    """
    from app.models.security import RiskRule, RiskRuleset
    from app.services.security_rules import current_ast

    enabled = _truthy(_get_setting(db, "req_fp_enabled", str(settings.REQ_FP_ENABLED)))
    rulesets = (
        db.query(RiskRuleset)
        .filter(RiskRuleset.enabled.is_(True))
        .order_by(RiskRuleset.priority)
        .all()
    )
    slug_by_id = {rs.id: rs.slug for rs in rulesets}
    rules = []
    for r in (
        db.query(RiskRule)
        .filter(RiskRule.ruleset_id.in_(slug_by_id.keys() or [0]))
        .order_by(RiskRule.priority)
        .all()
    ):
        ast = current_ast(r)
        rules.append({
            "id": r.id,
            "name": r.name or "",
            "ruleset": slug_by_id.get(r.ruleset_id, "default"),
            "points": r.points or 0,
            "log": bool(r.log),
            # One without an expression could be saved before. The agent would
            # refuse the whole bundle for it.
            "enabled": bool(r.enabled) and ast is not None,
            "listener_ids": r.listener_ids or [],
            "expression_ast": ast,
        })
    return {"enabled": enabled, "rulesets": [rs.slug for rs in rulesets], "rules": rules}


def _api_armor(db: Session) -> dict[str, Any]:
    """API Armor bundle section — schemas/policies/profiles/key-lists plus
    the feature's global toggles (the haproxy `setenv` block parity).

    JWT secrets are resolved from the BACKEND's env into `jwt_secret`
    values — same as `setenv <jwt_secret_env> <value>` shipped the secret
    inside haproxy.cfg. The agent also honours `jwt_secret_env` (env
    lookup) as a fallback for ops who prefer agent-side env config.
    """
    from app.models.api_armor import ApiKeyList, ApiProfile, ApiSchema, AuthPolicy

    enabled = _truthy(_get_setting(db, "api_armor_enabled", str(settings.API_ARMOR_ENABLED)))
    req_fp_enabled = _truthy(_get_setting(db, "req_fp_enabled", str(settings.REQ_FP_ENABLED)))
    if enabled and not req_fp_enabled:
        # req_fp subfields feed the body parser — force on (parity).
        req_fp_enabled = True
    scope = str(_get_setting(db, "api_armor_scope", settings.API_ARMOR_SCOPE)).lower()
    if scope not in ("listener", "backend", "path"):
        scope = "listener"
    try:
        backend_ids = [
            int(x)
            for x in json.loads(_get_setting(db, "api_armor_backend_ids", settings.API_ARMOR_BACKEND_IDS) or "[]")
            if isinstance(x, (int, str)) and str(x).isdigit()
        ]
    except (json.JSONDecodeError, TypeError):
        backend_ids = []
    try:
        path_patterns = [
            str(x)
            for x in json.loads(_get_setting(db, "api_armor_path_patterns", settings.API_ARMOR_PATH_PATTERNS) or "[]")
            if x
        ]
    except (json.JSONDecodeError, TypeError):
        path_patterns = []

    from .api_armor_keys import jwt_secret_env_ok, stored_key_hash
    from .api_armor_oidc import is_asymmetric
    from .api_armor_paths import canonicalize_path
    from .api_discovery import discovery_bundle

    schema_rows = db.query(ApiSchema).filter(ApiSchema.enabled.is_(True)).all()

    def _schema_rank(row: ApiSchema) -> tuple:
        rank = 0 if (row.source or "openapi") == "openapi" else 1
        wildcards = sum(1 for seg in (row.path or "").split("/") if seg.startswith(":"))
        spec = row.spec
        scoped = 0 if ((spec.listener_ids if spec is not None else None) or (spec.backend_ids if spec is not None else None)) else 1
        return (rank, wildcards, scoped, -len(row.path or ""), row.id or 0)

    schema_rows.sort(key=_schema_rank)
    schemas = []
    for row in schema_rows:
        spec = row.spec
        try:
            path = canonicalize_path(row.path)
        except ValueError:
            path = row.path
        schemas.append(
            {
                "id": row.id,
                "method": row.method.upper(),
                "path": path,
                "schema": row.schema,
                "source": row.source or "openapi",
                "listener_ids": list((spec.listener_ids if spec is not None else None) or []),
                "backend_ids": list((spec.backend_ids if spec is not None else None) or []),
                "body_required": bool(row.body_required),
            }
        )
    policies: list[dict[str, Any]] = []
    for p in db.query(AuthPolicy).filter(AuthPolicy.enabled.is_(True)).all():
        asymmetric = is_asymmetric(p.jwt_algorithm)
        # Asymmetric policies verify against the JWKS; never ship an HMAC secret.
        env_name = p.jwt_secret_env if jwt_secret_env_ok(p.jwt_secret_env) and not asymmetric else None
        secret = os.environ.get(env_name, "") if env_name else ""
        policies.append(
            {
                "id": p.id,
                "name": p.name,
                "enabled": True,
                "listener_ids": p.listener_ids or [],
                "backend_ids": p.backend_ids or [],
                "auth_type": p.auth_type or "jwt",
                "jwt_algorithm": (p.jwt_algorithm or "hs256").lower(),
                "jwt_require_exp": True,
                "jwt_secret_env": env_name,
                "jwt_secret": secret or None,
                "jwt_jwks_url": (p.jwt_jwks_url or None) if asymmetric else None,
                "jwt_cookie": p.jwt_cookie,
                "jwt_issuer": p.jwt_issuer,
                "jwt_audience": p.jwt_audience,
                "jwt_claim_headers": p.jwt_claim_headers or [],
                "api_key_header": p.api_key_header,
                "api_key_list_id": p.api_key_list_id,
                "on_failure": p.on_failure or "block",
            }
        )
    key_lists = {
        str(lst.id): [stored_key_hash(e.value) for e in lst.entries]
        for lst in db.query(ApiKeyList).all()
    }
    profiles = [
        {
            "method": p.method,
            "path": p.path,
            "dimensions": p.dimensions,
            "learned": True,
            "enforcement": p.enforcement or "log_only",
        }
        for p in db.query(ApiProfile).filter(ApiProfile.learned.is_(True)).all()
    ]
    return {
        "enabled": enabled,
        "max_body_bytes": int(_get_setting(db, "api_armor_max_body_bytes", settings.API_ARMOR_MAX_BODY_BYTES)),
        "scope": scope,
        "backend_ids": backend_ids,
        "path_patterns": path_patterns,
        "schemas": schemas,
        "auth_policies": policies,
        "api_key_lists": key_lists,
        "profiles": profiles,
        "req_fp_enabled": req_fp_enabled,
        "profiling_learning_enabled": _truthy(
            _get_setting(db, "api_armor_profiling_learning_enabled", "false")
        ),
        "schema_learning_enabled": _truthy(
            _get_setting(db, "api_armor_schema_learning_enabled", "false")
        ),
        "profiling_log_path": settings.API_ARMOR_PROFILE_LOG_PATH,
        "profile_log_max_body_bytes": settings.API_ARMOR_PROFILE_LOG_MAX_BODY_BYTES,
        "profile_log_max_bytes": int(settings.API_ARMOR_PROFILE_LOG_MAX_SIZE_MB) * 1024 * 1024,
        "api_discovery": discovery_bundle(db),
    }


def _req_fp(db: Session) -> dict[str, Any]:
    """Request-fingerprint toggles — is_req_fp_body/oversize ACL parity.

    Request-body capture can be enabled by req_fp parsing itself or by
    other consumers (WAF, detokenization, CSP report capture). These
    settings only gate the fingerprint's body-param extraction step;
    max_body_bytes is not the engine's body-capture cap. parse_body
    toggles extraction, max_body_bytes skips parsing over the cap
    (body params come back nil), and enforce_max_body upgrades the skip
    to a 413 deny while parsing is enabled. API Armor does its own body
    parsing when gated — these flags have no effect on armor-gated
    listeners.
    """
    return {
        "enabled": _truthy(_get_setting(db, "req_fp_enabled", str(settings.REQ_FP_ENABLED))),
        "parse_body": _truthy(_get_setting(db, "req_fp_parse_body", str(settings.REQ_FP_PARSE_BODY))),
        "max_body_bytes": _nonnegative_u64(
            _get_setting(db, "req_fp_max_body_bytes", settings.REQ_FP_MAX_BODY_BYTES),
            settings.REQ_FP_MAX_BODY_BYTES,
        ),
        "enforce_max_body": _truthy(_get_setting(db, "req_fp_enforce_max_body", str(settings.REQ_FP_ENFORCE_MAX_BODY))),
    }


def _absolute_fs_path(value: str | None) -> str | None:
    if not value:
        return None
    return value if os.path.isabs(value) else os.path.abspath(value)


def _geoip_dbs() -> dict[str, Any]:
    return {
        "country": _absolute_fs_path(getattr(settings, "GEOIP_DB_PATH", None)),
        "city": _absolute_fs_path(getattr(settings, "GEOIP_CITY_DB_PATH", None)),
        "asn": _absolute_fs_path(getattr(settings, "ASN_DB_PATH", None)),
    }


def _resp_transform(db: Session) -> dict[str, Any]:
    """Response transforms section — resp_transform/*.json parity.

    User rules keep their per-backend scoping as ``backend_ids`` ([] =
    all backends, matching ``_matches_backend``'s "no backend = all").
    The Page Protect beacon rule is merged at priority 0 exactly like
    ``_build_resp_transform_configs`` — beacon injection runs through
    the same transform pipeline.

    ``detokenize_query`` rules ride the verdict's ``req-args`` — the
    resolved query replaces the upstream-bound args verbatim
    (HAProxy ``set-query %[var(txn.detok_query)]`` parity).
    """
    from app.models.routing import ResponseTransform
    from app.services.page_protect import beacon_js_for, build_beacon_rule, get_beacon_settings
    from app.services.resp_transform import _rule_to_dict, makes_tokens, mask_key

    enabled = _truthy(
        _get_setting(db, "resp_transform_enabled", str(settings.RESP_TRANSFORM_ENABLED))
    )
    rules: list[dict[str, Any]] = []

    beacon = get_beacon_settings(db)
    if beacon["enabled"] or beacon["trust_enabled"]:
        brule = build_beacon_rule(beacon, beacon["beacon_script_path"], beacon_js_for(db))
        brule["backend_ids"] = beacon.get("backend_ids") or []
        rules.append(brule)

    transforms = db.query(ResponseTransform).order_by(ResponseTransform.priority).all()
    for t in transforms:
        d = _rule_to_dict(t) | {"name": t.name}
        if t.backend_ids:
            d["backend_ids"] = t.backend_ids
        elif t.backend_id:
            d["backend_ids"] = [t.backend_id]
        else:
            d["backend_ids"] = []
        rules.append(d)

    return {
        "enabled": enabled,
        "valkey_url": _valkey_url(),
        "fallback_key_env": getattr(
            settings, "RESP_TRANSFORM_FALLBACK_KEY_ENV", "RESP_TRANSFORM_KEY"
        ),
        "rules": rules,
    } | ({"mask_key": mask_key()} if any(t.enabled and makes_tokens(t) for t in transforms) else {})


# Bundle keys whose values are credentials. Preview/diff surfaces mask
# them; the raw generated text is still used for unapplied-change
# comparison so rotating a credential triggers the pending-changes banner.
BUNDLE_SECRET_KEYS = frozenset(
    {
        "password",
        "pat_hash",
        "assertion_secret",
        "sentinel_password",
        "token",
        "signing_key",
        "hash_key",
        "mask_key",
        "jwt_secret",
        "api_key",
        "cti_api_key",
    }
)
_URL_USERINFO_RE = re.compile(r"((?:valkey|redis)://)[^/@\s]+@")
BUNDLE_REDACTED = "********"


def redact_bundle_text(text: str) -> str:
    """Return the bundle JSON with credential values masked.

    Configuration preview and diff endpoints are readable by authenticated
    users who must not learn the Valkey/Sentinel credentials, the Page
    Protect hasher token, or the debug-API token embedded in the agent
    bundle.
    """
    try:
        data = json.loads(text)
    except Exception:
        return text

    def scrub(obj: Any) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key in BUNDLE_SECRET_KEYS and isinstance(value, str) and value:
                    obj[key] = BUNDLE_REDACTED
                elif isinstance(value, str) and ("://" in value):
                    # Credentials can also be embedded as userinfo in legacy
                    # connection URLs (valkey://user:password@host/db).
                    obj[key] = _URL_USERINFO_RE.sub(r"\1" + BUNDLE_REDACTED + "@", value)
                else:
                    scrub(value)
        elif isinstance(obj, list):
            for item in obj:
                scrub(item)

    scrub(data)
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


_BUNDLE_SECRET_LINE_RE = re.compile(
    rf'^([-+ ] *"(?:{"|".join(sorted(BUNDLE_SECRET_KEYS))})": )"(?:[^"\\]|\\.)+"', re.MULTILINE)


def redact_bundle_diff(diff: str) -> str:
    """Mask the credentials in a unified diff of bundles, which has one JSON
    member per line. Older entries of the snapshot history contain them."""
    diff = _BUNDLE_SECRET_LINE_RE.sub(rf'\1"{BUNDLE_REDACTED}"', diff)
    return _URL_USERINFO_RE.sub(r"\1" + BUNDLE_REDACTED + "@", diff)


def generate_bundle(db: Session, version: int | None = None) -> str:
    """Render the full bundle JSON (pretty-printed for config diffing).

    ``version`` defaults to the persisted applied version — regenerated
    output only differs from ``.applied`` when real config changed.
    """
    waf = _waf_profiles(db)
    bundle: dict[str, Any] = {
        "version": current_bundle_version(db) if version is None else version,
        "waf_profiles": waf.get("profiles", {}),
        "waf_default_profile": waf.get("default_profile"),
        "security_rules": _security_rules(db),
        "lists": _lists(db),
        "rate_limits": _rate_limits(db),
        "state_store": _state_store(db),
        "risk": _risk(db),
        "api_armor": _api_armor(db),
        "req_fp": _req_fp(db),
        "captcha": {
            "provider": _get_setting(db, "captcha_provider", "cap"),
            "challenge_path": getattr(settings, "CAPTCHA_CHALLENGE_URL", "/_cap/challenge"),
            # valkey://[password@]host:port/db — captcha_ctx.lua params.
            "valkey_url": _valkey_url(),
            "valid_seconds": int(_get_setting(db, "captcha_valid_seconds", 3600)),
            "ja4_enabled": _truthy(_get_setting(db, "ja4_enabled", True)),
        },
        "resp_transform": _resp_transform(db),
        "page_protect": _page_protect(db),
        "health_checks": _health_checks(db),
        "peer_control_upstreams": _peer_control_upstreams(db),
        "geoip_dbs": _geoip_dbs(),
        "error_pages": _error_pages(db),
        # Bearer token the debug listener requires. Seeding/clearing
        # replicates cluster-wide in HA mode, so an unauthenticated debug
        # API would otherwise grant network-adjacent callers control-plane
        # powers on every replica.
        "debug_api": {"token": resolve_debug_token(db)},
        "crowdsec": _crowdsec(db),
        "xdp": _xdp(db),
        "verified_bots": _verified_bots(db),
        "leak_watch": leak_watch_section(db),
        "governance": build_governance_section(db, "http"),
        "business_logic": business_logic_section(db),
    }
    return json.dumps(bundle, indent=2, sort_keys=True)


# Detector classes the agent knows (policy-agent modules/armor/pii.rs).
LEAK_WATCH_DETECTORS = (
    "email", "phone", "ssn", "aws_key", "private_key",
    "github_token", "slack_token", "jwt", "card",
)
_LEAK_WATCH_MAX_DECODED = 256 * 1024
_LEAK_WATCH_CONTEXT_MAX = 4096


def _json_list(v: Any) -> list:
    if isinstance(v, list):
        return v
    try:
        out = json.loads(v or "[]")
    except (json.JSONDecodeError, TypeError):
        return []
    return out if isinstance(out, list) else []


def _int_in(v: Any, default: int, lo: int, hi: int) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return n if lo <= n <= hi else default


LEAK_WATCH_MAX_PHRASES = 500
LEAK_WATCH_MAX_PHRASE_LEN = 512


def get_leak_watch_settings(db: Session) -> dict[str, Any]:
    """Effective leak-watch settings for the UI. ``enabled`` is the stored
    toggle; ``active`` is whether the bundle will actually carry it (the
    toggle on, with at least one phrase or detector)."""
    section = leak_watch_section(db)
    enabled = _truthy(_get_setting(db, "leak_watch_enabled", False))
    return {**section, "enabled": enabled, "active": section["enabled"]}


def update_leak_watch_settings(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    """Validate and persist leak-watch settings. Unlike the bundle
    sanitizer, which silently drops bad values, this rejects them.
    Raises ValueError."""
    from app.services.settings import set_setting

    clean: dict[str, str] = {}
    for key, value in updates.items():
        if value is None:
            continue
        if key in ("enabled", "phrases_icase"):
            clean[f"leak_watch_{key}"] = "true" if _truthy(value) else "false"
        elif key == "phrases":
            if not isinstance(value, list):
                raise ValueError("phrases must be a list")
            phrases = sorted({str(p).strip() for p in value if str(p).strip()})
            if len(phrases) > LEAK_WATCH_MAX_PHRASES:
                raise ValueError(f"at most {LEAK_WATCH_MAX_PHRASES} phrases")
            if any(len(p.encode()) > LEAK_WATCH_MAX_PHRASE_LEN for p in phrases):
                raise ValueError(f"a phrase is longer than {LEAK_WATCH_MAX_PHRASE_LEN} bytes")
            clean["leak_watch_phrases"] = json.dumps(phrases)
        elif key == "detectors":
            if not isinstance(value, list):
                raise ValueError("detectors must be a list")
            names = {str(d).strip() for d in value if str(d).strip()}
            unknown = sorted(names - set(LEAK_WATCH_DETECTORS))
            if unknown:
                raise ValueError(f"unknown detector {unknown[0]!r} (one of {', '.join(LEAK_WATCH_DETECTORS)})")
            clean["leak_watch_detectors"] = json.dumps([d for d in LEAK_WATCH_DETECTORS if d in names])
        elif key == "listener_ids":
            if not isinstance(value, list):
                raise ValueError("listener_ids must be a list")
            try:
                ids = sorted({int(x) for x in value})
            except (TypeError, ValueError) as exc:
                raise ValueError("listener_ids must be integers") from exc
            if ids:
                from app.models.proxy import Listener

                modes = {
                    lid: (mode or "http")
                    for lid, mode in db.query(Listener.id, Listener.mode).filter(Listener.id.in_(ids)).all()
                }
                unknown = [i for i in ids if i not in modes]
                if unknown:
                    raise ValueError(f"unknown listener {unknown[0]}")
                tcp = [i for i in ids if modes[i] != "http"]
                if tcp:
                    raise ValueError(f"listener {tcp[0]} is not an HTTP listener; leak-watch scans HTTP responses only")
            clean["leak_watch_listener_ids"] = json.dumps(ids)
        elif key == "action":
            if str(value).lower() not in ("log", "deny"):
                raise ValueError("action must be log or deny")
            clean["leak_watch_action"] = str(value).lower()
        elif key in ("deny_status", "max_decoded", "context_bytes"):
            lo, hi = {
                "deny_status": (400, 599),
                "max_decoded": (1024, 16 * 1024 * 1024),
                "context_bytes": (0, _LEAK_WATCH_CONTEXT_MAX),
            }[key]
            try:
                n = int(value)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{key} must be an integer") from exc
            if not lo <= n <= hi:
                raise ValueError(f"{key} must be between {lo} and {hi}")
            clean[f"leak_watch_{key}"] = str(n)

    # the merged result must be coherent: enabling needs something to match
    def after(k: str) -> Any:
        return clean[k] if k in clean else _get_setting(db, k)

    if _truthy(after("leak_watch_enabled")) and not (
        _json_list(after("leak_watch_phrases")) or _json_list(after("leak_watch_detectors"))
    ):
        raise ValueError("enable leak-watch with at least one phrase or detector")

    for k, v in clean.items():
        set_setting(db, k, v)
    db.commit()
    return get_leak_watch_settings(db)


def leak_watch_section(db: Session | None) -> dict[str, Any]:
    """Response leak-watch: a phrase list plus PII/secret detectors run
    over decoded response bodies (async taps log; held responses may
    deny). Sanitized here because the agent rejects the whole bundle on
    a bad section and keeps the previous one."""
    phrases = sorted({str(p).strip() for p in _json_list(_get_setting(db, "leak_watch_phrases")) if str(p).strip()})
    detectors = [
        d for d in LEAK_WATCH_DETECTORS
        if d in {str(x).strip() for x in _json_list(_get_setting(db, "leak_watch_detectors"))}
    ]
    raw_ids = _json_list(_get_setting(db, "leak_watch_listener_ids"))
    listener_ids = sorted({int(x) for x in raw_ids if isinstance(x, (int, str)) and str(x).isdigit()})
    action = str(_get_setting(db, "leak_watch_action", "log") or "log").lower()
    if action not in ("log", "deny"):
        action = "log"
    enabled = _truthy(_get_setting(db, "leak_watch_enabled", False)) and bool(phrases or detectors)
    if raw_ids and not listener_ids:
        # An explicit scope that sanitized to nothing must not widen to
        # "every listener" (an empty list means that).
        enabled = False
    return {
        "enabled": enabled,
        "phrases": phrases,
        "phrases_icase": _truthy(_get_setting(db, "leak_watch_phrases_icase", False)),
        "detectors": detectors,
        "listener_ids": listener_ids,
        "action": action,
        "deny_status": _int_in(_get_setting(db, "leak_watch_deny_status"), 403, 400, 599),
        "max_decoded": _int_in(
            _get_setting(db, "leak_watch_max_decoded"),
            _LEAK_WATCH_MAX_DECODED, 1, 16 * 1024 * 1024,
        ),
        "context_bytes": _int_in(_get_setting(db, "leak_watch_context_bytes"), 0, 0, _LEAK_WATCH_CONTEXT_MAX),
    }


def _verified_bots(db: Session) -> list[dict[str, Any]]:
    from app.services.verified_bots import bundle_section

    return bundle_section(db)


def _xdp(db: Session) -> dict[str, Any]:
    from app.services.xdp_guard import bundle_xdp

    return bundle_xdp(db)


def _crowdsec(db: Session) -> dict[str, Any]:
    from app.services.crowdsec import bundle_crowdsec

    return bundle_crowdsec(db)


def _page_protect(db: Session) -> dict[str, Any]:
    """Page Protect section — CSP policies + beacon trust for the agent.

    The agent owns what HAProxy did in request/response phases:
      - csp_report / asset_beacon body capture → `vars` → `$xngin_*` JSON
        log fields (the sampler reads the same fields from the log).
      - cxid generation + validation → beacon_trust_table parity via an
        in-memory trusted-IP set (TTL'd, refreshed per request).
      - CSP headers via `res-hdr-set` on the response verdict — the
        bundle ships the header string pre-rendered (build_csp_header
        + beacon script-src/connect-src injection, same as haproxy's
        backend emit).
    """
    from app.models.page_protect import PageProtectPolicy
    from app.services.page_protect import (
        build_csp_header,
        get_beacon_settings,
        get_client_hash_settings,
        get_page_protect_settings,
        get_report_path,
        is_page_protect_enabled,
        resolve_beacon_signing_key,
        resolve_pp_hasher_token,
    )
    from app.services.page_protect_sampler import events_via_agent

    enabled = is_page_protect_enabled(db)
    pp_settings = get_page_protect_settings(db)
    beacon = get_beacon_settings(db)
    client_hash = get_client_hash_settings(db)
    hasher_token = resolve_pp_hasher_token(db) if enabled else ""
    beacon_active = enabled and bool(
        beacon.get("enabled") or beacon.get("trust_enabled"))
    beacon_ids = beacon.get("backend_ids") or []
    script_path = beacon.get("beacon_script_path") or "/_cx-assets.js"

    def _inject_self(directives: dict) -> dict:
        """'self' injection so CSP never blocks the beacon JS or POST —
        same logic haproxy's backend emit applied."""
        d = dict(directives)
        script_src = d.get("script-src")
        if script_src is None:
            default_src = d.get("default-src")
            if default_src and "'self'" not in default_src:
                d["default-src"] = list(default_src) + ["'self'"]
        elif "'self'" not in script_src:
            d["script-src"] = list(script_src) + ["'self'"]
        connect_src = d.get("connect-src")
        if connect_src is not None and "'self'" not in connect_src:
            d["connect-src"] = list(connect_src) + ["'self'"]
        elif connect_src is None:
            default_src = d.get("default-src")
            if default_src and "'self'" not in default_src:
                d["default-src"] = list(default_src) + ["'self'"]
        if client_hash["active"]:
            d = _allow_hash_refetch(d)
        return d

    def _allow_hash_refetch(d: dict) -> dict:
        """Client hashing re-reads loaded scripts/styles with fetch(), which
        connect-src governs. Allow exactly the hosts the page may already
        load scripts/styles from; wildcards and bare schemes are not copied."""
        restrictive = d.get("connect-src", d.get("default-src"))
        if restrictive is None:
            return d
        default = d.get("default-src") or []
        loadable = [
            *(d.get("script-src-elem") or d.get("script-src") or default),
            *(d.get("style-src-elem") or d.get("style-src") or default),
        ]
        extra: list[str] = []
        for src in loadable:
            if (
                src.startswith("'")
                or "*" in src
                or src.endswith(":")
                or src.endswith("://")
                or src in restrictive
                or src in extra
            ):
                continue
            extra.append(src)
        if extra:
            d["connect-src"] = list(restrictive) + extra
        return d

    policies: list[dict[str, Any]] = []
    if enabled:
        for p in db.query(PageProtectPolicy).filter(PageProtectPolicy.enabled.is_(True)).all():
            report_uri = p.report_path or "/_csp-report"
            value = build_csp_header(dict(p.directives or {}), report_uri=report_uri)
            if not value:
                continue
            # Beacon-fronted backends need 'self'-injected directives —
            # ship both renderings; the agent picks by backend_id.
            entry = {
                "name": p.name,
                "header": ("Content-Security-Policy-Report-Only"
                           if p.mode == "monitor" else "Content-Security-Policy"),
                "value": value,
                "backend_ids": p.backend_ids or [],
                "sample_rate": max(1, min(100, int(p.sample_rate_percent or 100))),
            }
            if beacon_active:
                bvalue = build_csp_header(
                    _inject_self(dict(p.directives or {})), report_uri=report_uri)
                if bvalue and bvalue != value:
                    entry["value_beacon"] = bvalue
            policies.append(entry)

    return {
        "enabled": enabled,
        "report_path": get_report_path(db),
        "share_events": enabled and events_via_agent(db),
        "beacon": {
            "enabled": beacon_active,
            "trust_enabled": enabled and bool(beacon.get("trust_enabled")),
            "beacon_path": beacon.get("beacon_path") or "/_cx-assets",
            "beacon_script_path": script_path,
            "backend_ids": beacon_ids,
            "trust_ttl_secs": max(
                1,
                min(
                    86_400,
                    int(
                        pp_settings.get(
                            "beacon_trust_ttl_seconds",
                            settings.BEACON_TRUST_TTL_SECONDS,
                        )
                        or settings.BEACON_TRUST_TTL_SECONDS
                    ),
                ),
            ),
            "trust_absolute_max_secs": max(
                1,
                int(getattr(settings, "BEACON_TRUST_ABSOLUTE_MAX_SECONDS", 86_400)),
            ),
            "cxid_ttl_secs": max(
                1,
                min(
                    3600,
                    int(
                        pp_settings.get(
                            "beacon_cxid_ttl_seconds",
                            settings.BEACON_CXID_TTL_SECONDS,
                        )
                        or settings.BEACON_CXID_TTL_SECONDS
                    ),
                ),
            ),
            "signing_key": (
                resolve_beacon_signing_key(db)
                if enabled and beacon.get("trust_enabled")
                else ""
            ),
        },
        "hasher": {
            "user_agent": settings.PAGE_PROTECT_HASH_USER_AGENT,
            "token": hasher_token,
            "header": settings.PAGE_PROTECT_HASHER_BYPASS_HEADER,
        },
        "policies": policies,
        "client_hash": {
            "enabled": client_hash["active"],
            "query_path": client_hash["query_path"],
            "upload_path": client_hash["upload_path"],
            "upload_max_bytes": client_hash["upload_max_bytes"],
            "min_reporters": client_hash["min_reporters"],
            "tickets_per_ip_per_hour": client_hash["tickets_per_ip_per_hour"],
        },
    }


def _error_pages(db: Session) -> dict[str, dict[str, dict[str, str]]]:
    """CustomErrorPage → per-listener map for agent deny bodies.

    HAProxy's `errorfile`-selected pages also covered security denies —
    the nginx `error_page` emit only handles native/upstream errors, so
    the agent renders the page into the verdict body for deny N.
    ``"*": {code: ...}`` holds unbound (global) pages; listener-scoped
    pages key off the listener_id xngin_var. Raw `{{var}}` templates
    ship unrendered — the agent fills them per request (request_id,
    client_ip, rate_limit_window, ...)."""
    from app.models.logging import CustomErrorPage
    from app.models.proxy import Listener

    out: dict[str, dict[str, dict[str, str]]] = {}
    listeners = {l.id for l in db.query(Listener).all()}
    for ep in db.query(CustomErrorPage).order_by(CustomErrorPage.id).all():
        entry = {
            "content_type": ep.content_type or "text/html",
            "content": ep.content or "",
        }
        bound = [l for l in (ep.listener_ids or ([ep.listener_id] if ep.listener_id else []))
                 if l in listeners]
        if not bound:
            bound = ["*"]
        for lid in bound:
            out.setdefault(str(lid), {})[str(ep.code)] = entry
    return out


def write_bundle(db: Session) -> str:
    """Write ``policy-agent.json`` without an Apply. The agent loads it when it
    changes, so nothing may be pending.

    Writes atomically (0600 temp → fsync → rename) so a crash mid-write
    cannot leave a truncated bundle and so permissions stay tight.
    """
    from .proxy_engine import apply_locked

    with apply_locked():
        return _write_bundle(db)


def _write_bundle(db: Session) -> str:
    import tempfile

    bundle = generate_bundle(db)
    path = Path(settings.POLICY_AGENT_CONFIG_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(bundle)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    from .page_protect import beacon_js_for

    write_beacon_js(beacon_js_for(db))
    return bundle


def write_beacon_js(text: str) -> None:
    """Page Protect beacon JS → the shared data volume; angie serves it
    via `location = <script_path> { alias … }` (lf-file parity).

    Angie workers drop to ``angie`` after the master reads the config as
    root, so the file has to be world-readable. ``write_text`` keeps an
    existing mode, and a 0600 file is served as Angie's 403.
    """
    import tempfile

    dest = Path(settings.PAGE_PROTECT_BEACON_JS_PATH)
    tmp = None
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        from .angie import _angie_readable_file, _angie_traversable_dir

        _angie_traversable_dir(dest.parent)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=dest.name + ".")
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, dest)
        if not dest.parent.is_symlink() and not dest.is_symlink():
            _angie_readable_file(dest)
        tmp = None
    except OSError as e:
        logger.warning("Failed to write beacon JS file: %s", e)
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_startup_bundle(db: Session) -> None:
    """Pick up new code and environment variables when the API starts, but no
    changes that are not applied yet: the agent loads the file when it changes,
    and may have refused them."""
    from .config import get_config_status

    if not Path(settings.POLICY_AGENT_CONFIG_PATH).exists() or not get_config_status(db):
        write_bundle(db)


def trigger_reload() -> dict[str, Any]:
    """SIGHUP the agent so it reloads its bundle (content-hash skip when
    unchanged). Does not use SIGUSR1 — that is reserved for log reopen."""
    try:
        from .runtime import get_runtime

        ok = get_runtime().reload_agent()
        return {"ok": bool(ok)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# How long the agent gets to load a bundle, and to not answer (it may be
# restarting, and `get_debug_token` can be 5 s behind). It loads 2,700 WAF
# rules in 0.3 s and answers meanwhile.
_LOAD_TIMEOUT_SECONDS = 15.0
_SILENCE_SECONDS = 6.0


def reload_and_wait() -> tuple[str | None, str | None]:
    """Make the agent load the bundle on disk. If it refuses, it keeps the old
    one. → (why it refused, or None; a notice if that is not known, or None)."""
    from .stick_tables import _agent_get

    trigger_reload()
    path = Path(settings.POLICY_AGENT_CONFIG_PATH)
    unknown = "so it is not known whether it uses the new configuration. System → Diagnostics shows that."
    delay = 0.05
    start = answered = time.monotonic()
    while time.monotonic() < min(start + _LOAD_TIMEOUT_SECONDS, answered + _SILENCE_SECONDS):
        time.sleep(delay)
        delay = min(delay * 1.5, 0.5)
        stats = _agent_get("/debug/stats")
        if not isinstance(stats, dict):
            continue
        answered = time.monotonic()
        reloads = stats.get("reloads") or {}
        if "running_sha256" not in reloads:
            return None, f"The policy agent is too old to report what it runs, {unknown}"
        # Read again each time: restoring a backup replaces it at any time, and the agent may skip this one.
        on_disk = hashlib.sha256(path.read_bytes()).hexdigest()
        if reloads["running_sha256"] == on_disk:
            return None, None
        if reloads.get("pending_bad_sha256") == on_disk:
            return str(reloads.get("last_error") or "its log has the reason")[:1000], None
    if time.monotonic() >= answered + _SILENCE_SECONDS:
        return None, f"The policy agent did not answer, {unknown}"
    return None, f"The policy agent is still loading its new rules, {unknown}"
