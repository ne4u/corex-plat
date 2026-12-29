"""Audit event helpers: action derivation, payload truncation, config-change classification."""

import json
import logging
import re
import threading
import time
from typing import Any

from ..core import leader
from ..core.config import get_settings

settings = get_settings()
logger = logging.getLogger(__name__)

_OLD_QUEUE_KEY = "queue:audit_events"
_DRAIN_INTERVAL_SECONDS = 30

# Paths whose request bodies contain secrets and must NOT be captured.
_PAYLOAD_SKIP_PATHS = {
    "/auth/token",
    "/auth/totp/setup",
    "/auth/totp/verify",
    "/auth/totp/disable",
    "/auth/logout",
    "/auth/refresh",
    "/certificates",  # POST /certificates — contains fullchain/key/dns_credentials
    # MCP Gateway — server secrets and PAT issuance
    "/mcp/servers",
    "/mcp/identities",
    # Agent governance — token exchange (PATs, session JWTs) and approval links
    "/agents/token",
    "/agents/approvals/decide",
    # Page Protect — a webhook URL is often a secret of its own (Slack)
    "/page-protect/alerts/settings",
    # Vector log pipeline — sink create/test payloads contain plaintext secrets
    "/vector/sinks",
    "/vector/sinks/test",
}

# Payload path prefixes that are always skipped (regex-free startswith match
# after the /api/v1 strip) — covers parameterized paths like PUT /vector/sinks/7.
# AI — provider API keys in credential payloads; prompts in chat.
_PAYLOAD_SKIP_PREFIXES = ("/vector/sinks", "/ai/", "/dns/accounts")

# Special-case action mapping for non-REST or ambiguous paths.
# Maps (method, path_pattern) -> (action, resource_type, resource_id_group_index)
# resource_id_group_index is the regex group index to use for resource_id, or None.
_SPECIAL_CASES = [
    # Auth events
    (r"^/auth/token$", "POST", "login", None, None),
    (r"^/auth/logout$", "POST", "logout", None, None),
    (r"^/auth/refresh$", "POST", "refresh_token", None, None),
    (r"^/auth/totp/setup$", "POST", "totp_setup", None, None),
    (r"^/auth/totp/verify$", "POST", "totp_verify", None, None),
    (r"^/auth/totp/disable$", "POST", "totp_disable", None, None),
    # Config lifecycle
    (r"^/config/apply$", "POST", "apply_config", "config", None),
    (r"^/config/revert$", "POST", "revert_config", "config", None),
    (r"^/config/snapshots/max$", "PUT", "update_max_snapshots", "setting", None),
    (r"^/config/snapshots/(\d+)/rollback$", "POST", "rollback_snapshot", "config_snapshot", 1),
    (r"^/response-headers/hsts$", "PUT", "update_hsts", "backend", None),
    (r"^/backends/health-checks$", "PUT", "update_health_checks", "backend", None),
    # Certificate actions
    (r"^/certificates/(\d+)/issue$", "POST", "issue_certificate", "certificate", 1),
    (r"^/certificates/(\d+)/upload$", "POST", "upload_certificate", "certificate", 1),
    (r"^/certificates/renew$", "POST", "renew_certificates", "certificate", None),
    (r"^/certificates/inspect$", "POST", "inspect_certificate", "certificate", None),
    # WAF rule lifecycle
    (r"^/waf/rules/import$", "POST", "import_waf_rules", "waf_rule", None),
    (r"^/waf/rules/(\d+)/snapshot$", "POST", "snapshot_waf_rule", "waf_rule", 1),
    (r"^/waf/rules/(\d+)/restore/\d+$", "POST", "restore_waf_rule", "waf_rule", 1),
    (r"^/waf/rule-versions/(\d+)$", "DELETE", "delete_waf_rule_version", "waf_rule_version", 1),
    (r"^/waf/rule-versions/max$", "PUT", "update_waf_rule_version_max", "setting", None),
    (r"^/waf/verify-captcha$", "POST", "verify_captcha", None, None),
    # Security list feed refresh
    (r"^/security-lists/feeds/(\d+)/refresh$", "POST", "refresh_feed", "dynamic_feed", 1),
    (r"^/security-lists/catalog/([\w-]+)/subscribe$", "POST", "subscribe_feed_catalog", "dynamic_feed", 1),
    # WAF virtual patches
    (r"^/waf/vpatches/bulk$", "POST", "bulk_update_vpatches", "waf_vpatch", None),
    (r"^/waf/vpatches/seen$", "POST", "mark_vpatches_seen", "waf_vpatch", None),
    (r"^/waf/vpatches/([\w.-]+)$", "PUT", "update_vpatch", "waf_vpatch", 1),
    # Security rules
    (r"^/security-rules/reorder$", "PUT", "reorder_security_rules", "security_rule", None),
    (r"^/security-rules/validate$", "POST", "validate_security_rule", None, None),
    # Risk rules
    (r"^/risk-rules/reorder$", "PUT", "reorder_risk_rules", "risk_rule", None),
    (r"^/risk-rules/validate$", "POST", "validate_risk_rule", None, None),
    (r"^/business-logic/validate-exemption$", "POST", "validate_business_logic_exemption", None, None),
    (r"^/risk-rules/seed-baseline$", "POST", "seed_baseline_risk_rules", "risk_rule", None),
    (r"^/verified-bots/test$", "POST", "test_verified_bot", None, None),
    # Risk rulesets
    # Redirects and rewrites
    (r"^/redirects/reorder$", "PUT", "reorder_redirects", "redirect", None),
    (r"^/rewrites/reorder$", "PUT", "reorder_rewrites", "rewrite", None),
    # Response transforms
    (r"^/resp-transforms/reorder$", "PUT", "reorder_response_transforms", "response_transform", None),
    (r"^/resp-transforms/validate$", "POST", "validate_response_transform", None, None),
    (r"^/resp-transforms/preview$", "POST", "preview_response_transform", None, None),
    # Settings
    (r"^/settings/geoip/download$", "POST", "download_geoip", "setting", None),
    (r"^/settings/maxmind/license-key$", "PUT", "set_maxmind_license_key", "setting", None),
    (r"^/settings/([\w.-]+)$", "PUT", "update_setting", "setting", 1),
    # The next ones have an ID that is not a number
    (r"^/captcha/keys/([^/]+)/config$", "PUT", "update_captcha_key", "captcha_key", 1),
    (r"^/captcha/keys/([^/]+)$", "DELETE", "delete_captcha_key", "captcha_key", 1),
    (r"^/captcha/keys/([^/]+)/rotate-secret$", "POST", "rotate_captcha_secret", "captcha_key", 1),
    (r"^/captcha/keys/([^/]+)/use$", "POST", "use_captcha_key", "captcha_key", 1),
    (r"^/haproxy/tables/([^/]+)$", "DELETE", "clear_table", "table", 1),
    (r"^/haproxy/tables/([^/]+)/entries/.+$", "DELETE", "delete_table_entry", "table", 1),
    (r"^/valkey/keys/(.+)$", "DELETE", "delete_valkey_key", "valkey_key", 1),
    (r"^/mcp/sessions/([^/]+)$", "DELETE", "delete_mcp_session", "mcp_session", 1),
    (r"^/system/services/([^/]+)/restart$", "POST", "restart_service", "service", 1),
    # HAProxy global options
    (r"^/haproxy/global-options$", "PUT", "update_global_options", "haproxy", None),
    # API Armor
    (r"^/api-armor/settings$", "PUT", "update_api_armor_settings", "api_armor", None),
    (r"^/api-armor/presets/apply$", "POST", "apply_api_armor_presets", "api_armor", None),
    (r"^/api-armor/specs$", "POST", "import_openapi_spec", "openapi_spec", None),
    (r"^/api-armor/specs/(\d+)$", "DELETE", "delete_openapi_spec", "openapi_spec", 1),
    (r"^/api-armor/schemas/learned$", "DELETE", "delete_learned_api_schemas", "api_schema", None),
    (r"^/api-armor/schemas/(\d+)$", "DELETE", "delete_api_schema", "api_schema", 1),
    (r"^/api-armor/schemas/(\d+)$", "PUT", "update_api_schema", "api_schema", 1),
    (r"^/api-armor/auth-policies$", "POST", "create_auth_policy", "auth_policy", None),
    (r"^/api-armor/auth-policies/(\d+)$", "PUT", "update_auth_policy", "auth_policy", 1),
    (r"^/api-armor/auth-policies/(\d+)$", "DELETE", "delete_auth_policy", "auth_policy", 1),
    (r"^/api-armor/api-key-lists$", "POST", "create_api_key_list", "api_key_list", None),
    (r"^/api-armor/api-key-lists/(\d+)$", "DELETE", "delete_api_key_list", "api_key_list", 1),
    (r"^/api-armor/profiles/(\d+)/finalize$", "POST", "finalize_api_profile", "api_profile", 1),
    (r"^/api-armor/profiles/(\d+)$", "DELETE", "delete_api_profile", "api_profile", 1),
    (r"^/api-armor/anomalies$", "DELETE", "clear_api_anomalies", "api_anomaly", None),
    # MCP Gateway
    (r"^/mcp/identities/(\d+)/tokens$", "POST", "issue_pat", "mcp_identity", 1),
    (r"^/mcp/skills/(\d+)/publish$", "POST", "publish_skill", "mcp_skill", 1),
    (r"^/mcp/skills/(\d+)/rollback$", "POST", "rollback_skill", "mcp_skill", 1),
    # SSL Labs scans
    (r"^/certificates/(\d+)/ssllabs/scans$", "POST", "start_ssllabs_scan", "ssllabs_scan", None),
    (r"^/certificates/(\d+)/ssllabs/scans/(\d+)/poll$", "POST", "poll_ssllabs_scan", "ssllabs_scan", 2),
    (r"^/certificates/(\d+)/ssllabs/scans/(\d+)$", "DELETE", "delete_ssllabs_scan", "ssllabs_scan", 2),
    (r"^/certificates/(\d+)/ssllabs/settings$", "PUT", "update_ssllabs_settings", "setting", None),
]

# Mutating paths that do NOT affect any generated config file
# (Angie/policy-agent/Varnish/MCP bundle/security-list files/risk-rules data).
# Each entry is (method, regex) matched against the path with /api/v1 stripped.
# Events matching these are marked config_change=False so they don't appear in
# the audit log "Pending Changes" section (they don't require a config apply).
_NON_CONFIG_PATHS: list[tuple[str, str]] = [
    # --- Auth (no config impact) ---
    ("POST", r"^/auth/token$"),
    ("POST", r"^/auth/logout$"),
    ("POST", r"^/auth/refresh$"),
    ("POST", r"^/auth/totp/setup$"),
    ("POST", r"^/auth/totp/verify$"),
    ("POST", r"^/auth/totp/disable$"),
    ("POST", r"^/auth/change-password$"),
    # User preferences (theme / custom themes / language) — UI-only
    ("PUT", r"^/auth/preferences$"),
    # --- API discovery triage (no config impact) ---
    ("POST", r"^/api-armor/discovery/findings/\d+/ack$"),
    ("POST", r"^/api-armor/discovery/analyze$"),
    ("POST", r"^/api-armor/discovery/reset$"),
    ("PUT", r"^/api-armor/discovery/endpoints/\d+/state$"),
    # --- User management (no config impact) ---
    ("POST", r"^/users$"),
    ("PUT", r"^/users/\d+$"),
    ("DELETE", r"^/users/\d+$"),
    # --- Task cancellation (operational, no config impact) ---
    ("POST", r"^/tasks/\d+/cancel$"),
    # --- Config lifecycle actions (apply/revert/rollback) ---
    # These are the actions that APPLY or REVERT pending changes — they are
    # not themselves pending changes. Without this, apply_config events can
    # show as "pending" due to timing issues with background task snapshot
    # stamping.
    ("POST", r"^/config/apply$"),
    ("POST", r"^/config/revert$"),
    ("POST", r"^/config/snapshots/\d+/rollback$"),
    # --- Config lifecycle: max snapshots setting (not read by any generator) ---
    ("PUT", r"^/config/snapshots/max$"),
    ("POST", r"^/system/export$"),
    # --- Captcha keys (proxy to external Cap service, no DB/config change) ---
    ("POST", r"^/captcha/keys$"),
    ("PUT", r"^/captcha/keys/[^/]+/config$"),
    ("DELETE", r"^/captcha/keys/[^/]+$"),
    ("POST", r"^/captcha/keys/[^/]+/rotate-secret$"),
    # The key and its secret are read when a challenge is shown and checked
    ("POST", r"^/captcha/keys/[^/]+/use$"),
    ("POST", r"^/captcha/cap-assets/enable$"),
    ("POST", r"^/captcha/check$"),
    ("POST", r"^/captcha/validate-assets$"),
    # --- WAF operational / metadata (not config-generating) ---
    ("POST", r"^/waf/verify-captcha$"),
    ("POST", r"^/waf/rules/\d+/snapshot$"),
    ("PUT", r"^/waf/rule-versions/max$"),
    ("DELETE", r"^/waf/rule-versions/\d+$"),
    # "New in this release" acknowledgement only
    ("POST", r"^/waf/vpatches/seen$"),
    # --- Rule set updates (applied at once, or they mark the config as pending) ---
    ("POST", r"^/waf/crs/download$"),
    ("POST", r"^/waf/crs/rollback/\d+$"),
    ("POST", r"^/waf/rules/\d+/refresh-rule-set$"),
    # --- Vector operational endpoints (no DB write) ---
    ("POST", r"^/vector/sinks/test$"),
    ("POST", r"^/vector/validate$"),
    ("POST", r"^/vector/restart$"),
    # --- Validation-only endpoints (no DB write) ---
    ("POST", r"^/security-rules/validate$"),
    ("POST", r"^/risk-rules/validate$"),
    ("POST", r"^/business-logic/validate-exemption$"),
    ("POST", r"^/verified-bots/test$"),
    ("POST", r"^/resp-transforms/validate$"),
    ("POST", r"^/resp-transforms/preview$"),
    ("POST", r"^/mcp/policies/validate$"),
    ("POST", r"^/mcp/validate-regex$"),
    ("POST", r"^/mcp/servers/test$"),
    ("POST", r"^/agents/policies/validate$"),
    ("POST", r"^/rate-limits/validate$"),
    ("POST", r"^/waf/exceptions/preview$"),
    ("POST", r"^/api-armor/auth-policies/oidc-discover$"),
    ("POST", r"^/crowdsec/test(-cti)?$"),
    ("POST", r"^/dns/accounts/\d+/test$"),
    ("POST", r"^/ai/(me/)?credentials/\d+/test$"),
    # --- Cache flush (operational, no config change) ---
    ("POST", r"^/cache/\d+/clear$"),
    ("POST", r"^/cache/clear-all$"),
    # --- API Armor observational / learning data (not in the policy bundle) ---
    # Auth policies, schemas, and API key lists ARE emitted into the
    # policy-agent bundle — those paths intentionally stay config-affecting
    # so Apply becomes visible after edits.
    ("POST", r"^/api-armor/specs$"),
    ("DELETE", r"^/api-armor/specs/\d+$"),
    ("DELETE", r"^/api-armor/schemas/learned$"),
    ("POST", r"^/api-armor/profiles/\d+/finalize$"),
    ("DELETE", r"^/api-armor/profiles/\d+$"),
    ("DELETE", r"^/api-armor/anomalies$"),
    ("POST", r"^/api-armor/profiles/ingest$"),
    ("POST", r"^/api-armor/anomalies/ingest$"),
    # --- Page protect observational data (not emitted by HAProxy/Varnish) ---
    ("POST", r"^/page-protect/scripts$"),
    ("POST", r"^/page-protect/scripts/approve$"),
    ("POST", r"^/page-protect/scripts/ignore$"),
    ("PUT", r"^/page-protect/scripts/\d+$"),
    ("DELETE", r"^/page-protect/scripts/\d+$"),
    ("POST", r"^/page-protect/scripts/\d+/approve$"),
    ("POST", r"^/page-protect/scripts/\d+/reset-hash$"),
    ("POST", r"^/page-protect/scripts/\d+/check$"),
    ("POST", r"^/page-protect/scripts/check-all$"),
    ("POST", r"^/page-protect/baseline/start$"),
    ("POST", r"^/page-protect/baseline/stop$"),
    ("DELETE", r"^/page-protect/baseline$"),
    ("DELETE", r"^/page-protect/reports$"),
    ("POST", r"^/page-protect/scripts/\d+/analyze$"),
    ("POST", r"^/page-protect/scripts/analyze-all$"),
    ("POST", r"^/page-protect/scripts/consolidate$"),
    ("POST", r"^/page-protect/recommend/review$"),
    ("POST", r"^/page-protect/exclusions$"),
    ("POST", r"^/page-protect/exclusions/test$"),
    ("POST", r"^/page-protect/exclusions/purge$"),
    ("PUT", r"^/page-protect/exclusions/\d+$"),
    ("DELETE", r"^/page-protect/exclusions/\d+$"),
    ("POST", r"^/page-protect/domain-rules$"),
    ("POST", r"^/page-protect/domain-rules/test$"),
    ("POST", r"^/page-protect/domain-rules/reanalyze$"),
    ("PUT", r"^/page-protect/domain-rules/\d+$"),
    ("DELETE", r"^/page-protect/domain-rules/\d+$"),
    # Alerts are sent by the manager itself
    ("PUT", r"^/page-protect/alerts/settings$"),
    ("POST", r"^/page-protect/alerts/secret$"),
    ("POST", r"^/page-protect/alerts/test$"),
    # --- MaxMind license key (key only; DB files downloaded separately) ---
    ("PUT", r"^/settings/maxmind/license-key$"),
    # --- Shows or hides DNS management, which changes nothing in the proxy ---
    ("PUT", r"^/settings/dns_management_enabled$"),
    # --- Changed at the DNS provider or registrar at once, not in the proxy ---
    ("POST", r"^/dns/accounts/\d+/zones$"),
    ("POST", r"^/dns/accounts/\d+/zones/[^/]+/records$"),
    ("PUT", r"^/dns/accounts/\d+/zones/[^/]+/records/.+$"),
    ("DELETE", r"^/dns/accounts/\d+/zones/[^/]+/records/.+$"),
    ("PUT", r"^/dns/accounts/\d+/domains/[^/]+/nameservers$"),
    # --- MCP operational / non-bundle-affecting endpoints ---
    ("POST", r"^/mcp/marketplace/discover-env-vars$"),
    ("POST", r"^/mcp/servers/\d+/oauth/discover$"),
    ("POST", r"^/mcp/servers/\d+/oauth/authorize$"),
    ("POST", r"^/mcp/skills/\d+/export$"),
    ("DELETE", r"^/mcp/sessions/[^/]+$"),
    ("POST", r"^/mcp/identities/\d+/revoke$"),
    ("POST", r"^/mcp/config/regenerate$"),
    ("PUT", r"^/mcp/alerts/config$"),
    ("POST", r"^/mcp/teams/\d+/members$"),
    ("DELETE", r"^/mcp/teams/\d+/members/\d+$"),
    ("POST", r"^/mcp/skills/\d+/versions$"),
    # --- Only reads the certificate that was sent ---
    ("POST", r"^/certificates/inspect$"),
    # --- SSL Labs scans (external API, no Angie/WAF config impact) ---
    ("POST", r"^/certificates/\d+/ssllabs/scans$"),
    ("POST", r"^/certificates/\d+/ssllabs/scans/\d+/poll$"),
    ("DELETE", r"^/certificates/\d+/ssllabs/scans/\d+$"),
    ("PUT", r"^/certificates/\d+/ssllabs/settings$"),
]


def is_config_change(method: str, path: str) -> bool:
    """Return True if the mutating request affects generated config.

    Checks the (method, path) against a denylist of non-config-affecting
    paths. Returns False for matches (non-config), True otherwise
    (conservative default — treat unknown paths as config-affecting).
    """
    clean = path
    if clean.startswith("/api/v1"):
        clean = clean[len("/api/v1") :]
    if not clean.startswith("/"):
        clean = "/" + clean
    for sc_method, pattern in _NON_CONFIG_PATHS:
        if sc_method != method:
            continue
        if re.match(pattern, clean):
            return False
    return True


# Simple pluralization rules for singularizing resource names.
_SINGULAR_OVERRIDES = {
    "asns": "asn",
    "ips": "ip",
    "fcgi-apps": "fcgi_app",
    "waf-rules": "waf_rule",
    "waf-exceptions": "waf_exception",
    "rule-versions": "waf_rule_version",
    "backend-rules": "backend_rule",
    "rate-limits": "rate_limit",
    "sinks": "vector_sink",
    "response-headers": "response_header",
    "error-pages": "error_page",
    "security-lists": "security_list",
    "security-rules": "security_rule",
    "risk-rules": "risk_rule",
    "risk-rulesets": "risk_ruleset",
    "verified-bots": "verified_bot",
    "cipher-suites": "cipher_suite",
    "ciphers": "cipher",
    "certificates": "certificate",
    "backends": "backend",
    "listeners": "listener",
    "servers": "server",
    "redirects": "redirect",
    "rewrites": "rewrite",
    "resp-transforms": "response_transform",
    "users": "user",
    "feeds": "dynamic_feed",
    "entries": "entry",
    "snapshots": "config_snapshot",
    "network": "network_list",
    "asn": "asn_list",
    "geo": "geo_list",
    "ja4": "ja4_list",
    # MCP Gateway
    "identities": "mcp_identity",
    "policies": "mcp_policy",
    "dlp-rules": "mcp_dlp_rule",
    "guardrails": "mcp_guardrail",
    "skills": "mcp_skill",
    "teams": "team",
    # Not plurals
    "crs": "crs",
    "dns": "dns",
}

# Last part of a path that says what is done with the part before it, and is no
# resource itself: POST /tasks/7/cancel cancels a task, it does not create a "cancel".
_ACTION_SEGMENTS = {
    "ack", "analyze", "analyze-all", "approve", "authorize", "cancel", "check", "check-all", "clear", "clear-all",
    "configure", "consolidate", "decide", "deny", "disable", "discover", "download", "enable", "export", "ignore",
    "import", "ingest", "install", "learn", "preview", "purge", "reanalyze", "refresh", "regenerate", "reorder",
    "reset", "restart", "restore", "review", "revoke", "rollback", "rotate", "start", "stop", "sync", "test",
    "uninstall", "validate",
}  # fmt: skip

_VERB_MAP = {
    "POST": "create",
    "PUT": "update",
    "PATCH": "patch",
    "DELETE": "delete",
}


def _singularize(segment: str) -> str:
    """Convert a plural URL segment to a singular resource type string."""
    if segment in _SINGULAR_OVERRIDES:
        return _SINGULAR_OVERRIDES[segment]
    # Generic rules
    segment = segment.replace("-", "_")
    if segment.endswith("ies"):
        return segment[:-3] + "y"
    if segment.endswith(("sses", "shes", "xes")):
        return segment[:-2]
    if segment.endswith("s") and not segment.endswith("ss"):
        return segment[:-1]
    return segment


def _pluralize(name: str) -> str:
    return f"{name[:-1]}ies" if name.endswith("y") else f"{name}s"


def derive_action(method: str, path: str) -> tuple[str, str | None, str | None]:
    """Derive a semantic action label, resource_type, and resource_id from method + path.

    Returns (action, resource_type, resource_id).
    resource_id may be None for POST creates (filled later from response body).
    """
    # Strip /api/v1/ prefix if present
    clean = path
    if clean.startswith("/api/v1"):
        clean = clean[len("/api/v1") :]
    if not clean.startswith("/"):
        clean = "/" + clean

    # Check special cases first
    for pattern, sc_method, action, rtype, rid_group in _SPECIAL_CASES:
        if sc_method != method:
            continue
        m = re.match(pattern, clean)
        if m:
            rid = m.group(rid_group) if rid_group else None
            return action, rtype, rid

    # Generic REST fallback
    parts = [p for p in clean.strip("/").split("/") if p]
    verb = _VERB_MAP.get(method, method.lower())

    if method != "DELETE" and len(parts) > 1 and parts[-1] in _ACTION_SEGMENTS:
        verb = parts.pop().replace("-", "_")

    # Find the resource segment (last non-numeric segment) and any id after it
    resource_segment = None
    resource_id = None
    for i, seg in enumerate(parts):
        if re.match(r"^\d+$", seg):
            # This is a numeric id; the resource is the previous segment
            if i > 0:
                resource_segment = parts[i - 1]
                resource_id = seg
        elif seg not in ("api", "v1"):
            resource_segment = seg

    # For POST to a collection (e.g. /backends), resource_segment is the collection
    # For nested like /backends/{bid}/servers, the last non-numeric segment is "servers"
    if resource_segment:
        resource_type = _singularize(resource_segment)
        several = verb == "reorder" or verb.endswith("_all")
        action = f"{verb}_{_pluralize(resource_type) if several else resource_type}"
    else:
        resource_type = None
        action = f"{verb}_unknown"

    return action, resource_type, resource_id


def should_capture_payload(path: str, content_type: str | None) -> bool:
    """Return True if the request payload should be captured for this path."""
    if not content_type:
        return False
    ct = content_type.lower()
    if not ct.startswith("application/json"):
        return False
    # Strip /api/v1 prefix
    clean = path
    if clean.startswith("/api/v1"):
        clean = clean[len("/api/v1") :]
    if not clean.startswith("/"):
        clean = "/" + clean
    # Check exact skip paths
    for skip in _PAYLOAD_SKIP_PATHS:
        if clean == skip:
            return False
    for prefix in _PAYLOAD_SKIP_PREFIXES:
        if clean.startswith(prefix):
            return False
    # Skip all /auth/* paths
    if clean.startswith("/auth/"):
        return False
    return True


def truncate_payload(body_bytes: bytes, max_bytes: int) -> dict[str, Any] | None:
    """Parse and optionally truncate a request body for audit storage.

    Returns a dict (parsed JSON or raw preview), or None if the body is empty.
    """
    if not body_bytes:
        return None
    # Try to parse as JSON
    try:
        text = body_bytes.decode("utf-8")
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            if len(body_bytes) <= max_bytes:
                return parsed
            return {
                "_truncated": True,
                "_size": len(body_bytes),
                "_preview": text[:max_bytes],
            }
        if isinstance(parsed, list):
            if len(body_bytes) <= max_bytes:
                return {"_list": parsed}
            return {
                "_truncated": True,
                "_size": len(body_bytes),
                "_preview": text[:max_bytes],
            }
        # Other JSON types
        if len(body_bytes) <= max_bytes:
            return {"_value": parsed}
        return {
            "_truncated": True,
            "_size": len(body_bytes),
            "_preview": text[:max_bytes],
        }
    except (json.JSONDecodeError, UnicodeDecodeError):
        pass
    # Not JSON — store raw preview
    preview = body_bytes[:max_bytes].decode("utf-8", errors="replace")
    return {
        "_raw": preview,
        "_truncated": len(body_bytes) > max_bytes,
        "_size": len(body_bytes),
    }


MASK = "***"
_SECRET_NAME_RE = re.compile(
    r"passw|secret(?!_env)|credential(?!s?_id)|(private|signing|encryption|license)_?key|api_?key$|(^|_)token$"
    r"|^(proxy_)?authorization$|^cookie$",
    re.IGNORECASE,
)


def _names_a_secret(name: Any) -> bool:
    return isinstance(name, str) and bool(_SECRET_NAME_RE.search(name.replace("-", "_")))


def _secret_fields_of(path: str) -> set[str]:
    """Fields that only hold a secret in requests to this path."""
    from .secret_settings import is_secret_setting

    if "/api-armor/api-key-lists" in path or path.endswith("/settings/maxmind/license-key"):
        return {"value"}
    if "/certificates/" in path:
        return {"key"}
    if "/settings/" in path:
        setting = path.rsplit("/", 1)[1]
        # The HA instances are stored as text, with their passwords in it.
        if setting == "haproxy_instances" or is_secret_setting(setting, None):
            return {"value"}
    return set()


def mask_payload_secrets(path: str, payload: Any) -> Any:
    """Copy of a request body with its passwords, keys and other secrets masked."""
    extra = _secret_fields_of(path)

    def is_secret(name: Any) -> bool:
        return name in extra or _names_a_secret(name)

    def holds_secret_value(node: dict) -> bool:
        """True for pairs such as {"header": "Authorization", "value": ...}."""
        if _names_a_secret(node.get("header")) or _names_a_secret(node.get("key")):
            return True
        return set(node) == {"name", "value"} and _names_a_secret(node["name"])

    def mask(node: Any, name: str = "") -> Any:
        if isinstance(node, dict):
            if name == "env_vars":
                return {k: MASK if v else v for k, v in node.items()}
            pair = holds_secret_value(node)
            return {
                k: MASK
                if v and not isinstance(v, bool) and (is_secret(k) or (pair and k == "value"))
                else mask(v, k)
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [mask(v, name) for v in node]
        if isinstance(node, str):
            if "PRIVATE KEY-----" in node:
                return MASK
            # A body that was too long is kept as cut-off text, which cannot be masked field by field.
            if name in ("_preview", "_raw"):
                names = re.findall(r'"([^"]+)"\s*:', node) + re.findall(r'"header"\s*:\s*"([^"]+)"', node)
                if "env_vars" in names or any(is_secret(n) for n in names):
                    return MASK
        return node

    try:
        return mask(payload)
    except RecursionError:
        # Nested too deeply to look through, so nothing of it is kept.
        return {"_raw": MASK}


# ---------------------------------------------------------------------------
# Audit event persistence
# ---------------------------------------------------------------------------


def write_audit_event(data: dict) -> bool:
    """Persist an audit event to the database. Returns False if that failed."""
    from ..core.database import SessionLocal
    from ..models.models import AuditEvent, User

    db = SessionLocal()
    try:
        username = data.get("username")
        user_id = None
        if username:
            user = db.query(User).filter(User.username == username).first()
            if user:
                user_id = user.id
        event = AuditEvent(
            user_id=user_id,
            username=username,
            action=data["action"],
            method=data["method"],
            path=data["path"],
            resource_type=data.get("resource_type"),
            resource_id=data.get("resource_id"),
            status_code=data["status_code"],
            ip_address=data.get("ip_address"),
            payload=mask_payload_secrets(data["path"], data.get("payload")),
            config_change=data.get("config_change", False),
        )
        db.add(event)
        db.commit()
        return True
    except Exception:
        logger.exception("Failed to write audit event for %s %s", data.get("method"), data.get("path"))
        db.rollback()
        return False
    finally:
        db.close()


def drain_audit_queue() -> bool:
    """Write the events an older version left in Valkey to the database.

    Versions up to December 2026 queued audit events there. Returns True when
    the queue is empty, False when Valkey or the database did not answer.
    """
    from ..core.valkey_client import _get_client, _reset_client

    client = _get_client()
    if client is None:
        return False
    try:
        while (raw := client.rpop(_OLD_QUEUE_KEY)) is not None:
            try:
                event = json.loads(raw)
            except ValueError:
                logger.error("Dropped an unreadable audit event from the old queue")
                continue
            if not write_audit_event(event):
                client.rpush(_OLD_QUEUE_KEY, raw)
                return False
    except Exception as exc:
        logger.warning("Could not read the old audit queue: %s", exc)
        _reset_client()
        return False
    return True


def _drain_loop() -> None:
    # Goes on after the queue is empty: during a rolling upgrade, workers of
    # the older version still add to it.
    while True:
        leader.pause_while_lost()
        drain_audit_queue()
        time.sleep(_DRAIN_INTERVAL_SECONDS)


def start_audit_queue_drain() -> None:
    """Keep the old audit queue empty in the background."""
    threading.Thread(target=_drain_loop, daemon=True, name="audit-queue-drain").start()
