"""Page Protect — Cloudflare Page Shield-style client-side security.

Core service: CSP header builder, CSP report parser, script inventory upsert,
settings helpers, and dashboard stats.
"""

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.models import CspReport, PageProtectPolicy, PageProtectScript
from .settings import get_setting, set_setting

logger = logging.getLogger(__name__)

settings = get_settings()

# Map CSP violated-directive → resource_type for the script inventory.
_DIRECTIVE_TO_RESOURCE_TYPE: dict[str, str] = {
    "script-src": "script",
    "script-src-elem": "script",
    "script-src-attr": "script",
    "connect-src": "connect",
    "img-src": "img",
    "style-src": "style",
    "style-src-elem": "style",
    "style-src-attr": "style",
    "font-src": "font",
    "frame-src": "frame",
    "object-src": "object",
    "media-src": "other",
    "worker-src": "other",
    "manifest-src": "other",
    "child-src": "frame",
    "default-src": "other",
}



def directive_name(effective: str | None, violated: str | None) -> str:
    """The directive a violation is about, e.g. ``script-src-elem``.

    Prefers ``effective-directive``: older Firefox reports the whole fallback
    directive (``default-src 'self'``) as ``violated-directive``.
    """
    for value in (effective, violated):
        name = (value or "").strip().split(" ")[0].lower()
        if name:
            return name
    return ""


def base_directive(name: str) -> str:
    """Fold ``script-src-elem`` / ``script-src-attr`` into ``script-src`` (same for style-src).

    Recommending a ``-elem`` directive would override ``script-src`` for every
    script element, so policies are always built on the base directive.
    """
    for suffix in ("-elem", "-attr"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


# Default settings values.
_DEFAULTS = {
    "monitoring_enabled": False,
    "change_detection_enabled": False,
    "change_detection_interval_hours": 24,
    "report_retention_days": 7,
    "report_path": settings.PAGE_PROTECT_DEFAULT_REPORT_PATH,
    "baseline_start": "",  # ISO timestamp or empty
    "baseline_end": "",  # ISO timestamp or empty
    "baseline_note": "",  # optional user label
    "beacon_injection_enabled": False,
    "beacon_trust_enabled": False,
    "beacon_path": "/_cx-assets",
    "beacon_script_path": "/_cx-assets.js",
    "beacon_content_types": "text/html",
    "beacon_path_patterns": "",
    "beacon_backend_ids": [],
    "beacon_trust_ttl_seconds": settings.BEACON_TRUST_TTL_SECONDS,
    "beacon_cxid_ttl_seconds": settings.BEACON_CXID_TTL_SECONDS,
    "auto_prune_stale_days": 7,
    "analysis_mode": "manual",  # off | manual | auto
    "analysis_llm_enabled": True,
    "analysis_llm_max_per_hour": 30,
    "group_dynamic_urls": True,
    "client_hash_enabled": False,
    "client_hash_sample_percent": 25,
    "client_upload_max_bytes": 1024 * 1024,
    "client_min_reporters": 3,
    "client_tickets_per_ip_per_hour": 20,
}

# Upper bound on a single client upload; staged bodies live in Valkey.
CLIENT_UPLOAD_MAX_BYTES_CAP = 2 * 1024 * 1024

# Reverse map: resource_type → CSP directive for the recommender.
_RESOURCE_TYPE_TO_DIRECTIVE: dict[str, str] = {
    "script": "script-src",
    "connect": "connect-src",
    "img": "img-src",
    "style": "style-src",
    "font": "font-src",
    "frame": "frame-src",
    "object": "object-src",
}


def build_csp_header(directives: dict[str, list[str]], report_uri: str | None = None) -> str:
    """Convert a directive dict to a CSP header value string.

    Example: {"default-src": ["'self'"], "script-src": ["'self'", "https://cdn.example.com"]}
    → "default-src 'self'; script-src 'self' https://cdn.example.com"

    If report_uri is provided and the directives do not already contain
    "report-uri", it is appended as the report destination.
    """
    parts: list[str] = []
    for directive, sources in directives.items():
        if not sources:
            # Directive with no sources (e.g. upgrade-insecure-requests)
            parts.append(directive)
        else:
            parts.append(f"{directive} {' '.join(sources)}")
    if report_uri and "report-uri" not in directives:
        parts.append(f"report-uri {report_uri}")
    return "; ".join(parts)


def build_report_to_header(report_path: str, group_name: str = "csp-endpoint") -> str:
    """Build the Report-To header JSON value for the Reporting API.

    The endpoint group is relative to the site origin (report_path).
    """
    return json.dumps(
        {
            "group": group_name,
            "max_age": 10886400,
            "endpoints": [{"url": report_path}],
        }
    )


def is_page_protect_enabled(db: Session) -> bool:
    """Check the page_protect_monitoring_enabled setting."""
    val = get_setting(db, "page_protect_monitoring_enabled", str(_DEFAULTS["monitoring_enabled"]))
    return str(val).lower() in ("true", "1", "yes")


def resolve_pp_hasher_token(db: Session) -> str:
    """Resolve the Page Protect hasher bypass token so it's stable across restarts.

    Precedence:
    1. ``PAGE_PROTECT_HASHER_BYPASS_TOKEN`` env var (explicit operator config).
    2. ``pp_hasher_bypass_token`` DB setting (auto-generated on first boot).
    3. Generate a random token and persist it to the DB.

    The resolved value is written back to the ``settings`` singleton so that
    ``haproxy.generate_config`` and ``page_protect_hasher._hasher_headers``
    (both read the same singleton) use the same token within the process.

    Without this, a new random token was generated on every restart (via the
    Pydantic validator), causing the HAProxy config to differ from the
    ``.applied`` snapshot and triggering a spurious "pending changes" banner.
    """
    import secrets as _secrets

    # 1. Env var takes precedence
    token = settings.PAGE_PROTECT_HASHER_BYPASS_TOKEN
    if token:
        return token

    # 2. Check DB
    token = get_setting(db, "pp_hasher_bypass_token", "")
    if token:
        settings.PAGE_PROTECT_HASHER_BYPASS_TOKEN = token
        return token

    # 3. Generate and persist
    token = _secrets.token_hex(16)
    set_setting(db, "pp_hasher_bypass_token", token)
    settings.PAGE_PROTECT_HASHER_BYPASS_TOKEN = token
    logger.info("Generated and persisted pp_hasher_bypass_token (stable across restarts)")
    return token


def resolve_beacon_signing_key(db: Session) -> str:
    """Resolve the HMAC key used to mint IP-bound beacon-trust cxids.

    Precedence:
    1. ``BEACON_TRUST_SIGNING_KEY`` env var.
    2. ``beacon_trust_signing_key`` DB setting.
    3. Generate and persist a random key.
    """
    import secrets as _secrets

    key = getattr(settings, "BEACON_TRUST_SIGNING_KEY", "") or ""
    if key:
        return key
    key = get_setting(db, "beacon_trust_signing_key", "") or ""
    if key:
        return key
    key = _secrets.token_urlsafe(32)
    set_setting(db, "beacon_trust_signing_key", key)
    logger.info("Generated and persisted beacon_trust_signing_key")
    return key


def get_page_protect_settings(db: Session) -> dict[str, Any]:
    """Read all page_protect_* settings from the settings table."""
    result: dict[str, Any] = {}
    for key, default in _DEFAULTS.items():
        val = get_setting(db, f"page_protect_{key}", str(default))
        if isinstance(default, bool):
            result[key] = str(val).lower() in ("true", "1", "yes")
        elif isinstance(default, int):
            try:
                result[key] = int(val)
            except (TypeError, ValueError):
                result[key] = default
        elif isinstance(default, list):
            try:
                parsed = json.loads(val) if val else []
                result[key] = parsed if isinstance(parsed, list) else []
            except (json.JSONDecodeError, ValueError, TypeError):
                result[key] = []
        else:
            result[key] = val
    return result


def update_page_protect_settings(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    """Write page_protect_* settings to the settings table."""
    for key, value in updates.items():
        if key not in _DEFAULTS:
            continue
        if isinstance(value, bool):
            stored = str(value).lower()
        elif isinstance(value, list):
            stored = json.dumps(value)
        else:
            stored = str(value)
        set_setting(db, f"page_protect_{key}", stored)
    return get_page_protect_settings(db)


def get_report_path(db: Session) -> str:
    """Return the configured CSP report path."""
    val = get_setting(db, "page_protect_report_path", _DEFAULTS["report_path"])
    return val or _DEFAULTS["report_path"]


def _extract_domain(url: str) -> str | None:
    """Extract the domain (netloc) from a URL."""
    try:
        parsed = urlparse(url)
        if parsed.netloc:
            return parsed.netloc
        if parsed.scheme == "data":
            return "data:"
        if url.startswith("'") or url in ("'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'"):
            return None
    except Exception:
        pass
    return None


def parse_csp_report(body: str) -> dict[str, Any] | None:
    """Parse a CSP report JSON body.

    Handles three formats:
    1. report-uri format: {"csp-report": {...}}
    2. Reporting API format: {"type": "csp-violation", "body": {...}}
    3. Reporting API batch: [{...}, {...}]

    Returns a dict with normalized fields, or None if unparseable.
    For batch reports, returns the first valid report.
    """
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None

    if isinstance(data, list):
        # Batch of reports — take the first valid one
        for item in data:
            parsed = _parse_single_report(item)
            if parsed:
                return parsed
        return None

    return _parse_single_report(data)


def _disposition(report: dict[str, Any]) -> str | None:
    """``enforce`` when the browser blocked it, ``report`` when it only reported it."""
    value = report.get("disposition")
    return value if value in ("enforce", "report") else None


def _directives_of(header: str) -> dict[str, frozenset[str]]:
    """A policy header as sets of sources, without where it reports to and
    without 'self', which the policy agent adds for the beacon."""
    out: dict[str, frozenset[str]] = {}
    for part in header.split(";"):
        words = part.split()
        if words and words[0].lower() not in ("report-uri", "report-to"):
            out.setdefault(words[0].lower(), frozenset(words[1:]) - {"'self'"})
    return out


def match_policy(
    policies: list[PageProtectPolicy], original_policy: str | None, disposition: str | None
) -> PageProtectPolicy | None:
    """The one policy a report is about, or None when that is not certain.

    Browsers send the header back, not its name. For the beacon, the policy
    agent also adds hosts to ``connect-src``, so there it is enough that the
    report has all the sources of the policy.
    """
    if not original_policy:
        return None
    reported = _directives_of(original_policy)
    reported_connect = reported.pop("connect-src", reported.get("default-src"))
    found = []
    for policy in policies:
        if disposition and disposition != ("report" if policy.mode == "monitor" else "enforce"):
            continue
        own = _directives_of(build_csp_header(dict(policy.directives or {})))
        connect = own.pop("connect-src", own.get("default-src"))
        if own != reported or (connect is None) != (reported_connect is None):
            continue
        if connect is None or connect <= reported_connect:
            found.append(policy)
    return found[0] if len(found) == 1 else None


def _parse_single_report(data: Any) -> dict[str, Any] | None:
    """Parse a single report object (dict)."""
    if not isinstance(data, dict):
        return None

    # report-uri format: {"csp-report": {...}}
    if "csp-report" in data:
        r = data["csp-report"]
        if not isinstance(r, dict):
            return None
        return {
            "report_type": "csp",
            "document_uri": r.get("document-uri"),
            "referrer": r.get("referrer"),
            "violated_directive": r.get("violated-directive"),
            "effective_directive": r.get("effective-directive"),
            "original_policy": r.get("original-policy"),
            "blocked_uri": r.get("blocked-uri"),
            "source_file": r.get("source-file"),
            "line_number": r.get("line-number"),
            "column_number": r.get("column-number"),
            "status_code": r.get("status-code"),
            "script_sample": r.get("script-sample"),
            "disposition": _disposition(r),
        }

    # Reporting API format: {"type": "csp-violation", "body": {...}}
    if data.get("type") == "csp-violation" and "body" in data:
        r = data["body"]
        if not isinstance(r, dict):
            return None
        return {
            "report_type": "reporting-api",
            "document_uri": r.get("documentURL"),
            "referrer": r.get("referrer"),
            "violated_directive": r.get("effectiveDirective") or r.get("violatedDirective"),
            "effective_directive": r.get("effectiveDirective"),
            "original_policy": r.get("originalPolicy"),
            "blocked_uri": r.get("blockedURL"),
            "source_file": r.get("sourceFile"),
            "line_number": r.get("lineNumber"),
            "column_number": r.get("columnNumber"),
            "status_code": r.get("statusCode"),
            "script_sample": r.get("sample"),
            "disposition": _disposition(r),
        }

    # Bare report dict (some browsers send the report fields directly)
    if "violated-directive" in data or "blocked-uri" in data or "document-uri" in data:
        return {
            "report_type": "csp",
            "document_uri": data.get("document-uri"),
            "referrer": data.get("referrer"),
            "violated_directive": data.get("violated-directive"),
            "effective_directive": data.get("effective-directive"),
            "original_policy": data.get("original-policy"),
            "blocked_uri": data.get("blocked-uri"),
            "source_file": data.get("source-file"),
            "line_number": data.get("line-number"),
            "column_number": data.get("column-number"),
            "status_code": data.get("status-code"),
            "script_sample": data.get("script-sample"),
            "disposition": _disposition(data),
        }

    return None


def is_beacon_self_report(report: dict[str, Any], beacon_script_path: str) -> bool:
    """True for ``connect-src`` violations raised by the beacon's own re-fetch.

    Client-side hashing re-fetches already-loaded assets from the beacon
    script; a strict ``connect-src`` reports those fetches with the beacon as
    the source file. They describe the platform's own traffic, not the page.
    """
    if not beacon_script_path:
        return False
    directive = (report.get("effective_directive") or report.get("violated_directive") or "").split(" ")[0]
    if directive != "connect-src":
        return False
    source_file = report.get("source_file") or ""
    document_uri = report.get("document_uri") or ""
    if not source_file or not document_uri:
        return False
    try:
        src = urlparse(source_file)
        doc = urlparse(document_uri)
    except ValueError:
        return False
    # The beacon is injected same-origin, so a script at the beacon path on
    # any other host is third-party and its reports must be kept.
    if not src.netloc or (src.scheme, src.netloc) != (doc.scheme, doc.netloc):
        return False
    return src.path == beacon_script_path


def extract_script_info(report: dict[str, Any]) -> dict[str, Any] | None:
    """Extract URL and resource_type from a parsed CSP report.

    Returns {"url": ..., "resource_type": ...} or None if no blocked URI.
    """
    blocked_uri = report.get("blocked_uri")
    if not blocked_uri:
        return None
    # Skip inline/eval keywords that aren't real URLs
    if blocked_uri in ("inline", "eval", "data", "blob", "wasm"):
        return None
    if blocked_uri.startswith("'") or blocked_uri in ("'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'"):
        return None

    directive = directive_name(report.get("effective_directive"), report.get("violated_directive"))
    resource_type = _DIRECTIVE_TO_RESOURCE_TYPE.get(directive, "other")

    domain = _extract_domain(blocked_uri)
    return {"url": blocked_uri, "resource_type": resource_type, "domain": domain}


def upsert_script_inventory(
    db: Session,
    url: str,
    resource_type: str,
    domain: str | None,
    source: str = "csp",
    *,
    backend_name: str | None = None,
    client_ip: str | None = None,
) -> PageProtectScript | None:
    """Upsert a PageProtectScript row, grouping dynamic-URL variants under one row.

    See ``page_protect_grouping`` for how variants are keyed and tracked. Returns
    None when an exclusion rule drops the URL (see ``page_protect_exclusions``).
    """
    from .page_protect_grouping import upsert_inventory

    return upsert_inventory(db, url, resource_type, domain, source, backend_name=backend_name, client_ip=client_ip)


def store_csp_report(
    db: Session,
    report: dict[str, Any],
    client_ip: str | None = None,
    backend_name: str | None = None,
    listener_name: str | None = None,
    policy_id: int | None = None,
) -> CspReport:
    """Store a parsed CSP report in the database and upsert the script inventory."""
    now = datetime.now(UTC).replace(tzinfo=None)
    record = CspReport(
        policy_id=policy_id,
        captured_at=now,
        client_ip=client_ip,
        document_uri=report.get("document_uri"),
        referrer=report.get("referrer"),
        violated_directive=report.get("violated_directive"),
        effective_directive=report.get("effective_directive"),
        original_policy=report.get("original_policy"),
        blocked_uri=report.get("blocked_uri"),
        source_file=report.get("source_file"),
        line_number=report.get("line_number"),
        column_number=report.get("column_number"),
        status_code=report.get("status_code"),
        script_sample=report.get("script_sample"),
        backend_name=backend_name,
        listener_name=listener_name,
        report_type=report.get("report_type", "csp"),
        disposition=report.get("disposition"),
    )
    db.add(record)

    # Upsert script inventory
    script_info = extract_script_info(report)
    if script_info:
        script = upsert_script_inventory(
            db,
            script_info["url"],
            script_info["resource_type"],
            script_info["domain"],
            backend_name=backend_name,
            client_ip=client_ip,
        )
        if script is not None:
            from .page_protect_pages import record_page

            record_page(db, [script], report.get("document_uri"))

    db.flush()
    return record


def prune_csp_reports(db: Session, retention_days: int = 7) -> int:
    """Delete CSP reports older than retention_days."""
    cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).replace(tzinfo=None)
    result = db.query(CspReport).filter(CspReport.captured_at < cutoff).delete()
    db.commit()
    return result


def prune_stale_scripts(db: Session, stale_days: int) -> int:
    """Delete scripts not seen in traffic or successfully hashed within stale_days.

    A row is pruned when ALL of:
    - ``last_seen`` is older than the cutoff (no CSP/beacon/manual detection recently)
    - ``last_hash_at`` is older than the cutoff OR NULL (hasher hasn't successfully
      fetched it recently)
    - ``hash_changed`` is False (preserve security alerts)

    Returns the number of rows deleted. ``stale_days <= 0`` disables pruning.
    """
    if stale_days <= 0:
        return 0
    cutoff = (datetime.now(UTC) - timedelta(days=stale_days)).replace(tzinfo=None)
    stale = (
        db.query(PageProtectScript)
        .filter(
            PageProtectScript.hash_changed == False,  # noqa: E712
            PageProtectScript.ignored == False,  # noqa: E712
            PageProtectScript.last_seen < cutoff,
            or_(
                PageProtectScript.last_hash_at == None,  # noqa: E711
                PageProtectScript.last_hash_at < cutoff,
            ),
        )
        .all()
    )
    for s in stale:
        db.delete(s)
    if stale:
        db.commit()
    return len(stale)


# Beacon ingest caps — unauthenticated POSTs must not grow the inventory
# without bound or feed the hasher attacker-controlled SSRF targets.
_MAX_BEACON_RESOURCES = 64
_MAX_BEACON_URL_LEN = 2048
_MAX_BEACON_DOMAIN_LEN = 253
_ALLOWED_RESOURCE_TYPES = frozenset(
    {"script", "style", "img", "connect", "font", "frame", "object", "other"}
)


def _valid_beacon_domain(domain: Any) -> str | None:
    if domain is None:
        return None
    if not isinstance(domain, str):
        return None
    domain = domain.strip().lower().rstrip(".")
    if not domain or len(domain) > _MAX_BEACON_DOMAIN_LEN:
        return None
    if "/" in domain or "\\" in domain or " " in domain or ":" in domain:
        return None
    # Hostname labels only — reject IPs here; SSRF gate handles those at fetch.
    try:
        from ipaddress import ip_address

        ip_address(domain)
        return None
    except ValueError:
        pass
    if not all(c.isalnum() or c in ".-" for c in domain):
        return None
    return domain


def load_beacon_body(body: Any) -> dict[str, Any]:
    """The JSON object of a beacon POST, or an empty one if it is not valid."""
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            return {}
    return body if isinstance(body, dict) else {}


def parse_beacon_data(body: Any) -> list[dict[str, Any]]:
    """Parse a beacon POST body and return a list of resource dicts.

    The beacon JS sends JSON: ``{"page": "...", "resources": [...], "ts": ...}``
    Each resource has ``url``, ``resource_type``, ``domain``.

    Caps per-request resource count and URL length; drops non-http(s) URLs,
    unknown resource types, and invalid domains so the hasher inventory cannot
    be used as an open SSRF proxy.
    """
    resources = load_beacon_body(body).get("resources") or []
    if not isinstance(resources, list):
        return []
    result = []
    for r in resources[:_MAX_BEACON_RESOURCES]:
        if not isinstance(r, dict):
            continue
        url = r.get("url")
        if not url or not isinstance(url, str):
            continue
        url = url.strip()
        if len(url) > _MAX_BEACON_URL_LEN:
            continue
        if not url.startswith(("http://", "https://")):
            continue
        try:
            parsed = urlparse(url)
        except Exception:
            continue
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        if parsed.username or parsed.password:
            continue
        rtype = r.get("resource_type") or "other"
        if not isinstance(rtype, str) or rtype not in _ALLOWED_RESOURCE_TYPES:
            rtype = "other"
        domain = _valid_beacon_domain(r.get("domain"))
        if domain is None:
            domain = _valid_beacon_domain(parsed.hostname)
        result.append(
            {
                "url": url,
                "resource_type": rtype,
                "domain": domain,
            }
        )
    return result


def store_beacon_resources(
    db: Session,
    resources: list[dict[str, Any]],
    *,
    backend_name: str | None = None,
    client_ip: str | None = None,
    page: str | None = None,
) -> int:
    """Upsert the resources a ``page`` loaded into the script inventory with
    source='beacon'. The caller commits."""
    from .page_protect_pages import record_page

    rows = []
    for r in resources[:_MAX_BEACON_RESOURCES]:
        row = upsert_script_inventory(
            db,
            r["url"],
            r["resource_type"],
            r.get("domain"),
            source="beacon",
            backend_name=backend_name,
            client_ip=client_ip,
        )
        if row is not None:
            rows.append(row)
    record_page(db, rows, page)
    return len(rows)


def get_beacon_settings(db: Session) -> dict[str, Any]:
    """Return beacon-specific settings from the Page Protect config.

    Injection and trust are active only while monitoring is on. Angie
    serves ``/_cx-assets.js`` only then; injecting the tag without that
    location sends the browser to the origin, which commonly answers 403.
    """
    pp = get_page_protect_settings(db)
    monitoring = is_page_protect_enabled(db)
    return {
        "enabled": monitoring and pp.get("beacon_injection_enabled", False),
        "trust_enabled": monitoring and pp.get("beacon_trust_enabled", False),
        "beacon_path": pp.get("beacon_path", "/_cx-assets"),
        "beacon_script_path": pp.get("beacon_script_path", "/_cx-assets.js"),
        "content_types": pp.get("beacon_content_types", "text/html"),
        "path_patterns": pp.get("beacon_path_patterns", ""),
        "backend_ids": pp.get("beacon_backend_ids", []),
    }


def _clamp(value: Any, lo: int, hi: int, default: int) -> int:
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def get_client_hash_settings(db: Session) -> dict[str, Any]:
    """Client-side asset hashing settings.

    ``active`` requires Page Protect monitoring, beacon injection (the
    beacon does the hashing) and beacon trust (reports must carry a signed
    cxid). The query/upload endpoints live under the beacon path.
    """
    pp = get_page_protect_settings(db)
    beacon_path = (pp.get("beacon_path") or "/_cx-assets").rstrip("/") or "/_cx-assets"
    active = bool(
        is_page_protect_enabled(db)
        and pp.get("client_hash_enabled")
        and pp.get("beacon_injection_enabled")
        and pp.get("beacon_trust_enabled")
    )
    return {
        "enabled": bool(pp.get("client_hash_enabled")),
        "active": active,
        "query_path": f"{beacon_path}/q",
        "upload_path": f"{beacon_path}/c",
        "sample_percent": _clamp(pp.get("client_hash_sample_percent"), 0, 100, 25),
        "upload_max_bytes": _clamp(
            pp.get("client_upload_max_bytes"), 0, CLIENT_UPLOAD_MAX_BYTES_CAP, 1024 * 1024
        ),
        "min_reporters": _clamp(pp.get("client_min_reporters"), 2, 100, 3),
        "tickets_per_ip_per_hour": _clamp(pp.get("client_tickets_per_ip_per_hour"), 1, 1000, 20),
    }


def beacon_js_for(db: Session) -> str:
    """Rendered beacon JS for the current settings (served + versioned)."""
    from .page_protect_beacon_js import render_beacon_js

    return render_beacon_js(get_client_hash_settings(db))


def build_beacon_rule(
    beacon: dict[str, Any], beacon_script_url: str, beacon_js: str | None = None
) -> dict[str, Any]:
    """Build a resp_transform inject rule dict for the beacon script tag.

    ``beacon`` is what ``get_beacon_settings`` returns.

    This rule is merged into the per-backend resp-transform JSON config file
    alongside any user-defined transform rules.

    A cache-busting version hash is appended to the script URL so browsers
    fetch the new JS when its content changes (the file is served with a
    long max-age). HAProxy's ``path`` fetch strips the query string, so the
    ACL still matches the base path.
    """
    from .page_protect_beacon_js import BEACON_JS

    version = hashlib.sha256((beacon_js or BEACON_JS).encode()).hexdigest()[:8]
    separator = "&" if "?" in beacon_script_url else "?"
    versioned_url = f"{beacon_script_url}{separator}v={version}"
    content_types = [
        c.strip() for c in (beacon.get("content_types") or "text/html").split(",") if c.strip()
    ]
    path_patterns = [p.strip() for p in (beacon.get("path_patterns") or "").split(",") if p.strip()]
    return {
        "id": 999999,  # sentinel ID to distinguish beacon rules from user rules
        "enabled": True,
        "priority": 0,  # inject before other transforms so the beacon is always added
        "transform_type": "inject",
        "content_types": content_types,
        "max_body_size": 1048576,
        "find_regex": "</head>|</body>",
        "inject_string": f'<script src="{versioned_url}"></script>',
        "inject_position": "before",
        "path_patterns": path_patterns,
    }


def get_stats(db: Session) -> dict[str, Any]:
    """Aggregate dashboard stats."""
    total_scripts = db.query(func.count(PageProtectScript.id)).scalar() or 0
    total_reports = db.query(func.count(CspReport.id)).scalar() or 0
    changed_scripts = (
        db.query(func.count(PageProtectScript.id))
        .filter(
            PageProtectScript.hash_changed == True,  # noqa: E712
            PageProtectScript.ignored == False,  # noqa: E712
        )
        .scalar()
        or 0
    )
    active_policies = (
        db.query(func.count(PageProtectPolicy.id))
        .filter(
            PageProtectPolicy.enabled == True  # noqa: E712
        )
        .scalar()
        or 0
    )

    now = datetime.now(UTC).replace(tzinfo=None)
    cutoff_24h = now - timedelta(hours=24)
    reports_24h = db.query(func.count(CspReport.id)).filter(CspReport.captured_at >= cutoff_24h).scalar() or 0

    # Top violated directives (last 7 days)
    cutoff_7d = now - timedelta(days=7)
    top_directives = (
        db.query(CspReport.violated_directive, func.count(CspReport.id).label("count"))
        .filter(CspReport.captured_at >= cutoff_7d)
        .filter(CspReport.violated_directive.isnot(None))
        .group_by(CspReport.violated_directive)
        .order_by(func.count(CspReport.id).desc())
        .limit(10)
        .all()
    )
    top_violated_directives = [{"directive": d, "count": c} for d, c in top_directives if d]

    # Top blocked URIs (last 7 days)
    top_uris = (
        db.query(CspReport.blocked_uri, func.count(CspReport.id).label("count"))
        .filter(CspReport.captured_at >= cutoff_7d)
        .filter(CspReport.blocked_uri.isnot(None))
        .group_by(CspReport.blocked_uri)
        .order_by(func.count(CspReport.id).desc())
        .limit(10)
        .all()
    )
    top_blocked_uris = [{"uri": u, "count": c} for u, c in top_uris if u]

    high_risk_scripts = (
        db.query(func.count(PageProtectScript.id))
        .filter(
            PageProtectScript.analysis_risk_level.in_(("high", "critical")),
            PageProtectScript.ignored == False,  # noqa: E712
        )
        .scalar()
        or 0
    )

    new_scripts = (
        db.query(func.count(PageProtectScript.id))
        .filter(
            PageProtectScript.review_status == "new",
            PageProtectScript.ignored == False,  # noqa: E712
        )
        .scalar()
        or 0
    )

    return {
        "total_scripts": total_scripts,
        "total_reports": total_reports,
        "changed_scripts": changed_scripts,
        "high_risk_scripts": high_risk_scripts,
        "new_scripts": new_scripts,
        "active_policies": active_policies,
        "reports_24h": reports_24h,
        "top_violated_directives": top_violated_directives,
        "top_blocked_uris": top_blocked_uris,
    }


# ---------------------------------------------------------------------------
# Baselining window
# ---------------------------------------------------------------------------


def get_baseline(db: Session) -> dict[str, Any]:
    """Return the current baseline window state."""
    start = get_setting(db, "page_protect_baseline_start", "")
    end = get_setting(db, "page_protect_baseline_end", "")
    note = get_setting(db, "page_protect_baseline_note", "")
    now = datetime.now(UTC).replace(tzinfo=None)

    if not start:
        status = "idle"
    elif start and not end:
        status = "baselining"
    else:
        status = "complete"

    result: dict[str, Any] = {"status": status, "note": note}

    if start:
        result["start"] = start
        try:
            start_dt = _parse_iso(start)
            if start_dt:
                result["elapsed_seconds"] = int((now - start_dt).total_seconds())
        except Exception:
            pass

    if end:
        result["end"] = end
        try:
            start_dt = _parse_iso(start)
            end_dt = _parse_iso(end)
            if start_dt and end_dt:
                result["duration_seconds"] = int((end_dt - start_dt).total_seconds())
        except Exception:
            pass

    # Live counts during baselining or after completion
    if start:
        counts = _baseline_counts(db, start, end or None)
        result.update(counts)

    return result


def start_baseline(db: Session, note: str = "") -> dict[str, Any]:
    """Start a new baseline collection window.

    If a window is already in progress (start set, end empty), it is replaced.
    If a window is complete (start+end set), it is also replaced.
    """
    now_iso = datetime.now(UTC).replace(tzinfo=None).isoformat()
    set_setting(db, "page_protect_baseline_start", now_iso)
    set_setting(db, "page_protect_baseline_end", "")
    set_setting(db, "page_protect_baseline_note", note)
    db.commit()
    return get_baseline(db)


def stop_baseline(db: Session) -> dict[str, Any]:
    """Stop the current baseline window (set the end timestamp)."""
    start = get_setting(db, "page_protect_baseline_start", "")
    if not start:
        return {"status": "idle", "error": "no baseline in progress"}
    now_iso = datetime.now(UTC).replace(tzinfo=None).isoformat()
    set_setting(db, "page_protect_baseline_end", now_iso)
    db.commit()
    return get_baseline(db)


def clear_baseline(db: Session) -> dict[str, Any]:
    """Clear the baseline window entirely."""
    set_setting(db, "page_protect_baseline_start", "")
    set_setting(db, "page_protect_baseline_end", "")
    set_setting(db, "page_protect_baseline_note", "")
    db.commit()
    return {"status": "idle"}


def _parse_iso(s: str) -> datetime | None:
    """Parse an ISO 8601 timestamp string to a naive UTC datetime."""
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.replace(tzinfo=None)
        return dt
    except Exception:
        return None


def _baseline_counts(db: Session, start: str, end: str | None) -> dict[str, int]:
    """Count scripts and reports within the baseline window."""
    start_dt = _parse_iso(start)
    end_dt = _parse_iso(end) if end else None
    if not start_dt:
        return {"scripts_count": 0, "reports_count": 0, "distinct_ips": 0, "distinct_pages": 0}

    script_q = db.query(PageProtectScript).filter(PageProtectScript.last_seen >= start_dt)
    if end_dt:
        script_q = script_q.filter(PageProtectScript.last_seen <= end_dt)
    scripts_count = script_q.count()

    report_q = db.query(CspReport).filter(CspReport.captured_at >= start_dt)
    if end_dt:
        report_q = report_q.filter(CspReport.captured_at <= end_dt)
    reports_count = report_q.count()

    distinct_ips = report_q.filter(CspReport.client_ip.isnot(None)).group_by(CspReport.client_ip).count()
    distinct_pages = report_q.filter(CspReport.document_uri.isnot(None)).group_by(CspReport.document_uri).count()

    return {
        "scripts_count": scripts_count,
        "reports_count": reports_count,
        "distinct_ips": distinct_ips,
        "distinct_pages": distinct_pages,
    }


# ---------------------------------------------------------------------------
# Policy recommender
# ---------------------------------------------------------------------------


def recommend_policy(db: Session, backend_ids: list[int] | None = None) -> dict[str, Any]:
    """Recommend a CSP policy from observed assets and violation reports.

    See ``page_protect_recommend`` for how origins are selected and held back.
    """
    from .page_protect_recommend import recommend_policy as _recommend

    return _recommend(db, backend_ids=backend_ids)
