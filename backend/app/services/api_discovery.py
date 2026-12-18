"""API discovery and posture — settings, bundle export, ingest, analyzer.

The policy-agent aggregates every in-scope request into per-endpoint deltas
(path-templated, see ``api_armor_paths.discovery_template``) and appends them
to ``api-discovery.ndjson``. ``ApiDiscoveryIngest`` tails that log (same
rotated-tail pattern as ``ApiArmorProfiler``) and merges the deltas into
``api_endpoints``; ``analyze`` diffs the inventory against the uploaded
OpenAPI specs and the auth policies to raise ``api_findings``.

Ingest is single-node, like the profiler (HA merge is a follow-up).
"""

from __future__ import annotations

import logging
import os
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from .settings import get_setting, set_setting

logger = logging.getLogger(__name__)
settings = get_settings()

SETTING_DEFAULTS: dict[str, Any] = {
    "enabled": False,
    "scope": "armor",
    "max_endpoints": 5000,
    "flush_secs": 60,
    "cardinality_threshold": 100,
    "pii_request": True,
    "pii_response": False,
    "pii_sample_rate": 0.25,
    "pii_max_bytes": 65536,
    "retention_days": 90,
    "dormant_days": 30,
}
SCOPES = ("armor", "all")


def _truthy(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def discovery_log_path() -> str:
    return os.path.abspath(settings.API_ARMOR_DISCOVERY_LOG_PATH)


def get_discovery_settings(db: Session) -> dict[str, Any]:
    """Effective discovery settings (DB overrides on top of defaults)."""
    d = SETTING_DEFAULTS

    def raw(key: str) -> Any:
        return get_setting(db, f"api_discovery_{key}", str(d[key]).lower() if isinstance(d[key], bool) else str(d[key]))

    def as_int(key: str, lo: int, hi: int) -> int:
        try:
            return max(lo, min(hi, int(float(raw(key)))))
        except (TypeError, ValueError):
            return int(d[key])

    try:
        rate = max(0.0, min(1.0, float(raw("pii_sample_rate"))))
    except (TypeError, ValueError):
        rate = float(d["pii_sample_rate"])
    scope = str(raw("scope")).lower()
    return {
        "enabled": _truthy(raw("enabled")),
        "scope": scope if scope in SCOPES else "armor",
        "max_endpoints": as_int("max_endpoints", 100, 100_000),
        "flush_secs": as_int("flush_secs", 5, 3600),
        "cardinality_threshold": as_int("cardinality_threshold", 0, 10_000),
        "pii_request": _truthy(raw("pii_request")),
        "pii_response": _truthy(raw("pii_response")),
        "pii_sample_rate": rate,
        "pii_max_bytes": as_int("pii_max_bytes", 1024, 1_048_576),
        "retention_days": as_int("retention_days", 1, 3650),
        "dormant_days": as_int("dormant_days", 1, 3650),
    }


def update_discovery_settings(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    """Validate and persist discovery settings; unknown keys are ignored."""
    clean: dict[str, str] = {}
    for key, value in updates.items():
        if value is None or key not in SETTING_DEFAULTS:
            continue
        if key in ("enabled", "pii_request", "pii_response"):
            clean[key] = "true" if _truthy(value) else "false"
        elif key == "scope":
            scope = str(value).lower()
            if scope not in SCOPES:
                raise ValueError("scope must be armor or all")
            clean[key] = scope
        elif key == "pii_sample_rate":
            rate = float(value)
            if not 0.0 <= rate <= 1.0:
                raise ValueError("pii_sample_rate must be between 0 and 1")
            clean[key] = str(rate)
        else:
            bounds = {
                "max_endpoints": (100, 100_000),
                "flush_secs": (5, 3600),
                "cardinality_threshold": (0, 10_000),
                "pii_max_bytes": (1024, 1_048_576),
                "retention_days": (1, 3650),
                "dormant_days": (1, 3650),
            }[key]
            n = int(value)
            if not bounds[0] <= n <= bounds[1]:
                raise ValueError(f"{key} must be between {bounds[0]} and {bounds[1]}")
            clean[key] = str(n)
    for key, value in clean.items():
        set_setting(db, f"api_discovery_{key}", value)
    db.commit()
    return get_discovery_settings(db)


def discovery_enabled(db: Session) -> bool:
    return bool(get_discovery_settings(db)["enabled"])


def discovery_bundle(db: Session) -> dict[str, Any]:
    """`api_armor.api_discovery` bundle section for the policy-agent."""
    s = get_discovery_settings(db)
    return {
        "enabled": s["enabled"],
        "scope": s["scope"],
        "max_endpoints": s["max_endpoints"],
        "flush_secs": s["flush_secs"],
        "cardinality_threshold": s["cardinality_threshold"],
        # Absolute: the agent's working directory differs from the API's, and
        # both must land on the shared data volume the ingest worker tails.
        "log_path": discovery_log_path(),
        "log_max_bytes": int(settings.API_ARMOR_PROFILE_LOG_MAX_SIZE_MB) * 1024 * 1024,
        "pii": {
            "request": s["pii_request"],
            "response": s["pii_response"],
            "sample_rate": s["pii_sample_rate"],
            "max_bytes": s["pii_max_bytes"],
        },
    }


def listener_wants_discovery_response(db: Session, listener: Any, armor_enabled: bool) -> bool:
    """Should a response stream be enabled on this listener for API discovery?

    Discovery needs upstream status classes (and optional response-body PII).
    Listeners without a blocking response consumer use ``xngin_response async``
    (a non-blocking XNAP tap that skips client hold and CRS response-phase
    replay, stopping body copy at NOTIFY unless sampled unencoded JSON PII
    scanning applies), though each in-scope response still opens an async tap
    NOTIFY stream. With ``scope=armor`` only API-Armor-gated listeners are
    tapped; ``scope=all`` taps every HTTP listener.
    """
    s = get_discovery_settings(db)
    if not s["enabled"]:
        return False
    if s["scope"] == "all":
        return True
    if not armor_enabled:
        return False
    armor_scope = str(get_setting(db, "api_armor_scope", settings.API_ARMOR_SCOPE)).lower()
    if armor_scope in ("backend", "path"):
        return True
    return bool((getattr(listener, "options", None) or {}).get("api_armor"))
