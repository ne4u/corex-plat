"""CrowdSec integration settings, LAPI/CTI tests, and policy-bundle section."""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urljoin

import httpx
from sqlalchemy.orm import Session

from .crowdsec_secrets import SECRET_MASK, load_secret, store_secret
from .settings import get_setting, set_setting

logger = logging.getLogger(__name__)

DEFAULT_SCOPES = ["ip", "range"]
CTI_SMOKE_URL = "https://cti.api.crowdsec.net/v2/smoke/"


def _truthy(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _parse_scopes(raw: str | None) -> list[str]:
    if not raw:
        return list(DEFAULT_SCOPES)
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            out = [str(x).strip().lower() for x in data if str(x).strip()]
            return out or list(DEFAULT_SCOPES)
    except (TypeError, ValueError, json.JSONDecodeError):
        pass
    return list(DEFAULT_SCOPES)


def get_crowdsec_settings(db: Session) -> dict[str, Any]:
    """Public settings view — secrets masked, with ``*_configured`` flags."""
    api_key_stored = get_setting(db, "crowdsec_api_key", "") or ""
    cti_key_stored = get_setting(db, "crowdsec_cti_api_key", "") or ""
    cti_enabled_raw = get_setting(db, "crowdsec_cti_enabled", None)
    return {
        "enabled": _truthy(get_setting(db, "crowdsec_enabled", "false")),
        "lapi_url": get_setting(db, "crowdsec_lapi_url", "") or "",
        "api_key_configured": bool(api_key_stored),
        "tls_verify": _truthy(get_setting(db, "crowdsec_tls_verify", "true"), default=True),
        "scopes": _parse_scopes(get_setting(db, "crowdsec_scopes", None)),
        "cti_api_key_configured": bool(cti_key_stored),
        "cti_enabled": _truthy(cti_enabled_raw, default=True) if cti_key_stored else _truthy(cti_enabled_raw, default=False),
    }


def update_crowdsec_settings(db: Session, patch: dict[str, Any]) -> dict[str, Any]:
    """Apply a partial settings update. Secret fields ignore the mask sentinel."""
    if "enabled" in patch and patch["enabled"] is not None:
        set_setting(db, "crowdsec_enabled", "true" if patch["enabled"] else "false")
    if "lapi_url" in patch and patch["lapi_url"] is not None:
        set_setting(db, "crowdsec_lapi_url", str(patch["lapi_url"]).rstrip("/"))
    if "tls_verify" in patch and patch["tls_verify"] is not None:
        set_setting(db, "crowdsec_tls_verify", "true" if patch["tls_verify"] else "false")
    if "scopes" in patch and patch["scopes"] is not None:
        scopes = [str(x).strip().lower() for x in patch["scopes"] if str(x).strip()]
        allowed = {"ip", "range"}
        bad = [s for s in scopes if s not in allowed]
        if bad:
            raise ValueError(f"Unsupported CrowdSec scopes: {', '.join(bad)}")
        set_setting(db, "crowdsec_scopes", json.dumps(scopes or DEFAULT_SCOPES))
    if "api_key" in patch and patch["api_key"] is not None:
        key = str(patch["api_key"])
        if key and key != SECRET_MASK:
            set_setting(db, "crowdsec_api_key", store_secret(key))
        elif key == "":
            set_setting(db, "crowdsec_api_key", "")
    if "cti_api_key" in patch and patch["cti_api_key"] is not None:
        key = str(patch["cti_api_key"])
        if key and key != SECRET_MASK:
            set_setting(db, "crowdsec_cti_api_key", store_secret(key))
        elif key == "":
            set_setting(db, "crowdsec_cti_api_key", "")
    if "cti_enabled" in patch and patch["cti_enabled"] is not None:
        set_setting(db, "crowdsec_cti_enabled", "true" if patch["cti_enabled"] else "false")
    return get_crowdsec_settings(db)


def _resolve_api_key(db: Session, override: str | None) -> str | None:
    if override and override != SECRET_MASK:
        return override
    return load_secret(get_setting(db, "crowdsec_api_key", "") or "")


def _resolve_cti_key(db: Session, override: str | None) -> str | None:
    if override and override != SECRET_MASK:
        return override
    return load_secret(get_setting(db, "crowdsec_cti_api_key", "") or "")


def test_lapi(
    db: Session,
    *,
    lapi_url: str | None = None,
    api_key: str | None = None,
    tls_verify: bool | None = None,
) -> dict[str, Any]:
    """Handshake with CrowdSec LAPI (decisions endpoint)."""
    url = (lapi_url if lapi_url is not None else get_setting(db, "crowdsec_lapi_url", "") or "").rstrip("/")
    key = _resolve_api_key(db, api_key)
    verify = (
        tls_verify
        if tls_verify is not None
        else _truthy(get_setting(db, "crowdsec_tls_verify", "true"), default=True)
    )
    if not url:
        return {"ok": False, "error": "LAPI URL is required"}
    if not key:
        return {"ok": False, "error": "LAPI API key is required"}
    endpoint = urljoin(url + "/", "v1/decisions?limit=1")
    try:
        with httpx.Client(timeout=8.0, verify=verify) as client:
            resp = client.get(endpoint, headers={"X-Api-Key": key})
        if resp.status_code in (200, 404):
            # 404 with empty body is valid when no decisions exist on some versions.
            return {"ok": True, "status_code": resp.status_code}
        return {
            "ok": False,
            "status_code": resp.status_code,
            "error": f"LAPI returned HTTP {resp.status_code}",
        }
    except httpx.HTTPError as exc:
        return {"ok": False, "error": str(exc)}


def test_cti(db: Session, *, cti_api_key: str | None = None, sample_ip: str = "1.1.1.1") -> dict[str, Any]:
    """Handshake with CrowdSec CTI smoke API."""
    key = _resolve_cti_key(db, cti_api_key)
    if not key:
        return {"ok": False, "error": "CTI API key is required"}
    endpoint = urljoin(CTI_SMOKE_URL, sample_ip)
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(endpoint, headers={"x-api-key": key})
        if resp.status_code == 200:
            data = resp.json() if resp.content else {}
            score = _cti_score_from_payload(data)
            return {"ok": True, "status_code": 200, "sample_ip": sample_ip, "score": score}
        return {
            "ok": False,
            "status_code": resp.status_code,
            "error": f"CTI returned HTTP {resp.status_code}",
        }
    except httpx.HTTPError as exc:
        return {"ok": False, "error": str(exc)}
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"Invalid CTI response: {exc}"}


def _cti_score_from_payload(data: dict[str, Any]) -> int:
    """Map CTI smoke payload into 0–99 (mirrors agent mapping)."""
    scores = data.get("scores") if isinstance(data, dict) else None
    if isinstance(scores, dict):
        overall = scores.get("overall")
        if isinstance(overall, dict):
            total = overall.get("total")
            if isinstance(total, (int, float)):
                return max(0, min(99, int(round(float(total) * 20))))
        for key in ("overall", "aggressiveness", "threat"):
            val = scores.get(key)
            if isinstance(val, (int, float)):
                return max(0, min(99, int(round(float(val) * 20))))
    ip_range = data.get("ip_range_score") if isinstance(data, dict) else None
    if isinstance(ip_range, (int, float)):
        return max(0, min(99, int(round(float(ip_range) * 20))))
    return 0


def bundle_crowdsec(db: Session) -> dict[str, Any]:
    """Emit the ``crowdsec`` section for ``policy-agent.json``."""
    enabled = _truthy(get_setting(db, "crowdsec_enabled", "false"))
    api_key = load_secret(get_setting(db, "crowdsec_api_key", "") or "") or ""
    cti_key = load_secret(get_setting(db, "crowdsec_cti_api_key", "") or "") or ""
    cti_enabled_raw = get_setting(db, "crowdsec_cti_enabled", None)
    cti_enabled = bool(cti_key) and (
        _truthy(cti_enabled_raw, default=True) if cti_enabled_raw is not None else True
    )
    return {
        "enabled": enabled,
        "lapi_url": (get_setting(db, "crowdsec_lapi_url", "") or "").rstrip("/"),
        "api_key": api_key if enabled else "",
        "tls_verify": _truthy(get_setting(db, "crowdsec_tls_verify", "true"), default=True),
        "scopes": _parse_scopes(get_setting(db, "crowdsec_scopes", None)),
        "poll_interval_secs": 10,
        "cti_api_key": cti_key if (enabled and cti_enabled) else "",
        "cti_enabled": cti_enabled and enabled,
        "cti_cache_ttl_secs": 3600,
    }
