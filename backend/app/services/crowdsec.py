"""CrowdSec integration settings, LAPI/CTI tests, and policy-bundle section."""

from __future__ import annotations

import ipaddress
import json
import logging
from typing import Any
from urllib.parse import urlparse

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


def _safe_load_secret(stored: str | None) -> str:
    """Decrypt a stored secret; return empty string on missing/unreadable values."""
    if not stored:
        return ""
    try:
        return load_secret(stored) or ""
    except (ValueError, RuntimeError) as exc:
        logger.warning("CrowdSec secret unreadable; treating as unset: %s", exc)
        return ""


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


def _lapi_url_error(url: str) -> str | None:
    """Why nothing could be fetched from ``url``."""
    try:
        parsed = urlparse(url)
        ok = parsed.scheme in ("http", "https") and bool(parsed.hostname) and (parsed.port or 1) > 0
    except ValueError:
        ok = False
    return None if ok else "The LAPI URL must start with http:// or https:// and name a host"


def _check_update(db: Session, patch: dict[str, Any]) -> None:
    """Refuse what the agent could not work with, before anything is saved."""
    cur = get_crowdsec_settings(db)
    url = cur["lapi_url"] if patch.get("lapi_url") is None else _normalize_lapi_url(str(patch["lapi_url"]))
    if url and patch.get("lapi_url") is not None and (error := _lapi_url_error(url)):
        raise ValueError(error)
    if patch.get("scopes") is not None and not any(str(x).strip() for x in patch["scopes"]):
        raise ValueError("Choose at least one kind of decision")
    key = patch.get("api_key")
    keeps_key = cur["api_key_configured"] and (key is None or key == SECRET_MASK)
    # Whoever may change the address could have the agents send the saved key to
    # their own server. Also refused after the address was cleared.
    if keeps_key and patch.get("lapi_url") is not None and url and not _urls_match(url, cur["lapi_url"]):
        raise ValueError("Enter the bouncer API key again. The saved one is only sent to the saved LAPI URL")
    if not (cur["enabled"] if patch.get("enabled") is None else patch["enabled"]):
        return
    if not url or not (keeps_key or (key and key != SECRET_MASK)):
        raise ValueError("CrowdSec needs the LAPI URL and a bouncer API key before it can be turned on")


def update_crowdsec_settings(db: Session, patch: dict[str, Any]) -> dict[str, Any]:
    """Apply a partial settings update. Secret fields ignore the mask sentinel."""
    _check_update(db, patch)
    if "enabled" in patch and patch["enabled"] is not None:
        set_setting(db, "crowdsec_enabled", "true" if patch["enabled"] else "false")
    if "lapi_url" in patch and patch["lapi_url"] is not None:
        set_setting(db, "crowdsec_lapi_url", _normalize_lapi_url(str(patch["lapi_url"])))
    if "tls_verify" in patch and patch["tls_verify"] is not None:
        set_setting(db, "crowdsec_tls_verify", "true" if patch["tls_verify"] else "false")
    if "scopes" in patch and patch["scopes"] is not None:
        scopes = [str(x).strip().lower() for x in patch["scopes"] if str(x).strip()]
        allowed = {"ip", "range"}
        bad = [s for s in scopes if s not in allowed]
        if bad:
            raise ValueError(f"Unsupported CrowdSec scopes: {', '.join(bad)}")
        set_setting(db, "crowdsec_scopes", json.dumps(scopes))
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


def _normalize_lapi_url(url: str) -> str:
    return url.strip().rstrip("/")


def _urls_match(a: str, b: str) -> bool:
    return _normalize_lapi_url(a) == _normalize_lapi_url(b)


def test_lapi(
    db: Session,
    *,
    lapi_url: str | None = None,
    api_key: str | None = None,
    tls_verify: bool | None = None,
) -> dict[str, Any]:
    """Handshake with CrowdSec LAPI (decisions endpoint).

    A failure has a ``reason`` for the UI next to the ``error`` in plain text.
    """
    saved_url = _normalize_lapi_url(get_setting(db, "crowdsec_lapi_url", "") or "")
    url = _normalize_lapi_url(lapi_url if lapi_url is not None else saved_url)
    verify = (
        tls_verify
        if tls_verify is not None
        else _truthy(get_setting(db, "crowdsec_tls_verify", "true"), default=True)
    )
    if not url:
        return {"ok": False, "reason": "url", "error": "LAPI URL is required"}
    if error := _lapi_url_error(url):
        return {"ok": False, "reason": "url", "error": error}

    # Never forward the saved bouncer key to a different server URL.
    url_changed = lapi_url is not None and not _urls_match(url, saved_url)
    if url_changed:
        if not api_key or api_key == SECRET_MASK:
            return {
                "ok": False,
                "reason": "keyAgain",
                "error": "API key is required when testing a different LAPI URL",
            }
        key = api_key
    else:
        if api_key and api_key != SECRET_MASK:
            key = api_key
        else:
            key = _safe_load_secret(get_setting(db, "crowdsec_api_key", "") or "")
    if not key:
        return {"ok": False, "reason": "keyMissing", "error": "LAPI API key is required"}

    endpoint = f"{url}/v1/decisions?limit=1"
    try:
        with httpx.Client(timeout=8.0, verify=verify) as client:
            resp = client.get(endpoint, headers={"X-Api-Key": key})
        if resp.status_code == 200 and _is_decision_list(resp):
            return {"ok": True, "status_code": 200}
        refused = resp.status_code in (401, 403)
        return {
            "ok": False,
            "status_code": resp.status_code,
            # Any web server answers something, so the status alone proves nothing.
            "reason": "key" if refused else "notLapi",
            "error": f"LAPI returned HTTP {resp.status_code}"
            + ("" if refused or resp.status_code != 200 else ", but not a list of decisions"),
        }
    except httpx.HTTPError as exc:
        reason = "certificate" if "CERTIFICATE_VERIFY_FAILED" in str(exc) else "unreachable"
        return {"ok": False, "reason": reason, "error": str(exc) or type(exc).__name__}


def _is_decision_list(resp: httpx.Response) -> bool:
    """LAPI answers 200 with a list, or with ``null`` when there is no decision.

    A 404 is its answer to a path that it does not know, such as with a ``/v1``
    too many in the URL. The agent could not load anything from there.
    """
    try:
        data = resp.json()
    except ValueError:
        return False
    return data is None or isinstance(data, list)


def _validate_cti_sample_ip(sample_ip: str) -> str | None:
    """Return a normalized IP, or None when the value is not a literal address."""
    candidate = (sample_ip or "").strip()
    if not candidate or any(ch in candidate for ch in "/\\?#@"):
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def test_cti(db: Session, *, cti_api_key: str | None = None, sample_ip: str = "1.1.1.1") -> dict[str, Any]:
    """Handshake with CrowdSec CTI smoke API."""
    ip = _validate_cti_sample_ip(sample_ip)
    if ip is None:
        return {"ok": False, "error": "sample_ip must be a valid IP address"}

    if cti_api_key and cti_api_key != SECRET_MASK:
        key = cti_api_key
    else:
        key = _safe_load_secret(get_setting(db, "crowdsec_cti_api_key", "") or "")
    if not key:
        return {"ok": False, "reason": "keyMissing", "error": "CTI API key is required"}

    # Build the URL from a fixed base + validated IP so path/host tricks
    # cannot redirect the saved credential to an attacker-controlled host.
    endpoint = f"{CTI_SMOKE_URL}{ip}"
    parsed = urlparse(endpoint)
    if parsed.scheme != "https" or parsed.netloc != "cti.api.crowdsec.net":
        return {"ok": False, "error": "Refusing CTI request outside cti.api.crowdsec.net"}

    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(endpoint, headers={"x-api-key": key})
        if resp.status_code == 200:
            data = resp.json() if resp.content else {}
            score = _cti_score_from_payload(data)
            return {"ok": True, "status_code": 200, "sample_ip": ip, "score": score}
        if resp.status_code == 404:
            # The key works; CrowdSec just knows nothing about the address.
            return {"ok": True, "status_code": 404, "sample_ip": ip, "score": None}
        reasons = {401: "key", 403: "key", 429: "quota"}
        return {
            "ok": False,
            "status_code": resp.status_code,
            "reason": reasons.get(resp.status_code, "unreachable"),
            "error": f"CTI returned HTTP {resp.status_code}",
        }
    except httpx.HTTPError as exc:
        return {"ok": False, "reason": "unreachable", "error": str(exc) or type(exc).__name__}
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


def feature_enabled(db: Session) -> bool:
    """Global Options → Features gate for the CrowdSec UI and agent module."""
    return _truthy(get_setting(db, "crowdsec_feature_enabled", "false"))


def bundle_crowdsec(db: Session) -> dict[str, Any]:
    """Emit the ``crowdsec`` section for ``policy-agent.json``.

    Unreadable secrets (e.g. after restore onto different key material) are
    treated as unset so unrelated configuration apply is not blocked.
    The Systems feature flag must be on before the LAPI integration can run.
    """
    feature_on = feature_enabled(db)
    enabled = feature_on and _truthy(get_setting(db, "crowdsec_enabled", "false"))
    api_key_stored = get_setting(db, "crowdsec_api_key", "") or ""
    cti_key_stored = get_setting(db, "crowdsec_cti_api_key", "") or ""
    api_key = _safe_load_secret(api_key_stored) if feature_on else ""
    cti_key = _safe_load_secret(cti_key_stored) if feature_on else ""
    if enabled and api_key_stored and not api_key:
        logger.warning(
            "CrowdSec is enabled but the LAPI key is unreadable; emitting a disabled bundle section"
        )
        enabled = False
    cti_enabled_raw = get_setting(db, "crowdsec_cti_enabled", None)
    cti_enabled = bool(cti_key) and (
        _truthy(cti_enabled_raw, default=True) if cti_enabled_raw is not None else True
    )
    return {
        "enabled": enabled,
        "lapi_url": (get_setting(db, "crowdsec_lapi_url", "") or "").rstrip("/") if feature_on else "",
        "api_key": api_key if enabled else "",
        "tls_verify": _truthy(get_setting(db, "crowdsec_tls_verify", "true"), default=True),
        "scopes": _parse_scopes(get_setting(db, "crowdsec_scopes", None)),
        "poll_interval_secs": 10,
        "cti_api_key": cti_key if (enabled and cti_enabled) else "",
        "cti_enabled": cti_enabled and enabled,
        "cti_cache_ttl_secs": 3600,
    }
