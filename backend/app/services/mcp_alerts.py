"""Alerts of the MCP gateway: from how many refused calls on, and where they are sent.

The gateway counts and sends them itself. It gets these settings with its config
bundle, and uses its environment (`MCP_ALERT_*`) for what is not set here.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from .ai_secrets import load_secret, store_secret
from .settings import get_setting, set_setting

logger = logging.getLogger(__name__)

URL_KEY = "mcp_alert_webhook_url"
THRESHOLDS_KEY = "mcp_alert_thresholds"

# What the gateway counts (alerting.rs), and the thresholds it uses by itself.
DEFAULT_THRESHOLDS = {
    "auth_failed": 10,
    "policy_denied": 20,
    "rate_limited": 50,
    "dlp_blocked": 10,
    "guardrail_blocked": 10,
    "events_dropped": 1,
}
MAX_THRESHOLD = 1_000_000
TIMEOUT_SECONDS = 5.0


def webhook_url(db: Session) -> str:
    try:
        return load_secret(get_setting(db, URL_KEY, "") or "") or ""
    except ValueError:
        logger.warning("The stored value of %s cannot be decrypted; enter it again", URL_KEY)
        return ""


def thresholds(db: Session) -> dict[str, int]:
    """The thresholds that were set. 0 means no alert."""
    try:
        stored = json.loads(get_setting(db, THRESHOLDS_KEY, "") or "{}")
    except ValueError:
        return {}
    if not isinstance(stored, dict):
        return {}
    return {
        kind: value
        for kind, value in stored.items()
        if kind in DEFAULT_THRESHOLDS and isinstance(value, int) and 0 <= value <= MAX_THRESHOLD
    }


def save(db: Session, *, thresholds: dict[str, int] | None = None, url: str | None = None) -> None:
    """Store what is given, or raise ValueError and store nothing."""
    from .page_protect_alerts import check_url

    if thresholds is not None:
        unknown = sorted(set(thresholds) - set(DEFAULT_THRESHOLDS))
        if unknown:
            raise ValueError(f"Unknown alert: {', '.join(unknown)}")
        if any(not 0 <= value <= MAX_THRESHOLD for value in thresholds.values()):
            raise ValueError(f"A threshold must be from 0 to {MAX_THRESHOLD}")
    if url is not None:
        url = url.strip()
        if url:
            check_url(url)
        set_setting(db, URL_KEY, store_secret(url) if url else "")
    if thresholds is not None:
        set_setting(db, THRESHOLDS_KEY, json.dumps(thresholds, sort_keys=True))


def send_test(db: Session, url: str | None = None) -> str | None:
    """Send a test alert to this address, or to the saved one. Returns None, or why it failed."""
    import httpx

    from .page_protect_alerts import check_url

    url = (url or "").strip() or webhook_url(db)
    if not url:
        return "No webhook is set"
    try:
        check_url(url)
        answer = httpx.post(
            url,
            # Like the alerts of the gateway.
            json={"text": "MCP Gateway: this is a test alert from coreX", "event_type": "test"},
            timeout=TIMEOUT_SECONDS,
            follow_redirects=False,
        )
    except ValueError as exc:
        return str(exc)
    except httpx.HTTPError as exc:
        # Not the text of the error: it can have the address in it.
        return f"Could not reach the webhook ({type(exc).__name__})"
    return f"The webhook answered with status {answer.status_code}" if answer.status_code >= 300 else None


def bundle_section(db: Session) -> dict[str, Any]:
    """What the gateway gets. `None` is for what it takes from its environment."""
    return {"webhook_url": webhook_url(db) or None, "thresholds": thresholds(db)}


def webhook_host(url: str) -> str | None:
    return (urlsplit(url).hostname or None) if url else None
