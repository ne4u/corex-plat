"""Page Protect alerts: tell somebody when a script needs a look.

``raise_alert`` stores an alert in the same transaction as what caused it. A
background thread of the leader sends what is waiting as one signed webhook
message at most every ``INTERVAL_SECONDS``, so that a new site or a flood of
forged beacons does not send hundreds. A message that fails is tried again; the
receiver can tell repeated alerts by their ``id``.
"""

from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from ..core import leader
from ..core.database import SessionLocal
from ..models.models import PageProtectAlert, PageProtectScript
from .agent_approvals import sign_webhook
from .ai_secrets import load_secret, store_secret
from .page_protect import is_page_protect_enabled
from .page_protect_pages import list_pages
from .settings import get_setting, set_setting

logger = logging.getLogger(__name__)

KINDS = ("new", "changed", "risk")
URL_KEY = "page_protect_alert_webhook_url"
SECRET_KEY = "page_protect_alert_webhook_secret"
EVENTS_KEY = "page_protect_alert_events"

INTERVAL_SECONDS = 60
BATCH = 100
TIMEOUT_SECONDS = 5.0
# Waits between the attempts; after the last one the alert is given up.
RETRY_AFTER = tuple(timedelta(minutes=m) for m in (1, 5, 15, 60, 180, 360))
MAX_WAITING = 1000
KEEP_DAYS = 90
MAX_TEXT_ALERTS = 10
MAX_ALERT_PAGES = 5

_TITLES = {
    "script.new": "New script",
    "script.changed": "Script changed",
    "script.mismatch": "Visitors get other code than coreX",
    "script.high_risk": "High-risk script",
    "script.known_bad": "Script from a known-bad domain",
}


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def _load(db: Session, key: str) -> str:
    try:
        return load_secret(get_setting(db, key, "") or "") or ""
    except ValueError:
        logger.warning("The stored value of %s cannot be decrypted; enter it again", key)
        return ""


def webhook_url(db: Session) -> str:
    return _load(db, URL_KEY)


def enabled_kinds(db: Session) -> list[str]:
    """The alerts the user wants; all of them unless some were turned off."""
    raw = get_setting(db, EVENTS_KEY, "")
    if not raw:
        return list(KINDS)
    try:
        chosen = json.loads(raw)
    except ValueError:
        return list(KINDS)
    return [k for k in KINDS if k in chosen] if isinstance(chosen, list) else list(KINDS)


def check_url(url: str) -> None:
    """Raise ValueError when alerts cannot be sent to ``url``."""
    from .mcp_upstream.ssrf import is_url_safe

    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("The webhook must be an http(s) URL")
    safe, reason = is_url_safe(url)
    if not safe:
        raise ValueError(f"This address is not allowed: {reason}")


def new_secret(db: Session) -> str:
    """Create the signing secret. This is the only time it is returned."""
    secret = secrets.token_urlsafe(32)
    set_setting(db, SECRET_KEY, store_secret(secret))
    return secret


def save_settings(db: Session, *, url: str | None = None, events: list[str] | None = None) -> str | None:
    """Store what is given; returns the signing secret when it was created now."""
    created = None
    if events is not None:
        set_setting(db, EVENTS_KEY, json.dumps([k for k in KINDS if k in events]))
    if url is not None:
        url = url.strip()
        if url:
            check_url(url)
            set_setting(db, URL_KEY, store_secret(url))
            if not _load(db, SECRET_KEY):
                created = new_secret(db)
        else:
            set_setting(db, URL_KEY, "")
            # Nobody is going to get these any more.
            db.query(PageProtectAlert).filter(
                PageProtectAlert.sent_at.is_(None), PageProtectAlert.next_attempt_at.isnot(None)
            ).delete(synchronize_session=False)
    db.commit()
    return created


def status(db: Session) -> dict[str, Any]:
    url = webhook_url(db)
    waiting = _waiting(db)
    last = db.query(PageProtectAlert).filter(PageProtectAlert.sent_at.isnot(None))
    last_sent = last.order_by(PageProtectAlert.sent_at.desc()).first()
    failed = (
        db.query(PageProtectAlert)
        .filter(PageProtectAlert.sent_at.is_(None), PageProtectAlert.error.isnot(None))
        .order_by(PageProtectAlert.id.desc())
        .first()
    )
    if failed is not None and last_sent is not None and last_sent.id > failed.id:
        failed = None  # it works again
    return {
        "webhook_host": urlsplit(url).hostname if url else None,
        "events": enabled_kinds(db),
        "waiting": waiting.count(),
        "last_sent_at": last_sent.sent_at if last_sent else None,
        "last_error": failed.error if failed else None,
    }


# ---------------------------------------------------------------------------
# Raising
# ---------------------------------------------------------------------------


def _waiting(db: Session):
    return db.query(PageProtectAlert).filter(
        PageProtectAlert.sent_at.is_(None), PageProtectAlert.next_attempt_at.isnot(None)
    )


def raise_alert(
    db: Session, kind: str, type_: str, script: PageProtectScript, detail: dict[str, Any] | None = None
) -> bool:
    """Store an alert if the user wants this kind. The caller commits. Never raises."""
    try:
        if script.ignored or not get_setting(db, URL_KEY, "") or kind not in enabled_kinds(db):
            return False
        if _waiting(db).count() >= MAX_WAITING:
            logger.warning("Too many Page Protect alerts are waiting; left out %s for %s", type_, script.url)
            return False
        now = _now()
        with db.begin_nested():
            db.add(
                PageProtectAlert(
                    kind=kind,
                    type=type_,
                    script_id=script.id,
                    url=script.url,
                    detail=detail or {},
                    created_at=now,
                    next_attempt_at=now,
                    attempts=0,
                )
            )
        return True
    except Exception:
        logger.exception("Failed to store a Page Protect alert for %s", type_)
        return False


def raise_risk_alert(db: Session, script: PageProtectScript) -> None:
    """One alert per script and level: a script that stays high-risk says so once."""
    level = script.analysis_risk_level
    if level not in ("high", "critical"):
        return
    earlier = db.query(PageProtectAlert.detail).filter(
        PageProtectAlert.script_id == script.id, PageProtectAlert.type == "script.high_risk"
    )
    if any((detail or {}).get("risk_level") in (level, "critical") for (detail,) in earlier):
        return
    raise_alert(
        db, "risk", "script.high_risk", script, {"risk_level": level, "risk_score": script.analysis_risk_score}
    )


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------


def _describe(db: Session, alert: PageProtectAlert) -> dict[str, Any]:
    script = db.get(PageProtectScript, alert.script_id) if alert.script_id else None
    pages = [p.page for p in list_pages(db, script.id)[:MAX_ALERT_PAGES]] if script else []
    return {
        "id": alert.id,
        "type": alert.type,
        "title": _TITLES.get(alert.type, alert.type),
        "url": alert.url,
        "resource_type": script.resource_type if script else None,
        "backends": (script.backend_names or []) if script else [],
        "pages": pages,
        "created_at": f"{alert.created_at.isoformat()}Z" if alert.created_at else None,
        **(alert.detail or {}),
    }


def _text(alerts: list[dict[str, Any]]) -> str:
    lines = [f"coreX Page Protect: {len(alerts)} alert{'s' if len(alerts) != 1 else ''}"]
    for a in alerts[:MAX_TEXT_ALERTS]:
        risk = f" ({a['risk_level']} {a['risk_score']})" if a.get("risk_level") else ""
        pages = f" on {', '.join(a['pages'])}" if a["pages"] else ""
        lines.append(f"• {a['title']}{risk}: {a['url']}{pages}")
    if len(alerts) > MAX_TEXT_ALERTS:
        lines.append(f"… and {len(alerts) - MAX_TEXT_ALERTS} more")
    return "\n".join(lines)


def post(db: Session, url: str, alerts: list[dict[str, Any]], *, event: str = "page_protect.alerts") -> str | None:
    """Send one message. Returns None, or why it failed."""
    import httpx

    try:
        check_url(url)
    except ValueError as exc:
        return str(exc)
    text = _text(alerts)
    # Slack takes only its own fields.
    slack = urlsplit(url).hostname == "hooks.slack.com"
    payload = {"text": text} if slack else {"event": event, "text": text, "alerts": alerts}
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    ts = str(int(time.time()))
    try:
        resp = httpx.post(
            url,
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Corex-Event": event,
                "X-Corex-Timestamp": ts,
                "X-Corex-Signature": sign_webhook(_load(db, SECRET_KEY), ts, body),
            },
            timeout=TIMEOUT_SECONDS,
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        # Not the text of the error: it can have the URL in it, which may be a secret.
        return f"Could not reach the webhook ({type(exc).__name__})"
    if resp.status_code >= 300:
        return f"The webhook answered with status {resp.status_code}"
    return None


def send_test(db: Session) -> str | None:
    url = webhook_url(db)
    if not url:
        return "No webhook is set"
    sample = {
        "id": 0,
        "type": "test",
        "title": "Test alert",
        "url": "https://example.com/script.js",
        "resource_type": "script",
        "backends": [],
        "pages": ["example.com/checkout"],
        "created_at": f"{_now().isoformat()}Z",
    }
    return post(db, url, [sample], event="page_protect.test")


def send_waiting(db: Session) -> int:
    """Send what is due as one message; returns how many alerts it had."""
    url = webhook_url(db)
    if not url or not is_page_protect_enabled(db):
        return 0
    now = _now()
    rows = _waiting(db).filter(PageProtectAlert.next_attempt_at <= now).order_by(PageProtectAlert.id).limit(BATCH).all()
    if not rows:
        return 0
    error = post(db, url, [_describe(db, row) for row in rows])
    now = _now()
    for row in rows:
        row.attempts = (row.attempts or 0) + 1
        row.error = error
        if error is None:
            row.sent_at = now
            row.next_attempt_at = None
        elif row.attempts > len(RETRY_AFTER):
            row.next_attempt_at = None
        else:
            row.next_attempt_at = now + RETRY_AFTER[row.attempts - 1]
    db.commit()
    if error:
        logger.warning("Could not send %d Page Protect alerts: %s", len(rows), error)
        return 0
    return len(rows)


def prune_alerts(db: Session) -> None:
    db.query(PageProtectAlert).filter(PageProtectAlert.created_at < _now() - timedelta(days=KEEP_DAYS)).delete(
        synchronize_session=False
    )
    db.commit()


def _alert_loop() -> None:
    last_prune = 0.0
    while True:
        try:
            time.sleep(INTERVAL_SECONDS)
            leader.pause_while_lost()
            db = SessionLocal()
            try:
                send_waiting(db)
                if time.monotonic() - last_prune > 86_400 or not last_prune:
                    last_prune = time.monotonic()
                    prune_alerts(db)
            finally:
                db.close()
        except Exception as exc:
            # Not the traceback: it can have the URL in it.
            logger.error("Page Protect alert loop error: %s", type(exc).__name__)


def start_page_protect_alerts() -> None:
    threading.Thread(target=_alert_loop, daemon=True, name="page-protect-alerts").start()
