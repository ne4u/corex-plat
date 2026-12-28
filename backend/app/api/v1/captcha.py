"""CAPTCHA configuration, stats, and Cap admin API proxy endpoints."""

import asyncio
import base64
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from ...core.config import get_settings
from ...models.waf import ChallengeEvent
from ...services.settings import CAP_RETIRED_ENV_KEY, get_cap_keys, get_setting, set_setting
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()
settings = get_settings()
logger = logging.getLogger(__name__)

# Retention window for challenge event stats (days). All stats endpoints
# clamp their queries to this window and the table is pruned on startup.
_RETENTION_DAYS = settings.CAPTCHA_CHALLENGE_RETENTION_DAYS


def prune_challenge_events(db: Session) -> int:
    """Delete challenge events older than the retention window.

    Called on startup (and lazily from stats endpoints) to keep the
    ``challenge_events`` table bounded. Returns the number of rows deleted.
    """
    cutoff = (datetime.now(UTC) - timedelta(days=_RETENTION_DAYS)).replace(tzinfo=None)
    result = db.query(ChallengeEvent).filter(ChallengeEvent.created_at < cutoff).delete()
    db.commit()
    return result


def _resolve_rule_names(db: Session, rows: list) -> None:
    """Resolve ``rule_name`` to the current DB value and set ``rule_deleted``.

    Challenge events store the rule name as captured at challenge-issue time.
    If a rule is renamed, events logged before the rename carry the old name.
    This helper looks up the **current** name from the source table so the UI
    always shows the up-to-date name and doesn't split one rule into multiple
    rows just because the name changed.

    If the rule no longer exists (was deleted), ``rule_deleted`` is set to
    True. The stored ``rule_name`` (if any) is kept so the user can still see
    what the rule was called when the events were logged. If no name was ever
    stored, the frontend shows a generic "Deleted Rule" label.

    For events with no ``rule_id`` (e.g. WAF events from direct access to the
    captcha URL without a cid token), the rule_type is used as the display
    name so the user sees "WAF" instead of "Rule #".
    """
    # First pass: for rows with no rule_id, use the rule_type as the name.
    # These are events from direct access to /waf/captcha (no cid token) —
    # they have no associated rule, so we show the rule_type as a label.
    for r in rows:
        rid = getattr(r, "rule_id", None)
        rname = getattr(r, "rule_name", None)
        rt = getattr(r, "rule_type", None)
        if not rid and not rname and rt:
            r.rule_name = rt

    # Second pass: collect all (rule_type, rule_id) pairs that need a DB
    # lookup. We look up every row with a rule_id — not just ones with a
    # NULL name — so that renames are reflected.
    pending: dict[str, list] = {}
    for r in rows:
        rid = getattr(r, "rule_id", None)
        rt = getattr(r, "rule_type", None)
        if rid and rt:
            pending.setdefault(rt, []).append((rid, r))
    if not pending:
        return
    # Lazy imports to avoid circular dependencies
    from ...models.models import RateLimit, SecurityRule
    from ...models.waf import WafRule

    _lookup = {
        "waf": lambda ids: {r.id: r.name for r in db.query(WafRule).filter(WafRule.id.in_(ids)).all()},
        "security": lambda ids: {r.id: r.name for r in db.query(SecurityRule).filter(SecurityRule.id.in_(ids)).all()},
        "rate_limit": lambda ids: {r.id: r.name for r in db.query(RateLimit).filter(RateLimit.id.in_(ids)).all()},
    }
    for rt, entries in pending.items():
        lookup = _lookup.get(rt)
        if not lookup:
            continue
        ids = [rid for rid, _ in entries]
        names = lookup(ids)
        for rid, r in entries:
            if rid in names:
                # Rule exists — use the current DB name (handles renames).
                r.rule_name = names[rid]
            else:
                # Rule was deleted — keep the stored name (if any) so the
                # user can see what it was called. Mark as deleted so the
                # frontend knows this rule no longer exists.
                # Use setattr so this works on both Pydantic models (which
                # have the field declared) and SQLAlchemy ORM objects (which
                # don't — the caller reads it back via getattr).
                setattr(r, "rule_deleted", True)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class CaptchaSettings(BaseModel):
    captcha_provider: str = "cap"  # "cap", "recaptcha", "turnstile"
    captcha_valid_seconds: int = Field(default=3600, ge=0)
    # Cap (labeled "Native" in the UI — the built-in provider)
    cap_site_key: str | None = None
    cap_secret_configured: bool = False
    cap_service_url: str = ""
    cap_widget_source: str = "cdn"  # "cdn" (editable URL) or "service" (installed Cap instance)
    cap_widget_cdn_url: str = ""
    cap_widget_wasm_url: str = ""
    # reCAPTCHA
    recaptcha_site_key: str | None = None
    recaptcha_secret_configured: bool = False
    recaptcha_version: str = "v2"
    recaptcha_min_score: float = 0.5
    # Turnstile
    turnstile_site_key: str | None = None
    turnstile_secret_configured: bool = False
    # Shared
    challenge_url: str = ""
    proxy_path: str = ""


class CaptchaSettingsUpdate(BaseModel):
    captcha_provider: str | None = None
    captcha_valid_seconds: int | None = Field(default=None, ge=0)
    # Cap (Native)
    cap_site_key: str | None = None
    cap_secret: str | None = None  # write-only
    cap_widget_source: str | None = None
    cap_widget_cdn_url: str | None = None
    cap_widget_wasm_url: str | None = None
    # reCAPTCHA
    recaptcha_site_key: str | None = None
    recaptcha_secret: str | None = None  # write-only
    recaptcha_version: str | None = None
    recaptcha_min_score: float | None = Field(default=None, ge=0.0, le=1.0)
    # Turnstile
    turnstile_site_key: str | None = None
    turnstile_secret: str | None = None  # write-only


class CapKeyCreate(BaseModel):
    name: str | None = None
    # Not for Cap: challenges use the new key from now on.
    use: bool = False
    instrumentation: bool | None = None
    blockAutomatedBrowsers: bool | None = None
    corsOrigins: list[str] | None = None
    rsw: bool | None = None
    rswT: int | None = Field(default=None, ge=10000, le=300000)


class CapKeyUse(BaseModel):
    # Needed when Cap cannot show the secret of the key. The old one stops working.
    new_secret: bool = False


class CapKeyConfigUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=600)
    difficulty: int | None = Field(default=None, ge=1, le=8)
    challengeCount: int | None = Field(default=None, ge=1, le=500)
    instrumentation: bool | None = None
    obfuscationLevel: int | None = Field(default=None, ge=1, le=10)
    blockAutomatedBrowsers: bool | None = None
    ratelimitMax: int | None = Field(default=None, ge=1, le=10000)
    ratelimitDuration: int | None = Field(default=None, ge=1000, le=3600000)
    corsOrigins: Any | None = None
    blockNonBrowserUA: bool | None = None
    requiredHeaders: list[str] | None = None
    rsw: bool | None = None
    rswT: int | None = Field(default=None, ge=10000, le=300000)


class ChallengeStatRow(BaseModel):
    rule_type: str
    rule_id: int | None = None
    rule_name: str | None = None
    rule_deleted: bool = False
    issued: int = 0
    solved: int = 0
    failed: int = 0
    solve_rate: float = 0.0
    last_issued: str | None = None


class ChallengeTimeSeriesPoint(BaseModel):
    bucket: int
    issued: int = 0
    solved: int = 0
    failed: int = 0


class ChallengeEventRow(BaseModel):
    id: int
    created_at: str
    rule_type: str
    rule_id: int | None = None
    rule_name: str | None = None
    rule_deleted: bool = False
    event_type: str
    request_id: str | None = None
    client_ip: str | None = None


# ---------------------------------------------------------------------------
# Cap session management
# ---------------------------------------------------------------------------

_cap_session_cache: dict[str, Any] = {}


async def _get_cap_session() -> str:
    """Login to the Cap service with ADMIN_KEY and cache the bearer value.

    Cap's protected endpoints expect an ``Authorization: Bearer <X>`` header
    where ``<X>`` is base64(JSON({"token": <session_token>, "hash":
    <hashed_token>})). The login response returns both ``session_token`` and
    ``hashed_token``; we build the envelope here and cache the full bearer
    string so callers can use it directly.
    """
    global _cap_session_cache
    admin_key = settings.CAPTCHA_ADMIN_KEY if hasattr(settings, "CAPTCHA_ADMIN_KEY") else None
    # Fallback: check env for CAP_ADMIN_KEY
    if not admin_key:
        import os

        admin_key = os.environ.get("CAP_ADMIN_KEY", "")
    if not admin_key:
        raise HTTPException(status_code=503, detail="CAP_ADMIN_KEY not configured")
    # Check cache
    cached = _cap_session_cache.get("token")
    cached_expires = _cap_session_cache.get("expires", 0)
    if cached and datetime.now(UTC).timestamp() < cached_expires - 60:
        return cached
    # Login
    base_url = settings.CAPTCHA_SERVICE_URL.rstrip("/")
    async with httpx.AsyncClient() as client:
        res = await client.post(
            f"{base_url}/auth/login",
            json={"admin_key": admin_key},
            timeout=10,
        )
    if res.status_code != 200:
        raise HTTPException(status_code=502, detail=f"Cap auth failed: {res.status_code}")
    data = res.json()
    session_token = data.get("session_token") or data.get("token")
    hashed_token = data.get("hashed_token") or data.get("hash")
    if not session_token or not hashed_token:
        raise HTTPException(status_code=502, detail="Cap auth returned no session token")
    # Cap expects Bearer base64(JSON({"token": ..., "hash": ...}))
    envelope = json.dumps({"token": session_token, "hash": hashed_token})
    bearer_value = base64.b64encode(envelope.encode()).decode()
    # Cache for 29 days (Cap sessions last 30 days)
    _cap_session_cache["token"] = bearer_value
    _cap_session_cache["expires"] = (datetime.now(UTC) + timedelta(days=29)).timestamp()
    return bearer_value


async def _cap_api_call(method: str, path: str, json_body: Any = None, timeout: float = 15) -> Any:
    """Make an authenticated API call to the Cap service."""
    token = await _get_cap_session()
    base_url = settings.CAPTCHA_SERVICE_URL.rstrip("/")
    headers = {"Authorization": f"Bearer {token}"}
    async with httpx.AsyncClient() as client:
        res = await client.request(
            method,
            f"{base_url}{path}",
            json=json_body,
            headers=headers,
            timeout=timeout,
        )
    if res.status_code == 401:
        # Session expired — clear cache and retry once
        global _cap_session_cache
        _cap_session_cache.clear()
        token = await _get_cap_session()
        headers = {"Authorization": f"Bearer {token}"}
        async with httpx.AsyncClient() as client:
            res = await client.request(
                method,
                f"{base_url}{path}",
                json=json_body,
                headers=headers,
                timeout=timeout,
            )
    return res


def _cap_error(status_code: int, detail: str) -> HTTPException:
    """Map an upstream Cap service error to an HTTPException.

    Upstream auth failures (401/403) are rewritten to 502 Bad Gateway so the
    frontend's global 401 interceptor (which logs the user out) is not
    triggered. A 401/403 here means the Cap service rejected our admin session,
    not that the coreX Manager user's session is invalid.
    """
    if status_code in (401, 403):
        return HTTPException(
            status_code=502,
            detail=f"Cap service auth failed ({status_code}): {detail}",
        )
    return HTTPException(status_code=status_code, detail=detail)


async def _cap_json(method: str, path: str, json_body: Any = None, timeout: float = 15) -> Any:
    """Answer of the Cap admin API, or an HTTPException that says why there is none."""
    try:
        res = await _cap_api_call(method, path, json_body=json_body, timeout=timeout)
        if res.status_code != 200:
            raise _cap_error(res.status_code, _cap_reason(res))
        return res.json()
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Cap service unreachable: {e}")


def _cap_reason(res: Any) -> str:
    """Cap answers errors with {"error": "..."}; anything else is shown as it is."""
    try:
        return str(res.json()["error"])
    except Exception:
        return res.text


# ---------------------------------------------------------------------------
# Settings endpoints
# ---------------------------------------------------------------------------


def _cap_key_in_use(db: Session) -> str | None:
    """Site key that native challenges are made with."""
    return get_cap_keys(db)[0]


def _use_cap_key(db: Session, site_key: str, secret: str) -> None:
    """Both are saved, also where one came from the environment, so that they always belong together."""
    set_setting(db, "cap_site_key", site_key)
    set_setting(db, "cap_secret", secret)


def _build_captcha_settings(db: Session) -> CaptchaSettings:
    """Build a CaptchaSettings response from DB settings + env fallbacks."""
    provider = get_setting(db, "captcha_provider", "cap") or "cap"
    ttl = int(get_setting(db, "captcha_valid_seconds", "3600") or 3600)
    # Cap (Native)
    cap_site_key, cap_secret = get_cap_keys(db)
    # reCAPTCHA
    recaptcha_site_key = get_setting(db, "recaptcha_site_key") or settings.RECAPTCHA_SITE_KEY
    recaptcha_secret = get_setting(db, "recaptcha_secret") or settings.RECAPTCHA_SECRET
    recaptcha_version = get_setting(db, "recaptcha_version") or settings.RECAPTCHA_VERSION or "v2"
    recaptcha_min_score = float(get_setting(db, "recaptcha_min_score") or settings.RECAPTCHA_MIN_SCORE or 0.5)
    # Turnstile
    turnstile_site_key = get_setting(db, "turnstile_site_key") or settings.TURNSTILE_SITE_KEY
    turnstile_secret = get_setting(db, "turnstile_secret") or settings.TURNSTILE_SECRET
    return CaptchaSettings(
        captcha_provider=provider,
        captcha_valid_seconds=ttl,
        cap_site_key=cap_site_key,
        cap_secret_configured=bool(cap_secret),
        cap_service_url=settings.CAPTCHA_SERVICE_URL,
        cap_widget_source=get_setting(db, "cap_widget_source", "cdn") or "cdn",
        cap_widget_cdn_url=get_setting(db, "cap_widget_cdn_url") or settings.CAPTCHA_WIDGET_CDN_URL,
        cap_widget_wasm_url=get_setting(db, "cap_widget_wasm_url") or settings.CAPTCHA_WIDGET_WASM_URL,
        recaptcha_site_key=recaptcha_site_key,
        recaptcha_secret_configured=bool(recaptcha_secret),
        recaptcha_version=recaptcha_version,
        recaptcha_min_score=recaptcha_min_score,
        turnstile_site_key=turnstile_site_key,
        turnstile_secret_configured=bool(turnstile_secret),
        challenge_url=settings.CAPTCHA_CHALLENGE_URL,
        proxy_path=settings.CAPTCHA_PROXY_PATH,
    )


@router.get("/captcha/settings", response_model=CaptchaSettings)
def get_captcha_settings_route(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return _build_captcha_settings(db)


# Widget/WASM URLs land inside HTML attributes and a JS string literal on the
# challenge page, so restrict them to absolute http(s) URLs or same-origin
# paths with no whitespace, quotes, or backslashes.
_WIDGET_URL_RE = re.compile(r"^(https?://|/)[^\s\"'<>`\\]+$")
_CAP_WIDGET_SOURCES = ("cdn", "service")


def _validate_widget_url(value: str, field: str) -> str:
    v = value.strip()
    if not v:  # empty clears the override → env default applies
        return ""
    if len(v) > 1000 or not _WIDGET_URL_RE.match(v):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {field}: must be an http(s) URL or same-origin path",
        )
    return v


@router.put("/captcha/settings", response_model=CaptchaSettings)
def update_captcha_settings_route(
    s_in: CaptchaSettingsUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if s_in.captcha_provider is not None:
        if s_in.captcha_provider not in ("cap", "recaptcha", "turnstile"):
            raise HTTPException(status_code=400, detail="Invalid captcha_provider")
        set_setting(db, "captcha_provider", s_in.captcha_provider)
    if s_in.captcha_valid_seconds is not None:
        set_setting(db, "captcha_valid_seconds", str(s_in.captcha_valid_seconds))
    # Cap (Native)
    if s_in.cap_site_key is not None:
        set_setting(db, "cap_site_key", s_in.cap_site_key)
    if s_in.cap_secret is not None:
        set_setting(db, "cap_secret", s_in.cap_secret)
    if s_in.cap_widget_source is not None:
        if s_in.cap_widget_source not in _CAP_WIDGET_SOURCES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid cap_widget_source (expected one of {', '.join(_CAP_WIDGET_SOURCES)})",
            )
        set_setting(db, "cap_widget_source", s_in.cap_widget_source)
    if s_in.cap_widget_cdn_url is not None:
        set_setting(db, "cap_widget_cdn_url", _validate_widget_url(s_in.cap_widget_cdn_url, "cap_widget_cdn_url"))
    if s_in.cap_widget_wasm_url is not None:
        set_setting(db, "cap_widget_wasm_url", _validate_widget_url(s_in.cap_widget_wasm_url, "cap_widget_wasm_url"))
    # reCAPTCHA
    if s_in.recaptcha_site_key is not None:
        set_setting(db, "recaptcha_site_key", s_in.recaptcha_site_key)
    if s_in.recaptcha_secret is not None:
        set_setting(db, "recaptcha_secret", s_in.recaptcha_secret)
    if s_in.recaptcha_version is not None:
        set_setting(db, "recaptcha_version", s_in.recaptcha_version)
    if s_in.recaptcha_min_score is not None:
        set_setting(db, "recaptcha_min_score", str(s_in.recaptcha_min_score))
    # Turnstile
    if s_in.turnstile_site_key is not None:
        set_setting(db, "turnstile_site_key", s_in.turnstile_site_key)
    if s_in.turnstile_secret is not None:
        set_setting(db, "turnstile_secret", s_in.turnstile_secret)
    return _build_captcha_settings(db)


# ---------------------------------------------------------------------------
# Challenge event stats endpoints
# ---------------------------------------------------------------------------


@router.get("/captcha/stats", response_model=list[ChallengeStatRow])
def get_challenge_stats_route(
    from_ts: int | None = Query(None),
    to_ts: int | None = Query(None),
    rule_type: str | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Aggregated challenge stats per rule (last 7 days max)."""
    # Prune stale events so the table stays bounded even when the server runs
    # for long periods without a restart (startup pruning alone is insufficient).
    prune_challenge_events(db)
    # Clamp to retention window — stats are only kept for _RETENTION_DAYS.
    retention_start = (datetime.now(UTC) - timedelta(days=_RETENTION_DAYS)).replace(tzinfo=None)
    q = db.query(
        ChallengeEvent.rule_type,
        ChallengeEvent.rule_id,
        ChallengeEvent.event_type,
        func.count().label("cnt"),
    )
    effective_from = datetime.fromtimestamp(from_ts, tz=UTC).replace(tzinfo=None) if from_ts else retention_start
    if effective_from < retention_start:
        effective_from = retention_start
    q = q.filter(ChallengeEvent.created_at >= effective_from)
    if to_ts:
        q = q.filter(ChallengeEvent.created_at <= datetime.fromtimestamp(to_ts, tz=UTC).replace(tzinfo=None))
    if rule_type:
        q = q.filter(ChallengeEvent.rule_type == rule_type)
    # Group by (rule_type, rule_id, event_type) — NOT rule_name. Including
    # rule_name in the GROUP BY would split a rule into multiple rows if it
    # was renamed (events logged before the rename carry the old name). The
    # current name is resolved from the DB after aggregation.
    q = q.group_by(ChallengeEvent.rule_type, ChallengeEvent.rule_id, ChallengeEvent.event_type)
    rows = q.all()
    # Aggregate into per-rule rows (keyed by type+id only)
    agg: dict[tuple, dict[str, int]] = {}
    for r in rows:
        key = (r.rule_type, r.rule_id)
        if key not in agg:
            agg[key] = {"issued": 0, "solved": 0, "failed": 0}
        agg[key][r.event_type] = r.cnt
    # Fetch the last-issued timestamp per rule in a single query.
    last_issued_map: dict[tuple, datetime | None] = {}
    li_q = db.query(
        ChallengeEvent.rule_type,
        ChallengeEvent.rule_id,
        func.max(ChallengeEvent.created_at).label("last"),
    ).filter(
        ChallengeEvent.created_at >= effective_from,
        ChallengeEvent.event_type == "issued",
    )
    if to_ts:
        li_q = li_q.filter(ChallengeEvent.created_at <= datetime.fromtimestamp(to_ts, tz=UTC).replace(tzinfo=None))
    if rule_type:
        li_q = li_q.filter(ChallengeEvent.rule_type == rule_type)
    li_q = li_q.group_by(ChallengeEvent.rule_type, ChallengeEvent.rule_id)
    for r in li_q.all():
        last_issued_map[(r.rule_type, r.rule_id)] = r.last
    result = []
    for (rt, rid), counts in agg.items():
        issued = counts["issued"]
        solved = counts["solved"]
        solve_rate = (solved / issued * 100) if issued > 0 else 0.0
        last = last_issued_map.get((rt, rid))
        result.append(
            ChallengeStatRow(
                rule_type=rt,
                rule_id=rid,
                rule_name=None,  # resolved from DB below
                issued=issued,
                solved=solved,
                failed=counts["failed"],
                solve_rate=round(solve_rate, 1),
                last_issued=last.isoformat() if last else None,
            )
        )
    # Resolve current rule names from the DB (handles renames + deleted rules).
    _resolve_rule_names(db, result)
    return result


@router.get("/captcha/stats/{rule_type}/{rule_id}", response_model=list[ChallengeTimeSeriesPoint])
def get_challenge_timeseries_route(
    rule_type: str,
    rule_id: int,
    hours: int = Query(24, ge=1, le=168),  # capped at 7 days (retention window)
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Time series of challenge events for a specific rule (hourly buckets)."""
    start = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=hours)
    q = db.query(
        ChallengeEvent.event_type,
        ChallengeEvent.created_at,
    ).filter(
        ChallengeEvent.rule_type == rule_type,
        ChallengeEvent.rule_id == rule_id,
        ChallengeEvent.created_at >= start,
    )
    rows = q.all()
    # Bucket into hours
    buckets: dict[int, dict[str, int]] = {}
    for r in rows:
        bucket = int(r.created_at.replace(tzinfo=UTC, minute=0, second=0, microsecond=0).timestamp())
        if bucket not in buckets:
            buckets[bucket] = {"issued": 0, "solved": 0, "failed": 0}
        buckets[bucket][r.event_type] += 1
    # Fill in empty buckets
    now_hour = int(datetime.now(UTC).replace(minute=0, second=0, microsecond=0).timestamp())
    result = []
    for i in range(hours):
        b = now_hour - (hours - 1 - i) * 3600
        counts = buckets.get(b, {"issued": 0, "solved": 0, "failed": 0})
        result.append(
            ChallengeTimeSeriesPoint(
                bucket=b,
                issued=counts["issued"],
                solved=counts["solved"],
                failed=counts["failed"],
            )
        )
    return result


@router.get("/captcha/events", response_model=list[ChallengeEventRow])
def get_challenge_events_route(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    rule_type: str | None = Query(None),
    event_type: str | None = Query(None),
    request_id: str | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List recent challenge events with request IDs for correlation (last 7 days)."""
    # Prune stale events so the table stays bounded even when the server runs
    # for long periods without a restart (startup pruning alone is insufficient).
    prune_challenge_events(db)
    retention_start = (datetime.now(UTC) - timedelta(days=_RETENTION_DAYS)).replace(tzinfo=None)
    q = db.query(ChallengeEvent).filter(ChallengeEvent.created_at >= retention_start)
    if rule_type:
        q = q.filter(ChallengeEvent.rule_type == rule_type)
    if event_type:
        q = q.filter(ChallengeEvent.event_type == event_type)
    if request_id:
        q = q.filter(ChallengeEvent.request_id == request_id)
    q = q.order_by(ChallengeEvent.created_at.desc()).limit(limit).offset(offset)
    rows = q.all()
    # Backfill rule names for events where the name was not captured.
    _resolve_rule_names(db, rows)
    return [
        ChallengeEventRow(
            id=r.id,
            created_at=r.created_at.isoformat() if r.created_at else "",
            rule_type=r.rule_type,
            rule_id=r.rule_id,
            rule_name=r.rule_name,
            rule_deleted=getattr(r, "rule_deleted", False),
            event_type=r.event_type,
            request_id=r.request_id,
            client_ip=r.client_ip,
        )
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Cap admin API proxy endpoints
# ---------------------------------------------------------------------------


class CapAssetsInfo(BaseModel):
    # The installed Cap instance answered /server/settings/assets (capd only —
    # older cap-standalone releases don't have it).
    available: bool = False
    cap_version: str | None = None  # capd version from /about
    enabled: bool = False  # local assets server on → "service" source works
    widget_version: str | None = None
    wasm_version: str | None = None
    suggested_widget_url: str | None = None
    suggested_wasm_url: str | None = None
    # The challenge page loads files from before those that Cap goes with. Visitors
    # cannot solve anything then once Cap has a new kind of puzzle.
    outdated: bool = False
    # Settings to save against that: only for the files that are too old, so that
    # an own address of the other one stays.
    newer_urls: dict[str, str] = {}
    error: str | None = None


_CDN_VERSION_RE = re.compile(r"^https://cdn\.jsdelivr\.net/npm/@cap\.js/(?:widget|wasm)@(\d+\.\d+\.\d+)/")


def _is_older(url: str, version: str | None) -> bool:
    """True when a jsDelivr URL has a version before the given one. Nothing is known about other addresses."""
    match = _CDN_VERSION_RE.match(url or "")
    if not match or not version or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        return False
    return tuple(map(int, match[1].split("."))) < tuple(map(int, version.split(".")))


@router.get("/captcha/cap-assets", response_model=CapAssetsInfo)
async def get_cap_assets_info(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Detect the installed Cap instance's widget/WASM versions so the UI can
    suggest version-matched CDN URLs.

    Detection chain (best source first):
      1. capd admin API ``GET /server/settings/assets`` — configured + builtWith
         versions and the ``enabled`` flag. Older cap-standalone releases
         don't have this endpoint.
      2. Shared Valkey keys — both capd and cap-standalone write
         ``asset:cache-config`` (JSON with ``versions.widget/wasm``) and capd
         writes ``settings:assets``; ``asset:widget.js`` exists only after the
         asset server has downloaded files.
      3. Live ``GET {CAPTCHA_SERVICE_URL}/assets/widget.js`` probe — 200 means
         the local asset server is actually serving (200=enabled, 404=off,
         503=enabled but not downloaded yet).

    Never raises for detection failures — returns ``available``/``error``.
    """
    from ...core.valkey_client import _get_client, cache_get

    info = CapAssetsInfo()
    widget_ver: str | None = None
    wasm_ver: str | None = None
    enabled: bool | None = None
    api_error: str | None = None

    # 1) capd admin API
    api_answered = False
    try:
        res = await _cap_api_call("GET", "/server/settings/assets")
        if res.status_code == 200:
            api_answered = True
            data = res.json() if res.content else {}
            built = data.get("builtWith") or {}
            widget_ver = data.get("widget") or built.get("widget")
            wasm_ver = data.get("wasm") or built.get("wasm")
            enabled = bool(data.get("enabled"))
    except HTTPException as e:
        api_error = e.detail if isinstance(e.detail, str) else str(e.detail)
    except Exception as e:
        api_error = f"Cap service unreachable: {e}"

    # Best-effort capd version for display (standalone also 404s /about).
    try:
        about = await _cap_api_call("GET", "/server/about")
        if about.status_code == 200:
            info.cap_version = (about.json() or {}).get("ver")
    except Exception:
        pass

    # 2) Shared Valkey keys (works for capd AND cap-standalone since both
    # share REDIS_URL with this backend).
    try:
        stored = cache_get("settings:assets")
        if isinstance(stored, dict):
            widget_ver = widget_ver or stored.get("widget")
            wasm_ver = wasm_ver or stored.get("wasm")
            if enabled is None:
                enabled = bool(stored.get("enabled"))
        cache_cfg = cache_get("asset:cache-config")
        if isinstance(cache_cfg, dict):
            vers = cache_cfg.get("versions") or {}
            widget_ver = widget_ver or vers.get("widget")
            wasm_ver = wasm_ver or vers.get("wasm")
        if enabled is None:
            client = _get_client()
            if client is not None and client.exists("asset:widget.js"):
                enabled = True
    except Exception:
        pass

    # 3) Live probe — the most reliable "is it actually serving" signal.
    probe_status: int | None = None
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                f"{settings.CAPTCHA_SERVICE_URL.rstrip('/')}/assets/widget.js",
                timeout=6,
            )
            probe_status = r.status_code
    except Exception:
        pass
    if probe_status is not None:
        enabled = probe_status == 200

    info.enabled = bool(enabled)
    info.widget_version = widget_ver
    info.wasm_version = wasm_ver
    info.available = api_answered or widget_ver is not None or probe_status is not None
    # Suggest version-matched CDN URLs; 'latest' is a valid jsDelivr
    # specifier when the exact version couldn't be detected.
    info.suggested_widget_url = (
        f"https://cdn.jsdelivr.net/npm/@cap.js/widget@{widget_ver or 'latest'}/cap.min.js"
    )
    info.suggested_wasm_url = (
        f"https://cdn.jsdelivr.net/npm/@cap.js/wasm@{wasm_ver or 'latest'}/browser/cap_wasm_bg.wasm"
    )
    saved = _build_captcha_settings(db)
    if saved.cap_widget_source != "service":
        if _is_older(saved.cap_widget_cdn_url, widget_ver):
            info.newer_urls["cap_widget_cdn_url"] = info.suggested_widget_url
        if _is_older(saved.cap_widget_wasm_url, wasm_ver):
            info.newer_urls["cap_widget_wasm_url"] = info.suggested_wasm_url
    info.outdated = bool(info.newer_urls)
    if not info.available:
        info.error = api_error or "Installed Cap instance does not expose asset info"
    elif probe_status == 404 and not widget_ver:
        info.error = None  # service reachable but asset server off — enabled=false covers it
    return info


@router.post("/captcha/cap-assets/enable", response_model=CapAssetsInfo)
async def enable_cap_assets(
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Make the installed Cap serve the widget files itself. Answers once it has downloaded them."""
    await _cap_json("PUT", "/server/settings/assets", {"enabled": True})
    # Cap gives each download 30 seconds.
    answer = await _cap_json("POST", "/server/settings/assets/refresh", timeout=45)
    problem = (answer.get("status") or {}).get("error")
    if problem:
        raise HTTPException(status_code=502, detail=f"Cap could not download the widget files: {problem}")
    return await get_cap_assets_info(db=db, user=user)


async def _fit_cap_widget(db: Session) -> None:
    """Make the challenge page load files that can solve what Cap asks, if its own are too old for that."""
    info = await get_cap_assets_info(db=db)
    for name, url in info.newer_urls.items():
        set_setting(db, name, url)


class CapAssetsValidateRequest(BaseModel):
    # Values from the (possibly unsaved) form inputs; empty/None falls back to
    # stored settings then env defaults, same as the challenge page renderer.
    cap_widget_source: str | None = None
    cap_widget_cdn_url: str | None = None
    cap_widget_wasm_url: str | None = None


class CapAssetCheck(BaseModel):
    name: str  # "widget", "wasm" or "hashwx"
    url: str
    checked: bool = True  # False = can't verify from the backend
    ok: bool = False
    status: int | None = None
    error: str | None = None


class CapAssetsValidateResponse(BaseModel):
    ok: bool = True
    results: list[CapAssetCheck] = []


async def _probe_asset_url(name: str, url: str, cap_path: str) -> CapAssetCheck:
    """HEAD/GET a widget asset URL to confirm it actually exists.

    Same-origin /_cap/* paths are checked directly against the Cap service
    (the /_cap service proxy strips the prefix before forwarding). Other
    same-origin paths can't be verified from the backend.
    """
    if url.startswith(cap_path + "/"):
        target = f"{settings.CAPTCHA_SERVICE_URL.rstrip('/')}{url[len(cap_path):]}"
    elif url.startswith("http://") or url.startswith("https://"):
        target = url
    elif url.startswith("/"):
        return CapAssetCheck(name=name, url=url, checked=False, error="same-origin path not under the Cap proxy — can't verify from server")
    else:
        return CapAssetCheck(name=name, url=url, checked=False, error="invalid URL")
    try:
        async with httpx.AsyncClient(follow_redirects=True) as client:
            res = await client.head(target, timeout=8)
            if res.status_code == 405:  # HEAD not allowed — fall back to GET
                res = await client.get(target, timeout=8)
        return CapAssetCheck(
            name=name,
            url=url,
            ok=200 <= res.status_code < 300,
            status=res.status_code,
        )
    except Exception as e:
        return CapAssetCheck(name=name, url=url, error=str(e))


@router.post("/captcha/validate-assets", response_model=CapAssetsValidateResponse)
async def validate_cap_assets(
    body: CapAssetsValidateRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Probe the configured widget/WASM URLs to confirm the assets exist."""
    source = body.cap_widget_source or get_setting(db, "cap_widget_source", "cdn") or "cdn"
    if source == "service":
        cap_path = settings.CAPTCHA_PROXY_PATH.rstrip("/")
        widget_url = f"{cap_path}/assets/widget.js"
        wasm_url = f"{cap_path}/assets/cap_wasm_bg.wasm"
    else:
        widget_url = (
            (body.cap_widget_cdn_url or "").strip()
            or get_setting(db, "cap_widget_cdn_url")
            or settings.CAPTCHA_WIDGET_CDN_URL
        )
        wasm_url = (
            (body.cap_widget_wasm_url or "").strip()
            or get_setting(db, "cap_widget_wasm_url")
            or settings.CAPTCHA_WIDGET_WASM_URL
        )
    cap_path = settings.CAPTCHA_PROXY_PATH.rstrip("/")
    files = [("widget", widget_url), ("wasm", wasm_url)]
    if source == "service":
        files.append(("hashwx", f"{cap_path}/assets/hashwx.wasm"))
    results = list(await asyncio.gather(*(_probe_asset_url(name, url, cap_path) for name, url in files)))
    # Cap answers 503 for a file that it has not downloaded, and 404 for one that it does not know. An older Cap
    # does not know this one, and has no puzzles that need it.
    results = [r for r in results if not (r.name == "hashwx" and r.status == 404)]
    return CapAssetsValidateResponse(
        ok=all(r.ok or not r.checked for r in results),
        results=results,
    )


@router.get("/captcha/keys")
async def list_cap_keys(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List all Cap site keys."""
    return await _cap_json("GET", "/server/keys")


@router.post("/captcha/keys")
async def create_cap_key(
    body: CapKeyCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Create a new Cap site key, and with ``use`` make challenges use it."""
    created = await _cap_json("POST", "/server/keys", body.model_dump(exclude_none=True, exclude={"use"}))
    if body.use:
        _use_cap_key(db, created["siteKey"], created["secretKey"])
        await _fit_cap_widget(db)
    return {**created, "in_use": body.use}


@router.get("/captcha/keys/{site_key}")
async def get_cap_key(
    site_key: str,
    chart_duration: str = Query("today"),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get Cap key details and stats."""
    return await _cap_json("GET", f"/server/keys/{site_key}?chartDuration={chart_duration}")


@router.post("/captcha/keys/{site_key}/use", response_model=CaptchaSettings)
async def use_cap_key(
    site_key: str,
    body: CapKeyUse,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Make challenges use this Cap site key. Its secret comes from Cap, so nobody has to copy it.

    Answers 409 when Cap cannot show the secret (it was made by an older version, or CAP_ADMIN_KEY has changed
    since). ``new_secret`` replaces it then.
    """
    if body.new_secret:
        answer = await _cap_json("POST", f"/server/keys/{site_key}/rotate-secret")
    else:
        answer = await _cap_json("GET", f"/server/keys/{site_key}/secret")
    _use_cap_key(db, site_key, answer["secretKey"])
    await _fit_cap_widget(db)
    return _build_captcha_settings(db)


@router.put("/captcha/keys/{site_key}/config")
async def update_cap_key_config(
    site_key: str,
    body: CapKeyConfigUpdate,
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Update Cap key configuration."""
    return await _cap_json("PUT", f"/server/keys/{site_key}/config", body.model_dump(exclude_none=True))


@router.delete("/captcha/keys/{site_key}")
async def delete_cap_key(
    site_key: str,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete a Cap site key. Native challenges are not set up any more if they used it."""
    answer = await _cap_json("DELETE", f"/server/keys/{site_key}")
    if _cap_key_in_use(db) == site_key:
        set_setting(db, CAP_RETIRED_ENV_KEY, settings.CAPTCHA_SITE_KEY)
        set_setting(db, "cap_site_key", None)
        set_setting(db, "cap_secret", None)
    elif site_key == settings.CAPTCHA_SITE_KEY:
        set_setting(db, CAP_RETIRED_ENV_KEY, site_key)
    return answer


@router.post("/captcha/keys/{site_key}/rotate-secret")
async def rotate_cap_key_secret(
    site_key: str,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Rotate the secret key for a Cap site key. Returns the new secret once.

    Challenges that use the key go on with the new secret.
    """
    answer = await _cap_json("POST", f"/server/keys/{site_key}/rotate-secret")
    in_use = _cap_key_in_use(db) == site_key
    if in_use:
        _use_cap_key(db, site_key, answer["secretKey"])
    return {**answer, "in_use": in_use}


# ---------------------------------------------------------------------------
# Check of the keys
# ---------------------------------------------------------------------------


class CaptchaCheckRequest(BaseModel):
    # What is in the form. An empty secret stands for the saved one.
    provider: Literal["cap", "recaptcha", "turnstile"]
    site_key: str | None = None
    secret: str | None = None


class CaptchaCheckResponse(BaseModel):
    ok: bool
    # siteKey, secret, wrongKey (Cap: the pair), wrongSecret, unreachable, unclear
    reason: str | None = None
    error: str | None = None


_SITEVERIFY_URLS = {
    "recaptcha": "https://www.google.com/recaptcha/api/siteverify",
    "turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
}


@router.post("/captcha/check", response_model=CaptchaCheckResponse)
async def check_captcha_keys(
    body: CaptchaCheckRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Ask the provider whether it knows the keys.

    A made-up token is verified with the secret. The provider looks at the secret first, so what it complains
    about tells whether that is right. Google and Cloudflare cannot tell this way whether the site key is.
    """
    saved = _build_captcha_settings(db)
    site_key = (body.site_key or "").strip() or getattr(saved, f"{body.provider}_site_key")
    secret = (body.secret or "").strip() or _saved_secret(db, body.provider)
    if not site_key:
        return CaptchaCheckResponse(ok=False, reason="siteKey")
    if not secret:
        return CaptchaCheckResponse(ok=False, reason="secret")
    try:
        async with httpx.AsyncClient() as client:
            if body.provider == "cap":
                res = await client.post(
                    f"{settings.CAPTCHA_SERVICE_URL.rstrip('/')}/{quote(site_key, safe='')}/siteverify",
                    json={"secret": secret, "response": f"{site_key}:corex:check"},
                    timeout=10,
                )
            else:
                res = await client.post(
                    _SITEVERIFY_URLS[body.provider], data={"secret": secret, "response": "corex-check"}, timeout=10
                )
        answer = res.json()
    except Exception as e:
        return CaptchaCheckResponse(ok=False, reason="unreachable", error=str(e) or type(e).__name__)
    if body.provider == "cap":
        problem = str(answer.get("error") or "")
        if problem == "Token not found":
            return CaptchaCheckResponse(ok=True)
        wrong = problem == "Invalid site key or secret"
        return CaptchaCheckResponse(ok=False, reason="wrongKey" if wrong else "unclear", error=problem or res.text[:200])
    codes = answer.get("error-codes") or []
    if "invalid-input-secret" in codes or "missing-input-secret" in codes:
        return CaptchaCheckResponse(ok=False, reason="wrongSecret")
    if "invalid-input-response" in codes or answer.get("success"):
        return CaptchaCheckResponse(ok=True)
    return CaptchaCheckResponse(ok=False, reason="unclear", error=", ".join(map(str, codes)) or res.text[:200])


def _saved_secret(db: Session, provider: str) -> str | None:
    if provider == "cap":
        return get_cap_keys(db)[1]
    from_env = {"recaptcha": settings.RECAPTCHA_SECRET, "turnstile": settings.TURNSTILE_SECRET}
    return get_setting(db, f"{provider}_secret") or from_env[provider]
