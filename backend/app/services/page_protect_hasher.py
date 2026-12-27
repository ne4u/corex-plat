"""Page Protect hasher — fetches detected scripts and detects code changes.

Background thread that periodically fetches each detected script URL, computes
a SHA-256 hash of its content, and compares it to the last-known hash. When a
change is detected, the script's hash_changed flag is set. The decoded body is
persisted so an AI agent or user can later inspect the actual content.
"""

import hashlib
import logging
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin, urlparse

from sqlalchemy import or_
from sqlalchemy.exc import InvalidRequestError
from sqlalchemy.orm import Session

from ..core import leader
from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.models import PageProtectAssetContent, PageProtectHashObservation, PageProtectScript
from .page_protect import get_page_protect_settings
from .page_protect_alerts import raise_alert
from .page_protect_exclusions import active_rules, is_excluded
from .page_protect_fetch import (
    MAX_HASH_BODY_BYTES,
    MAX_REDIRECTS,
    MAX_TRANSFER_BYTES,
    host_is_managed,
    is_hasher_url_safe,
    managed_listener_hosts,
    pinned_connect_host,
)
from .page_protect_fetch import dns_pin as _dns_pin
from .page_protect_grouping import NON_FETCHED_TYPES, ensure_variant

logger = logging.getLogger(__name__)

settings = get_settings()


@dataclass
class FetchResult:
    """Result of a successful asset fetch."""

    hash: str
    content: str | None
    content_type: str | None
    size: int = 0


# Content types we are willing to store as text for AI/manual analysis.
_TEXT_CONTENT_TYPES = {
    "text/html",
    "text/plain",
    "text/javascript",
    "text/css",
    "text/xml",
    "application/javascript",
    "application/json",
    "application/xml",
    "application/xhtml+xml",
    "application/rss+xml",
    "application/atom+xml",
    "application/x-javascript",
    "application/ecmascript",
    "application/manifest+json",
    "application/ld+json",
}


def _decode_text_content(resp) -> str | None:
    """Decode response bytes to text if the content type looks text-ish.

    Returns None for obvious binary payloads (images, fonts, etc.) or if the
    decoded text is empty. Unknown/missing content types are treated as text.
    """
    content_type = resp.headers.get("content-type")
    if content_type:
        ct = content_type.split(";")[0].strip().lower()
        if ct and ct not in _TEXT_CONTENT_TYPES:
            # Known binary or non-text content type -- don't store as text.
            return None
    try:
        text = resp.content.decode("utf-8", errors="replace")
    except Exception:
        return None
    if not text:
        return None
    return text


def _hasher_headers(*, include_bypass: bool = False) -> dict:
    """Build browser-like request headers for the hasher.

    The User-Agent stays as the non-browser coreX-Manager-PageProtect/2.0
    string (so HAProxy can identify hasher requests), but every other header
    mimics a modern browser to avoid being flagged by origin-side bot
    detection. The secret internal bypass header is attached only for
    managed listener hosts so it cannot leak to attacker-controlled URLs.
    """
    headers = {
        "User-Agent": settings.PAGE_PROTECT_HASH_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
        "Sec-Ch-Ua": '"Chromium";v="124", "Not:A-Brand";v="99"',
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": '"macOS"',
        "Upgrade-Insecure-Requests": "1",
    }
    if include_bypass and settings.PAGE_PROTECT_HASHER_BYPASS_TOKEN:
        headers[settings.PAGE_PROTECT_HASHER_BYPASS_HEADER] = (
            settings.PAGE_PROTECT_HASHER_BYPASS_TOKEN
        )
    return headers


def _prepare_fetch_url(url: str) -> tuple[bool, str, tuple[str, str] | None]:
    """SSRF-check and DNS-pin ``url``. Returns ``(ok, reason, pin_or_none)``."""
    safe, reason = is_hasher_url_safe(url)
    if not safe:
        return False, reason, None
    try:
        pin = pinned_connect_host(url)
    except Exception as exc:
        return False, str(exc), None
    return True, "", pin


def _drop_bypass_header(headers: dict) -> None:
    headers.pop(settings.PAGE_PROTECT_HASHER_BYPASS_HEADER, None)


def _digest_and_preview(body: bytes, headers) -> FetchResult | None:
    """Hash the full body; keep at most ``MAX_HASH_BODY_BYTES`` for inspection.

    Bodies larger than ``MAX_TRANSFER_BYTES`` must already have been rejected
    by the caller — a partial digest must never become a baseline.
    """
    if len(body) > MAX_TRANSFER_BYTES:
        logger.warning(
            "Hasher response exceeded transfer limit (%d > %d); failing check",
            len(body),
            MAX_TRANSFER_BYTES,
        )
        return None
    content_hash = hashlib.sha256(body).hexdigest()
    preview = body[:MAX_HASH_BODY_BYTES]
    capped = type("_CappedResp", (), {"headers": headers, "content": preview})()
    text = _decode_text_content(capped)
    return FetchResult(
        hash=content_hash,
        content=text,
        content_type=headers.get("content-type"),
        size=len(body),
    )


def _fetch_follow(
    client,
    method: str,
    url: str,
    managed: set[str],
) -> tuple[object, str] | None:
    """Run one method through the redirect chain. Returns ``(resp, initial_method)``."""
    initial_method = method
    hop_method = method
    current_url = url
    for redirects in range(MAX_REDIRECTS + 1):
        ok, reason, pin = _prepare_fetch_url(current_url)
        if not ok or pin is None:
            logger.warning("Refusing hasher fetch for %s: %s", current_url, reason)
            return None
        hostname, ip = pin
        if not host_is_managed(hostname, managed):
            _drop_bypass_header(client.headers)
        else:
            # Re-attach if a prior hop dropped it and this hop is managed.
            hdr = settings.PAGE_PROTECT_HASHER_BYPASS_HEADER
            tok = settings.PAGE_PROTECT_HASHER_BYPASS_TOKEN
            if tok and hdr not in client.headers:
                client.headers[hdr] = tok
        with _dns_pin(hostname, ip):
            resp = client.request(hop_method, current_url, follow_redirects=False)
        if resp.status_code in (301, 302, 303, 307, 308):
            if redirects >= MAX_REDIRECTS:
                logger.warning("Too many redirects fetching %s", url)
                return None
            location = resp.headers.get("location")
            if not location:
                return None
            current_url = urljoin(current_url, location)
            if resp.status_code in (301, 302, 303):
                hop_method = "GET"
            continue
        return resp, initial_method
    return None


def hash_script(script: PageProtectScript) -> FetchResult | None:
    """Fetch a script URL and return its hash, decoded text, and content type.

    Returns None on error or if the URL is not HTTP(S). The decoded text is
    only included for text-like content types so the database is not filled
    with binary payloads.

    The HTTP method is determined by ``script.fetch_method``:
    - ``"GET"`` / ``"POST"``: always use that method.
    - ``"auto"`` (default): use ``last_fetch_method`` if set; otherwise probe
      GET across redirects, and on a final 405/403 fall back to POST from the
      original URL. The successful *initial* method is persisted.

    Fetches refuse unsafe URLs, pin DNS to a pre-validated address, disable
    automatic redirects (manual follow with per-hop SSRF re-validation),
    attach the bypass token only for managed cert hosts, hash the full body,
    and keep at most ``MAX_HASH_BODY_BYTES`` of text for inspection.
    """
    url = script.url
    if not url or not url.startswith(("http://", "https://")):
        return None
    try:
        import httpx
    except ImportError:
        logger.warning("httpx not installed; cannot hash scripts")
        return None

    ok, reason, _pin = _prepare_fetch_url(url)
    if not ok:
        logger.warning("Refusing hasher fetch for %s: %s", url, reason)
        return None

    configured = (script.fetch_method or "auto").upper()
    if configured == "AUTO":
        method = (script.last_fetch_method or "GET").upper()
    else:
        method = configured

    managed = managed_listener_hosts()
    hostname = urlparse(url).hostname
    headers = _hasher_headers(include_bypass=host_is_managed(hostname, managed))

    try:
        with httpx.Client(
            timeout=settings.PAGE_PROTECT_HASH_TIMEOUT_SECONDS,
            headers=headers,
            follow_redirects=False,
        ) as client:
            result = _fetch_follow(client, method, url, managed)
            if result is None:
                return None
            resp, initial_method = result
            # Auto-probe: if the *final* response is 403/405, retry POST from
            # the original URL (not a redirect hop).
            if (
                configured == "AUTO"
                and not script.last_fetch_method
                and resp.status_code in (403, 405)
                and initial_method != "POST"
            ):
                logger.info(
                    "GET rejected (%d) for %s, retrying with POST",
                    resp.status_code,
                    url,
                )
                # Restore bypass for the original URL if it is managed.
                if host_is_managed(hostname, managed) and settings.PAGE_PROTECT_HASHER_BYPASS_TOKEN:
                    client.headers[settings.PAGE_PROTECT_HASHER_BYPASS_HEADER] = (
                        settings.PAGE_PROTECT_HASHER_BYPASS_TOKEN
                    )
                result = _fetch_follow(client, "POST", url, managed)
                if result is None:
                    return None
                resp, initial_method = result
            resp.raise_for_status()
            cl = resp.headers.get("content-length")
            if cl is not None:
                try:
                    if int(cl) > MAX_TRANSFER_BYTES:
                        logger.warning(
                            "Hasher Content-Length %s exceeds transfer limit for %s",
                            cl,
                            url,
                        )
                        return None
                except ValueError:
                    pass
            body = resp.content or b""
            if configured == "AUTO" and script.last_fetch_method != initial_method:
                script.last_fetch_method = initial_method
            return _digest_and_preview(body, resp.headers)
    except Exception as exc:
        logger.warning("Failed to hash script %s: %s", url, exc)
        return None


def _lock_row(db: Session, script: PageProtectScript) -> bool:
    """Read the row as it is now, and let nobody else write it until the commit. False if it is gone.

    A fetch takes seconds, and somebody may approve or reset the asset meanwhile.
    With the old state, the next change would count as one that is flagged already.
    """
    db.flush()
    if db.get_bind().dialect.name == "sqlite":
        # It has no row locks. Any write takes the one lock there is.
        db.query(PageProtectScript).filter(PageProtectScript.id == script.id).update(
            {PageProtectScript.id: PageProtectScript.id}, synchronize_session=False
        )
    try:
        db.refresh(script, with_for_update=True)
    except InvalidRequestError:
        return False
    return True


def check_script(db: Session, script: PageProtectScript) -> str | None:
    """Hash a single script and update its hash fields. Returns the new hash or None.

    On a successful fetch the decoded body is also persisted (when the hash
    changes, on the first successful check, or if no content has been stored
    yet) so an AI agent or user can later inspect the actual payload.

    On fetch failure, ``hash_checked_at`` is still updated (but ``last_hash_at``
    is not) so the UI can distinguish "checked but failed" (``hash_checked_at``
    more recent than ``last_hash_at``) from "never checked" (both None) and
    from "checked successfully" (``last_hash_at`` == ``hash_checked_at``).

    Ignored assets are skipped entirely so dynamic or authenticated resources
    are not repeatedly probed.
    """
    if script.ignored:
        return None
    url = script.url
    result = hash_script(script)
    if not _lock_row(db, script) or script.url != url:
        return None  # deleted, or another variant represents it now and has its own turn
    now = datetime.now(UTC).replace(tzinfo=None)
    if result is None:
        # Record that a check was attempted even on failure
        script.hash_checked_at = now
        db.flush()
        return None
    new_hash = result.hash
    text = result.content
    previous_content = script.content
    # Grouped assets (several URL variants) keep a baseline per exact URL, so a new
    # variant (e.g. a new deploy hash) is baselined silently while the same URL
    # serving different bytes still raises hash_changed.
    variant = ensure_variant(db, script) if (script.variant_count or 1) > 1 else None
    # Captured before this check overwrites the server fields.
    client_driven = _client_driven_baseline(script)
    prev_server_at = script.last_hash_at if server_fetch_ok(script) else None
    if script.first_hash is None:
        script.first_hash = new_hash
        script.first_hash_at = now
        script.last_hash = new_hash
        script.last_hash_at = now
        script.hash_checked_at = now
        script.hash_changed = False
        if text is not None:
            script.content = text
    elif variant is not None and variant.last_hash is None:
        script.last_hash = new_hash
        script.last_hash_at = now
        script.hash_checked_at = now
        if text is not None:
            script.content = text
        logger.info("New variant baselined for script %s", script.url)
    elif (known_hash := variant.last_hash if variant is not None else script.last_hash) != new_hash:
        script.last_hash = new_hash
        script.last_hash_at = now
        script.hash_checked_at = now
        if not client_driven:
            # A browser-derived baseline contradicted by the server is a
            # source disagreement (client_hash_mismatch), not a code change.
            _flag_change(db, script, known_hash)
            logger.info("Code change detected for script %s", script.url)
        if text is not None:
            script.content = text
    else:
        script.last_hash = new_hash
        script.last_hash_at = now
        script.hash_checked_at = now
        if script.content is None and text is not None:
            script.content = text
    if variant is not None:
        variant.last_hash = new_hash
        variant.last_hash_at = now
    if script.client_hash:
        if script.client_hash == new_hash:
            script.client_hash_mismatch = False
        elif (
            client_driven
            or prev_server_at is None
            or (script.client_hash_at is not None and script.client_hash_at > prev_server_at)
        ):
            # Browsers reported this hash after the server's last good fetch,
            # so it is a current disagreement rather than a stale report.
            _flag_mismatch(db, script)
    _store_server_content(db, script, result, now)
    db.flush()
    if script.content is not None and script.content != previous_content:
        from .page_protect_analysis import maybe_auto_queue

        maybe_auto_queue(db, script)
    return new_hash


def _flag_change(db: Session, script: PageProtectScript, known_hash: str | None) -> None:
    """Flag other content, and alert once until somebody has looked at it."""
    if script.hash_changed:
        return
    script.hash_changed = True
    script.previous_hash = known_hash
    raise_alert(db, "changed", "script.changed", script)


def _flag_mismatch(db: Session, script: PageProtectScript) -> None:
    """Flag that browsers get other content than the server fetches, and alert once."""
    if script.client_hash_mismatch:
        return
    script.client_hash_mismatch = True
    raise_alert(db, "changed", "script.mismatch", script)


def _store_server_content(
    db: Session, script: PageProtectScript, result: FetchResult, now: datetime
) -> None:
    """Keep server-fetched content content-addressed and tell the agent it is known.

    A client-uploaded row for the same hash is promoted to ``server`` since the
    platform has now fetched identical bytes itself.
    """
    from .page_protect_ingest import publish_known_after_commit

    row = db.get(PageProtectAssetContent, result.hash)
    content_type = result.content_type if isinstance(result.content_type, str) else None
    if row is None:
        db.add(
            PageProtectAssetContent(
                hash=result.hash,
                content=result.content,
                size=result.size,
                content_type=(content_type or "")[:128] or None,
                source="server",
                url=script.url,
                created_at=now,
            )
        )
    elif row.source != "server":
        row.source = "server"
    publish_known_after_commit(db, result.hash)


def server_fetch_ok(script: PageProtectScript) -> bool:
    """True when the most recent server-side check succeeded."""
    if script.last_hash_at is None:
        return False
    return script.hash_checked_at is None or script.last_hash_at >= script.hash_checked_at


def _client_driven_baseline(script: PageProtectScript) -> bool:
    return bool(script.client_hash) and not server_fetch_ok(script) and script.last_hash == script.client_hash


def apply_client_hash(
    db: Session, script: PageProtectScript, content_hash: str, now: datetime | None = None
) -> None:
    """Apply a corroborated client-reported hash to a script.

    When the server can fetch the asset, the server hash stays the baseline;
    a disagreeing client hash first triggers an immediate re-fetch (to absorb
    a deployment the hasher has not seen yet) and only flags
    ``client_hash_mismatch`` if the server still sees different bytes. With
    change detection off there is no re-fetch, and the stored server hash
    may predate a deployment, so the disagreement is not judged. When the
    server cannot fetch the asset, the corroborated client hash drives the
    baseline and change detection instead.
    """
    now = now or datetime.now(UTC).replace(tzinfo=None)
    url = script.url
    script.client_hash = content_hash
    script.client_hash_at = now

    if server_fetch_ok(script):
        if script.last_hash == content_hash:
            script.client_hash_mismatch = False
            db.flush()
            return
        if not get_page_protect_settings(db).get("change_detection_enabled", False):
            db.flush()
            return
        check_script(db, script)
        if server_fetch_ok(script):
            if script.last_hash != content_hash:
                _flag_mismatch(db, script)
            else:
                script.client_hash_mismatch = False
            db.flush()
            return

    if not _lock_row(db, script) or script.url != url:
        return
    script.client_hash_mismatch = False
    if script.first_hash is None:
        script.first_hash = content_hash
        script.first_hash_at = now
        script.last_hash = content_hash
        script.hash_changed = False
    elif script.last_hash != content_hash:
        _flag_change(db, script, script.last_hash)
        script.last_hash = content_hash
        logger.info("Code change detected for script %s (client-corroborated)", script.url)
    db.flush()


def reset_script_hash(db: Session, script: PageProtectScript) -> None:
    """Clear a script's hash fields so the next check establishes a fresh baseline.

    Useful when a known event (planned deployment, CDN cache purge) changes an
    asset's content — the user resets the hash so the change isn't flagged as a
    supply-chain alert. The next ``check_script`` call will set ``first_hash``
    and ``last_hash`` to the current content hash with ``hash_changed=False``.
    Client corroboration is reset too, so the next client report re-applies
    its hash against the fresh baseline.
    """
    script.first_hash = None
    script.first_hash_at = None
    script.last_hash = None
    script.last_hash_at = None
    script.hash_checked_at = None
    script.hash_changed = False
    script.previous_hash = None
    script.client_hash = None
    script.client_hash_at = None
    script.client_hash_mismatch = False
    db.query(PageProtectHashObservation).filter(
        PageProtectHashObservation.script_id == script.id
    ).update({PageProtectHashObservation.corroborated_at: None}, synchronize_session=False)
    db.flush()


def check_all_scripts(db: Session, force: bool = False) -> int:
    """Check all scripts that are due for hashing. Returns the number checked.

    Scripts are checked indefinitely once added to the inventory — there is no
    auto-pruning. The only way a script leaves the inventory is manual deletion.
    ``force=True`` overrides the per-script interval check — used by the manual
    "check all" button.
    """
    pp_settings = get_page_protect_settings(db)
    interval_hours = pp_settings.get("change_detection_interval_hours", 24)
    cutoff = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=interval_hours)

    # Auto-discovered pixels, API endpoints and fonts are inventory only; probing them is
    # noise (and a GET/POST can have side effects). Manually added assets are always checked.
    scripts = (
        db.query(PageProtectScript)
        .filter(PageProtectScript.ignored == False)  # noqa: E712
        .filter(
            or_(
                PageProtectScript.source == "manual",
                PageProtectScript.resource_type.is_(None),
                PageProtectScript.resource_type.notin_(NON_FETCHED_TYPES),
            )
        )
        .all()
    )
    exclusion_rules = active_rules(db)
    due = [
        script.id
        for script in scripts
        # What matches an exclusion rule just has not been purged yet.
        if not (exclusion_rules and is_excluded(exclusion_rules, script))
        and (force or not script.hash_checked_at or script.hash_checked_at <= cutoff)
    ]
    checked = 0
    for script_id in due:
        script = db.get(PageProtectScript, script_id)
        if script is None:
            continue  # deleted meanwhile
        if check_script(db, script) is not None:
            checked += 1
        # One at a time, so that no row stays locked while the next one is fetched.
        db.commit()
    return checked


def _hasher_loop() -> None:
    """Background loop: check for due scripts every 60 seconds."""
    while True:
        try:
            time.sleep(60)
            leader.pause_while_lost()
            db = SessionLocal()
            try:
                pp_settings = get_page_protect_settings(db)
                if not pp_settings.get("change_detection_enabled", False):
                    continue
                check_all_scripts(db)
            finally:
                db.close()
        except Exception as exc:
            logger.exception("Page Protect hasher loop error: %s", exc)


def start_page_protect_hasher() -> None:
    thread = threading.Thread(target=_hasher_loop, daemon=True)
    thread.start()
