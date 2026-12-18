"""Dynamic feed updater for Security Lists.

A background thread polls enabled DynamicFeed rows and refreshes the ones that
are due (based on update_interval_hours, or ``next_attempt_at`` while backing
off after failures). Each refresh fetches the feed URL(s) through the
SSRF-safe ``feed_fetch`` client (or reads a packaged builtin list), parses the
body, validates entries per list_type, and replaces the target list's entries.
"""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.models import (
    AsnList,
    AsnListEntry,
    DynamicFeed,
    Ja4List,
    Ja4ListEntry,
    NetworkList,
    NetworkListEntry,
)
from .feed_fetch import FeedFetchError, fetch_feed_url
from .scheduler import PeriodicTask
from .security_lists import parse_feed_text, validate_asn_value, validate_ja4_value, validate_network_value

logger = logging.getLogger(__name__)
settings = get_settings()

DEFAULT_MAX_SHRINK_PCT = 50
# Lists smaller than this skip the percentage shrink check (but not the
# "would become empty" check) so tiny hand-made feeds can change freely.
SHRINK_GUARD_MIN_PREVIOUS = 10
BACKOFF_BASE_SECONDS = 15 * 60
BACKOFF_MAX_SECONDS = 24 * 3600

BUILTIN_PREFIX = "builtin:"


def _utcnow() -> datetime:
    """Return current UTC time as a naive datetime.

    SQLite does not preserve timezone info, so stored datetimes come back
    as offset-naive. Using naive UTC here ensures comparisons like
    (now - feed.last_updated_at) don't fail with "can't subtract
    offset-naive and offset-aware datetimes".
    """
    return datetime.now(UTC).replace(tzinfo=None)


def feed_urls(feed: DynamicFeed) -> list[str]:
    urls = [feed.url] if feed.url else []
    urls.extend(u for u in (feed.extra_urls or []) if u)
    return urls


def _backoff_seconds(feed: DynamicFeed) -> int:
    failures = max(1, feed.consecutive_failures or 1)
    delay = BACKOFF_BASE_SECONDS * (2 ** (failures - 1))
    cap = min(BACKOFF_MAX_SECONDS, max(BACKOFF_BASE_SECONDS, (feed.update_interval_hours or 24) * 3600))
    return min(delay, cap)


def _record_failure(db: Session, feed: DynamicFeed, error: str) -> dict[str, Any]:
    now = _utcnow()
    feed.last_error = error
    feed.last_attempt_at = now
    feed.consecutive_failures = (feed.consecutive_failures or 0) + 1
    feed.next_attempt_at = now + timedelta(seconds=_backoff_seconds(feed))
    db.commit()
    return {"ok": False, "entry_count": 0, "skipped": 0, "error": error}


def _record_success(feed: DynamicFeed) -> None:
    now = _utcnow()
    feed.last_error = None
    feed.last_attempt_at = now
    feed.last_updated_at = now
    feed.consecutive_failures = 0
    feed.next_attempt_at = None


def _fetch_bodies(feed: DynamicFeed) -> tuple[list[str], bool, tuple[str | None, str | None]]:
    """Return ``(bodies, not_modified, (etag, last_modified))``.

    Does not mutate ``feed``: the validators describe a body the caller has
    not accepted yet, so they are only stored once the refresh succeeds.
    Raises FeedFetchError/ValueError.
    """
    urls = feed_urls(feed)
    if not urls:
        raise FeedFetchError("Feed has no URL")
    if urls[0].startswith(BUILTIN_PREFIX):
        from .threat_feed_catalog import read_builtin_list

        return [read_builtin_list(urls[0][len(BUILTIN_PREFIX) :])], False, (None, None)

    # Conditional requests only make sense when one URL defines the content;
    # with several URLs any one of them changing needs every body re-read.
    single = len(urls) == 1
    bodies: list[str] = []
    validators: tuple[str | None, str | None] = (None, None)
    for url in urls:
        result = fetch_feed_url(
            url,
            etag=feed.etag if single else None,
            last_modified=feed.last_modified if single else None,
        )
        if result.not_modified:
            return [], True, (feed.etag, feed.last_modified)
        if single:
            validators = (result.etag, result.last_modified)
        bodies.append(result.text or "")
    return bodies, False, validators


def refresh_feed(db: Session, feed: DynamicFeed) -> dict[str, Any]:
    """Fetch and apply a single feed. Mutates the target list's entries.

    Returns a summary dict: {ok, entry_count, skipped, changed?, not_modified?, error?}.
    """
    try:
        bodies, not_modified, (etag, last_modified) = _fetch_bodies(feed)
    except (FeedFetchError, ValueError, OSError) as exc:
        return _record_failure(db, feed, str(exc))

    if not_modified:
        _record_success(feed)
        db.commit()
        count = feed.last_entry_count or 0
        return {"ok": True, "entry_count": count, "skipped": 0, "changed": False, "not_modified": True}

    raw_rows: list[tuple[str, str | None]] = []
    try:
        for body in bodies:
            raw_rows.extend(parse_feed_text(body, list_type=feed.list_type, parser=feed.parser))
    except ValueError as exc:
        return _record_failure(db, feed, str(exc))

    if len(raw_rows) > settings.FEED_MAX_ENTRIES:
        return _record_failure(
            db, feed, f"Feed returned {len(raw_rows)} rows, exceeding the limit of {settings.FEED_MAX_ENTRIES}"
        )

    if feed.list_type == "network":
        target = db.get(NetworkList, feed.target_list_id)
        entry_cls = NetworkListEntry
        validator = validate_network_value
    elif feed.list_type == "asn":
        target = db.get(AsnList, feed.target_list_id)
        entry_cls = AsnListEntry
        validator = validate_asn_value
    elif feed.list_type == "ja4":
        target = db.get(Ja4List, feed.target_list_id)
        entry_cls = Ja4ListEntry
        validator = validate_ja4_value
    else:
        feed.last_error = f"Unknown list_type: {feed.list_type}"
        db.commit()
        return {"ok": False, "entry_count": 0, "skipped": 0, "error": feed.last_error}

    if not target:
        feed.last_error = f"Target list {feed.target_list_id} not found"
        db.commit()
        return {"ok": False, "entry_count": 0, "skipped": 0, "error": feed.last_error}

    validated: list = []
    skipped = 0
    seen: set = set()
    for token, note in raw_rows:
        try:
            v = validator(token)
        except ValueError:
            skipped += 1
            continue
        if v in seen:
            continue
        seen.add(v)
        validated.append((v, note))

    old_values = sorted(e.value for e in target.entries)
    new_values = sorted(v for v, _ in validated)

    # A broken upstream (HTML error page, truncated file) must not silently
    # wipe a populated blocklist/allowlist; keep the previous entries.
    max_shrink = feed.max_shrink_pct if feed.max_shrink_pct is not None else DEFAULT_MAX_SHRINK_PCT
    prev_count = len(old_values)
    if max_shrink < 100 and prev_count:
        if not new_values:
            return _record_failure(
                db, feed, f"Rejected refresh: feed returned no valid entries (previously {prev_count}); kept old entries"
            )
        if prev_count >= SHRINK_GUARD_MIN_PREVIOUS:
            shrink_pct = (prev_count - len(new_values)) * 100 / prev_count
            if shrink_pct > max_shrink:
                return _record_failure(
                    db,
                    feed,
                    f"Rejected refresh: list would shrink by {shrink_pct:.0f}% "
                    f"({prev_count} -> {len(new_values)}), above the {max_shrink}% limit; kept old entries",
                )

    # Detect whether the feed actually changed the list contents so we only
    # auto-apply when a real diff is produced (avoids needless reloads when a
    # feed returns the same entries it already had).
    values_changed = old_values != new_values
    notes_changed = False

    if values_changed:
        # Replace entries in the order returned by the feed.
        db.query(entry_cls).filter(entry_cls.list_id == target.id).delete()
        db.bulk_save_objects([entry_cls(list_id=target.id, value=v, note=note) for v, note in validated])
    else:
        # Same value set; preserve the existing entry order and only update
        # any notes that changed. This prevents a remote feed that reorders
        # identical values from producing a spurious .lst diff.
        new_notes = dict(validated)
        for e in target.entries:
            new_note = new_notes.get(e.value)
            if e.note != new_note:
                e.note = new_note
                notes_changed = True

    changed = values_changed or notes_changed

    _record_success(feed)
    feed.etag = etag
    feed.last_modified = last_modified
    feed.last_entry_count = len(validated)
    if changed:
        target.updated_at = _utcnow()
    db.commit()

    if values_changed and feed.auto_apply:
        _maybe_auto_apply_after_feed_refresh(db)

    return {"ok": True, "entry_count": len(validated), "skipped": skipped, "changed": changed}


def feed_is_due(feed: DynamicFeed, now: datetime) -> bool:
    if feed.next_attempt_at is not None:
        return now >= feed.next_attempt_at
    if feed.last_updated_at is None:
        return True
    return (now - feed.last_updated_at).total_seconds() >= (feed.update_interval_hours or 24) * 3600


class DynamicFeedUpdater(PeriodicTask):
    """Background thread that refreshes due DynamicFeeds on a poll interval.

    Restart-safe: skips the immediate poll on startup when a poll was recently
    completed (within ``poll_interval_seconds``). The per-feed freshness check
    in ``_refresh_due_feeds`` prevents redundant feed fetches regardless.
    """

    def __init__(self, poll_interval_seconds: int | None = None):
        super().__init__(
            name="security_list_feeds_poll",
            interval_seconds=(
                poll_interval_seconds
                if poll_interval_seconds is not None
                else settings.SECURITY_LISTS_FEED_POLL_INTERVAL_SECONDS
            ),
        )

    def _tick(self) -> bool:
        try:
            with SessionLocal() as db:
                self._refresh_due_feeds(db)
        except Exception as exc:
            logger.exception("Dynamic feed update tick failed: %s", exc)
            return False
        return True

    def _refresh_due_feeds(self, db: Session):
        now = _utcnow()
        feeds = db.query(DynamicFeed).filter(DynamicFeed.enabled == True).all()  # noqa: E712
        for feed in feeds:
            if not feed.url or not feed_is_due(feed, now):
                continue
            try:
                result = refresh_feed(db, feed)
                if result.get("ok"):
                    logger.info(
                        "Feed '%s' refreshed: %d entries (%d skipped)",
                        feed.name,
                        result["entry_count"],
                        result["skipped"],
                    )
                else:
                    logger.warning(
                        "Feed '%s' refresh failed: %s",
                        feed.name,
                        result.get("error"),
                    )
            except Exception as exc:
                logger.exception("Error refreshing feed '%s': %s", feed.name, exc)
                try:
                    db.rollback()
                    _record_failure(db, feed, str(exc))
                except Exception:
                    db.rollback()


def _maybe_auto_apply_after_feed_refresh(db: Session) -> None:
    """Auto-apply config after a feed refresh produced a content change.

    Only fires when the *sole* pending changes are security list files —
    unrelated pending config edits (backends, listeners, WAF rules, …) are
    never swept up by an automatic apply. If other pending changes exist, the
    feed's list changes remain pending until the user applies manually.
    """
    try:
        from .config import security_list_files_unapplied
        from .tasks import queue_task

        sec_unapplied, other_unapplied = security_list_files_unapplied(db)
        if not sec_unapplied:
            return
        if other_unapplied:
            logger.info(
                "Feed refresh produced security-list changes but other pending "
                "config changes exist; skipping auto-apply."
            )
            return
        task_id = queue_task(
            "apply_config",
            payload={
                "created_by": "system",
                "comment": "Auto-apply: security list feed refresh",
            },
        )
        logger.info("Feed refresh auto-applied config (task %s)", task_id)
    except Exception as exc:
        logger.warning("Auto-apply after feed refresh failed: %s", exc)
