"""Page Protect client-hash ingest — drains what the policy agent staged.

The agent records each verified client hash report in Valkey:

- ``pp:rep:<hash>:<url_key>`` — HyperLogLog of distinct reporter networks
- ``pp:u:<url_key>`` — the reported URL
- ``pp:obs`` — set of ``<hash>:<url_key>`` members awaiting ingest
- ``pp:uploads`` — queue of hashes whose body is staged at
  ``pp:upload:<hash>`` (metadata at ``pp:upmeta:<hash>``), with staged
  bytes accounted in ``pp:upbytes`` / ``pp:upsize`` / ``pp:upstage``

This worker turns observations into ``PageProtectHashObservation`` rows
(only for URLs in the inventory; reports that arrive before the inventory
beacon is sampled wait in ``pp:obs:defer`` for up to an hour), applies
corroborated hashes to the script through the hasher's hybrid rules,
stores uploaded bodies content-addressed, and — once that is committed —
publishes ``pp:known:<hash>`` so the agent never asks for it again.

It also publishes ``pp:inv``, the url_keys of the tracked inventory; the
agent only grants upload tickets for those URLs.
"""

import hashlib
import json
import logging
import re
import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import event, or_
from sqlalchemy.orm import Session

from ..core import leader, valkey_client
from ..core.database import SessionLocal
from ..models.models import PageProtectAssetContent, PageProtectHashObservation, PageProtectScript
from .page_protect import get_client_hash_settings

logger = logging.getLogger(__name__)

OBS_SET = "pp:obs"
DEFER_SET = "pp:obs:defer"
DEFER_SECONDS = 3600
MAX_DEFERRED = 50_000
UPLOAD_QUEUE = "pp:uploads"
UPLOAD_BYTES = "pp:upbytes"
UPLOAD_SIZES = "pp:upsize"
UPLOAD_STAGE = "pp:upstage"
INVENTORY_SET = "pp:inv"
INVENTORY_TTL_SECONDS = 3600
INVENTORY_INTERVAL_SECONDS = 60
KNOWN_TTL_SECONDS = 30 * 86_400
UNCORROBORATED_RETENTION_DAYS = 7
INGEST_INTERVAL_SECONDS = 15
RESEED_INTERVAL_SECONDS = 6 * 3600
OBS_BATCH = 500
UPLOAD_BATCH = 50

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_URL_KEY_RE = re.compile(r"^[0-9a-f]{16}$")


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def known_key(content_hash: str) -> str:
    return f"pp:known:{content_hash}"


_AFTER_COMMIT = "pp_after_commit"


def after_commit(db: Session, fn) -> None:
    """Run ``fn`` once ``db`` commits; dropped on rollback."""
    db.info.setdefault(_AFTER_COMMIT, []).append(fn)


@event.listens_for(Session, "after_commit")
def _run_after_commit(session: Session) -> None:
    for fn in session.info.pop(_AFTER_COMMIT, []):
        try:
            fn()
        except Exception as exc:
            logger.debug("Page Protect post-commit action failed: %s", exc)


@event.listens_for(Session, "after_rollback")
def _drop_after_commit(session: Session) -> None:
    session.info.pop(_AFTER_COMMIT, None)


def publish_known_after_commit(db: Session, content_hash: str, client=None) -> None:
    """Publish ``pp:known`` only once the stored content is durable."""
    after_commit(db, lambda: mark_known(content_hash, client))


def mark_known(content_hash: str, client=None) -> bool:
    """Tell the agent the backend already holds content for this hash."""
    if not content_hash or not _HASH_RE.match(content_hash):
        return False
    client = client or valkey_client._get_client()
    if client is None:
        return False
    try:
        client.set(known_key(content_hash), "1", ex=KNOWN_TTL_SECONDS)
        return True
    except Exception as exc:
        logger.debug("pp:known publish failed: %s", exc)
        return False


def reseed_known(db: Session, client=None) -> int:
    """Re-publish every hash the backend holds content for (Valkey may be wiped)."""
    client = client or valkey_client._get_client()
    if client is None:
        return 0
    hashes = {h for (h,) in db.query(PageProtectAssetContent.hash).all()}
    hashes |= {
        h
        for (h,) in db.query(PageProtectScript.last_hash)
        .filter(PageProtectScript.last_hash.isnot(None), PageProtectScript.content.isnot(None))
        .all()
    }
    hashes = {h for h in hashes if h and _HASH_RE.match(h)}
    if not hashes:
        return 0
    pipe = client.pipeline(transaction=False)
    for h in hashes:
        pipe.set(known_key(h), "1", ex=KNOWN_TTL_SECONDS)
    pipe.execute()
    return len(hashes)


def url_key(url: str) -> str:
    """Same key the agent derives from a reported URL."""
    return hashlib.sha256(url.encode()).hexdigest()[:16]


def publish_inventory(db: Session, client=None) -> int:
    """Publish the url_keys of tracked, non-ignored scripts to ``pp:inv``."""
    client = client or valkey_client._get_client()
    if client is None:
        return 0
    keys = {
        url_key(url)
        for (url,) in db.query(PageProtectScript.url)
        .filter(or_(PageProtectScript.ignored.is_(False), PageProtectScript.ignored.is_(None)))
        .all()
        if url
    }
    if not keys:
        client.delete(INVENTORY_SET)
        return 0
    tmp = f"{INVENTORY_SET}:tmp"
    client.delete(tmp)
    batch = list(keys)
    for i in range(0, len(batch), 1000):
        client.sadd(tmp, *batch[i : i + 1000])
    client.expire(tmp, INVENTORY_TTL_SECONDS)
    client.rename(tmp, INVENTORY_SET)
    return len(keys)


def _ingest_member(db: Session, client, member: str, min_reporters: int, now: datetime) -> bool | None:
    """Apply one ``<hash>:<url_key>`` report.

    Returns True when applied, False when the URL is not (yet) in the
    inventory, and None when the member should be dropped.
    """
    from .page_protect_hasher import apply_client_hash

    content_hash, _, url_key = str(member).partition(":")
    if not _HASH_RE.match(content_hash) or not _URL_KEY_RE.match(url_key):
        return None
    url = client.get(f"pp:u:{url_key}")
    if not url:
        return None
    # Reports only enrich URLs the inventory already tracks, so arbitrary
    # reported URLs cannot grow the database.
    script = db.query(PageProtectScript).filter(PageProtectScript.url == url).first()
    if script is None:
        return False
    if script.ignored:
        return None
    count = int(client.pfcount(f"pp:rep:{content_hash}:{url_key}") or 0)
    obs = (
        db.query(PageProtectHashObservation)
        .filter(
            PageProtectHashObservation.script_id == script.id,
            PageProtectHashObservation.hash == content_hash,
        )
        .first()
    )
    if obs is None:
        obs = PageProtectHashObservation(
            script_id=script.id, hash=content_hash, reporter_count=0, first_seen=now
        )
        db.add(obs)
    obs.reporter_count = max(obs.reporter_count or 0, count)
    obs.last_seen = now
    if obs.corroborated_at is None and obs.reporter_count >= min_reporters:
        obs.corroborated_at = now
        apply_client_hash(db, script, content_hash, now)
    db.flush()
    return True


def drain_observations(db: Session, client, min_reporters: int, batch: int = OBS_BATCH) -> int:
    """Upsert observation rows from ``pp:obs``; returns rows touched.

    Hash reports often land before the inventory beacon is sampled, and the
    reporting browsers will not resend them that day, so reports for URLs
    not yet in the inventory are deferred and retried for an hour.
    """
    now = _now()
    ts = time.time()
    touched = 0
    client.zremrangebyscore(DEFER_SET, "-inf", ts - DEFER_SECONDS)
    for member in client.zrange(DEFER_SET, 0, batch - 1) or []:
        result = _ingest_member(db, client, member, min_reporters, now)
        if result is not False:
            client.zrem(DEFER_SET, member)
        touched += result is True
    for member in client.spop(OBS_SET, batch) or []:
        result = _ingest_member(db, client, member, min_reporters, now)
        if result is False and client.zcard(DEFER_SET) < MAX_DEFERRED:
            client.zadd(DEFER_SET, {member: ts}, nx=True)
        touched += result is True
    return touched


def _decode_text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text or None


def _release_staged(client, content_hash: str) -> None:
    """Return a staged body's bytes to the agent's staging budget."""
    size = client.hget(UPLOAD_SIZES, content_hash)
    # HDEL decides the single releaser; the agent reclaims expired entries
    # the same way.
    if client.hdel(UPLOAD_SIZES, content_hash) and size:
        if int(client.decrby(UPLOAD_BYTES, int(size))) < 0:
            client.set(UPLOAD_BYTES, 0)
    client.zrem(UPLOAD_STAGE, content_hash)


def _cleanup_upload(client, content_hash: str, *, claim: bool = True) -> None:
    _release_staged(client, content_hash)
    keys = [f"pp:upload:{content_hash}", f"pp:upmeta:{content_hash}"]
    if claim:
        keys.append(f"pp:claim:{content_hash}")
    client.delete(*keys)


def drain_uploads(db: Session, client, batch: int = UPLOAD_BATCH) -> int:
    """Store staged uploads for corroborated hashes; returns bodies stored."""
    stored = 0
    for _ in range(batch):
        content_hash = client.rpop(UPLOAD_QUEUE)
        if content_hash is None:
            break
        content_hash = str(content_hash)
        if not _HASH_RE.match(content_hash):
            continue
        raw = client.execute_command("GET", f"pp:upload:{content_hash}", NEVER_DECODE=True)
        try:
            meta = json.loads(client.get(f"pp:upmeta:{content_hash}") or "{}")
        except (TypeError, ValueError):
            meta = {}
        if raw is None or hashlib.sha256(raw).hexdigest() != content_hash:
            _cleanup_upload(client, content_hash)
            continue
        corroborated = (
            db.query(PageProtectHashObservation)
            .filter(
                PageProtectHashObservation.hash == content_hash,
                PageProtectHashObservation.corroborated_at.isnot(None),
            )
            .first()
        )
        if corroborated is None:
            # The agent grants tickets only after corroboration, but the
            # backend's own observation row is the authority for storage.
            # The claim is left to expire so a later client can re-upload.
            _cleanup_upload(client, content_hash, claim=False)
            continue
        if db.get(PageProtectAssetContent, content_hash) is None:
            url_key = str(meta.get("uk") or "")
            url = client.get(f"pp:u:{url_key}") if _URL_KEY_RE.match(url_key) else None
            db.add(
                PageProtectAssetContent(
                    hash=content_hash,
                    content=_decode_text(raw),
                    size=len(raw),
                    content_type=str(meta.get("ct") or "")[:128] or None,
                    source="client",
                    url=url or (corroborated.script.url if corroborated.script else None),
                    created_at=_now(),
                )
            )
            stored += 1
        db.flush()
        after_commit(db, lambda h=content_hash: (mark_known(h, client), _cleanup_upload(client, h)))
    return stored


def prune_observations(db: Session, days: int = UNCORROBORATED_RETENTION_DAYS) -> int:
    cutoff = _now() - timedelta(days=days)
    return (
        db.query(PageProtectHashObservation)
        .filter(
            PageProtectHashObservation.corroborated_at.is_(None),
            PageProtectHashObservation.last_seen < cutoff,
        )
        .delete(synchronize_session=False)
    )


def ingest_once(db: Session, client=None) -> dict[str, int]:
    """One ingest cycle. No-op unless client hashing is active."""
    cfg = get_client_hash_settings(db)
    if not cfg["active"]:
        return {"observations": 0, "uploads": 0}
    client = client or valkey_client._get_client()
    if client is None:
        return {"observations": 0, "uploads": 0}
    observations = drain_observations(db, client, cfg["min_reporters"])
    uploads = drain_uploads(db, client)
    db.commit()
    return {"observations": observations, "uploads": uploads}


def _ingest_loop() -> None:
    last_reseed = 0.0
    last_prune = 0.0
    last_inventory = 0.0
    while True:
        try:
            time.sleep(INGEST_INTERVAL_SECONDS)
            leader.pause_while_lost()
            db = SessionLocal()
            try:
                if not get_client_hash_settings(db)["active"]:
                    continue
                now = time.monotonic()
                if now - last_reseed >= RESEED_INTERVAL_SECONDS:
                    reseed_known(db)
                    last_reseed = now
                if now - last_inventory >= INVENTORY_INTERVAL_SECONDS:
                    publish_inventory(db)
                    last_inventory = now
                ingest_once(db)
                if now - last_prune >= 3600:
                    prune_observations(db)
                    db.commit()
                    last_prune = now
            finally:
                db.close()
        except Exception as exc:
            valkey_client._reset_client()
            logger.exception("Page Protect ingest loop error: %s", exc)


def start_page_protect_ingest() -> None:
    thread = threading.Thread(target=_ingest_loop, daemon=True)
    thread.start()
