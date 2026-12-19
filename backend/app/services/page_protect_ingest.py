"""Page Protect client-hash ingest — drains what the policy agent staged.

The agent records each verified client hash report in Valkey:

- ``pp:rep:<hash>:<url_key>`` — HyperLogLog of distinct reporter networks
- ``pp:u:<url_key>`` — the reported URL
- ``pp:obs`` — set of ``<hash>:<url_key>`` members awaiting ingest
- ``pp:uploads`` — queue of hashes whose body is staged at
  ``pp:upload:<hash>`` (metadata at ``pp:upmeta:<hash>``)

This worker turns observations into ``PageProtectHashObservation`` rows
(only for URLs already in the inventory), applies corroborated hashes to
the script through the hasher's hybrid rules, stores uploaded bodies
content-addressed, and publishes ``pp:known:<hash>`` so the agent never
asks for that content again.
"""

import hashlib
import json
import logging
import re
import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from ..core import valkey_client
from ..core.database import SessionLocal
from ..models.models import PageProtectAssetContent, PageProtectHashObservation, PageProtectScript
from .page_protect import get_client_hash_settings

logger = logging.getLogger(__name__)

OBS_SET = "pp:obs"
UPLOAD_QUEUE = "pp:uploads"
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


def _script_for_url(db: Session, url: str | None) -> PageProtectScript | None:
    if not url:
        return None
    script = db.query(PageProtectScript).filter(PageProtectScript.url == url).first()
    if script is None or script.ignored:
        return None
    return script


def drain_observations(db: Session, client, min_reporters: int, batch: int = OBS_BATCH) -> int:
    """Upsert observation rows from ``pp:obs``; returns rows touched."""
    from .page_protect_hasher import apply_client_hash

    members = client.spop(OBS_SET, batch) or []
    now = _now()
    touched = 0
    for member in members:
        content_hash, _, url_key = str(member).partition(":")
        if not _HASH_RE.match(content_hash) or not _URL_KEY_RE.match(url_key):
            continue
        script = _script_for_url(db, client.get(f"pp:u:{url_key}"))
        if script is None:
            # Reports only enrich URLs the inventory already tracks, so
            # arbitrary reported URLs cannot grow the database.
            continue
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
        touched += 1
    if touched:
        db.flush()
    return touched


def _decode_text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text or None


def _cleanup_upload(client, content_hash: str) -> None:
    client.delete(
        f"pp:upload:{content_hash}", f"pp:upmeta:{content_hash}", f"pp:claim:{content_hash}"
    )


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
            client.delete(f"pp:upload:{content_hash}", f"pp:upmeta:{content_hash}")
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
        mark_known(content_hash, client)
        _cleanup_upload(client, content_hash)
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
    while True:
        try:
            time.sleep(INGEST_INTERVAL_SECONDS)
            db = SessionLocal()
            try:
                if not get_client_hash_settings(db)["active"]:
                    continue
                now = time.monotonic()
                if now - last_reseed >= RESEED_INTERVAL_SECONDS:
                    reseed_known(db)
                    last_reseed = now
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
