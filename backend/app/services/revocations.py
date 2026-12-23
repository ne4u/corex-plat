"""Revoked credentials, kept in the database and published to Valkey.

The data planes ask Valkey about identities on every call
(`corex_identity::revocation`), but Valkey can lose what it holds. The
database is what counts: a revocation is saved there in the transaction that
makes it necessary, then published. A leader thread publishes again whatever
Valkey lacks, after an outage or a loss of its data.

Sessions of CoreX users are checked by the API alone, so they stay in the
database.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from datetime import timedelta
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core import leader
from ..models.agent_governance import CredentialRevocation
from ..models.base import utcnow
from .agent_governance import (
    LEGACY_MCP_REVOCATION_PREFIX,
    LEGACY_REVOCATION_PREFIX,
    MAX_REVOKED_PATS,
    REVOCATION_PREFIX,
    _marker_revokes,
    _revoked_pat_prefixes,
)

logger = logging.getLogger(__name__)

SYNC_INTERVAL_SECONDS = float(os.environ.get("REVOCATION_SYNC_INTERVAL_SECONDS", "5"))
_BATCH = 500


# --- Identities ---


def _identity_row(db: Session, iid: int) -> CredentialRevocation | None:
    """The identity's row, locked until the transaction ends: writers of one
    marker take turns, so an older one never replaces a newer one."""
    return (
        db.query(CredentialRevocation)
        .filter(CredentialRevocation.key == f"identity:{iid}")
        .populate_existing()
        .with_for_update()
        .first()
    )


def _insert_identity(db: Session, iid: int, marker: str) -> bool:
    """False if another transaction added the row first."""
    try:
        with db.begin_nested():
            db.add(CredentialRevocation(key=f"identity:{iid}", identity_id=iid, marker=marker))
    except IntegrityError:
        return False
    return True


def _new_marker(earlier: str | None, pat_prefix: str | None) -> str:
    """``ts`` is the issuance cutoff; ``pat_prefix`` names the revoked PAT
    generation so a rotated PAT stays valid. ``pat_prefixes`` keeps the earlier
    ones: the HTTP plane knows the PAT of the last Apply, which may be several
    rotations old."""
    revoked = _revoked_pat_prefixes(earlier)
    if pat_prefix:
        revoked = [*(p for p in revoked if p != pat_prefix), pat_prefix]
    return _dump(time.time(), pat_prefix, revoked)


def _dump(ts: Any, pat_prefix: Any, prefixes: list[str]) -> str:
    marker = {"ts": ts, "pat_prefix": pat_prefix, "pat_prefixes": prefixes[-MAX_REVOKED_PATS:]}
    return json.dumps(marker, separators=(",", ":"))


def _parse(marker: str) -> dict[str, Any] | None:
    try:
        value = json.loads(marker)
        return {**value, "ts": float(value["ts"])}
    except (KeyError, TypeError, ValueError):
        return None


def _merge(saved: str, live: str | None) -> str:
    """Adds what only Valkey knows, from before revocations were saved or from
    an API of an older version."""
    if live is None or live == saved:
        return saved
    ours, theirs = _parse(saved), _parse(live)
    if theirs is None:
        return saved
    if ours is None:
        return live
    newer = theirs if theirs["ts"] > ours["ts"] else ours
    prefixes = dict.fromkeys([*_revoked_pat_prefixes(live), *_revoked_pat_prefixes(saved)])
    return _dump(newer["ts"], newer.get("pat_prefix"), list(prefixes))


def _published(iid: int, marker: str) -> dict[str, str]:
    """What Valkey should hold. The MCP-gateway and legacy namespaces are for
    readers on older images; the last one only understands a timestamp."""
    parsed = _parse(marker)
    return {
        f"{REVOCATION_PREFIX}identity:{iid}": marker,
        f"{LEGACY_MCP_REVOCATION_PREFIX}identity:{iid}": marker,
        f"{LEGACY_REVOCATION_PREFIX}identity:{iid}": str(parsed["ts"]) if parsed else marker,
    }


def _text(raw: Any) -> str | None:
    return raw.decode(errors="replace") if isinstance(raw, bytes) else raw


def save_identity(db: Session, iid: int, pat_prefix: str | None = None) -> None:
    """Revoke everything issued to the identity so far. The caller commits,
    then calls `publish_identity`."""
    row = _identity_row(db, iid)
    if row is None:
        if _insert_identity(db, iid, _new_marker(None, pat_prefix)):
            return
        row = _identity_row(db, iid)
    row.marker = _new_marker(row.marker, pat_prefix)


def publish_identity(db: Session, client, iid: int) -> None:
    """Write the saved marker to Valkey, and commit. Valkey errors propagate."""
    try:
        row = _identity_row(db, iid)
        if row is not None:
            row.marker = _merge(row.marker, _text(client.get(f"{REVOCATION_PREFIX}identity:{iid}")))
            db.flush()
            for key, value in _published(iid, row.marker).items():
                client.set(key, value)
        db.commit()
    except Exception:
        db.rollback()
        raise


def identities_revoked(
    db: Session,
    identity_ids: list[int],
    *,
    pat_prefix: str | None = None,
    token_iat: float | None = None,
) -> bool:
    """Like `credential_revoked`, from the database. ``pat_prefix`` belongs to
    the first identity."""
    rows = (
        db.query(CredentialRevocation.identity_id, CredentialRevocation.marker)
        .filter(CredentialRevocation.identity_id.in_(identity_ids))
        .all()
    )
    return any(
        _marker_revokes(marker, token_iat, pat_prefix if iid == identity_ids[0] else None) for iid, marker in rows
    )


# --- Sessions of CoreX users ---


def _token_key(token: str) -> str:
    return f"token:{hashlib.sha256(token.encode()).hexdigest()}"


def revoke_token(db: Session, token: str, ttl: int) -> None:
    """Refuse the token until it expires. Only its hash is stored."""
    db.merge(CredentialRevocation(key=_token_key(token), expires_at=utcnow() + timedelta(seconds=ttl)))
    db.commit()


def token_revoked(db: Session, token: str) -> bool:
    from ..core.valkey_client import is_token_revoked

    if db.query(CredentialRevocation.key).filter(CredentialRevocation.key == _token_key(token)).first():
        return True
    # Sessions ended before revocations were saved in the database.
    return is_token_revoked(token)


# --- Backup restore ---


def restore(db: Session, rows: list[dict[str, Any]]) -> None:
    """Add the revocations of a backup to the saved ones. The caller commits."""
    for values in rows:
        try:
            with db.begin_nested():
                db.execute(CredentialRevocation.__table__.insert(), values)
        except IntegrityError:
            iid = values.get("identity_id")
            if iid is not None:
                saved = _identity_row(db, iid)
                saved.marker = _merge(saved.marker, values.get("marker"))
    db.flush()


# --- Background sync (leader only) ---


def import_from_valkey(db: Session, client) -> int:
    """Save markers from before revocations were kept in the database."""
    known = {iid for (iid,) in db.query(CredentialRevocation.identity_id).filter(_IS_IDENTITY).all()}
    added = 0
    for namespace in (REVOCATION_PREFIX, LEGACY_MCP_REVOCATION_PREFIX):
        prefix = f"{namespace}identity:"
        for key in client.scan_iter(match=f"{prefix}*", count=200):
            suffix = _text(key).removeprefix(prefix)
            if not suffix.isdecimal() or int(suffix) in known:
                continue
            marker = _text(client.get(key))
            if marker is not None and _insert_identity(db, int(suffix), marker):
                added += 1
            known.add(int(suffix))
    db.commit()
    return added


_IS_IDENTITY = CredentialRevocation.identity_id.isnot(None)


def sync(db: Session, client) -> int:
    """Publish the markers that Valkey lacks. Returns how many."""
    rows = db.query(CredentialRevocation.identity_id, CredentialRevocation.marker).filter(_IS_IDENTITY).all()
    # Do not keep a transaction open while waiting for Valkey.
    db.rollback()
    published = 0
    for start in range(0, len(rows), _BATCH):
        wanted = [(iid, _published(iid, marker)) for iid, marker in rows[start : start + _BATCH]]
        found = iter(client.mget([key for _, entries in wanted for key in entries]))
        for iid, entries in wanted:
            if [_text(next(found)) for _ in entries] != list(entries.values()):
                publish_identity(db, client, iid)
                published += 1
    return published


def prune(db: Session) -> None:
    """Forget sessions that have expired anyway."""
    db.query(CredentialRevocation).filter(CredentialRevocation.expires_at < utcnow()).delete(synchronize_session=False)
    db.commit()


def _loop() -> None:
    from ..core import valkey_client
    from ..core.database import SessionLocal

    imported = failing = False
    while True:
        leader.pause_while_lost()
        db = SessionLocal()
        try:
            prune(db)
            client = valkey_client._get_client()
            if client is None:
                raise ConnectionError("Valkey is not reachable")
            if not imported:
                import_from_valkey(db, client)
                imported = True
            if count := sync(db, client):
                logger.info("Published %d revocations that Valkey lacked", count)
            failing = False
        except Exception as exc:
            db.rollback()
            valkey_client._reset_client()
            if not failing:
                logger.warning("Revocations cannot be published, will keep trying: %s", exc)
            failing = True
        finally:
            db.close()
        time.sleep(SYNC_INTERVAL_SECONDS)


def start_revocation_sync() -> threading.Thread | None:
    if os.environ.get("PYTEST_VERSION"):
        return None
    t = threading.Thread(target=_loop, daemon=True, name="revocation-sync")
    t.start()
    return t
