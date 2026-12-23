"""Human approvals for governed agent calls.

The data planes own the live state in Valkey (``corex_identity::approval``):
they create ``cx:gov:appr:{id}`` hashes and append the id to the
``cx:gov:appr:new`` stream. This module mirrors those requests into
``approval_requests``, applies human decisions back to the hash atomically,
and notifies the approval webhook with signed, single-use decision links.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import socket
import threading
import time
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from ..core import leader
from ..models.agent_governance import ApprovalRequest
from ..models.base import utcnow
from . import signed_tokens
from .settings import get_setting

logger = logging.getLogger(__name__)

STREAM_KEY = "cx:gov:appr:new"
REQUEST_PREFIX = "cx:gov:appr:"
GROUP = "corex-backend"
LINK_PURPOSE = "corex-approval-link"
OPEN_STATUSES = ("pending", "approved")
_ID_RE = re.compile(r"^apr_[0-9a-f]{1,60}$")

# KEYS[1] request hash. ARGV: new status, approver, now.
# Returns {result}: ok | missing | expired | <current status>.
DECIDE_LUA = """
local k = KEYS[1]
local st = redis.call('HGET', k, 'status')
if not st then return {'missing'} end
local exp = tonumber(redis.call('HGET', k, 'exp') or '0')
if st == 'pending' and exp > 0 and exp < tonumber(ARGV[3]) then
  redis.call('HSET', k, 'status', 'expired')
  return {'expired'}
end
if st ~= 'pending' then return {st} end
redis.call('HSET', k, 'status', ARGV[1], 'approver', ARGV[2], 'decided', ARGV[3])
return {'ok'}
"""


class ApprovalError(Exception):
    def __init__(self, code: str, message: str, status: int):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def valid_id(aid: str) -> bool:
    return bool(_ID_RE.match(aid or ""))


def _client():
    from ..core.valkey_client import _get_client

    try:
        return _get_client()
    except Exception:
        return None


def _ts(v: Any) -> datetime | None:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(n, UTC).replace(tzinfo=None) if n > 0 else None


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _apply_hash(row: ApprovalRequest, h: dict[str, str]) -> None:
    row.team_id = _int(h.get("team_id"))
    row.identity_id = _int(h.get("principal_id"))
    row.principal_chain = h.get("chain")
    row.plane = h.get("plane")
    row.target = h.get("target")
    row.args_hash = h.get("args_hash")
    row.args_preview = h.get("preview")
    row.reason = h.get("reason")
    row.expires_at = _ts(h.get("exp"))
    if row.created_at is None:
        row.created_at = _ts(h.get("created")) or utcnow()
    status = h.get("status") or "pending"
    if status == "pending" and row.expires_at and row.expires_at < utcnow():
        status = "expired"
    row.status = status
    row.uses = _int(h.get("uses")) or 0
    if h.get("approver") and not row.approver:
        row.approver = h.get("approver")
    if h.get("decided") and not row.decided_at:
        row.decided_at = _ts(h.get("decided"))


def mirror(db: Session, client, aid: str) -> tuple[ApprovalRequest | None, bool]:
    """Upsert one request from its Valkey hash. Returns (row, created)."""
    if not valid_id(aid):
        return None, False
    row = db.get(ApprovalRequest, aid)
    h = client.hgetall(REQUEST_PREFIX + aid) if client is not None else {}
    if not h:
        if row is not None and row.status == "pending" and row.expires_at and row.expires_at < utcnow():
            row.status = "expired"
        return row, False
    created = row is None
    if created:
        row = ApprovalRequest(id=aid)
        db.add(row)
    _apply_hash(row, h)
    return row, created


RECLAIM_IDLE_MS = 60_000


def _consumer() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"


def _ensure_group(client) -> None:
    try:
        client.xgroup_create(STREAM_KEY, GROUP, id="0", mkstream=True)
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def ingest(db: Session, client=None, count: int = 500) -> list[ApprovalRequest]:
    """Consume new requests from the stream; returns rows created now."""
    client = client if client is not None else _client()
    if client is None:
        return []
    _ensure_group(client)
    created: list[ApprovalRequest] = []
    consumer = _consumer()
    batches: list[list] = []
    try:
        # Entries a crashed worker read but never acknowledged.
        claimed = client.xautoclaim(STREAM_KEY, GROUP, consumer, RECLAIM_IDLE_MS, "0-0", count=count)
        batches.append(list(claimed[1]) if claimed and len(claimed) > 1 else [])
    except Exception as exc:
        logger.debug("approval stream reclaim skipped: %s", exc)
    for _stream, entries in client.xreadgroup(GROUP, consumer, {STREAM_KEY: ">"}, count=count) or []:
        batches.append(list(entries))
    acks: list[str] = []
    for entries in batches:
        for entry_id, fields in entries:
            acks.append(entry_id)
            row, is_new = mirror(db, client, (fields or {}).get("id", ""))
            if row is not None and is_new:
                created.append(row)
    db.commit()
    if acks:
        client.xack(STREAM_KEY, GROUP, *acks)
    for row in created:
        try:
            send_webhook(db, row)
        except Exception as exc:
            logger.warning("approval webhook for %s failed: %s", row.id, exc)
    return created


def refresh_open(db: Session, client=None) -> int:
    """Pick up consumption / expiry of open requests from Valkey."""
    client = client if client is not None else _client()
    rows = db.query(ApprovalRequest).filter(ApprovalRequest.status.in_(OPEN_STATUSES)).limit(1000).all()
    changed = 0
    for row in rows:
        before = (row.status, row.uses)
        mirror(db, client, row.id)
        if (row.status, row.uses) != before:
            changed += 1
    db.commit()
    return changed


def sync(db: Session, client=None) -> None:
    client = client if client is not None else _client()
    if client is None:
        return
    ingest(db, client)
    refresh_open(db, client)


def decide(
    db: Session,
    aid: str,
    *,
    approve: bool,
    approver: str,
    note: str | None = None,
    client=None,
) -> ApprovalRequest:
    if not valid_id(aid):
        raise ApprovalError("not_found", "approval request not found", 404)
    client = client if client is not None else _client()
    if client is None:
        raise ApprovalError("unavailable", "approval store (Valkey) is unavailable", 503)
    status = "approved" if approve else "denied"
    res = client.eval(DECIDE_LUA, 1, REQUEST_PREFIX + aid, status, approver, int(time.time()))
    result = (res or ["missing"])[0]
    row, _ = mirror(db, client, aid)
    if result == "missing" or row is None:
        db.commit()
        raise ApprovalError("not_found", "approval request not found", 404)
    if result != "ok":
        db.commit()
        raise ApprovalError(result, f"approval request is {result}", 409)
    row.approver = approver
    row.decided_at = utcnow()
    row.decision_note = note
    db.commit()
    return row


# --- Webhook ---


def issue_link(aid: str, action: str, ttl_secs: int) -> str:
    return signed_tokens.issue(LINK_PURPOSE, {"aid": aid, "act": action}, ttl_secs)


def _link_error(exc: signed_tokens.SignedTokenError) -> ApprovalError:
    return ApprovalError("invalid_link", f"decision link {exc.code}", 400 if exc.code != "unrecorded" else 503)


def verify_link(token: str) -> tuple[str, str, dict[str, Any]]:
    """Check a decision link without spending it; call :func:`spend_link`
    once the decision is applied, so a failed decision can be retried."""
    try:
        payload = signed_tokens.verify(
            LINK_PURPOSE,
            token,
            check=lambda p: valid_id(str(p.get("aid"))) and p.get("act") in ("approve", "deny"),
            single_use=False,
        )
        if signed_tokens.was_used(str(payload.get("jti"))):
            raise signed_tokens.SignedTokenError("used")
    except signed_tokens.SignedTokenError as exc:
        raise _link_error(exc) from exc
    return str(payload["aid"]), str(payload["act"]), payload


def spend_link(payload: dict[str, Any]) -> None:
    remaining = int(payload.get("exp", 0)) - int(time.time())
    try:
        signed_tokens.mark_used(str(payload.get("jti")), max(remaining, 1))
    except signed_tokens.SignedTokenError:
        # The decision is applied; a replay can no longer change the request.
        logger.warning("decision link use for %s not recorded", payload.get("aid"))


def view(row: ApprovalRequest) -> dict[str, Any]:
    def iso(d: datetime | None) -> str | None:
        return d.replace(tzinfo=UTC).isoformat() if d else None

    status = row.status or "pending"
    if status == "pending" and row.expires_at and row.expires_at < utcnow():
        status = "expired"
    return {
        "id": row.id,
        "team_id": row.team_id,
        "identity_id": row.identity_id,
        "principal_chain": row.principal_chain,
        "plane": row.plane,
        "target": row.target,
        "args_preview": row.args_preview,
        "reason": row.reason,
        "status": status,
        "approver": row.approver,
        "decision_note": row.decision_note,
        "uses": row.uses,
        "created_at": iso(row.created_at),
        "decided_at": iso(row.decided_at),
        "expires_at": iso(row.expires_at),
    }


def sign_webhook(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def webhook_payload(db: Session, row: ApprovalRequest) -> dict[str, Any]:
    base = (get_setting(db, "agent_approval_link_base_url", "") or "").rstrip("/")
    remaining = int((row.expires_at - utcnow()).total_seconds()) if row.expires_at else 900
    ttl = max(60, remaining)
    path = "/api/v1/agents/approvals/decide"
    actions = {}
    for action in ("approve", "deny"):
        token = issue_link(row.id, action, ttl)
        actions[action] = {"method": "POST", "path": path, "url": f"{base}{path}" if base else None, "token": token}
    return {"event": "approval.requested", "approval": view(row), "actions": actions}


def send_webhook(db: Session, row: ApprovalRequest) -> bool:
    url = (get_setting(db, "agent_approval_webhook_url", "") or "").strip()
    if not url:
        return False
    from .ai_secrets import load_secret
    from .mcp_upstream.ssrf import is_url_safe

    safe, reason = is_url_safe(url)
    if not safe:
        logger.warning("approval webhook URL blocked: %s", reason)
        return False
    secret = load_secret(get_setting(db, "agent_approval_webhook_secret", "") or "") or ""
    body = json.dumps(webhook_payload(db, row), separators=(",", ":"), sort_keys=True).encode()
    ts = str(int(time.time()))
    import httpx

    resp = httpx.post(
        url,
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Corex-Event": "approval.requested",
            "X-Corex-Timestamp": ts,
            "X-Corex-Signature": sign_webhook(secret, ts, body),
        },
        timeout=5.0,
        follow_redirects=False,
    )
    if resp.status_code >= 400:
        logger.warning("approval webhook returned %s for %s", resp.status_code, row.id)
        return False
    return True


# --- Background sync (leader only) ---

SYNC_INTERVAL_SECONDS = float(os.environ.get("AGENT_APPROVAL_SYNC_INTERVAL_SECONDS", "2"))


def _loop() -> None:
    from ..core.database import SessionLocal

    while True:
        time.sleep(SYNC_INTERVAL_SECONDS)
        leader.pause_while_lost()
        db = SessionLocal()
        try:
            sync(db)
        except Exception as exc:
            logger.debug("approval sync failed: %s", exc)
            db.rollback()
        finally:
            db.close()


def start_approval_sync() -> threading.Thread | None:
    if os.environ.get("PYTEST_VERSION"):
        return None
    t = threading.Thread(target=_loop, daemon=True, name="agent-approval-sync")
    t.start()
    return t
