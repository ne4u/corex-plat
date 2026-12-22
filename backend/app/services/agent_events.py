"""Unified agent-governance audit trail.

Both planes log decisions keyed by the same principal fields; the existing
samplers hand matching lines here so ``agent_events`` holds one table for
HTTP (``policy-agent.log``, ``module = governance``) and MCP
(``events.ndjson`` lines carrying a governance ``decision``). A W3C
``traceparent`` trace id joins the two when an agent sends one.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ..models.agent_governance import AgentEvent

logger = logging.getLogger(__name__)

RETENTION_DAYS = 30
_MAX_STR = 512


def _s(v: Any, limit: int = _MAX_STR) -> str | None:
    if v is None or v == "":
        return None
    return str(v)[:limit]


def _i(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _chain(v: Any) -> list[dict[str, Any]] | None:
    if not isinstance(v, list) or not v:
        return None
    out = []
    for a in v[:16]:
        if isinstance(a, dict) and a.get("sub"):
            out.append({"sub": str(a["sub"])[:200], "iid": _i(a.get("iid"))})
    return out or None


def _budget(v: Any) -> list[dict[str, Any]] | None:
    return v[:16] if isinstance(v, list) and v else None


def _ts(v: Any) -> datetime:
    if isinstance(v, (int, float)) and v > 0:
        return datetime.fromtimestamp(v, UTC).replace(tzinfo=None)
    if isinstance(v, str):
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00")).astimezone(UTC).replace(tzinfo=None)
        except ValueError:
            pass
    return datetime.now(UTC).replace(tzinfo=None)


def from_http_line(line: str) -> AgentEvent | None:
    """A policy-agent governance decision line, or None."""
    if '"governance"' not in line:
        return None
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict) or obj.get("module") != "governance":
        return None
    uri = str(obj.get("uri") or "")
    host = str(obj.get("host") or "")
    path = uri.split("?", 1)[0]
    status = _i(obj.get("status"))
    return AgentEvent(
        captured_at=_ts(obj.get("time")),
        plane="http",
        unique_id=_s(obj.get("unique_id"), 128),
        trace_id=_s(obj.get("trace_id"), 64),
        identity_id=_i(obj.get("principal_id")),
        identity_name=_s(obj.get("principal_name"), 200),
        team_id=_i(obj.get("team_id")),
        cred_kind=_s(obj.get("cred_kind"), 32),
        key_id=_s(obj.get("key_id"), 200),
        root_subject=_s(obj.get("root_subject"), 200),
        chain=_chain(obj.get("chain")),
        target=_s(f"{host}{path}" if host else path),
        scope=_s(obj.get("scope"), 200),
        decision=_s(obj.get("decision"), 64),
        approval_id=_s(obj.get("approval_id"), 64),
        budget=_budget(obj.get("budget")),
        status=status if status else None,
        detail={"client_ip": obj.get("client_ip"), "msg": obj.get("msg")},
    )


def _mcp_target(ev: dict[str, Any]) -> str | None:
    name = ev.get("tool") or ev.get("resource_uri") or ev.get("prompt")
    server = ev.get("server_name") or ev.get("server_id")
    if name and server:
        return f"mcp:{server}/{name}"
    return _s(name) or _s(ev.get("method"))


def from_mcp_event(ev: dict[str, Any]) -> AgentEvent | None:
    """An MCP gateway event that went through the governance gate, or None."""
    if not isinstance(ev, dict) or not ev.get("decision"):
        return None
    return AgentEvent(
        captured_at=_ts(ev.get("ts")),
        plane="mcp",
        unique_id=_s(ev.get("request_id"), 128),
        trace_id=_s(ev.get("trace_id"), 64),
        identity_id=_i(ev.get("identity_id")),
        identity_name=_s(ev.get("identity_name"), 200),
        team_id=_i(ev.get("team_id")),
        cred_kind=_s(ev.get("cred_kind"), 32),
        key_id=_s(ev.get("key_id"), 200),
        root_subject=_s(ev.get("root_subject"), 200),
        chain=_chain(ev.get("chain")),
        target=_s(_mcp_target(ev)),
        scope=_s(ev.get("scope"), 200),
        decision=_s(ev.get("decision"), 64),
        approval_id=_s(ev.get("approval_id"), 64),
        budget=_budget(ev.get("budget")),
        status=None,
        detail={"method": ev.get("method"), "action": ev.get("action"), "status": ev.get("status"),
                "error": _s(ev.get("error"))},
    )


def governance_enabled(db: Session) -> bool:
    try:
        from .agent_governance import governance_enabled as _enabled

        return _enabled(db)
    except Exception:
        return False


def prune(db: Session, days: int = RETENTION_DAYS) -> int:
    cutoff = (datetime.now(UTC) - timedelta(days=days)).replace(tzinfo=None)
    n = db.query(AgentEvent).filter(AgentEvent.captured_at < cutoff).delete(synchronize_session=False)
    return int(n or 0)


def view(e: AgentEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "captured_at": e.captured_at.replace(tzinfo=UTC).isoformat() if e.captured_at else None,
        "plane": e.plane,
        "unique_id": e.unique_id,
        "trace_id": e.trace_id,
        "identity_id": e.identity_id,
        "identity_name": e.identity_name,
        "team_id": e.team_id,
        "cred_kind": e.cred_kind,
        "key_id": e.key_id,
        "root_subject": e.root_subject,
        "chain": e.chain,
        "target": e.target,
        "scope": e.scope,
        "decision": e.decision,
        "approval_id": e.approval_id,
        "budget": e.budget,
        "status": e.status,
        "detail": e.detail,
    }
