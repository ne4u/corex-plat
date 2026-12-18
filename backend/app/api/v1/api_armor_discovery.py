"""API discovery and posture routes (``/api-armor/discovery/*``)."""

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...models.api_armor import ApiEndpoint, ApiFinding
from ...models.base import utcnow
from ...services import api_discovery as disc
from ...services import api_discovery_posture as posture
from ..deps import get_current_user, get_db, rate_limit, require_write

logger = logging.getLogger(__name__)
router = APIRouter()


class DiscoverySettings(BaseModel):
    enabled: bool | None = None
    scope: str | None = None
    max_endpoints: int | None = None
    flush_secs: int | None = None
    cardinality_threshold: int | None = None
    pii_request: bool | None = None
    pii_response: bool | None = None
    pii_sample_rate: float | None = None
    pii_max_bytes: int | None = None
    retention_days: int | None = None
    dormant_days: int | None = None


class AckBody(BaseModel):
    note: str | None = None
    status: str = "ack"  # ack | open


def _endpoint_row(ep: ApiEndpoint) -> dict[str, Any]:
    pii = [
        {"class": k.partition("|")[0], "location": k.partition("|")[2], **v} for k, v in sorted((ep.pii or {}).items())
    ]
    return {
        "id": ep.id,
        "host": ep.host,
        "method": ep.method,
        "path": ep.path_template,
        "listener_id": ep.listener_id,
        "backend_id": ep.backend_id,
        "request_count": ep.request_count,
        "denied_count": ep.denied_count,
        "status_counts": ep.status_counts or {},
        "auth_counts": ep.auth_counts or {},
        "auth_status_counts": ep.auth_status_counts or {},
        "content_types": ep.content_types or {},
        "policy_ids": ep.policy_ids or [],
        "pii": pii,
        "state": ep.state,
        "first_seen": ep.first_seen.isoformat() if ep.first_seen else None,
        "last_seen": ep.last_seen.isoformat() if ep.last_seen else None,
        "last_2xx_at": ep.last_2xx_at.isoformat() if ep.last_2xx_at else None,
    }


def _finding_row(f: ApiFinding) -> dict[str, Any]:
    return {
        "id": f.id,
        "endpoint_id": f.endpoint_id,
        "kind": f.kind,
        "severity": f.severity,
        "subject": f.subject,
        "details": f.details or {},
        "status": f.status,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
        "resolved_at": f.resolved_at.isoformat() if f.resolved_at else None,
        "acked_by": f.acked_by,
        "ack_note": f.ack_note,
    }


@router.get("/api-armor/discovery/settings")
def get_discovery_settings(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return disc.get_discovery_settings(db)


@router.put("/api-armor/discovery/settings")
def update_discovery_settings(
    body: DiscoverySettings,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        result = disc.update_discovery_settings(db, body.model_dump(exclude_none=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        from ...core.valkey_client import holds_leader_lock

        if holds_leader_lock():
            posture.sync_discovery_ingest(db)
    except Exception as exc:
        logger.warning("API discovery ingest sync after settings update failed: %s", exc)
    return result


@router.get("/api-armor/discovery/endpoints")
def list_endpoints(
    q: str | None = Query(None, description="substring of host or path"),
    method: str | None = None,
    host: str | None = None,
    state: str | None = None,
    sort: str = Query("last_seen", pattern="^(last_seen|requests|path)$"),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    query = db.query(ApiEndpoint)
    if q:
        like = f"%{q}%"
        query = query.filter((ApiEndpoint.path_template.ilike(like)) | (ApiEndpoint.host.ilike(like)))
    if method:
        query = query.filter(ApiEndpoint.method == method.upper())
    if host:
        query = query.filter(ApiEndpoint.host == host.lower())
    if state:
        query = query.filter(ApiEndpoint.state == state)
    total = query.count()
    order = {
        "last_seen": ApiEndpoint.last_seen.desc(),
        "requests": ApiEndpoint.request_count.desc(),
        "path": ApiEndpoint.path_template.asc(),
    }[sort]
    rows = query.order_by(order, ApiEndpoint.id).offset(offset).limit(limit).all()
    return {"total": total, "items": [_endpoint_row(r) for r in rows]}


@router.put("/api-armor/discovery/endpoints/{endpoint_id}/state")
def set_endpoint_state(
    endpoint_id: int,
    state: str = Query(..., pattern="^(active|ignored)$"),
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    ep = db.get(ApiEndpoint, endpoint_id)
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    ep.state = state
    db.commit()
    return _endpoint_row(ep)


@router.get("/api-armor/discovery/diff")
def discovery_diff(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return posture.compute_diff(db)


@router.get("/api-armor/discovery/findings")
def list_findings(
    status: str | None = Query(None, pattern="^(open|ack|resolved)$"),
    kind: str | None = None,
    severity: str | None = None,
    limit: int = Query(500, ge=1, le=2000),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    query = db.query(ApiFinding)
    if status:
        query = query.filter(ApiFinding.status == status)
    if kind:
        query = query.filter(ApiFinding.kind == kind)
    if severity:
        query = query.filter(ApiFinding.severity == severity)
    rows = query.order_by(ApiFinding.last_seen.desc(), ApiFinding.id).limit(limit).all()
    rank = {s: i for i, s in enumerate(posture.SEVERITIES)}
    rows.sort(key=lambda f: -rank.get(f.severity, 0))
    counts: dict[str, int] = {}
    for f in db.query(ApiFinding).filter(ApiFinding.status == "open").all():
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {"open_by_severity": counts, "items": [_finding_row(f) for f in rows]}


@router.post("/api-armor/discovery/findings/{finding_id}/ack")
def ack_finding(
    finding_id: int,
    body: AckBody,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    f = db.get(ApiFinding, finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    if body.status not in ("ack", "open"):
        raise HTTPException(status_code=400, detail="status must be ack or open")
    if f.status == "resolved":
        raise HTTPException(status_code=409, detail="Finding is already resolved")
    f.status = body.status
    if body.status == "ack":
        f.acked_by = getattr(user, "username", None)
        f.acked_at = utcnow()
        f.ack_note = (body.note or "")[:500] or None
    else:
        f.acked_by = f.acked_at = f.ack_note = None
    db.commit()
    return _finding_row(f)


@router.post("/api-armor/discovery/analyze")
def run_analysis(db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    return posture.analyze(db)


@router.post("/api-armor/discovery/reset")
def reset_discovery(db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    posture.reset_discovery(db)
    return {"status": "ok"}


@router.get("/api-armor/discovery/openapi-skeleton")
def openapi_skeleton(
    scope: str = Query("shadow", pattern="^(shadow|all)$"),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """OpenAPI 3.0 skeleton for shadow endpoints (or everything observed)."""
    if scope == "shadow":
        ids = [row["id"] for row in posture.compute_diff(db)["shadow"]]
        endpoints = db.query(ApiEndpoint).filter(ApiEndpoint.id.in_(ids)).all() if ids else []
    else:
        endpoints = db.query(ApiEndpoint).filter(ApiEndpoint.request_count > 0).all()
    endpoints.sort(key=lambda e: (e.path_template, e.method))
    return posture.openapi_skeleton(endpoints)
