"""CrowdSec integration settings, connectivity tests, and agent debug proxy."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...services import crowdsec as crowdsec_svc
from ...services.crowdsec_secrets import SECRET_MASK
from ...services.stick_tables import _agent_get
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()
logger = logging.getLogger(__name__)


def _require_crowdsec_feature(db: Session = Depends(get_db)):
    """Abort with 403 when Global Options → Features has CrowdSec off."""
    if not crowdsec_svc.feature_enabled(db):
        raise HTTPException(
            status_code=403,
            detail="CrowdSec feature is not enabled. Enable it under Global Options → Features.",
        )


class CrowdsecSettings(BaseModel):
    enabled: bool = False
    lapi_url: str = ""
    api_key_configured: bool = False
    tls_verify: bool = True
    scopes: list[str] = Field(default_factory=lambda: ["ip", "range"])
    cti_api_key_configured: bool = False
    cti_enabled: bool = False


class CrowdsecSettingsUpdate(BaseModel):
    enabled: bool | None = None
    lapi_url: str | None = None
    api_key: str | None = None
    tls_verify: bool | None = None
    scopes: list[str] | None = None
    cti_api_key: str | None = None
    cti_enabled: bool | None = None


class CrowdsecTestRequest(BaseModel):
    lapi_url: str | None = None
    api_key: str | None = None
    tls_verify: bool | None = None


class CrowdsecCtiTestRequest(BaseModel):
    cti_api_key: str | None = None
    sample_ip: str = "1.1.1.1"


@router.get("/crowdsec/settings", response_model=CrowdsecSettings)
def get_crowdsec_settings(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
    __=Depends(_require_crowdsec_feature),
):
    return CrowdsecSettings(**crowdsec_svc.get_crowdsec_settings(db))


@router.put("/crowdsec/settings", response_model=CrowdsecSettings)
def update_crowdsec_settings(
    body: CrowdsecSettingsUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
    __=Depends(_require_crowdsec_feature),
):
    try:
        updated = crowdsec_svc.update_crowdsec_settings(
            db, body.model_dump(exclude_unset=True)
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return CrowdsecSettings(**updated)


@router.post("/crowdsec/test")
def test_crowdsec_lapi(
    body: CrowdsecTestRequest | None = None,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
    __=Depends(_require_crowdsec_feature),
):
    payload = body or CrowdsecTestRequest()
    result = crowdsec_svc.test_lapi(
        db,
        lapi_url=payload.lapi_url,
        api_key=payload.api_key if payload.api_key != SECRET_MASK else None,
        tls_verify=payload.tls_verify,
    )
    return result


@router.post("/crowdsec/test-cti")
def test_crowdsec_cti(
    body: CrowdsecCtiTestRequest | None = None,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
    __=Depends(_require_crowdsec_feature),
):
    payload = body or CrowdsecCtiTestRequest()
    result = crowdsec_svc.test_cti(
        db,
        cti_api_key=payload.cti_api_key if payload.cti_api_key != SECRET_MASK else None,
        sample_ip=payload.sample_ip or "1.1.1.1",
    )
    return result


def _live(query: dict[str, str] | None = None) -> dict[str, Any]:
    suffix = f"?{urlencode(query)}" if query else ""
    data = _agent_get(f"/debug/crowdsec{suffix}")
    if data is None:
        raise HTTPException(
            status_code=503,
            detail="Policy agent CrowdSec debug endpoint unavailable",
        )
    return data


@router.get("/crowdsec/status")
def crowdsec_status(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
    __=Depends(_require_crowdsec_feature),
) -> dict[str, Any]:
    """How the policy agent is doing. The decisions have an endpoint of their own."""
    # An agent that does not know the parameter sends them all the same.
    return {key: value for key, value in _live({"decisions": "0"}).items() if key != "decisions"}


@router.get("/crowdsec/decisions")
def crowdsec_decisions(
    q: str = Query(default="", max_length=200, description="An address, or part of a value, scenario or origin"),
    decision_type: str = Query(default="", alias="type", max_length=50),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
    __=Depends(_require_crowdsec_feature),
) -> dict[str, Any]:
    """The first decisions that match, and how many there are."""
    data = _live({key: value for key, value in (("q", q.strip()), ("type", decision_type.strip())) if value})
    return {
        "enabled": data.get("enabled", False),
        "decisions": data.get("decisions") or [],
        "decision_counts": data.get("decision_counts") or {},
    }
