"""CrowdSec integration settings, connectivity tests, and agent debug proxy."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...services import crowdsec as crowdsec_svc
from ...services.crowdsec_secrets import SECRET_MASK
from ...services.stick_tables import _agent_get
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()
logger = logging.getLogger(__name__)


def _require_crowdsec_feature(db: Session = Depends(get_db)):
    """Abort with 403 when Systems → Feature Flags has CrowdSec off."""
    if not crowdsec_svc.feature_enabled(db):
        raise HTTPException(
            status_code=403,
            detail="CrowdSec feature is not enabled. Enable it under System → Feature Flags.",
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


@router.get("/crowdsec/status")
def crowdsec_status(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
    __=Depends(_require_crowdsec_feature),
) -> dict[str, Any]:
    data = _agent_get("/debug/crowdsec")
    if data is None:
        raise HTTPException(
            status_code=503,
            detail="Policy agent CrowdSec debug endpoint unavailable",
        )
    return data


@router.get("/crowdsec/decisions")
def crowdsec_decisions(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
    __=Depends(_require_crowdsec_feature),
) -> dict[str, Any]:
    data = _agent_get("/debug/crowdsec")
    if data is None:
        raise HTTPException(
            status_code=503,
            detail="Policy agent CrowdSec debug endpoint unavailable",
        )
    return {
        "enabled": data.get("enabled", False),
        "decisions": data.get("decisions") or [],
        "decision_counts": data.get("decision_counts") or {},
    }
