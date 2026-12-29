"""XDP host defense: settings, readiness and live status (System → Host Defense)."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...services import xdp_guard as xdp_svc
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()

Mode = Literal["off", "monitor", "enforce"]


class XdpSettingsUpdate(BaseModel):
    enabled: bool | None = None
    mode: Mode | None = None
    ja4t_mode: Mode | None = None
    ports: list[int] | None = Field(default=None, max_length=64)
    max_ttl_secs: int | None = None
    sample_rate: int | None = None
    mirror_rate_bans: bool | None = None
    mirror_crowdsec: bool | None = None
    cidr_lists: list[str] | None = None
    ja4t_lists: list[str] | None = None
    allow_cidrs: list[str] | None = None


@router.get("/xdp/status")
def xdp_status(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
) -> dict[str, Any]:
    return xdp_svc.get_xdp_status(db)


@router.get("/xdp/settings")
def get_xdp_settings(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
) -> dict[str, Any]:
    return xdp_svc.get_xdp_settings(db)


@router.put("/xdp/settings")
def update_xdp_settings(
    body: XdpSettingsUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
) -> dict[str, Any]:
    try:
        return xdp_svc.update_xdp_settings(db, body.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
