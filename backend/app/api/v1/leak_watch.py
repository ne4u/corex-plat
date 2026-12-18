"""Response leak-watch settings (``/leak-watch/*``).

Settings take effect on the next config apply, like the other policy-agent
bundle sections.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...services import policy_agent as pa
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


class LeakWatchSettings(BaseModel):
    enabled: bool | None = None
    phrases: list[str] | None = None
    phrases_icase: bool | None = None
    detectors: list[str] | None = None
    listener_ids: list[int] | None = None
    action: str | None = None
    deny_status: int | None = None
    max_decoded: int | None = None
    context_bytes: int | None = None


@router.get("/leak-watch/settings")
def get_leak_watch_settings(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return {**pa.get_leak_watch_settings(db), "available_detectors": list(pa.LEAK_WATCH_DETECTORS)}


@router.put("/leak-watch/settings")
def update_leak_watch_settings(
    body: LeakWatchSettings,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        result = pa.update_leak_watch_settings(db, body.model_dump(exclude_none=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {**result, "available_detectors": list(pa.LEAK_WATCH_DETECTORS)}
