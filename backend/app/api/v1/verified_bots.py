from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...models.models import VerifiedBot
from ...schemas.verified_bots import (
    VerifiedBotCreate,
    VerifiedBotResponse,
    VerifiedBotSaveResponse,
    VerifiedBotTestRequest,
    VerifiedBotUpdate,
)
from ...services import verified_bots as vb
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


def _normalize(data: dict[str, Any]) -> dict[str, Any]:
    try:
        if data.get("user_agent_patterns") is not None:
            data["user_agent_patterns"] = [vb.validate_ua_pattern(p) for p in data["user_agent_patterns"]]
        if data.get("rdns_suffixes") is not None:
            data["rdns_suffixes"] = sorted({vb.validate_rdns_suffix(s) for s in data["rdns_suffixes"]})
        if data.get("signature_agents") is not None:
            data["signature_agents"] = sorted({vb.validate_signature_agent(s) for s in data["signature_agents"]})
        if data.get("feed_catalog_ids") is not None:
            data["feed_catalog_ids"] = vb.validate_feed_ids(data["feed_catalog_ids"])
    except vb.VerifiedBotError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return data


def _require_method(bot: VerifiedBot) -> None:
    if not (bot.user_agent_patterns or bot.signature_agents):
        raise HTTPException(status_code=422, detail="Set at least one User-Agent pattern or signature agent")
    if not (bot.feed_catalog_ids or bot.rdns_suffixes or bot.signature_agents):
        raise HTTPException(
            status_code=422, detail="Set at least one verification method (IP feed, rDNS suffix or signature agent)"
        )


def _saved(db: Session, bot: VerifiedBot, enabling: bool) -> dict[str, Any]:
    feeds = vb.ensure_feeds(db, bot) if enabling else []
    db.refresh(bot)
    out = VerifiedBotResponse.model_validate(bot).model_dump()
    out["feeds"] = feeds
    return out


@router.get("/verified-bots", response_model=list[VerifiedBotResponse])
def list_verified_bots(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return db.query(VerifiedBot).order_by(VerifiedBot.id).all()


@router.post("/verified-bots", response_model=VerifiedBotSaveResponse)
def create_verified_bot(
    body: VerifiedBotCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    if db.query(VerifiedBot).filter(VerifiedBot.slug == body.slug).first():
        raise HTTPException(status_code=409, detail=f"A verified bot with slug '{body.slug}' already exists")
    bot = VerifiedBot(**_normalize(body.model_dump()), source="custom")
    _require_method(bot)
    db.add(bot)
    db.commit()
    return _saved(db, bot, bool(bot.enabled))


@router.put("/verified-bots/{bot_id}", response_model=VerifiedBotSaveResponse)
def update_verified_bot(
    bot_id: int,
    body: VerifiedBotUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    bot = db.get(VerifiedBot, bot_id)
    if not bot:
        raise HTTPException(status_code=404, detail="Verified bot not found")
    data = body.model_dump(exclude_unset=True)
    if bot.source == "core":
        locked = sorted(k for k in data if k not in vb.CORE_EDITABLE_FIELDS)
        if locked:
            raise HTTPException(
                status_code=422, detail=f"Core bots only allow enabled and notes to change (got {', '.join(locked)})"
            )
    for k, v in _normalize(data).items():
        setattr(bot, k, v)
    _require_method(bot)
    db.commit()
    # Also when it is on already: this is how a list that could not be loaded is tried again.
    return _saved(db, bot, bool(bot.enabled) and ("enabled" in data or "feed_catalog_ids" in data))


@router.delete("/verified-bots/{bot_id}")
def delete_verified_bot(bot_id: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    bot = db.get(VerifiedBot, bot_id)
    if not bot:
        raise HTTPException(status_code=404, detail="Verified bot not found")
    if bot.source == "core":
        raise HTTPException(status_code=422, detail="Core bots cannot be deleted; disable them instead")
    db.delete(bot)
    db.commit()
    return {"status": "ok"}


@router.post("/verified-bots/test")
def test_verified_bot(
    body: VerifiedBotTestRequest, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    """Which bot would a request match, and does it pass the IP-feed / rDNS
    checks? ``verdict`` is ``verified``, ``failed`` or ``unknown`` (a check could
    not be made). Web Bot Auth signatures are only verified by the policy agent."""
    try:
        return vb.check_request(db, body.user_agent, body.ip, body.headers, body.include_disabled)
    except vb.VerifiedBotError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
