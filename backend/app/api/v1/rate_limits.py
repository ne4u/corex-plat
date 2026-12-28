from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ...models.routing import RateLimit
from ...schemas.rate_limits import RateLimitCreate, RateLimitReorder, RateLimitResponse, RateLimitUpdate
from ...schemas.security_rules import SecurityRuleValidateRequest, SecurityRuleValidateResponse
from ...services.rate_limits import (
    check_expression,
    create_rate_limit,
    current_syntax,
    delete_rate_limit,
    list_rate_limits,
    reorder_rate_limits,
    update_rate_limit,
)
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


def _response(db: Session, limit: RateLimit) -> RateLimitResponse:
    """A rate limit, with the expression in the syntax that the editor reads."""
    shown = RateLimitResponse.model_validate(limit)
    return shown.model_copy(update={"expression": current_syntax(db, limit.expression)})


def _check_name(db: Session, name: str | None, rid: int | None) -> None:
    if name and db.query(RateLimit.id).filter(RateLimit.name == name, RateLimit.id != rid).first():
        raise HTTPException(status_code=409, detail="A rate limit with this name already exists")


@contextmanager
def _writes(db: Session, name: str | None, rid: int | None = None) -> Iterator[None]:
    """Says why a rate limit cannot be written."""
    _check_name(db, name, rid)
    try:
        yield
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except IntegrityError:
        db.rollback()
        # Another request may have taken the name in the meantime.
        _check_name(db, name, rid)
        raise


@router.get("/rate-limits", response_model=list[RateLimitResponse])
def list_rate_limits_endpoint(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return [_response(db, limit) for limit in list_rate_limits(db)]


@router.post("/rate-limits", response_model=RateLimitResponse)
def create_rate_limit_endpoint(
    r_in: RateLimitCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _writes(db, r_in.name):
        return _response(db, create_rate_limit(db, r_in))


@router.post("/rate-limits/validate", response_model=SecurityRuleValidateResponse)
def validate_rate_limit(
    payload: SecurityRuleValidateRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Check the expression of an advanced rate limit without saving it."""
    if not payload.expression.strip():
        return SecurityRuleValidateResponse(ok=True)
    try:
        return SecurityRuleValidateResponse(ok=True, ast=check_expression(db, payload.expression))
    except ValueError as e:
        return SecurityRuleValidateResponse(ok=False, error=str(e))


@router.put("/rate-limits/reorder")
def reorder_rate_limits_endpoint(
    payload: RateLimitReorder,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    reorder_rate_limits(db, payload.ordered_ids)
    return {"ok": True}


@router.put("/rate-limits/{rid}", response_model=RateLimitResponse)
def update_rate_limit_endpoint(
    rid: int,
    r_in: RateLimitUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _writes(db, r_in.name, rid):
        obj = update_rate_limit(db, rid, r_in)
    if not obj:
        raise HTTPException(status_code=404, detail="Rate limit not found")
    return _response(db, obj)


@router.delete("/rate-limits/{rid}")
def delete_rate_limit_endpoint(
    rid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if not delete_rate_limit(db, rid):
        raise HTTPException(status_code=404, detail="Rate limit not found")
    return {"status": "ok"}
