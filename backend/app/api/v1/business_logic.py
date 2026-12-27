"""Business-logic rules, application logins and events (``/business-logic/*``).

Rules and logins take effect on the next config apply, like the other policy-agent
bundle sections.
"""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ...models.business_logic import LogicEvent, LogicLogin, LogicRule
from ...schemas.business_logic import (
    LogicEventResponse,
    LogicExemption,
    LogicExemptionCheck,
    LogicLoginCreate,
    LogicLoginResponse,
    LogicPages,
    LogicRuleCreate,
    LogicRuleResponse,
    LogicRuleUsage,
)
from ...services import business_logic as svc
from ...services import business_logic_advice as advice
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


def _responses(db: Session, rules: list[LogicRule]) -> list[LogicRuleResponse]:
    warnings = svc.coverage(db, rules)
    counts = svc.recent_counts(db)
    return [
        LogicRuleResponse.model_validate(r).model_copy(
            update={"warnings": warnings.get(r.id, []), "events_24h": counts.get(r.id, 0)}
        )
        for r in rules
    ]


def _values(db: Session, body: LogicRuleCreate, rule_id: int | None = None) -> dict:
    clash = db.query(LogicRule).filter(LogicRule.name == body.name, LogicRule.id != (rule_id or 0)).first()
    if clash:
        raise HTTPException(status_code=409, detail="A business-logic rule with this name already exists")
    data = body.model_dump()
    data["exempt_expression"] = (body.exempt_expression or "").strip() or None
    try:
        svc.check_logins(db, body)
        data["exempt_ast"] = svc.parse_exemption(db, data["exempt_expression"])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return data


@router.get("/business-logic/rules", response_model=list[LogicRuleResponse])
def list_business_logic_rules(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return _responses(db, db.query(LogicRule).order_by(LogicRule.id).all())


@router.post("/business-logic/rules", response_model=LogicRuleResponse)
def create_business_logic_rule(
    body: LogicRuleCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    rule = LogicRule(**_values(db, body))
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return _responses(db, [rule])[0]


@router.put("/business-logic/rules/{rule_id}", response_model=LogicRuleResponse)
def update_business_logic_rule(
    rule_id: int,
    body: LogicRuleCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Replace a rule. Send every field: one left out goes back to its default."""
    rule = db.get(LogicRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Business-logic rule not found")
    for key, value in _values(db, body, rule_id).items():
        setattr(rule, key, value)
    db.commit()
    db.refresh(rule)
    return _responses(db, [rule])[0]


@router.delete("/business-logic/rules/{rule_id}")
def delete_business_logic_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    rule = db.get(LogicRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Business-logic rule not found")
    db.delete(rule)
    db.commit()
    return {"status": "ok"}


@router.post("/business-logic/validate-exemption", response_model=LogicExemptionCheck)
def validate_business_logic_exemption(
    body: LogicExemption,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Whether a rule could be saved with this expression as its exemption."""
    try:
        svc.parse_exemption(db, body.expression)
    except ValueError as exc:
        return LogicExemptionCheck(ok=False, error=str(exc))
    return LogicExemptionCheck(ok=True)


@router.get("/business-logic/rules/{rule_id}/usage", response_model=LogicRuleUsage)
def get_business_logic_rule_usage(
    rule_id: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    """How many different identifiers users usually ask for under an
    ``enumeration`` rule, and limits that would fit."""
    rule = db.get(LogicRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Business-logic rule not found")
    return advice.rule_usage(rule)


@router.get("/business-logic/pages", response_model=LogicPages)
def list_business_logic_pages(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    """Endpoints that take an identifier and have no rule for it yet, from API
    discovery."""
    return advice.pages_with_ids(db)


def _login_responses(db: Session, logins: list[LogicLogin]) -> list[LogicLoginResponse]:
    seen = svc.logins_seen(db)
    return [
        LogicLoginResponse.model_validate(login).model_copy(
            update={"seen": seen.get(login.id, {}), "used_by": [r.name for r in svc.rules_using(db, login.id)]}
        )
        for login in logins
    ]


def _check_login_name(db: Session, name: str, login_id: int = 0) -> None:
    if db.query(LogicLogin).filter(LogicLogin.name == name, LogicLogin.id != login_id).first():
        raise HTTPException(status_code=409, detail="A login with this name already exists")


@router.get("/business-logic/logins", response_model=list[LogicLoginResponse])
def list_business_logic_logins(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    """The applications' own login forms, and when each was last seen to work."""
    return _login_responses(db, db.query(LogicLogin).order_by(LogicLogin.id).all())


@router.post("/business-logic/logins", response_model=LogicLoginResponse)
def create_business_logic_login(
    body: LogicLoginCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    _check_login_name(db, body.name)
    login = LogicLogin(**body.model_dump())
    db.add(login)
    db.commit()
    db.refresh(login)
    return _login_responses(db, [login])[0]


@router.put("/business-logic/logins/{login_id}", response_model=LogicLoginResponse)
def update_business_logic_login(
    login_id: int,
    body: LogicLoginCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Replace a login. Send every field: one left out goes back to its default."""
    login = db.get(LogicLogin, login_id)
    if login is None:
        raise HTTPException(status_code=404, detail="Login not found")
    _check_login_name(db, body.name, login_id)
    if reason := svc.login_change_breaks(db, login_id, body):
        raise HTTPException(status_code=409, detail=f"Cannot save: {reason}")
    for key, value in body.model_dump().items():
        setattr(login, key, value)
    db.commit()
    db.refresh(login)
    return _login_responses(db, [login])[0]


@router.delete("/business-logic/logins/{login_id}")
def delete_business_logic_login(
    login_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    login = db.get(LogicLogin, login_id)
    if login is None:
        raise HTTPException(status_code=404, detail="Login not found")
    if reason := svc.login_change_breaks(db, login_id, None):
        raise HTTPException(status_code=409, detail=f"Cannot delete: {reason}")
    db.delete(login)
    db.commit()
    return {"status": "ok"}


@router.get("/business-logic/events", response_model=list[LogicEventResponse])
def list_business_logic_events(
    rule_id: int | None = None,
    identity: str | None = Query(None, max_length=256),
    unique_id: str | None = Query(None, max_length=128),
    action: Literal["log", "challenge", "block"] | None = None,
    since: datetime | None = None,
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Requests that broke a rule, newest first."""
    q = db.query(LogicEvent).filter(LogicEvent.login_id.is_(None))
    if rule_id is not None:
        q = q.filter(LogicEvent.rule_id == rule_id)
    if identity:
        q = q.filter(LogicEvent.identity == identity)
    if unique_id:
        q = q.filter(LogicEvent.unique_id == unique_id)
    if action:
        q = q.filter(LogicEvent.action == action)
    if since is not None:
        if since.tzinfo is not None:
            since = since.astimezone(UTC).replace(tzinfo=None)
        q = q.filter(LogicEvent.captured_at >= since)
    return q.order_by(LogicEvent.captured_at.desc(), LogicEvent.id.desc()).limit(limit).all()
