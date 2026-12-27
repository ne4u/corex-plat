from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...models.models import SecurityRule
from ...schemas.security_rules import (
    SecurityRuleCheckRequest,
    SecurityRuleCreate,
    SecurityRuleReorder,
    SecurityRuleResponse,
    SecurityRuleUpdate,
    SecurityRuleValidateResponse,
)
from ...services.security_rules import check_rule, reorder_rules, validate_expression
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


def _check_name(db: Session, name: str, rule_id: int | None = None) -> None:
    if db.query(SecurityRule.id).filter(SecurityRule.name == name, SecurityRule.id != rule_id).first():
        raise HTTPException(status_code=409, detail="A security rule with this name already exists")


@router.get("/security-rules", response_model=list[SecurityRuleResponse])
def list_security_rules(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return db.query(SecurityRule).order_by(SecurityRule.priority).all()


@router.post("/security-rules", response_model=SecurityRuleResponse)
def create_security_rule(
    r: SecurityRuleCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        ast = check_rule(r.expression, r.action, db)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _check_name(db, r.name)
    max_priority = db.query(SecurityRule).order_by(SecurityRule.priority.desc()).first()
    priority = (max_priority.priority + 1) if max_priority else 0
    obj = SecurityRule(**r.model_dump(), priority=priority, expression_ast=ast)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/security-rules/reorder")
def reorder_security_rules(
    payload: SecurityRuleReorder,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    reorder_rules(db, payload.ordered_ids)
    return {"ok": True}


@router.post("/security-rules/validate", response_model=SecurityRuleValidateResponse)
def validate_security_rule(
    payload: SecurityRuleCheckRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    ok, ast, error = validate_expression(payload.expression, db)
    if ast and payload.action:
        try:
            check_rule(payload.expression, payload.action, db)
        except ValueError as e:
            ok, ast, error = False, None, str(e)
    return SecurityRuleValidateResponse(ok=ok, ast=ast, error=error)


@router.put("/security-rules/{rid}", response_model=SecurityRuleResponse)
def update_security_rule(
    rid: int,
    r_in: SecurityRuleUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(SecurityRule, rid)
    if not obj:
        raise HTTPException(status_code=404, detail="Security rule not found")
    data = r_in.model_dump(exclude_unset=True)
    # The form sends all of it. What was saved before must not block another
    # change, such as turning the rule off.
    expression = data.get("expression") or obj.expression
    action = data.get("action") or obj.action
    if (expression, action) != (obj.expression, obj.action):
        try:
            data["expression_ast"] = check_rule(expression, action, db)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    if data.get("name"):
        _check_name(db, data["name"], obj.id)
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/security-rules/{rid}")
def delete_security_rule(
    rid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(SecurityRule, rid)
    if not obj:
        raise HTTPException(status_code=404, detail="Security rule not found")
    db.delete(obj)
    db.commit()
    return {"ok": True}
