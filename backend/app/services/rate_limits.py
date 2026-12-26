from typing import Any

from sqlalchemy.orm import Session

from ..models.routing import RateLimit
from ..schemas.rate_limits import RateLimitCreate, RateLimitUpdate
from .business_logic import _nodes
from .haproxy_expr import haproxy_acl_to_ast
from .mcp_regex import validate_rust_compatible_regex
from .security_rules import (
    _ast_references_field,
    _ast_references_list,
    parse_expression,
    to_dnf,
    translate,
)

# -- Expressions of advanced rate limits --------------------------------------
# They have the syntax of Security Rules. Until 2026-12 they were HAProxy
# conditions such as ``{ method HEAD }``. Those keep working: rows, snapshots
# and backups can still hold them.

# The HAProxy translator takes these for values, in text that is not HAProxy's.
_NOT_VALUES = {
    "=", "==", "!=", "~", "!~", ">", "<", ">=", "<=", "&&", "||",
    "and", "or", "not", "in", "contains", "starts_with", "ends_with", "exists",
}


def expression_ast(expression: str | None) -> dict[str, Any] | None:
    """What an expression means, or None if it is neither syntax."""
    try:
        return parse_expression(expression or "")
    except ValueError:
        return haproxy_acl_to_ast(expression)


def _haproxy_ast(expression: str | None) -> dict[str, Any] | None:
    """What an expression means if it is a HAProxy condition, else None."""
    try:
        parse_expression(expression or "")
    except ValueError:
        return haproxy_acl_to_ast(expression)
    return None


def check_expression(db: Session, expression: str) -> dict[str, Any]:
    """The AST of an expression that a rate limit can use. Raises ValueError."""
    if expression.lstrip("! ").startswith("{"):
        raise ValueError(
            "This is an old HAProxy condition. A rate limit that has it already keeps working, "
            'but a new one needs the syntax of Security Rules, such as http.request.method = "HEAD".'
        )
    ast = parse_expression(expression)
    if translate(ast, db)[1] == "response":
        raise ValueError(
            "Rate limits run before there is a response, so an expression cannot use fields of the response. "
            "To count responses by status code, use the type Response Code."
        )
    # The agent refuses the whole bundle for a pattern that it cannot compile.
    for node in _nodes(ast):
        if node.get("op") in ("~", "!~"):
            error, _ = validate_rust_compatible_regex(str(node["value"]))
            if error:
                raise ValueError(f"Pattern {node['value']!r}: {error}")
    return ast


def _term(leaf: dict[str, Any]) -> str:
    negation = "not " if leaf.get("negated") else ""
    if leaf["type"] == "exists":
        return f"{negation}{leaf['field']} exists"
    value = leaf["value"]
    if isinstance(value, str):
        value = '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return f"{negation}{leaf['field']} {leaf['op']} {value}"


def _meaning(ast: dict[str, Any]) -> list[list[dict[str, Any]]]:
    return [[{k: v for k, v in leaf.items() if k != "negated" or v} for leaf in group] for group in to_dnf(ast)]


def current_syntax(db: Session, expression: str | None) -> str | None:
    """The expression, rewritten if it is a HAProxy condition that Security Rules can express exactly."""
    ast = _haproxy_ast(expression)
    # The translator knows some names of Security Rules too: that is a mistake in the new syntax.
    if ast is None or "http.request." in expression:
        return expression
    groups = _meaning(ast)
    if any(leaf.get("value") in _NOT_VALUES for group in groups for leaf in group):
        return expression
    rewritten = " or ".join(" and ".join(map(_term, group)) for group in groups)
    try:
        exact = _meaning(check_expression(db, rewritten)) == groups
    except ValueError:
        return expression
    return rewritten if exact else expression


def _expression_to_store(db: Session, expression: str | None, in_use: str | None = None) -> str | None:
    """``in_use`` is the expression that the rate limit works with so far."""
    if not expression or not expression.strip():
        return expression
    expression = current_syntax(db, expression)
    # The form always sends it. One that was saved before must not block other
    # changes, also if it has no equivalent or cannot be read at all.
    if expression != in_use:
        check_expression(db, expression)
    return expression


def _advanced_ast(limit: RateLimit) -> dict[str, Any]:
    return (expression_ast(limit.expression) if limit.limit_type == "advanced" else None) or {}


def reads_fields(limit: RateLimit, fields: tuple[str, ...]) -> bool:
    """Whether the expression of a rate limit uses any of ``fields``."""
    ast = _advanced_ast(limit)
    return any(_ast_references_field(ast, field) for field in fields)


def rate_limits_referencing_list(db: Session, list_type: str, list_name: str) -> list[RateLimit]:
    return [
        limit for limit in list_rate_limits(db) if _ast_references_list(_advanced_ast(limit), list_type, list_name)
    ]


# -- CRUD ---------------------------------------------------------------------


def list_rate_limits(db: Session):
    return db.query(RateLimit).order_by(RateLimit.priority, RateLimit.id).all()


def get_rate_limit(db: Session, rid: int):
    return db.query(RateLimit).filter(RateLimit.id == rid).first()


def create_rate_limit(db: Session, r_in: RateLimitCreate):
    last = db.query(RateLimit).order_by(RateLimit.priority.desc(), RateLimit.id.desc()).first()
    priority = (last.priority + 1) if last else 0
    data = r_in.model_dump()
    if data["limit_type"] == "advanced":
        data["expression"] = _expression_to_store(db, data["expression"])
    obj = RateLimit(**data, priority=priority)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_rate_limit(db: Session, rid: int, r_in: RateLimitUpdate):
    obj = get_rate_limit(db, rid)
    if not obj:
        return None
    data = r_in.model_dump(exclude_unset=True)
    if data.keys() & {"expression", "limit_type"} and data.get("limit_type", obj.limit_type) == "advanced":
        in_use = obj.expression if obj.limit_type == "advanced" else None
        data["expression"] = _expression_to_store(db, data.get("expression", obj.expression), in_use)
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


def delete_rate_limit(db: Session, rid: int):
    obj = get_rate_limit(db, rid)
    if not obj:
        return False
    db.delete(obj)
    db.commit()
    return True


def reorder_rate_limits(db: Session, ordered_ids: list[int]) -> None:
    """Reassign priorities based on the given ordered list of rate limit IDs."""
    for priority, rid in enumerate(ordered_ids):
        rl = db.get(RateLimit, rid)
        if rl:
            rl.priority = priority
    db.commit()
