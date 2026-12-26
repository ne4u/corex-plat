"""API Armor preset security rules.

Provides ready-to-use security rules for common API/GraphQL protection patterns.
Users can apply these presets from the API Armor page (Phase 7) or via the API.
"""

from sqlalchemy.orm import Session

from ..models.models import SecurityRule
from .security_rules import parse_expression

PRESET_RULES: list[dict] = [
    {
        "name": "API Armor: Block invalid GraphQL queries",
        "description": "Blocks requests where GraphQL parsing fails (invalid syntax).",
        "expression": "graphql.valid = false",
        "action": "block",
        "log": True,
        "status_code": 400,
    },
    {
        "name": "API Armor: Block GraphQL query depth > 10",
        "description": "Blocks deeply nested GraphQL queries that could cause DoS.",
        "expression": "graphql.depth > 10",
        "action": "block",
        "log": True,
        "status_code": 400,
    },
    {
        "name": "API Armor: Block GraphQL complexity > 1000",
        "description": "Blocks high-complexity GraphQL queries that could cause DoS.",
        "expression": "graphql.complexity > 1000",
        "action": "block",
        "log": True,
        "status_code": 400,
    },
    {
        "name": "API Armor: Block GraphQL alias abuse > 10",
        "description": "Blocks queries with excessive aliases (batching/batching attacks).",
        "expression": "graphql.alias_count > 10",
        "action": "block",
        "log": True,
        "status_code": 400,
    },
    {
        "name": "API Armor: Block GraphQL fragment abuse > 5",
        "description": "Blocks queries with excessive fragments (DoS vector).",
        "expression": "graphql.fragment_count > 5",
        "action": "block",
        "log": True,
        "status_code": 400,
    },
    {
        "name": "API Armor: Block GraphQL field count > 100",
        "description": "Blocks GraphQL queries that select an excessive number of fields.",
        "expression": "graphql.field_count > 100",
        "action": "block",
        "log": True,
        "status_code": 400,
    },
    {
        "name": "API Armor: Block unauthenticated GraphQL mutations",
        "description": "Blocks GraphQL mutations when an auth policy is present and authentication failed.",
        "expression": 'graphql.operation = "mutation" and auth.valid = false',
        "action": "block",
        "log": True,
        "status_code": 401,
    },
    {
        "name": "API Armor: Block high risk score",
        "description": "Blocks API requests whose risk score is in the block band.",
        "expression": "risk.score >= 70",
        "action": "block",
        "log": True,
        "status_code": 403,
    },
    {
        "name": "API Armor: Block high risk profile anomalies",
        "description": "Blocks requests that both deviate from the learned profile and have elevated risk.",
        "expression": "risk.score >= 40 and api.profile_anomaly = true",
        "action": "block",
        "log": True,
        "status_code": 403,
    },
    {
        "name": "API Armor: Flag profile anomalies",
        "description": "Flags requests that deviate from learned behavioral profiles.",
        "expression": "api.profile_anomaly = true",
        "action": "log",
        "log": True,
        "status_code": None,
    },
]

# Previous presets that duplicated armor denies. Disable an applied copy
# only when name, expression, and action still match the old default.
_RETIRED_PRESETS: dict[str, tuple[str, str]] = {
    "API Armor: Block schema validation failures": ("api.schema_valid = false", "block"),
    "API Armor: Block invalid auth tokens": ("auth.valid = false", "block"),
}


def get_preset_rules() -> list[dict]:
    """Return the list of preset API Armor security rules."""
    return [r.copy() for r in PRESET_RULES]


def retune_untouched_preset_rules(db: Session) -> int:
    """Disable retired API Armor presets that still match the previous default.

    Operator-edited rules (changed expression or action) are left alone.
    Only the k1f2p3r4s5t6 migration may call this: after it has run, an enabled
    retired preset is one an operator turned back on.
    Returns the number of rules disabled.
    """
    changed = 0
    for rule in db.query(SecurityRule).all():
        previous = _RETIRED_PRESETS.get(rule.name)
        if previous is None:
            continue
        expression, action = previous
        if rule.expression == expression and rule.action == action and rule.enabled:
            rule.enabled = False
            changed += 1
    return changed


def apply_preset_rules(db: Session, listener_ids: list[int] | None = None) -> list[SecurityRule]:
    """Apply all preset API Armor security rules that don't already exist.

    Existing rules are left exactly as they are.

    Args:
        db: Database session.
        listener_ids: Optional list of listener IDs to scope the rules to.
            If None, rules apply to all listeners (empty list).

    Returns:
        List of newly created SecurityRule objects.
    """
    created = []
    existing_names = {r.name for r in db.query(SecurityRule).all()}

    # Get the max priority to append after existing rules
    max_priority = db.query(SecurityRule).order_by(SecurityRule.priority.desc()).first()
    next_priority = max_priority.priority + 1 if max_priority else 0

    for preset in PRESET_RULES:
        if preset["name"] in existing_names:
            continue

        try:
            ast = parse_expression(preset["expression"])
        except ValueError:
            ast = None

        rule = SecurityRule(
            name=preset["name"],
            enabled=True,
            priority=next_priority,
            listener_ids=listener_ids or [],
            expression=preset["expression"],
            expression_ast=ast,
            action=preset["action"],
            log=preset.get("log", True),
            status_code=preset.get("status_code"),
        )
        db.add(rule)
        created.append(rule)
        next_priority += 1

    if created:
        db.commit()
        for rule in created:
            db.refresh(rule)
    else:
        db.commit()

    return created
