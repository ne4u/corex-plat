"""Tests for API Armor preset security rules."""

from app.models.models import SecurityRule
from app.services.api_armor_presets import apply_preset_rules, get_preset_rules


def test_get_preset_rules():
    """get_preset_rules returns a list of preset rule dicts."""
    presets = get_preset_rules()
    assert len(presets) > 0
    for p in presets:
        assert "name" in p
        assert "expression" in p
        assert "action" in p
    # Should include GraphQL depth rule
    names = [p["name"] for p in presets]
    assert any("depth" in n.lower() for n in names)
    # Schema/auth blocks were retired: armor already denies those failures.
    assert not any("schema validation" in n.lower() for n in names)
    assert not any("invalid auth" in n.lower() for n in names)
    assert any("field count" in n.lower() for n in names)
    assert any("risk score" in n.lower() for n in names)


def test_apply_preset_rules_creates_rules(db):
    """apply_preset_rules creates SecurityRule rows for each preset."""
    existing = db.query(SecurityRule).count()
    created = apply_preset_rules(db)
    assert len(created) > 0
    assert db.query(SecurityRule).count() == existing + len(created)


def test_apply_preset_rules_idempotent(db):
    """apply_preset_rules doesn't create duplicates on second call."""
    first = apply_preset_rules(db)
    assert len(first) > 0
    second = apply_preset_rules(db)
    assert len(second) == 0


def test_apply_preset_rules_with_listener_ids(db):
    """apply_preset_rules scopes rules to specified listeners."""
    created = apply_preset_rules(db, listener_ids=[1, 2])
    assert len(created) > 0
    for rule in created:
        assert rule.listener_ids == [1, 2]


def test_apply_preset_rules_priority(db):
    """apply_preset_rules assigns incrementing priorities."""
    created = apply_preset_rules(db)
    assert len(created) > 1
    priorities = [r.priority for r in created]
    assert priorities == sorted(priorities)
    assert priorities[-1] > priorities[0]


def test_preset_graphql_depth_rule_expression(db):
    """The GraphQL depth preset uses the graphql.depth field."""
    created = apply_preset_rules(db)
    depth_rule = next(r for r in created if "depth" in r.name.lower())
    assert "graphql.depth" in depth_rule.expression
    assert depth_rule.action == "block"


def test_preset_mutation_rule_expression(db):
    """Unauthenticated GraphQL mutations are blocked by the replacement auth preset."""
    created = apply_preset_rules(db)
    mutation_rule = next(r for r in created if "mutation" in r.name.lower())
    assert "graphql.operation" in mutation_rule.expression
    assert "auth.valid" in mutation_rule.expression
    assert mutation_rule.action == "block"
    assert mutation_rule.status_code == 401
    assert mutation_rule.expression_ast is not None


def test_apply_disables_untouched_retired_presets(db):
    """Applying presets disables old schema/auth blocks that were never edited."""
    from app.services.api_armor_presets import retune_untouched_preset_rules

    db.add(
        SecurityRule(
            name="API Armor: Block invalid auth tokens",
            enabled=True,
            priority=0,
            listener_ids=[],
            expression="auth.valid = false",
            action="block",
            log=True,
            status_code=401,
        )
    )
    db.add(
        SecurityRule(
            name="API Armor: Block schema validation failures",
            enabled=True,
            priority=1,
            listener_ids=[],
            expression="api.schema_valid = false",
            action="log",
            log=True,
            status_code=400,
        )
    )
    db.commit()

    apply_preset_rules(db)
    auth = db.query(SecurityRule).filter(SecurityRule.name == "API Armor: Block invalid auth tokens").one()
    schema = db.query(SecurityRule).filter(SecurityRule.name == "API Armor: Block schema validation failures").one()
    assert auth.enabled is False
    # Action was changed from the old default, so the operator edit is kept.
    assert schema.enabled is True
    assert retune_untouched_preset_rules(db) == 0
