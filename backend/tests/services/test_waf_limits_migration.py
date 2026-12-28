"""Limits of WAF policies had no effect. An update must not end protection."""

import importlib.util
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from app.models.models import WafException, WafRule, WafRuleVersion
from app.services.waf_directives import exception_problem
from tests.factories import make_waf_exception, make_waf_rule


def _migration():
    path = Path(__file__).resolve().parents[2] / "app/db/versions/w1a2f3l4i5m6_waf_limits_that_did_nothing.py"
    spec = importlib.util.spec_from_file_location("waf_limits_migration", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _upgrade(db):
    db.commit()
    with Operations.context(MigrationContext.configure(db.connection())):
        _migration().upgrade()
    db.commit()
    db.expire_all()


def test_limits_that_did_nothing_are_cleared_and_can_be_restored(client, db):
    limited = make_waf_rule(db, name="api", path_pattern="/api", http_methods="GET", paranoia_level=3)
    typed = make_waf_rule(db, name="json", content_types="application/json")
    unusable = make_waf_rule(db, name="odd", path_pattern="^/x", content_types=" ")
    other = make_waf_rule(db, name="all", path_pattern="", content_types=None)
    _upgrade(db)
    assert {(r.path_pattern or None, r.content_types) for r in db.query(WafRule)} == {(None, None)}
    assert (limited.http_methods, limited.paranoia_level) == ("GET", 3)
    versions = {v.waf_rule_id: v for v in db.query(WafRuleVersion)}
    assert versions.keys() == {limited.id, typed.id, unusable.id}
    assert other.id not in versions

    for rule in (limited, unusable):
        res = client.post(f"/api/v1/waf/rules/{rule.id}/restore/{versions[rule.id].id}")
        assert (res.status_code, res.json()["path_pattern"]) == (200, {"api": "/api", "odd": "^/x"}[rule.name])


def test_exceptions_that_were_skipped_do_not_start_to_work(db):
    skipped = make_waf_exception(db, name="a", action="update", rule_id="1", update_action="pass")
    skipped.description = "Shop"
    used = make_waf_exception(db, name="b", action="update", rule_id="1", update_action="pass")
    used.update_target = "ARGS:q"
    removed = make_waf_exception(db, name="c", rule_id="1")
    _upgrade(db)
    assert [e.update_action for e in db.query(WafException).order_by(WafException.name)] == [None, "pass", None]
    assert skipped.description == "Shop\nDid nothing before the update. Its action was: pass"
    assert not removed.description


@pytest.mark.parametrize("variable, operator, value", [
    ("REMOTE_ADDR", "ipMatch", "10.0.0.0/8"),
    ("REMOTE_ADDR", "ipMatch", "10.0.0.1,10.0.0.2"),
    ("REMOTE_ADDR", "ipMatch", "2001:DB8::1"),
    ("REQUEST_BODY", "contains", "contact"),
    ("request_body", "regex", "contact"),
    ("REQUEST_BODY_LENGTH", "gt", "1000"),
    ("ARGS_POST:form|FILES", "regex", ".*"),
    ("&FILES", "gt", "0"),
])
@pytest.mark.parametrize("signatures", [
    {}, {"rule_id": "942100"}, {"rule_tag": "attack-sqli", "action": "allow", "zone": "ARGS"},
])
def test_conditions_that_never_matched_do_not_start_to(db, variable, operator, value, signatures):
    """Without signatures, such an exception turns the whole WAF off."""
    ex = make_waf_exception(db, name="a", condition_variable=variable, condition_value=value, **signatures)
    ex.condition_operator = operator
    ex.description = "Shop"
    _upgrade(db)
    assert exception_problem(ex) == "Choose the signatures that the exception is for"
    # An older version would turn these off for all requests.
    assert (ex.rule_id, ex.rule_tag, ex.rule_msg) == (None, None, None)
    named = signatures.get("rule_id") or signatures.get("rule_tag") or "all"
    assert ex.description == (
        f"Shop\nDid nothing before the update. It was for signatures: {named}. Condition: {variable} {operator} {value}"
    )


@pytest.mark.parametrize("variable, operator, value", [
    ("REMOTE_ADDR", "ipMatch", "10.0.0.1"),
    ("REMOTE_ADDR", "equals", "10.0.0.1"),
    ("REQUEST_URI", "startsWith", "/upload"),
    ("ARGS:form", "equals", "contact"),
    ("REQUEST_BODY|REQUEST_URI", "contains", "contact"),
    # These matched for all requests.
    ("&ARGS_POST", "equals", "0"),
    ("REQUEST_BODY", "regex", ".*"),
    ("REQUEST_BODY_LENGTH", "lt", "1000"),
])
def test_conditions_that_matched_stay(db, variable, operator, value):
    ex = make_waf_exception(db, name="a", rule_id="942100", condition_variable=variable, condition_value=value)
    ex.condition_operator = operator
    _upgrade(db)
    assert (ex.rule_id, ex.condition_variable, ex.condition_value) == ("942100", variable, value)
    assert not ex.description


def test_twice_is_the_same_as_once(db):
    make_waf_rule(db, name="api", path_pattern="/api")
    make_waf_exception(db, name="b", condition_variable="REQUEST_BODY", condition_value="x")
    make_waf_exception(db, name="a", action="update", rule_id="1", update_action="pass")
    _upgrade(db)
    _upgrade(db)
    assert db.query(WafRuleVersion).count() == 1
    assert [e.description.count("Did nothing") for e in db.query(WafException)] == [1, 1]
