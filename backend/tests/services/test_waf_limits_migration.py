"""Limits of WAF policies had no effect. An update must not end protection."""

import copy
import importlib.util
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from app.models.models import WafException, WafRule, WafRuleVersion
from app.services import waf_before_limits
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
    ("ARGS_POST:ip", "ipMatch", "10.0.0.1"),
    ("REQBODY_ERROR", "ipMatch", "10.0.0.1"),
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


@pytest.mark.parametrize("zone, variable, matcher, value, idle", [
    ("REQUEST_BODY", None, "contains", "java", True),
    ("ARGS_POST", "q", "regex", ".*", True),
    # It was taken for the name of one field.
    ("ARGS", "q,p", "equals", None, True),
    ("ARGS", "q, p", "contains", "x", True),
    ("ARGS", "q", "contains", "OR", False),
    ("ARGS", "q", "equals", None, False),
    ("REQUEST_BODY ARGS", None, "contains", "java", False),
    ("REQUEST_BODY", None, "regex", ".*", False),
])
def test_fields_that_were_not_left_out_stay_checked(db, zone, variable, matcher, value, idle):
    ex = make_waf_exception(db, name="a", action="allow", rule_id="944100", zone=zone, variable=variable)
    ex.matcher, ex.value = matcher, value
    _upgrade(db)
    assert (exception_problem(ex) == "Choose the signatures that the exception is for") is idle
    assert bool(ex.description and ex.description.startswith("Did nothing before the update.")) is idle
    assert (ex.rule_id, ex.value) == ((None, None) if idle else ("944100", value))


def test_twice_is_the_same_as_once(db):
    make_waf_rule(db, name="api", path_pattern="/api")
    make_waf_exception(db, name="c", action="allow", rule_id="1", zone="ARGS", variable="q,p")
    make_waf_exception(db, name="b", condition_variable="REQUEST_BODY", condition_value="x")
    make_waf_exception(db, name="a", action="update", rule_id="1", update_action="pass")
    _upgrade(db)
    _upgrade(db)
    assert db.query(WafRuleVersion).count() == 1
    assert [e.description.count("Did nothing") for e in db.query(WafException)] == [1, 1, 1]


def _old_rows(db):
    """One of everything that did nothing, and some that worked."""
    make_waf_rule(db, name="api", path_pattern="/api", content_types="application/json")
    make_waf_rule(db, name="all")
    make_waf_exception(db, name="net", condition_variable="REMOTE_ADDR", condition_value="10.0.0.0/8")
    make_waf_exception(db, name="body", rule_id="942100", condition_variable="REQUEST_BODY", condition_value="x")
    make_waf_exception(db, name="act", action="update", rule_id="1", update_action="pass")
    make_waf_exception(db, name="two", action="allow", rule_id="1", zone="ARGS", variable="q,p")
    make_waf_exception(db, name="java", action="allow", rule_id="1", zone="REQUEST_BODY", value="java")
    make_waf_exception(db, name="one", rule_id="942100", condition_variable="REMOTE_ADDR", condition_value="10.0.0.1")
    make_waf_exception(db, name="q", action="allow", rule_id="942100", zone="ARGS", variable="q")
    for name, operator in (("net", "ipMatch"), ("body", "contains"), ("java", None)):
        ex = db.query(WafException).filter_by(name=name).one()
        ex.condition_operator, ex.matcher = operator or ex.condition_operator, "contains"
    db.commit()


def _rows(db, model):
    skip = {"created_at", "updated_at"}
    return [{c.key: getattr(r, c.key) for c in r.__table__.columns if c.key not in skip} for r in db.query(model).order_by(model.id)]


def test_saved_rows_get_the_same_as_those_in_the_database(db):
    _old_rows(db)
    saved = {"waf_rules": _rows(db, WafRule), "waf_exceptions": _rows(db, WafException)}
    new = {**copy.deepcopy(saved), waf_before_limits.MARK: True}
    assert waf_before_limits.keep_idle(new) == []
    assert new == {**saved, waf_before_limits.MARK: True}

    assert len(waf_before_limits.keep_idle(saved)) == 6
    _upgrade(db)
    assert saved["waf_rules"] == _rows(db, WafRule)
    assert saved["waf_exceptions"] == _rows(db, WafException)
    (version,) = db.query(WafRuleVersion)
    (kept,) = saved["waf_rule_versions"]
    assert (kept["waf_rule_id"], kept["version"]) == (version.waf_rule_id, version.version)
    assert kept["snapshot"]["path_pattern"] == version.snapshot["path_pattern"] == "/api"


@pytest.mark.parametrize("old", [True, False])
def test_an_import_from_before_the_update(client, db, old):
    """It switched limits and exceptions on that had done nothing."""
    _old_rows(db)
    export = client.get("/api/v1/waf/rules/export").json()
    assert export[waf_before_limits.MARK] is True
    if old:
        del export[waf_before_limits.MARK]
    for model in (WafException, WafRule):
        db.query(model).delete()
    db.commit()
    res = client.post("/api/v1/waf/rules/import", json=export)
    assert (res.status_code, len(res.json()["left_out"])) == (200, 6 if old else 0)
    assert {r.path_pattern for r in db.query(WafRule)} == ({None} if old else {None, "/api"})
    net = db.query(WafException).filter_by(name="net").one()
    assert net.condition_value == (None if old else "10.0.0.0/8")
    assert db.query(WafException).filter_by(name="one").one().condition_value == "10.0.0.1"


def test_an_import_keeps_the_order_of_the_policies(client, db):
    """The first one decides, so another order can end the blocking."""
    for place, (name, engine) in enumerate([("strict", "On"), ("lenient", "DetectionOnly")], 1):
        make_waf_rule(db, name=name, engine=engine).priority = place
    db.commit()
    export = client.get("/api/v1/waf/rules/export").json()
    export["rules"].reverse()
    db.query(WafRule).delete()
    db.commit()
    assert client.post("/api/v1/waf/rules/import", json=export).status_code == 200
    assert [r.name for r in db.query(WafRule).order_by(WafRule.priority)] == ["strict", "lenient"]
