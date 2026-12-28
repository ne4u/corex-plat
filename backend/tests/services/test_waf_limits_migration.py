"""Limits of WAF policies had no effect. An update must not end protection."""

import importlib.util
from pathlib import Path

from alembic.migration import MigrationContext
from alembic.operations import Operations
from app.models.models import WafException, WafRule, WafRuleVersion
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


def test_twice_is_the_same_as_once(db):
    make_waf_rule(db, name="api", path_pattern="/api")
    make_waf_exception(db, name="a", action="update", rule_id="1", update_action="pass")
    _upgrade(db)
    _upgrade(db)
    assert db.query(WafRuleVersion).count() == 1
    assert db.query(WafException).one().description.count("Did nothing") == 1
