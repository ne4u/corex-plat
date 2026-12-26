"""UA vs h2/h3 pseudo-header-order mismatch seeds — golden parity.

`shared/pseudo-order-golden.json` carries the seeded ASTs and cases; the
policy-agent evaluates the same file in `modules::risk` tests.
"""

import importlib.util
import json
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from app.models.models import RiskRule
from app.services import risk_scoring

from shared.expression_core import evaluate

_PREFIX = "UA/pseudo-header order mismatch: "


def _golden():
    return json.loads((Path(__file__).parents[3] / "shared" / "pseudo-order-golden.json").read_text())


def test_golden_rules_match_seeds():
    seeded = {
        name.removeprefix(_PREFIX): risk_scoring.parse_expression(expr)
        for _, name, expr, *_ in risk_scoring._pseudo_order_mismatch_rules()
    }
    assert seeded == _golden()["rules"]


@pytest.mark.parametrize("case", _golden()["cases"], ids=lambda c: c["name"])
def test_golden_cases(case):
    ctx = {
        "http.request.user_agent": case["user_agent"],
        "http.request.h2fp": case["h2fp"] or None,
        "http.request.h3fp": case["h3fp"] or None,
    }
    hits = sorted(family for family, ast in _golden()["rules"].items() if evaluate(ast, ctx))
    assert hits == sorted(case["matches"])


def _migration():
    path = Path(__file__).parents[2] / "app" / "db" / "versions" / "p1s2o3r4d5e6_pseudo_header_orders.py"
    spec = importlib.util.spec_from_file_location("pseudo_header_orders", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_corrects_rules_nobody_edited(db):
    migration = _migration()
    risk_scoring.seed_baseline_rules(db)
    seeded = {r.name: r for r in db.query(RiskRule).filter(RiskRule.name.like(f"{_PREFIX}%"))}
    corrected = {name: new for name, (_, new) in migration.CHANGES.items()}
    assert corrected == {name: seeded[name].expression for name in corrected}
    # The order of Chromium was right.
    assert set(seeded) - set(corrected) == {f"{_PREFIX}Chromium"}

    for name, (old, _) in migration.CHANGES.items():
        seeded[name].expression, seeded[name].expression_ast = old, risk_scoring.parse_expression(old)
    curl, safari = seeded[f"{_PREFIX}curl"], seeded[f"{_PREFIX}Safari"]
    curl.points = 5
    safari.expression = own = 'http.request.user_agent ~ "Safari/"'
    db.flush()

    with Operations.context(MigrationContext.configure(db.connection())):
        migration.upgrade()
    db.expire_all()
    for family in ("Firefox", "iOS Chrome"):
        rule = seeded[f"{_PREFIX}{family}"]
        assert rule.expression == corrected[rule.name]
        assert rule.expression_ast == _golden()["rules"][family]
    assert (curl.points, curl.expression) == (5, migration.CHANGES[curl.name][0])
    assert safari.expression == own
