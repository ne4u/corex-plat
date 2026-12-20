"""UA vs h2/h3 pseudo-header-order mismatch seeds — golden parity.

`shared/pseudo-order-golden.json` carries the seeded ASTs and cases; the
policy-agent evaluates the same file in `modules::risk` tests.
"""

import json
from pathlib import Path

import pytest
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
