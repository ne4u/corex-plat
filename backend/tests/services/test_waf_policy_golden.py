"""What WAF policies and their exceptions let through.

`shared/waf-policy-golden.json` has the directives of some, and requests that
have to pass and to be blocked. The policy-agent sends itself these requests in
its test `exceptions_let_through_only_what_they_are_for`.
"""

import json
from pathlib import Path

import pytest
from app.models.models import WafException
from app.models.waf import WafVpatchState
from app.services import waf_directives
from tests.factories import make_listener, make_waf_rule
from tests.services.test_waf_directives import _use_downloaded_crs

GOLDEN = Path(__file__).parents[3] / "shared" / "waf-policy-golden.json"


def directives(db, case):
    policy = dict(case["policy"])
    if policy.pop("virtual_patches", False):
        db.add(WafVpatchState(pack_id="nextjs-cve-2025-29927", enabled=True, mode="block", excluded_listener_ids=[]))
    listener = make_listener(db)
    rules = []
    for i, fields in enumerate([policy, *case.get("others", [])]):
        rules.append(make_waf_rule(db, name=f"other {i}" if i else "shop", listener_id=listener.id))
        for field, value in fields.items():
            setattr(rules[i], field, value)
    for i, ex in enumerate(case["exceptions"], 1):
        db.add(WafException(id=i, name=f"exception {i}", waf_rule_id=rules[0].id, **ex))
    db.commit()
    return next(d for lid, d, _ in waf_directives.per_listener_directives(db) if lid == listener.id)


@pytest.mark.parametrize("case", json.loads(GOLDEN.read_text())["cases"], ids=lambda c: c["name"])
def test_directives_are_those_the_agent_was_tested_with(db, tmp_path, monkeypatch, case):
    _use_downloaded_crs(db, tmp_path, monkeypatch)
    assert directives(db, case).splitlines() == case["directives"]
