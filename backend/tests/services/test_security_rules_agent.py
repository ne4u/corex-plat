"""What the policy agent and Angie get of the security rules."""

import json
import re
from pathlib import Path

import pytest
from app.models.mcp import AgentPolicy
from app.models.security import RiskRule
from app.schemas.security_rules import SecurityRuleBase
from app.services import angie, policy_agent
from app.services.agent_governance import policy_record
from app.services.security_rules import current_ast, parse_expression
from tests.factories import (
    make_backend,
    make_listener,
    make_rate_limit,
    make_security_rule,
    make_server,
    make_waf_rule,
)

ROOT = Path(__file__).resolve().parents[3]


def test_the_agent_and_the_form_know_every_action():
    """The agent refuses the whole configuration for an action it does not know."""
    pattern = next(m.pattern for m in SecurityRuleBase.model_fields["action"].metadata if hasattr(m, "pattern"))
    actions = set(pattern.strip("^()$").split("|"))
    enum = re.search(r"pub enum RuleAction \{(.*?)\n\}", (ROOT / "policy-agent/src/config.rs").read_text(), re.S)
    variants = re.findall(r"^    (\w+),$", enum.group(1), re.M)
    assert {re.sub(r"(?<!^)(?=[A-Z])", "_", v).lower() for v in variants} == actions
    form = (ROOT / "frontend/src/lib/securityRules.ts").read_text()
    listed = " ".join(re.findall(r"actions: \[(.*?)\]", form)) + re.search(r"SKIP_ALL = (.*)", form).group(1)
    assert set(re.findall(r"'(\w+)'", listed)) == actions


def test_saved_rules_get_the_meaning_that_their_text_has_today(db):
    """Rules from before kept an AST whose patterns had lost their backslashes."""
    text = r'http.request.uri.path ~ "^/v\d+/.*\.php$"'
    rule = make_security_rule(db, expression=text)
    rule.expression_ast = {"type": "compare", "field": "http.request.uri.path", "op": "~", "value": "^/vd+/.*.php$"}
    unreadable = make_security_rule(db, name="unreadable", expression="???")
    unreadable.expression_ast = {"type": "literal", "value": False}
    db.commit()
    rules = json.loads(policy_agent.generate_bundle(db, version=1))["security_rules"]
    assert rules[0]["expression_ast"]["value"] == r"^/v\d+/.*\.php$"
    assert rules[1]["expression_ast"] == {"type": "literal", "value": False}


@pytest.mark.parametrize("pattern", [r"^/a\Z", r"(a)\1", r"^/\e", r"^/(?!public)\w"])
def test_a_saved_pattern_that_the_agent_cannot_use_does_not_stop_the_apply(db, pattern):
    """It was harmless while the parser dropped the backslash. The agent refuses
    all of its configuration for one such pattern."""
    text = f'not (ip.src = "192.0.2.1" or http.request.uri.path ~ "{pattern}")'
    old = {"type": "compare", "field": "http.request.uri.path", "op": "~", "value": "older"}
    rule = make_security_rule(db, expression=text)
    rule.expression_ast = old
    limit = make_rate_limit(db, limit_type="advanced")
    limit.expression = text
    db.commit()
    bundle = json.loads(policy_agent.generate_bundle(db, version=1))
    assert bundle["security_rules"][0]["expression_ast"] == old
    assert bundle["rate_limits"][0]["expression_ast"] == {"type": "literal", "value": False}
    assert current_ast(RiskRule(name="risk", expression=text, expression_ast=old)) == old
    policy = AgentPolicy(name="p", expression=text, expression_ast=old, applies_to="http", action="deny")
    assert policy_record(policy)["expression_ast"] == old


@pytest.mark.parametrize(
    ("action", "expression", "scoped", "waf", "passes"),
    [
        ("skip_rules_waf", 'http.request.uri.path = "/up"', False, True, {"one", "two"}),
        ("skip_rules_waf", 'http.request.uri.path = "/up"', True, True, {"one"}),
        ("skip_all", 'http.request.uri.path = "/up"', True, True, {"one"}),
        ("allow", 'http.request.uri.path = "/up"', True, True, {"one"}),
        ("skip_rules", 'http.request.uri.path = "/up"', False, True, set()),
        ("skip_rules_ratelimit", 'http.request.uri.path = "/up"', False, True, set()),
        # Too late for the upload, and nothing to skip.
        ("skip_rules_waf", "http.response.status_code = 200", False, True, set()),
        ("skip_rules_waf", 'http.request.uri.path = "/up"', False, False, set()),
    ],
)
def test_long_uploads_reach_the_agent_where_a_rule_can_skip_the_waf(db, action, expression, scoped, waf, passes):
    """Angie answered 413 to them before the agent could see that the rule matches."""
    backend = make_backend(db, name="be")
    make_server(db, backend.id)
    one, two = (make_listener(db, backend=backend, name=n, bind_port=p) for n, p in (("one", 8081), ("two", 8082)))
    if waf:
        for listener in (one, two):
            make_waf_rule(db, name=f"waf-{listener.name}", listener_id=listener.id)
    rule = make_security_rule(db, expression=expression, action=action, listener_ids=[one.id] if scoped else [])
    rule.expression_ast = parse_expression(expression)
    db.commit()
    blocks = angie.generate_config(db).split("status_zone  ")
    named = {name: next(b for b in blocks if b.startswith(f"{name};")) for name in ("one", "two")}
    assert {name for name, block in named.items() if "xngin_body_uninspectable  pass;" in block} == passes


def test_response_rules_get_what_angie_does_not_send_with_a_response(db):
    """A rule such as `status = 500 and http.request.tls = false` matched all of HTTPS."""
    backend = make_backend(db, name="be")
    one, two = (make_listener(db, backend=backend, name=n, bind_port=p) for n, p in (("one", 8081), ("two", 8082)))
    for name, listener, expression in (
        ("a", one, 'http.response.status_code = 500 and not (http.request.tls or http.request.ja4h = "x")'),
        ("b", one, 'http.response.status_code = 500 and http.request.scheme = "http"'),
        # Angie sends it with the request.
        ("c", two, 'http.request.alpn = "h2"'),
    ):
        rule = make_security_rule(db, name=name, expression=expression, listener_ids=[listener.id])
        rule.expression_ast = parse_expression(expression)
    db.commit()
    blocks = {b.split(";")[0]: b for b in angie.generate_config(db).split("status_zone  ")}
    server = blocks["one"].split("location")[0]
    assert re.findall(r"xngin_var +(scheme|ja4h|alpn) .*", server) == ["ja4h", "scheme"]
    # Every location that has variables of its own has to repeat them.
    assert blocks["one"].count('"$xngin_ja4h";') == blocks["one"].count("xngin_var     listener_id")
    assert not re.search(r"xngin_var +(scheme|ja4h|alpn) ", blocks["two"])
