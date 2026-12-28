"""What happens to a site when a server, a page or the policy agent fails."""

import json
import re

import pytest
from app.models.api_armor import AuthPolicy
from app.models.business_logic import LogicRule
from app.models.mcp import McpServer, McpServerReplica, Team
from app.models.proxy import Listener
from app.services import angie
from app.services.policy_agent import generate_bundle
from app.services.security_rules import parse_expression
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_security_rule, make_server, make_waf_rule

WITHOUT_STATUS = "proxy_next_upstream  error timeout;"


def _pool(db, *, checked=True, servers=2, listener=True, **fields):
    backend = make_backend(db, name="web", health_check_enabled=checked, **fields)
    for i in range(1, servers + 1):
        server = make_server(db, backend.id, name=f"s{i}", address=f"10.0.0.{i}")
        server.check, server.maxconn = True, None
    if listener:
        make_listener(db, backend=backend, name="site")
    db.flush()
    return backend


def _server_lines(db, backend):
    db.flush()
    db.refresh(backend)
    return re.findall(r"server (10\..*|app.*);", angie.generate_upstream(backend))


# -- Failing pages ----------------------------------------------------------

def test_a_failing_page_does_not_take_checked_servers_out(db):
    """Three visitors of a page that answers 503 took both servers out, and
    every other page answered 502 for 30 s. The agent's check decides now."""
    backend = _pool(db)
    assert _server_lines(db, backend) == ["10.0.0.1:80 max_fails=0", "10.0.0.2:80 max_fails=0"]
    cfg = angie.generate_config(db)
    # Another server is still tried.
    assert "proxy_next_upstream  error timeout http_502 http_503 http_504;" in cfg
    assert WITHOUT_STATUS not in cfg


@pytest.mark.parametrize("backend_check, server_check", [(False, True), (False, False), (True, False)])
def test_without_a_health_check_error_responses_do_not_count(db, backend_check, server_check):
    """Angie has to notice a dead server itself, but one 503 was enough to take
    a healthy one out."""
    backend = _pool(db, checked=backend_check)
    backend.servers[1].check = server_check
    backend.servers[1].fall = 5
    assert _server_lines(db, backend)[1] == "10.0.0.2:80 max_fails=5 fail_timeout=10s"
    location = angie.generate_config(db).split("location / {", 1)[1].split("}", 1)[0]
    assert WITHOUT_STATUS in location


def test_a_name_with_many_addresses_is_not_covered_by_the_health_check(db):
    """The agent asks one of them, so Angie has to notice a dead one itself."""
    backend = _pool(db, servers=1)
    backend.servers[0].address, backend.servers[0].resolve = "app.internal", True
    assert _server_lines(db, backend) == ["app.internal:80 max_fails=3 fail_timeout=10s resolve"]
    assert WITHOUT_STATUS in angie.generate_config(db)


def test_the_only_server_keeps_the_retry_conditions(db):
    """Angie never takes it out."""
    _pool(db, checked=False, servers=1)
    assert WITHOUT_STATUS not in angie.generate_config(db)


@pytest.mark.parametrize("setting, raw, expected", [
    ("error timeout http_500 http_429 http_404 non_idempotent", None, "error timeout http_404 non_idempotent"),
    ("http_503", None, "off"),
    ("error timeout", None, None),
    ("", None, None),
    ("error", "timeout http_503", "timeout"),
])
def test_unchecked_backends_keep_the_other_retry_conditions(db, setting, raw, expected):
    _pool(db, checked=False)
    set_setting(db, "angie_proxy_next_upstream", setting)
    if raw:
        set_setting(db, "haproxy_global_options", json.dumps([{"directive": "proxy_next_upstream", "value": raw}]))
    location = angie.generate_config(db).split("location / {", 1)[1].split("}", 1)[0]
    assert re.findall(r"proxy_next_upstream  (.*);", location) == ([expected] if expected else [])


def test_image_conversion_uses_the_same_retry_conditions(db):
    _pool(db, checked=False, options={"img_2_webp_enabled": True})
    loopback = angie.generate_config(db).split("server_name  cx-webp;", 1)[1]
    assert WITHOUT_STATUS in loopback


def test_mcp_replicas_are_not_taken_out_by_error_responses(db):
    team = Team(name="T", slug="t")
    db.add(team)
    db.flush()
    server = McpServer(team_id=team.id, name="tools", namespace="tools", url="http://10.0.0.8/mcp")
    db.add(server)
    db.flush()
    db.add(McpServerReplica(server_id=server.id, url="http://10.0.0.9/mcp"))
    db.flush()
    out = angie.generate_mcp_upstreams(db)
    assert out.count("location ") - 1 == out.count(WITHOUT_STATUS) == 2


def test_tcp_servers_still_count_failed_connections(db):
    backend = _pool(db, listener=False, protocol="tcp", mode="tcp")
    db.refresh(backend)
    assert angie._stream_upstream(backend).count("max_fails=3 fail_timeout=30s;") == 2


# -- WAF Fail Open -----------------------------------------------------------

def _fails_open(db):
    return "xngin_fail    open;" in angie.generate_config(db)


def test_fail_open_reaches_the_config(db):
    """The checkbox was saved, but the site answered 503 without the agent anyway."""
    _pool(db)
    rule = make_waf_rule(db)
    assert not _fails_open(db)
    rule.fail_open = True
    db.flush()
    assert _fails_open(db)
    rule.enabled = False
    db.flush()
    assert not _fails_open(db)


def test_the_first_waf_rule_of_a_listener_decides(db):
    """As in the HAProxy generator: a rule for the listener comes before one for all."""
    backend = _pool(db)
    second = make_listener(db, backend=backend, name="second", bind_port=81)
    make_waf_rule(db, name="everywhere").fail_open = True
    make_waf_rule(db, name="strict", listener_id=second.id)
    db.flush()
    cfg = angie.generate_config(db)
    assert cfg.count("xngin_fail    open;") == 1
    assert "xngin_fail    open;" in cfg.split("status_zone  site;", 1)[1].split("status_zone  second;", 1)[0]


def test_large_uploads_get_through_where_the_waf_rule_says_so(db):
    """Angie answered 413 to every body over 1 MB on a listener with a WAF
    rule. The agent must know, too: it refuses a body that it got a part of."""
    backend = _pool(db)
    second = make_listener(db, backend=backend, name="second", bind_port=81)
    everywhere = make_waf_rule(db, name="everywhere")
    strict = make_waf_rule(db, name="strict", listener_id=second.id)
    listeners = [db.query(Listener).filter(Listener.name == "site").one(), second]

    def passes():
        db.flush()
        cfg = angie.generate_config(db)
        assert cfg.count("xngin_body_max  1m;") == 2
        first, other = cfg.split("status_zone  site;", 1)[1].split("status_zone  second;", 1)
        in_angie = ["xngin_body_uninspectable  pass;" in part for part in (first, other)]
        profiles = json.loads(generate_bundle(db))["waf_profiles"]
        prefixes = [profiles[f"listener_{listener.id}"].get("body_prefix") for listener in listeners]
        assert set(prefixes) <= {None, 1024 * 1024}
        assert in_angie == [prefix is not None for prefix in prefixes]
        return in_angie

    assert passes() == [False, False]
    everywhere.allow_large_bodies = True
    assert passes() == [True, False]  # the listener's own rule comes first
    strict.allow_large_bodies = True
    assert passes() == [True, True]
    everywhere.enabled = False
    db.flush()
    cfg = angie.generate_config(db)
    assert cfg.count("xngin_body_uninspectable  pass;") == 1
    assert "body_prefix" not in json.loads(generate_bundle(db))["waf_profiles"]["default"]


@pytest.mark.parametrize(
    ("fields", "passes"),
    [
        ({}, False),
        ({"action": "redirect"}, False),
        ({"engine": "DetectionOnly"}, True),
        ({"engine": "Off"}, True),
        ({"action": "log"}, True),
        ({"action": "allow"}, True),
    ],
)
def test_a_waf_that_blocks_nothing_refuses_no_uploads(db, fields, passes):
    """"Detect only" answered 413 to every upload over 1 MB."""
    _pool(db)
    make_waf_rule(db, name="first", **fields)
    make_waf_rule(db, name="second").priority = 9
    db.flush()
    site = db.query(Listener).filter(Listener.name == "site").one()
    assert ("xngin_body_uninspectable  pass;" in angie.generate_config(db)) is passes
    profile = json.loads(generate_bundle(db))["waf_profiles"][f"listener_{site.id}"]
    assert profile.get("body_prefix") == (1024 * 1024 if passes else None)


def test_angie_waits_for_the_check_of_a_body(db):
    """It takes the WAF about 100 ms per MB. After xngin's default of 50 ms the
    visitor got a 503, for an upload as for a page that the WAF looks through."""
    backend = _pool(db)
    make_listener(db, backend=backend, name="second", bind_port=81)
    site = db.query(Listener).filter(Listener.name == "site").one()

    def waits():
        db.flush()
        parts = angie.generate_config(db).split("status_zone  site;", 1)[1].split("status_zone  second;", 1)
        return [re.findall(r"xngin_timeout +(\w+);", part) for part in parts]

    assert waits() == [[], []]
    make_waf_rule(db, name="site only", listener_id=site.id)
    assert waits() == [["6s"], []]
    # Angie refuses a configuration that says it twice.
    site.haproxy_options = [{"directive": "xngin_timeout", "value": "20s"}]
    assert waits() == [["20s"], []]


@pytest.mark.parametrize("on_failure, elsewhere, armor, fails_open", [
    ("block", False, True, False),
    ("challenge", False, True, False),
    ("log_only", False, True, True),
    ("block", True, True, True),
    ("block", False, False, True),
])
def test_fail_open_never_skips_a_login(db, on_failure, elsewhere, armor, fails_open):
    """Without the agent nobody would check the token."""
    backend = _pool(db)
    other = make_listener(db, backend=backend, name="other", bind_port=81, enabled=False)
    make_waf_rule(db).fail_open = True
    db.add(AuthPolicy(name="api", enabled=True, on_failure=on_failure, listener_ids=[other.id] if elsewhere else []))
    set_setting(db, "api_armor_enabled", "true" if armor else "false")
    db.flush()
    assert _fails_open(db) is fails_open
    assert ("WAF Fail Open left out" in angie.generate_config(db)) is not fails_open


def test_fail_open_never_skips_an_agent_credential(db):
    backend = _pool(db)
    make_waf_rule(db).fail_open = True
    set_setting(db, "agent_governance_enabled", "true")
    db.flush()
    assert _fails_open(db)
    set_setting(db, "agent_governance_http_backends", json.dumps([backend.id]))
    assert not _fails_open(db)


@pytest.mark.parametrize("action, scope, fails_open", [
    ("block", {}, False),
    ("challenge", {}, False),
    ("log", {}, True),
    ("block", {"enabled": False}, True),
    ("block", {"backend_ids": ["here"]}, False),
    ("block", {"backend_ids": ["elsewhere"]}, True),
    ("block", {"listener_ids": ["elsewhere"]}, True),
])
def test_fail_open_never_skips_a_business_logic_rule(db, action, scope, fails_open):
    """Without the agent, every user could open the records of the others."""
    ids = {"here": _pool(db).id, "elsewhere": 4711}
    scope = {key: [ids[v] for v in value] if isinstance(value, list) else value for key, value in scope.items()}
    make_waf_rule(db).fail_open = True
    db.add(LogicRule(name="own invoices", path="/invoices/:id", claim="sub", action=action,
                     object_refs=[{"source": "path", "name": "id"}], **scope))
    db.flush()
    assert _fails_open(db) is fails_open


@pytest.mark.parametrize("expression, elsewhere, fails_open", [
    ('not auth.valid and http.request.uri.path starts_with "/api"', False, False),
    ('auth.claim["role"] != "admin"', False, False),
    ("bola.flagged", False, False),
    ("http.host = \"a.test\" and (sequence.violated or bola.distinct_objects > 5)", False, False),
    ("bola.flagged", True, True),
    ('http.host = "auth.example"', False, True),
])
def test_fail_open_never_skips_a_security_rule_about_the_user(db, expression, elsewhere, fails_open):
    """A login policy or business-logic rule that only logs can still feed one of these."""
    _pool(db)
    make_waf_rule(db).fail_open = True
    rule = make_security_rule(db, expression=expression, listener_ids=[4711] if elsewhere else [])
    rule.expression_ast = parse_expression(expression)
    db.flush()
    assert _fails_open(db) is fails_open
