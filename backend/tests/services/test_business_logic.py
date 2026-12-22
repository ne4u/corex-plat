"""Business-logic rules: routes, bundle section, listener gates and events."""

import json
from datetime import timedelta

import pytest
from app.models.api_armor import AuthPolicy
from app.models.business_logic import LogicEvent, LogicRule
from app.models.models import WafMetric
from app.models.proxy import BackendRule
from app.models.security import NetworkList
from app.services import angie, business_logic, waf_metrics
from app.services.policy_agent import _api_armor, generate_bundle
from app.services.security_lists import find_list_references
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server

URL = "/api/v1/business-logic/rules"


def body(**over):
    return {
        "name": "own invoices",
        "path": "/invoice.php",
        "object_refs": [{"source": "query", "name": "user"}],
        "claim": "sub",
        **over,
    }


def make_rule(db, **over):
    data = {**body(**over)}
    rule = LogicRule(**data)
    db.add(rule)
    db.commit()
    return rule


def test_crud_round_trip(client, db):
    r = client.post(URL, json=body(methods=["post", "GET"], allowed_values=[" me ", "me", ""], path="//users/:id/"))
    assert r.status_code == 200, r.text
    rule = r.json()
    assert (rule["action"], rule["missing_claim"], rule["status_code"]) == ("log", "violation", 403)
    assert (rule["methods"], rule["allowed_values"], rule["path"]) == (["GET", "POST"], ["me"], "/users/:id")

    assert client.post(URL, json=body()).status_code == 409
    changed = client.put(f"{URL}/{rule['id']}", json=body(action="block", enabled=False)).json()
    assert (changed["action"], changed["enabled"], changed["methods"]) == ("block", False, [])
    assert [x["id"] for x in client.get(URL).json()] == [rule["id"]]
    assert client.delete(f"{URL}/{rule['id']}").status_code == 200
    assert client.put(f"{URL}/{rule['id']}", json=body()).status_code == 404
    assert client.delete(f"{URL}/{rule['id']}").status_code == 404


@pytest.mark.parametrize(
    "over",
    [
        {"path": "invoice.php"},
        {"path": "/invoice.php?id=1"},
        {"path": "/my%20page"},
        {"path": "/a/*/b"},
        {"path": "/a/../b"},
        {"path": "/a/:1x"},
        {"path": "/a/:id/:ID"},
        {"object_refs": []},
        {"object_refs": [{"source": "path", "name": "id"}]},
        {"object_refs": [{"source": "body", "name": "id"}]},
        {"conditions": [{"source": "param", "name": "page"}]},
        {"claim": " "},
        {"action": "drop"},
        {"status_code": 200},
        {"methods": ["FETCH"]},
        {"rule_type": "sequence"},
    ],
)
def test_bad_rules_are_refused(client, over):
    assert client.post(URL, json=body(**over)).status_code == 422


def test_exemption_is_parsed_and_limited(client, db):
    r = client.post(URL, json=body(exempt_expression='auth.claim["role"] = "staff"'))
    assert r.status_code == 200, r.text
    assert db.query(LogicRule).one().exempt_ast["op"] == "="
    for bad in ("nope = 1", "http.response.status_code = 200", "ip.src = 1.2.3.4 and not risk.score > 50"):
        r = client.post(URL, json=body(name=bad, exempt_expression=bad))
        assert r.status_code == 400, bad
    for pattern in ("(?=/api)", "["):
        r = client.post(URL, json=body(name="rx", exempt_expression=f'not http.request.uri.path ~ "{pattern}"'))
        assert r.status_code == 400 and "pattern" in r.json()["detail"], pattern
    r = client.post(URL, json=body(name="rx", exempt_expression='http.request.uri.path ~ "^/api/"'))
    assert r.status_code == 200, r.text


def test_exemption_protects_the_list_it_reads(db):
    lst = NetworkList(name="office")
    db.add(lst)
    db.commit()
    make_rule(db, exempt_ast={"type": "in_list", "field": "ip.src", "list_type": "network", "list_name": "office"})
    refs = find_list_references(db, "network", lst.id)
    assert refs["rule_refs"] == ["business-logic rule 'own invoices'"]


def test_bundle_carries_enabled_valid_rules(db):
    good = make_rule(db, exempt_expression="x", exempt_ast={"type": "literal", "value": False})
    make_rule(db, name="off", enabled=False)
    # A row an older version could have stored must not cost the whole bundle.
    make_rule(db, name="broken", path="invoice.php")
    rules = json.loads(generate_bundle(db))["business_logic"]["rules"]
    assert [r["id"] for r in rules] == [good.id]
    assert rules[0]["exempt_ast"] == {"type": "literal", "value": False}
    assert rules[0]["object_refs"] == [{"source": "query", "name": "user"}]
    assert "exempt_expression" not in rules[0]


def test_listener_reads_bodies_only_for_body_identifiers(db):
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend)
    rule = make_rule(db)
    assert "xngin_body_inspect" not in angie.generate_config(db)
    rule.object_refs = [{"source": "param", "name": "id"}]
    db.commit()
    assert "xngin_body_inspect  on;" in angie.generate_config(db)
    rule.listener_ids = [listener.id + 1000]
    db.commit()
    assert "xngin_body_inspect" not in angie.generate_config(db)

    # Limited to a backend: only listeners that route to it.
    other = make_backend(db, name="other")
    make_server(db, other.id)
    rule.listener_ids, rule.backend_ids = [], [other.id]
    db.commit()
    assert "xngin_body_inspect" not in angie.generate_config(db)
    db.add(BackendRule(name="r", listener_id=listener.id, backend_id=other.id, value="/other", enabled=True))
    db.commit()
    assert "xngin_body_inspect  on;" in angie.generate_config(db)


def test_challenge_rules_get_the_challenge_page(db):
    listener = make_listener(db, backend=make_backend(db))
    rule = make_rule(db)
    assert not angie._listener_has_challenge_action(db, listener)
    rule.action = "challenge"
    db.commit()
    assert angie._listener_has_challenge_action(db, listener)
    rule.enabled = False
    db.commit()
    assert not angie._listener_has_challenge_action(db, listener)


def test_warns_where_no_token_is_verified(client, db):
    web = make_listener(db, backend=make_backend(db), name="web")
    make_listener(db, name="tcp", mode="tcp", bind_port=81)
    make_rule(db)

    def warnings():
        return client.get(URL).json()[0]["warnings"]

    blind = [{"code": "no_verified_claims", "items": ["web"]}]
    assert warnings() == blind
    set_setting(db, "api_armor_enabled", "true")
    db.add(AuthPolicy(name="sso", auth_type="jwt", enabled=True, listener_ids=[], backend_ids=[]))
    db.commit()
    assert warnings() == blind, "the listener has not opted in to API Armor"
    web.options = {"api_armor": True}
    db.commit()
    assert warnings() == []
    db.query(AuthPolicy).one().auth_type = "api_key"
    db.commit()
    assert warnings() == blind

    db.query(LogicRule).one().exempt_ast = {"type": "exists", "field": "http.request.ja4h", "negated": False}
    set_setting(db, "ja4h_enabled", "false")
    db.commit()
    assert {"code": "capture_off", "items": ["http.request.ja4h"]} in warnings()


def test_coverage_uses_the_policy_the_agent_selects(client, db):
    backend, other = make_backend(db), make_backend(db, name="other")
    web = make_listener(db, backend=backend, name="web", options={"api_armor": True})
    db.add(BackendRule(name="r", listener_id=web.id, backend_id=other.id, enabled=True))
    rule = make_rule(db)
    set_setting(db, "api_armor_enabled", "true")
    db.add(AuthPolicy(name="sso", auth_type="jwt", enabled=True, listener_ids=[], backend_ids=[]))
    db.commit()

    def covered():
        db.commit()
        return client.get(URL).json()[0]["warnings"] == []

    assert covered()
    # A narrower API-key policy takes the place of the JWT policy.
    keys = AuthPolicy(name="keys", auth_type="api_key", enabled=True, listener_ids=[], backend_ids=[other.id])
    db.add(keys)
    assert not covered(), "one of the two backends takes API keys"
    rule.backend_ids = [backend.id]
    assert covered()
    keys.backend_ids, keys.listener_ids = [], [web.id]
    assert not covered()
    keys.auth_type = "both"
    assert covered()
    # Nothing to warn about where the rule's backend is not served.
    keys.auth_type, rule.backend_ids = "api_key", [other.id + 1000]
    assert covered()


def test_coverage_follows_the_api_armor_scope(client, db):
    backend, other = make_backend(db), make_backend(db, name="other")
    web = make_listener(db, backend=backend, name="web")
    db.add(BackendRule(name="r", listener_id=web.id, backend_id=other.id, enabled=True))
    rule = make_rule(db, path="/api/users/:id")
    set_setting(db, "api_armor_enabled", "true")
    db.add(AuthPolicy(name="sso", auth_type="jwt", enabled=True, listener_ids=[], backend_ids=[]))
    db.commit()

    def covered(**settings):
        for key, value in settings.items():
            set_setting(db, f"api_armor_{key}", value)
        db.commit()
        return client.get(URL).json()[0]["warnings"] == []

    assert not covered(scope="path", path_patterns="[]")
    assert not covered(path_patterns='["^/shop/"]')
    assert covered(path_patterns='["^/shop/", "^/API/users/[0-9]+$"]')
    assert not covered(scope="backend", backend_ids=json.dumps([backend.id]))
    rule.backend_ids = [backend.id]
    db.commit()
    assert covered()
    assert not covered(path_patterns='["^/shop/"]')
    assert not covered(path_patterns="[]", backend_ids="[]")


def test_auth_policy_cookie(client, db):
    url = "/api/v1/api-armor/auth-policies"
    for bad in ("a b", "a=b", "a;b", "é"):
        assert client.post(url, json={"name": "x", "jwt_cookie": bad}).status_code == 422, bad
    r = client.post(url, json={"name": "web", "jwt_cookie": " access_token "})
    assert r.json()["jwt_cookie"] == "access_token"
    assert _api_armor(db)["auth_policies"][0]["jwt_cookie"] == "access_token"
    r = client.put(f"{url}/{r.json()['id']}", json={"name": "web", "jwt_cookie": ""})
    assert r.json()["jwt_cookie"] is None


def logic_line(**over):
    return json.dumps(
        {
            "time": 1790000000,
            "unique_id": "ABC",
            "client_ip": "192.0.2.1",
            "uri": "/invoice.php?user=bob&token=secret",
            "host": "app.example",
            "module": "logic",
            "action": "deny",
            "status": 404,
            "rule_id": "5",
            "logic_rule_id": 5,
            "logic_rule": "own invoices",
            "reason": "mismatch",
            "identity": "jwt:alice",
            "issuer": "https://idp",
            "source": "query:user",
            "object": "bob",
            "method": "GET",
            "listener_id": 1,
            "repeats": 0,
            **over,
        },
        separators=(",", ":"),
    )


def test_events_go_to_their_own_table(db, monkeypatch, tmp_path):
    log = tmp_path / "policy-agent.log"
    waf_line = json.dumps({"module": "waf", "action": "deny", "rule_id": "942100", "msg": "SQLi"})
    log.write_text("\n".join([logic_line(), waf_line, logic_line(action="pass", status=0, repeats=9)]) + "\n")
    monkeypatch.setattr(waf_metrics.settings, "POLICY_AGENT_LOG_PATH", str(log))
    waf_metrics.sample_waf_metrics()
    waf_metrics.sample_waf_metrics()

    first, second = db.query(LogicEvent).order_by(LogicEvent.id).all()
    assert (first.action, first.status, first.object, first.identity) == ("block", 404, "bob", "jwt:alice")
    assert first.path == "/invoice.php", "the query string may hold secrets"
    assert (second.action, second.status, second.repeats) == ("log", None, 9)
    assert db.query(WafMetric).count() == 1


def test_event_list_counts_and_retention(client, db):
    rule = make_rule(db)
    now = business_logic._now()
    for age, repeats, who in ((1, 4, "jwt:a"), (2, 0, "jwt:b"), (30, 0, "jwt:a"), (24 * 40, 0, "jwt:a")):
        db.add(
            LogicEvent(
                captured_at=now - timedelta(hours=age), rule_id=rule.id, action="log", identity=who, repeats=repeats
            )
        )
    db.commit()
    assert client.get(URL).json()[0]["events_24h"] == 6

    events = "/api/v1/business-logic/events"
    assert len(client.get(events).json()) == 4
    assert [e["identity"] for e in client.get(events, params={"limit": 2}).json()] == ["jwt:a", "jwt:b"]
    assert len(client.get(events, params={"identity": "jwt:a", "rule_id": rule.id}).json()) == 3
    assert client.get(events, params={"action": "block"}).json() == []
    since = (now - timedelta(hours=3)).isoformat() + "Z"
    assert len(client.get(events, params={"since": since}).json()) == 2
    assert business_logic.prune_events(db) == 1
    assert len(client.get(events).json()) == 3


def test_malformed_event_lines_are_skipped():
    assert business_logic.event_from_line("{") is None
    assert business_logic.event_from_line('{"module":"waf","msg":"\\"module\\":\\"logic\\""}') is None
    event = business_logic.event_from_line('{"module":"logic","logic_rule_id":"x","time":"y"}')
    assert (event.rule_id, event.repeats) == (None, 0)
