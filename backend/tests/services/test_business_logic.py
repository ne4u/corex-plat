"""Business-logic rules: routes, bundle section, listener gates and events."""

import json
from datetime import timedelta

import pytest
from app.models.api_armor import AuthPolicy
from app.models.business_logic import LogicEvent, LogicLogin, LogicRule
from app.models.models import WafMetric
from app.models.proxy import BackendRule
from app.models.security import NetworkList
from app.services import angie, business_logic, waf_metrics
from app.services.policy_agent import _api_armor, generate_bundle
from app.services.security_lists import find_list_references
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server

URL = "/api/v1/business-logic/rules"
CHECK = "/api/v1/business-logic/validate-exemption"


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
        {"rule_type": "velocity"},
        {"claim": None},
        {"ban_seconds": 60},
        {"rule_type": "login_match"},
        {"rule_type": "sequence"},
        {"rule_type": "sequence", "steps": [{"kind": "login"}]},
        {"rule_type": "sequence", "steps": [{"kind": "request", "path": "cart"}]},
        {"rule_type": "sequence", "steps": [{"kind": "request", "path": "/cart", "statuses": [204]}]},
        {"rule_type": "sequence", "steps": [{"kind": "request", "path": "/cart", "statuses": [404]}]},
        {"rule_type": "sequence", "steps": [{"kind": "request", "path": "/cart", "methods": ["HEAD"]}]},
        {"rule_type": "sequence", "steps": [{"kind": "request", "path": "/a"}, {"kind": "token"}]},
        {"rule_type": "sequence", "steps": [{"kind": "request", "path": "/a"}] * 6},
        {"rule_type": "sequence", "steps": [{"kind": "token"}], "action": "block", "ban_seconds": 60},
        {"rule_type": "enumeration"},
        {"rule_type": "enumeration", "max_objects": 5, "object_refs": []},
        {"rule_type": "enumeration", "max_objects": 5, "window_seconds": 10},
        {"rule_type": "enumeration", "max_objects": 10_001},
        {"rule_type": "enumeration", "max_denied": 5, "denied_statuses": []},
        {"rule_type": "enumeration", "max_denied": 5, "denied_statuses": [302]},
        {"rule_type": "enumeration", "max_denied": 5, "denied_location": "error.php"},
        {"rule_type": "enumeration", "max_denied": 5, "denied_texts": ["x" * 257]},
        {"rule_type": "unseen"},
        {"rule_type": "unseen", "login_ids": [1], "object_refs": []},
        {"rule_type": "unseen", "login_ids": [1], "object_refs": [{"source": "cookie", "name": "id"}]},
        {"rule_type": "unseen", "login_ids": [1], "window_seconds": 90000},
    ],
)
def test_bad_rules_are_refused(client, over):
    assert client.post(URL, json=body(**over)).status_code == 422


def test_exemption_is_parsed_and_limited(client, db):
    r = client.post(URL, json=body(exempt_expression='auth.claim["role"] = "staff"'))
    assert r.status_code == 200, r.text
    assert db.query(LogicRule).one().exempt_ast["op"] == "="
    for bad in (
        "nope = 1",
        "http.response.status_code = 200",
        "ip.src = 1.2.3.4 and not risk.score > 50",
        "not bola.flagged",
        "bola.distinct_objects < 9",
        "sequence.violated",
    ):
        r = client.post(URL, json=body(name=bad, exempt_expression=bad))
        assert r.status_code == 400, bad
        checked = client.post(CHECK, json={"expression": bad}).json()
        assert (checked["ok"], checked["error"]) == (False, r.json()["detail"]), bad
    for pattern in ("(?=/api)", "["):
        r = client.post(URL, json=body(name="rx", exempt_expression=f'not http.request.uri.path ~ "{pattern}"'))
        assert r.status_code == 400 and "pattern" in r.json()["detail"], pattern
    r = client.post(URL, json=body(name="rx", exempt_expression='http.request.uri.path ~ "^/api/"'))
    assert r.status_code == 200, r.text
    for fine in ('http.request.uri.path ~ "^/api/"', ""):
        assert client.post(CHECK, json={"expression": fine}).json() == {"ok": True, "error": None}, fine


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


LOGINS = "/api/v1/business-logic/logins"
LOGIN_STEP = {"kind": "login", "within_seconds": 900}
OTP_STEP = {"kind": "request", "methods": ["POST"], "path": "/otp.php", "statuses": [302], "within_seconds": 600}


def login_body(**over):
    return {"name": "shop", "path": "/login.php", "username_field": "user", "session_cookie": "PHPSESSID", **over}


def make_login(db, **over):
    login = LogicLogin(**login_body(**over))
    db.add(login)
    db.commit()
    return login


def test_login_crud(client, db):
    r = client.post(LOGINS, json=login_body(success_location=" /index.php?page=home "))
    assert r.status_code == 200, r.text
    login = r.json()
    assert (login["methods"], login["success_statuses"], login["remember_seconds"]) == (["POST"], [302, 303], 86400)
    assert (login["success_location"], login["seen"], login["used_by"]) == ("/index.php?page=home", {}, [])
    assert client.post(LOGINS, json=login_body()).status_code == 409

    rule = {"rule_type": "login_match", "login_ids": [login["id"]]}
    made = client.post(URL, json=body(**rule))
    assert made.status_code == 200, made.text
    assert made.json()["claim"] is None, "a claim says nothing on a login rule"
    url = f"{LOGINS}/{login['id']}"
    assert client.get(LOGINS).json()[0]["used_by"] == ["own invoices"]
    # Changes that would leave the rule blocking everyone.
    for change in ({"enabled": False}, {"username_field": ""}):
        assert client.put(url, json=login_body(**change)).status_code == 409, change
    assert client.delete(url).status_code == 409
    assert client.put(url, json=login_body(success_statuses=[200])).json()["success_statuses"] == [200]
    client.put(f"{URL}/{made.json()['id']}", json=body(**rule, enabled=False))
    assert client.put(url, json=login_body(enabled=False)).status_code == 200
    assert client.put(f"{URL}/{made.json()['id']}", json=body(**rule)).status_code == 400, "the login is off"

    client.delete(f"{URL}/{made.json()['id']}")
    assert client.delete(url).status_code == 200
    assert client.delete(url).status_code == client.put(url, json=login_body()).status_code == 404
    r = client.post(URL, json=body(**rule))
    assert r.status_code == 400 and "no login" in r.json()["detail"]


@pytest.mark.parametrize(
    "over",
    [
        {"path": "login.php"},
        {"methods": ["HEAD"]},
        {"session_cookie": "a b"},
        {"session_cookie": ""},
        {"success_statuses": []},
        {"success_statuses": [204]},
        {"success_location": "home.php"},
        {"success_location": "/home.php", "success_statuses": [200]},
        {"remember_seconds": 1},
        {"conditions": [{"source": "path", "name": "a", "value": "b"}]},
    ],
)
def test_bad_logins_are_refused(client, over):
    assert client.post(LOGINS, json=login_body(**over)).status_code == 422


def test_login_match_needs_a_username(client, db):
    login = make_login(db, username_field=None)
    r = client.post(URL, json=body(rule_type="login_match", login_ids=[login.id]))
    assert r.status_code == 400 and "username" in r.json()["detail"]
    r = client.post(URL, json=body(rule_type="sequence", login_ids=[login.id], steps=[LOGIN_STEP]))
    assert r.status_code == 200, r.text


def test_a_rule_keeps_only_what_its_type_uses(client, db):
    login = make_login(db)
    steps = [LOGIN_STEP, OTP_STEP]
    rule = client.post(URL, json=body(rule_type="sequence", login_ids=[login.id], steps=steps)).json()
    assert (rule["object_refs"], rule["claim"], rule["login_ids"]) == ([], None, [login.id])
    assert [s["kind"] for s in rule["steps"]] == ["login", "request"]
    rule = client.put(f"{URL}/{rule['id']}", json=body(login_ids=[login.id], steps=steps)).json()
    assert (rule["steps"], rule["login_ids"], rule["claim"]) == ([], [], "sub")
    ban = client.put(f"{URL}/{rule['id']}", json=body(action="block", ban_seconds=600))
    assert ban.json()["ban_seconds"] == 600


def test_bundle_carries_logins_and_sequences(db):
    login = make_login(db, remember_seconds=600)
    make_login(db, name="off", enabled=False)
    broken = make_login(db, name="broken", path="login.php")
    make_rule(db, rule_type="sequence", object_refs=[], claim=None, login_ids=[login.id], steps=[LOGIN_STEP, OTP_STEP])
    make_rule(db, name="lost", rule_type="login_match", claim=None, login_ids=[broken.id])
    section = json.loads(generate_bundle(db))["business_logic"]
    [rule] = section["rules"]
    assert (rule["rule_type"], rule["claim"], rule["login_ids"]) == ("sequence", "", [login.id])
    assert (rule["on_unavailable"], rule["ban_seconds"]) == ("allow", 0)
    assert rule["steps"] == [LOGIN_STEP, {**OTP_STEP, "conditions": []}]
    [sent] = section["logins"]
    assert (sent["id"], sent["session_cookie"], sent["success_location"]) == (login.id, "PHPSESSID", "")
    assert sent["remember_seconds"] == 900, "as long as a rule looks back"


def test_enumeration_rules(client, db):
    login = make_login(db, username_field=None)
    limits = {"max_objects": 100, "max_denied": 20, "window_seconds": 600}
    how = {"denied_location": " /error.php?code=403 ", "denied_texts": [" No access ", "No access", ""]}
    over = {**limits, **how, "rule_type": "enumeration", "login_ids": [login.id], "ignore_case": True}
    r = client.post(URL, json=body(**over, action="block", ban_seconds=600))
    assert r.status_code == 200, r.text
    rule = r.json()
    assert {k: rule[k] for k in limits} == limits
    assert (rule["claim"], rule["ignore_case"], rule["login_ids"]) == (None, False, [login.id])
    assert (rule["denied_location"], rule["denied_texts"]) == ("/error.php?code=403", ["No access"])
    [sent] = json.loads(generate_bundle(db))["business_logic"]["rules"]
    assert {k: sent[k] for k in limits} == limits
    assert (sent["denied_statuses"], sent["denied_texts"]) == ([401, 403, 404], ["No access"])

    def put(**changed):
        r = client.put(f"{URL}/{rule['id']}", json=body(**{**over, **changed}))
        assert r.status_code == 200, r.text
        return r.json()

    # Without that limit there is nothing to recognise, and without logins it
    # goes by the token. The agent's settings have no null strings.
    plain = put(max_denied=0, login_ids=[])
    assert (plain["denied_location"], plain["denied_texts"], plain["login_ids"]) == (None, [], [])
    [sent] = json.loads(generate_bundle(db))["business_logic"]["rules"]
    assert (sent["denied_location"], sent["claim"]) == ("", "")
    other = put(rule_type="claim_match", claim="sub")
    assert (other["max_objects"], other["max_denied"], other["window_seconds"]) == (0, 0, 3600)
    r = client.post(URL, json=body(**{**over, "login_ids": [login.id + 1]}, name="lost"))
    assert r.status_code == 400 and "no login" in r.json()["detail"]


def test_enumeration_needs_to_know_the_user(client, db):
    make_listener(db, backend=make_backend(db), name="web")
    rule = make_rule(db, rule_type="enumeration", claim=None, max_objects=9)

    def warnings():
        db.commit()
        return client.get(URL).json()[0]["warnings"]

    assert warnings() == [{"code": "no_verified_users", "items": ["web"]}]
    rule.login_ids = [make_login(db).id]
    assert warnings() == [{"code": "login_not_seen", "items": ["shop"]}]


def test_unseen_rules(client, db):
    login = make_login(db, username_field=None)
    over = {"rule_type": "unseen", "login_ids": [login.id], "max_objects": 5, "ignore_case": True}
    r = client.post(URL, json=body(**over, action="block", ban_seconds=600))
    assert r.status_code == 200, r.text
    rule = r.json()
    assert (rule["claim"], rule["ignore_case"], rule["max_objects"]) == (None, False, 0)
    assert rule["window_seconds"] == 86400
    assert rule["warnings"] == [{"code": "login_not_seen", "items": ["shop"]}]
    r = client.put(f"{URL}/{rule['id']}", json=body(**over, window_seconds=7200))
    assert r.json()["window_seconds"] == 7200
    [sent] = json.loads(generate_bundle(db))["business_logic"]["rules"]
    assert (sent["rule_type"], sent["login_ids"], sent["window_seconds"]) == ("unseen", [login.id], 7200)
    r = client.put(f"{URL}/{rule['id']}", json=body(claim="sub", window_seconds=7200))
    assert (r.json()["window_seconds"], r.json()["login_ids"]) == (3600, [])


def test_the_key_for_names_is_derived_and_masked(db):
    from app.core.config import get_settings
    from app.services.policy_agent import redact_bundle_text

    text = generate_bundle(db)
    key = json.loads(text)["business_logic"]["hash_key"]
    assert len(key) == 64 and key == json.loads(generate_bundle(db))["business_logic"]["hash_key"]
    assert get_settings().SECRET_KEY not in text
    assert key not in redact_bundle_text(text)


def test_listener_shows_the_agent_logins_and_steps(db):
    backend, other = make_backend(db), make_backend(db, name="other")
    make_server(db, backend.id)
    make_server(db, other.id)
    listener = make_listener(db, backend=backend)

    def shown():
        db.commit()
        config = angie.generate_config(db)
        return "xngin_body_inspect  on;" in config, "xngin_response  on;" in config

    assert shown() == (False, False)
    login = make_login(db)
    assert shown() == (True, True)
    login.username_field = None
    assert shown() == (False, True)
    login.backend_ids = [other.id]
    assert shown() == (False, False)
    # A step may be served by another backend than the page it leads to.
    rule = make_rule(db, rule_type="sequence", object_refs=[], claim=None, steps=[OTP_STEP], backend_ids=[other.id])
    assert shown() == (False, True)
    rule.steps = [{**OTP_STEP, "conditions": [{"source": "form", "name": "a", "value": "b"}]}]
    assert shown() == (True, True)
    rule.listener_ids = [listener.id + 1000]
    assert shown() == (False, False)
    rule.listener_ids, rule.steps = [], [{"kind": "token", "claim": "iat", "within_seconds": 60}]
    assert shown() == (False, False)
    # Refusals are in the response, what was asked for is not.
    refs = [{"source": "query", "name": "id"}]
    rule = make_rule(db, name="scan", rule_type="enumeration", claim=None, object_refs=refs, max_objects=9)
    assert shown() == (False, False)
    rule.max_denied = 5
    assert shown() == (False, True)
    rule.backend_ids = [other.id]
    assert shown() == (False, False)
    # Links to a page may be on another backend than the page.
    rule = make_rule(db, name="shown", rule_type="unseen", claim=None, object_refs=refs, backend_ids=[other.id])
    assert shown() == (True, True)
    rule.listener_ids = [listener.id + 1000]
    assert shown() == (False, False)


def test_other_rules_can_use_what_was_found(client, db):
    from app.services.risk_scoring import derive_category
    from app.services.security_rules import parse_expression, translate

    for expression in ("bola.flagged", "bola.distinct_objects >= 50", "not sequence.violated"):
        ast = parse_expression(expression)
        translate(ast, db)
        assert derive_category(ast) == "behavioral", expression


def test_login_outcomes_show_on_logins_and_rules_not_among_hits(client, db):
    make_listener(db, backend=make_backend(db), name="web")
    login = make_login(db)
    make_rule(db, rule_type="login_match", claim=None, login_ids=[login.id])
    make_rule(db, name="recent", rule_type="sequence", object_refs=[], login_ids=[login.id], steps=[LOGIN_STEP])

    def sent_rev():
        return json.loads(generate_bundle(db))["business_logic"]["logins"][0]["rev"]

    def report(reason, rev=None):
        line = {"module": "logic", "logic_login_id": login.id, "logic_login_rev": rev or sent_rev(), "reason": reason}
        db.add(business_logic.event_from_line(json.dumps({**line, "time": 1790000000})))
        db.commit()
        return {r["name"]: r["warnings"] for r in client.get(URL).json()}

    unseen = [{"code": "login_not_seen", "items": ["shop"]}]
    assert report("login_failed") == {"own invoices": unseen, "recent": unseen}
    # Good enough for a sequence, not for comparing names.
    assert report("login_no_user") == {"own invoices": unseen, "recent": []}
    assert report("login_ok") == {"own invoices": [], "recent": []}
    assert set(client.get(LOGINS).json()[0]["seen"]) == {"login_failed", "login_no_user", "login_ok"}
    assert client.get("/api/v1/business-logic/events").json() == []

    # A success under other settings does not vouch for the present ones, even
    # when an agent that has not got them yet reports it after the change.
    before = sent_rev()
    changed = login_body(session_cookie="SID")
    assert client.put(f"{LOGINS}/{login.id}", json=changed).json()["seen"] == {}
    assert report("login_ok", rev=before) == {"own invoices": unseen, "recent": unseen}
    assert report("login_ok") == {"own invoices": [], "recent": []}
    # What does not change how a login is recognised changes nothing here.
    renamed = client.put(f"{LOGINS}/{login.id}", json={**changed, "name": "store", "remember_seconds": 600}).json()
    assert set(renamed["seen"]) == {"login_ok"}


def test_token_steps_need_a_verified_token(client, db):
    make_listener(db, backend=make_backend(db), name="web")
    make_rule(db, rule_type="sequence", object_refs=[], claim=None, steps=[{"kind": "token", "claim": "iat"}])
    assert client.get(URL).json()[0]["warnings"] == [{"code": "no_verified_claims", "items": ["web"]}]


def test_malformed_event_lines_are_skipped():
    assert business_logic.event_from_line("{") is None
    assert business_logic.event_from_line('{"module":"waf","msg":"\\"module\\":\\"logic\\""}') is None
    event = business_logic.event_from_line('{"module":"logic","logic_rule_id":"x","time":"y"}')
    assert (event.rule_id, event.repeats) == (None, 0)
