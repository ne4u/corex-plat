"""Tests for the /security-rules API endpoints."""

import pytest
from app.models.models import NetworkList, NetworkListEntry, PatternList, SecurityRule


class TestSecurityRulesAPI:
    def test_list_empty(self, client):
        resp = client.get("/api/v1/security-rules")
        assert resp.status_code == 200
        assert resp.json() == []

    def test_create_rule(self, client, db):
        resp = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Block WP logins",
                "enabled": True,
                "listener_ids": [],
                "expression": 'http.request.uri.path = "/wp-login.php"',
                "action": "block",
                "log": False,
                "status_code": 403,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "Block WP logins"
        assert data["action"] == "block"
        assert data["priority"] == 0
        assert data["expression_ast"] is not None

    def test_create_invalid_expression(self, client):
        resp = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Bad rule",
                "expression": "http.host @",
                "action": "block",
            },
        )
        assert resp.status_code == 400
        assert "error" in resp.json().get("detail", "").lower() or "unexpected" in resp.json().get("detail", "").lower()

    def test_list_rules(self, client, db):
        # Create two rules
        client.post(
            "/api/v1/security-rules",
            json={
                "name": "Rule 1",
                "expression": 'http.host = "a"',
                "action": "block",
            },
        )
        client.post(
            "/api/v1/security-rules",
            json={
                "name": "Rule 2",
                "expression": 'http.host = "b"',
                "action": "allow",
            },
        )
        resp = client.get("/api/v1/security-rules")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 2
        assert data[0]["priority"] == 0
        assert data[1]["priority"] == 1

    def test_update_rule(self, client, db):
        create = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Test rule",
                "expression": 'http.host = "a"',
                "action": "block",
            },
        )
        rid = create.json()["id"]
        resp = client.put(
            f"/api/v1/security-rules/{rid}",
            json={
                "name": "Updated rule",
                "action": "allow",
            },
        )
        assert resp.status_code == 200
        assert resp.json()["name"] == "Updated rule"
        assert resp.json()["action"] == "allow"

    def test_update_invalid_expression(self, client, db):
        create = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Test rule",
                "expression": 'http.host = "a"',
                "action": "block",
            },
        )
        rid = create.json()["id"]
        resp = client.put(
            f"/api/v1/security-rules/{rid}",
            json={
                "expression": "http.host @",
            },
        )
        assert resp.status_code == 400

    def test_delete_rule(self, client, db):
        create = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Test rule",
                "expression": 'http.host = "a"',
                "action": "block",
            },
        )
        rid = create.json()["id"]
        resp = client.delete(f"/api/v1/security-rules/{rid}")
        assert resp.status_code == 200
        # Verify deleted
        resp = client.get("/api/v1/security-rules")
        assert len(resp.json()) == 0

    def test_reorder(self, client, db):
        r1 = client.post(
            "/api/v1/security-rules", json={"name": "R1", "expression": 'http.host = "a"', "action": "block"}
        ).json()
        r2 = client.post(
            "/api/v1/security-rules", json={"name": "R2", "expression": 'http.host = "b"', "action": "block"}
        ).json()
        r3 = client.post(
            "/api/v1/security-rules", json={"name": "R3", "expression": 'http.host = "c"', "action": "block"}
        ).json()
        # Reorder: R3, R1, R2
        resp = client.put("/api/v1/security-rules/reorder", json={"ordered_ids": [r3["id"], r1["id"], r2["id"]]})
        assert resp.status_code == 200
        rules = client.get("/api/v1/security-rules").json()
        assert rules[0]["name"] == "R3"
        assert rules[1]["name"] == "R1"
        assert rules[2]["name"] == "R2"
        assert rules[0]["priority"] == 0
        assert rules[1]["priority"] == 1
        assert rules[2]["priority"] == 2

    def test_validate_endpoint(self, client):
        resp = client.post("/api/v1/security-rules/validate", json={"expression": 'http.host = "a"'})
        assert resp.status_code == 200
        data = resp.json()
        assert data["ok"] is True
        assert data["ast"] is not None

    @pytest.mark.parametrize(
        "expression, action, ok",
        [
            ("http.response.status_code = 404", None, True),
            ("http.response.status_code = 404", "block", True),
            ("http.response.status_code = 404", "challenge", False),
            ("http.response.status_code = 404 and risk.score > 5", "block", False),
            ('http.host = "a"', "challenge", True),
            ("", "challenge", True),
        ],
    )
    def test_validate_with_the_action_says_whether_it_can_be_saved(self, client, expression, action, ok):
        checked = client.post("/api/v1/security-rules/validate", json={"expression": expression, "action": action})
        assert checked.json()["ok"] is ok
        assert bool(checked.json()["error"]) is not ok
        if expression and action:
            body = {"name": "r", "expression": expression, "action": action}
            saved = client.post("/api/v1/security-rules", json=body)
            assert (saved.status_code == 200) is ok

    def test_names_are_unique(self, client):
        def body(name):
            return {"name": name, "expression": 'http.host = "a"', "action": "block"}

        client.post("/api/v1/security-rules", json=body("one"))
        two = client.post("/api/v1/security-rules", json=body("two")).json()["id"]
        assert client.post("/api/v1/security-rules", json=body("one")).status_code == 409
        assert client.put(f"/api/v1/security-rules/{two}", json={"name": "one"}).status_code == 409
        assert client.put(f"/api/v1/security-rules/{two}", json={"name": "two", "enabled": False}).status_code == 200

    def test_validate_invalid(self, client):
        resp = client.post("/api/v1/security-rules/validate", json={"expression": "http.host @"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["ok"] is False
        assert data["error"] is not None

    def test_create_with_list_ref(self, client, db):
        # Create a network list first
        lst = NetworkList(name="badactors")
        db.add(lst)
        db.commit()
        db.refresh(lst)
        db.add(NetworkListEntry(list_id=lst.id, value="1.2.3.4"))
        db.commit()
        resp = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Block bad actors",
                "expression": "ip.src in $network:badactors",
                "action": "block",
            },
        )
        assert resp.status_code == 200

    def test_create_with_missing_list_ref(self, client):
        resp = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Bad list ref",
                "expression": "ip.src in $network:nonexistent",
                "action": "block",
            },
        )
        assert resp.status_code == 400

    def test_create_with_pattern_list_ref(self, client, db):
        # Create a pattern list first
        lst = PatternList(name="bad_bots")
        db.add(lst)
        db.commit()
        db.refresh(lst)
        resp = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Block bad bots",
                "expression": "http.request.user_agent in $pattern:bad_bots",
                "action": "block",
            },
        )
        assert resp.status_code == 200

    def test_create_with_pattern_list_ref_non_string_field(self, client, db):
        # Pattern lists can only be used with string-typed fields
        lst = PatternList(name="bad_bots")
        db.add(lst)
        db.commit()
        db.refresh(lst)
        resp = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Bad pattern ref",
                "expression": "ip.src in $pattern:bad_bots",
                "action": "block",
            },
        )
        assert resp.status_code == 400

    def test_listener_scoping(self, client, db):
        # Create a rule scoped to listener 1
        client.post(
            "/api/v1/security-rules",
            json={
                "name": "Scoped rule",
                "expression": 'http.host = "a"',
                "action": "block",
                "listener_ids": [1],
            },
        )
        rules = client.get("/api/v1/security-rules").json()
        assert rules[0]["listener_ids"] == [1]

    def test_all_actions(self, client, db):
        for action in [
            "block",
            "allow",
            "redirect",
            "custom_response",
            "skip_rules",
            "skip_rules_ratelimit",
            "skip_rules_waf",
            "skip_all",
            "log",
        ]:
            resp = client.post(
                "/api/v1/security-rules",
                json={
                    "name": f"Action {action}",
                    "expression": 'http.host = "a"',
                    "action": action,
                },
            )
            assert resp.status_code == 200, f"Failed for action {action}: {resp.text}"

    @pytest.mark.parametrize(
        ("expression", "action"),
        [
            # The agent refuses all of the configuration for such a pattern.
            ('http.request.uri.path ~ "("', "block"),
            ('http.request.uri.path ~ "^/(?!public)"', "block"),
            ('http.request.uri.path ~ "${jndi"', "block"),
            # These would never match.
            ('ip.src = "10.0.0"', "block"),
            ('ip.src in ["10.0.0.0/8", "office"]', "block"),
            ("http.request.uri.path contains 5", "block"),
            # Not known any more, or too late, when the response comes.
            ("http.response.status_code = 404 and risk.score > 5", "block"),
            ("http.response.status_code = 404 and auth.valid = false", "block"),
            ("http.response.status_code = 404", "challenge"),
        ],
    )
    def test_rules_that_cannot_work_are_refused(self, client, db, expression, action):
        rule = {"name": "r", "expression": expression, "action": action}
        resp = client.post("/api/v1/security-rules", json=rule)
        assert resp.status_code == 400, resp.text
        assert resp.json()["detail"]

    @pytest.mark.parametrize(
        "expression",
        [
            r'http.request.uri.path ~ "^/v\d+/[\w-]+\.php$"',
            r'http.request.uri.path ~ "^/\p{L}+$"',
            'http.request.uri.query["cmd"] ~ "(?i)union.+select"',
            'http.request.uri.query["cmd"] contains "evil"',
            "http.request.tls != true",
            'ip.src in ["10.0.0.0/8", "2001:db8::/32", "192.0.2.1"]',
            'http.response.status_code = 404 and http.request.uri.path starts_with "/admin"',
        ],
    )
    def test_rules_that_work_are_accepted(self, client, db, expression):
        resp = client.post("/api/v1/security-rules", json={"name": "r", "expression": expression})
        assert resp.status_code == 200, resp.text

    def test_an_old_rule_that_cannot_work_can_still_be_turned_off(self, client, db):
        from tests.factories import make_security_rule

        rule = make_security_rule(db, expression='http.request.uri.path ~ "("')
        db.commit()
        url = f"/api/v1/security-rules/{rule.id}"
        # The form sends all fields.
        same = {"name": "old", "expression": rule.expression, "action": rule.action, "enabled": False}
        assert client.put(url, json=same).json()["enabled"] is False
        assert client.put(url, json={**same, "action": "allow"}).status_code == 400

    def test_create_redirect_rule(self, client, db):
        resp = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Redirect rule",
                "expression": 'http.host = "bad.com"',
                "action": "redirect",
                "redirect_url": "https://example.com/blocked",
                "redirect_code": 301,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["action"] == "redirect"
        assert data["redirect_url"] == "https://example.com/blocked"
        assert data["redirect_code"] == 301

    def test_create_custom_response_rule(self, client, db):
        from app.models.models import CustomErrorPage

        ep = CustomErrorPage(code=403, content_type="text/html", content="<h1>Blocked</h1>")
        db.add(ep)
        db.commit()
        db.refresh(ep)
        resp = client.post(
            "/api/v1/security-rules",
            json={
                "name": "Custom response rule",
                "expression": 'http.host = "bad.com"',
                "action": "custom_response",
                "status_code": 403,
                "error_page_id": ep.id,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["action"] == "custom_response"
        assert data["error_page_id"] == ep.id


class TestJa4Toggle:
    def test_toggle_off_disables_ja4_rules(self, client, db):
        """Toggling ja4_enabled=false disables security rules referencing JA4."""
        # Create a JA4 rule and a non-JA4 rule
        client.post(
            "/api/v1/security-rules",
            json={
                "name": "ja4-rule",
                "expression": 'http.request.ja4 = "t13d1516h2_abc"',
                "action": "block",
            },
        )
        client.post(
            "/api/v1/security-rules",
            json={
                "name": "path-rule",
                "expression": 'http.request.uri.path = "/foo"',
                "action": "block",
            },
        )

        resp = client.put("/api/v1/settings/ja4_enabled", json={"value": "false"})
        assert resp.status_code == 200

        rules = db.query(SecurityRule).all()
        by_name = {r.name: r for r in rules}
        assert by_name["ja4-rule"].enabled is False
        assert by_name["path-rule"].enabled is True

        # The auto-disabled IDs should be stored
        import json

        from app.services.settings import get_setting

        stored = get_setting(db, "ja4_auto_disabled_rule_ids", "[]") or "[]"
        ids = json.loads(stored)
        assert by_name["ja4-rule"].id in ids

    def test_toggle_on_reenables_ja4_rules(self, client, db):
        """Toggling ja4_enabled=true re-enables auto-disabled JA4 rules."""
        # Create a JA4 rule
        client.post(
            "/api/v1/security-rules",
            json={
                "name": "ja4-rule",
                "expression": 'http.request.ja4 = "t13d1516h2_abc"',
                "action": "block",
            },
        )
        # Toggle off
        client.put("/api/v1/settings/ja4_enabled", json={"value": "false"})
        # Toggle back on
        resp = client.put("/api/v1/settings/ja4_enabled", json={"value": "true"})
        assert resp.status_code == 200

        rule = db.query(SecurityRule).filter(SecurityRule.name == "ja4-rule").first()
        assert rule is not None
        assert rule.enabled is True

        # The auto-disabled IDs should be cleared
        import json

        from app.services.settings import get_setting

        stored = get_setting(db, "ja4_auto_disabled_rule_ids", "[]") or "[]"
        ids = json.loads(stored)
        assert ids == []


class TestFingerprintToggles:
    def _rule(self, client, name, expression):
        resp = client.post(
            "/api/v1/security-rules",
            json={"name": name, "expression": expression, "action": "block"},
        )
        assert resp.status_code in (200, 201), resp.text

    def test_each_toggle_only_disables_its_fields(self, client, db):
        self._rule(client, "ja4-rule", 'http.request.ja4 = "t13d1516h2_abc"')
        self._rule(client, "ja4h-rule", 'http.request.ja4h = "ge11cn04enus_abc"')
        self._rule(client, "h2-rule", 'http.request.h2fp ~ "m,a,s,p$"')
        self._rule(client, "h3-rule", 'http.request.h3fp ~ "m,a,s,p"')

        # ja4 off must not catch ja4h via the raw-expression fallback.
        assert client.put("/api/v1/settings/ja4_enabled", json={"value": "false"}).status_code == 200
        by_name = {r.name: r for r in db.query(SecurityRule).all()}
        assert by_name["ja4-rule"].enabled is False
        assert by_name["ja4h-rule"].enabled is True

        assert client.put("/api/v1/settings/h2fp_enabled", json={"value": "false"}).status_code == 200
        db.expire_all()
        by_name = {r.name: r for r in db.query(SecurityRule).all()}
        assert by_name["h2-rule"].enabled is False
        assert by_name["h3-rule"].enabled is False
        assert by_name["ja4h-rule"].enabled is True

        assert client.put("/api/v1/settings/h2fp_enabled", json={"value": "true"}).status_code == 200
        db.expire_all()
        by_name = {r.name: r for r in db.query(SecurityRule).all()}
        assert by_name["h2-rule"].enabled is True
        assert by_name["h3-rule"].enabled is True
        assert by_name["ja4-rule"].enabled is False

    def test_repeated_off_keeps_restore_list(self, client, db):
        import json

        from app.services.settings import get_setting

        self._rule(client, "ja4t-rule", 'http.request.ja4t = "64240_2-4-8-1-3_1460_7"')
        client.put("/api/v1/settings/ja4t_enabled", json={"value": "false"})
        client.put("/api/v1/settings/ja4t_enabled", json={"value": "false"})
        ids = json.loads(get_setting(db, "ja4t_auto_disabled_rule_ids", "[]") or "[]")
        assert len(ids) == 1
        client.put("/api/v1/settings/ja4t_enabled", json={"value": "true"})
        db.expire_all()
        rule = db.query(SecurityRule).filter(SecurityRule.name == "ja4t-rule").first()
        assert rule.enabled is True

    @pytest.mark.parametrize("first_back", ["ja4h", "h2fp"])
    def test_rule_reading_two_captures_waits_for_both(self, client, db, first_back):
        from app.models.models import RiskRule

        expr = 'http.request.ja4h = "ge11cn04enus_abc" and not http.request.h2fp ~ "m,a,s,p$"'
        self._rule(client, "both-rule", expr)
        risk = RiskRule(name="both-risk", expression=expr, points=10, enabled=True, priority=0, ruleset_id=1)
        db.add(risk)
        db.commit()
        rule_id, risk_id = db.query(SecurityRule).filter_by(name="both-rule").one().id, risk.id

        def state():
            db.expire_all()
            return db.get(SecurityRule, rule_id).enabled, db.get(RiskRule, risk_id).enabled

        for key in ("ja4h", "h2fp"):
            assert client.put(f"/api/v1/settings/{key}_enabled", json={"value": "false"}).status_code == 200
        assert state() == (False, False)

        second_back = "h2fp" if first_back == "ja4h" else "ja4h"
        client.put(f"/api/v1/settings/{first_back}_enabled", json={"value": "true"})
        assert state() == (False, False), "the other capture is still off"
        client.put(f"/api/v1/settings/{second_back}_enabled", json={"value": "true"})
        assert state() == (True, True)

    def test_req_fp_and_fingerprint_gate_the_same_risk_rule(self, client, db):
        from app.models.models import RiskRule

        risk = RiskRule(
            name="fp-and-ja4t", points=5, enabled=True, priority=0, ruleset_id=1,
            expression='http.request.fingerprint.path_depth > 30 and http.request.ja4t = "64240_2-4-8-1-3_1460_7"',
        )
        db.add(risk)
        db.commit()
        client.put("/api/v1/settings/ja4t_enabled", json={"value": "false"})
        client.put("/api/v1/settings/api_armor_enabled", json={"value": "false"})
        assert client.put("/api/v1/settings/req_fp_enabled", json={"value": "false"}).status_code == 200
        client.put("/api/v1/settings/ja4t_enabled", json={"value": "true"})
        db.expire_all()
        assert db.get(RiskRule, risk.id).enabled is False
        client.put("/api/v1/settings/req_fp_enabled", json={"value": "true"})
        db.expire_all()
        assert db.get(RiskRule, risk.id).enabled is True

    def test_bot_fields_validate(self, client):
        self._rule(client, "bot-rule", 'bot.matched and not bot.verified and bot.category = "search"')
        self._rule(client, "bot-pending", "bot.matched and not bot.verified and not bot.verification_pending")

    def test_bot_fields_allowed_in_response_rules(self, client, db):
        from app.services.security_rules import expression_ast_is_response

        self._rule(client, "bot-404", "bot.verified and http.response.status_code = 404")
        rule = db.query(SecurityRule).filter_by(name="bot-404").one()
        assert expression_ast_is_response(rule.expression_ast)
