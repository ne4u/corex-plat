"""Tests for the /rate-limits API endpoints, including priority ordering."""

import json

import pytest
from app.api.v1 import rate_limits
from app.models.models import NetworkList, RateLimit, RiskRuleset
from app.services.haproxy_expr import haproxy_acl_to_ast
from app.services.policy_agent import generate_bundle
from app.services.rate_limits import _meaning
from sqlalchemy.exc import IntegrityError
from tests.factories import make_rate_limit


def gate(db):
    """What the agent gets as the condition of the first rate limit."""
    return json.loads(generate_bundle(db))["rate_limits"][0]["expression_ast"]



class TestRateLimitsAPI:
    def _create(self, client, name, **overrides):
        payload = {"name": name, "limit_type": "basic", "events": 100, "window_seconds": 60}
        payload.update(overrides)
        resp = client.post("/api/v1/rate-limits", json=payload)
        assert resp.status_code == 200
        return resp.json()

    def test_list_empty(self, client):
        resp = client.get("/api/v1/rate-limits")
        assert resp.status_code == 200
        assert resp.json() == []

    def test_create_assigns_incrementing_priority(self, client, db):
        r1 = self._create(client, "rl1")
        r2 = self._create(client, "rl2")
        assert r1["priority"] == 0
        assert r2["priority"] == 1

    @pytest.mark.parametrize("kind", ["security_rule", "waf_or_security_rule"])
    def test_limits_on_blocks_of_security_rules_reach_the_agent(self, client, db, kind):
        numbers = {"events": 5, "window_seconds": 120, "burst": 0, "duration_seconds": 900}
        made = self._create(client, "hits", limit_type=kind, action="tarpit", **numbers)
        assert made["limit_type"] == kind
        (sent,) = json.loads(generate_bundle(db))["rate_limits"]
        assert (sent["limit_type"], sent["action"]) == (kind, "tarpit")
        assert [sent[k] for k in ("events", "window_secs", "burst", "duration_secs")] == [5, 120, 0, 900]

    def test_list_ordered_by_priority(self, client, db):
        self._create(client, "rl1")
        self._create(client, "rl2")
        rules = client.get("/api/v1/rate-limits").json()
        assert [r["name"] for r in rules] == ["rl1", "rl2"]

    def test_reorder(self, client, db):
        r1 = self._create(client, "rl1")
        r2 = self._create(client, "rl2")
        r3 = self._create(client, "rl3")
        resp = client.put("/api/v1/rate-limits/reorder", json={"ordered_ids": [r3["id"], r1["id"], r2["id"]]})
        assert resp.status_code == 200
        rules = client.get("/api/v1/rate-limits").json()
        assert [r["name"] for r in rules] == ["rl3", "rl1", "rl2"]
        assert [r["priority"] for r in rules] == [0, 1, 2]

    def test_create_after_reorder_appends_at_end(self, client, db):
        r1 = self._create(client, "rl1")
        r2 = self._create(client, "rl2")
        client.put("/api/v1/rate-limits/reorder", json={"ordered_ids": [r2["id"], r1["id"]]})
        r3 = self._create(client, "rl3")
        rules = client.get("/api/v1/rate-limits").json()
        assert [r["name"] for r in rules] == ["rl2", "rl1", "rl3"]
        assert r3["priority"] == 2

    def test_create_and_update_ha_rate_controls(self, client):
        r = self._create(client, "rl-ha", consistency="local", algorithm="gcra")
        assert r["consistency"] == "local"
        assert r["algorithm"] == "gcra"
        resp = client.put(f"/api/v1/rate-limits/{r['id']}", json={"consistency": "strict", "algorithm": "sliding"})
        assert resp.status_code == 200
        assert resp.json()["consistency"] == "strict"
        assert resp.json()["algorithm"] == "sliding"

    def test_invalid_ha_rate_controls_rejected(self, client):
        resp = client.post(
            "/api/v1/rate-limits",
            json={"name": "rl-invalid", "limit_type": "basic", "consistency": "sometimes", "algorithm": "token"},
        )
        assert resp.status_code == 422

    def test_update_rejects_invalid_rate_controls_without_committing(self, client):
        """A PUT with unsupported values must fail validation before the
        service commits — previously the row was corrupted and subsequent
        bundles could not deserialize in the agent."""
        r = self._create(client, "rl-update-guard", consistency="local", algorithm="gcra")
        for payload in (
            {"algorithm": "token"},
            {"consistency": "sometimes"},
            {"algorithm": None},
            {"consistency": None},
        ):
            resp = client.put(f"/api/v1/rate-limits/{r['id']}", json=payload)
            assert resp.status_code == 422, payload
        stored = client.get(f"/api/v1/rate-limits").json()
        row = next(x for x in stored if x["id"] == r["id"])
        assert row["algorithm"] == "gcra"
        assert row["consistency"] == "local"

    def test_update_accepts_valid_rate_controls(self, client):
        r = self._create(client, "rl-update-valid")
        resp = client.put(f"/api/v1/rate-limits/{r['id']}", json={"algorithm": "gcra", "consistency": "local"})
        assert resp.status_code == 200
        assert resp.json()["algorithm"] == "gcra"
        assert resp.json()["consistency"] == "local"


class TestValues:
    """What the agent cannot use, or takes for something else."""

    def _limit(self, name="rl", **more):
        return {"name": name, "limit_type": "basic"} | more

    def test_a_name_is_taken_once(self, client):
        ids = [client.post(URL, json=self._limit(name)).json()["id"] for name in ("a", "b")]
        assert client.post(URL, json=self._limit(" a ")).status_code == 409
        assert client.put(f"{URL}/{ids[1]}", json={"name": "a"}).status_code == 409
        assert client.put(f"{URL}/{ids[0]}", json={"name": "a", "events": 7}).status_code == 200

    @pytest.mark.parametrize("change", ["create_rate_limit", "update_rate_limit"])
    def test_a_name_that_another_request_takes_in_the_meantime(self, client, monkeypatch, change):
        ours = client.post(URL, json=self._limit("ours")).json()["id"]
        write = getattr(rate_limits, change)

        def after_the_other(db, *args):
            make_rate_limit(db, name="new")
            db.commit()
            return write(db, *args)

        monkeypatch.setattr(rate_limits, change, after_the_other)
        if change == "create_rate_limit":
            resp = client.post(URL, json=self._limit("new"))
        else:
            resp = client.put(f"{URL}/{ours}", json={"name": "new"})
        assert (resp.status_code, resp.json()["detail"]) == (409, "A rate limit with this name already exists")
        assert sorted(r["name"] for r in client.get(URL).json()) == ["new", "ours"]

    def test_other_conflicts_are_not_blamed_on_the_name(self, client, monkeypatch):
        def refuse(*_):
            raise IntegrityError("insert", {}, Exception("listener_id"))

        monkeypatch.setattr(rate_limits, "create_rate_limit", refuse)
        with pytest.raises(IntegrityError):
            client.post(URL, json=self._limit())

    def test_older_rows_without_numbers_are_still_shown(self, client, db):
        old = make_rate_limit(db, name="old")
        # A new row would get the defaults instead.
        old.events = old.burst = old.window_seconds = None
        db.flush()
        assert [(r["events"], r["burst"]) for r in client.get(URL).json()] == [(None, None)]

    @pytest.mark.parametrize(
        "bad",
        [
            {"name": " "}, {"events": -1}, {"burst": -1}, {"window_seconds": 0}, {"duration_seconds": -1},
            {"response_code": 70000}, {"response_code": 100}, {"match_status_code": 4040}, {"waf_event_threshold": 0},
            {"waf_window_seconds": 0}, {"waf_block_duration": -5}, {"events": 2**31},
            {"events": None}, {"window_seconds": None}, {"burst": None},
        ],
    )
    def test_refused(self, client, db, bad):
        assert client.post(URL, json=self._limit() | bad).status_code == 422
        limit = client.post(URL, json=self._limit()).json()
        assert client.put(f"{URL}/{limit['id']}", json=bad).status_code == 422

    def test_older_rows_are_still_shown(self, client, db):
        make_rate_limit(db, name="old", events=-1, window_seconds=0)
        assert [r["events"] for r in client.get(URL).json()] == [-1]

    def test_empty_texts_are_no_scope(self, client, db):
        client.post(URL, json=self._limit(rate_key="header", rate_header="", method="", path_pattern=""))
        [limit] = json.loads(generate_bundle(db))["rate_limits"]
        assert (limit["rate_header"], limit["method"], limit["path_pattern"]) == (None, None, None)


URL = "/api/v1/rate-limits"
HEAD = 'http.request.method = "HEAD"'


def advanced(**overrides):
    return {"name": "heads", "limit_type": "advanced", "expression": HEAD} | overrides


class TestExpressions:
    """Advanced rate limits have the expressions of Security Rules."""

    def test_saved_as_written_and_in_the_bundle(self, client, db):
        r = client.post(URL, json=advanced())
        assert r.status_code == 200, r.text
        assert r.json()["expression"] == HEAD
        assert gate(db) == {"type": "compare", "field": "http.request.method", "op": "=", "value": "HEAD"}

    @pytest.mark.parametrize("expression", ["", None])
    def test_optional(self, client, expression):
        assert client.post(URL, json=advanced(expression=expression, url_path="/api")).status_code == 200

    @pytest.mark.parametrize(
        ("expression", "why"),
        [
            ("http.request.method = HEAD", "Expected value"),
            ("http.request.method", "requires an operator"),
            ('http.request.uri.path contains admin', "Expected value"),
            ('nope = "x"', "Unknown field"),
            ("ip.src in $network:gone", "not found"),
            ("http.response.status_code = 404", "before there is a response"),
            ('http.request.method = "HEAD" and http.response.headers["x-a"] exists', "before there is a response"),
            ('http.request.uri.path ~ "(?=/api)"', "Pattern"),
            ("{ src 10.0.0.0/8 }", "old HAProxy condition"),
            ("!{ nope }", "old HAProxy condition"),
        ],
    )
    def test_rejected(self, client, db, expression, why):
        checked = client.post(f"{URL}/validate", json={"expression": expression}).json()
        assert checked["ok"] is False and why in checked["error"]
        r = client.post(URL, json=advanced(expression=expression))
        assert r.status_code == 400 and why in r.json()["detail"]

        limit = client.post(URL, json=advanced()).json()
        assert client.put(f"{URL}/{limit['id']}", json={"expression": expression}).status_code == 400
        db.expire_all()
        assert db.get(RateLimit, limit["id"]).expression == HEAD

    def test_validate(self, client):
        assert client.post(f"{URL}/validate", json={"expression": ""}).json()["ok"] is True
        checked = client.post(f"{URL}/validate", json={"expression": HEAD}).json()
        assert checked["ok"] is True and checked["ast"]["value"] == "HEAD"

    def test_only_checked_where_it_counts(self, client):
        limit = client.post(URL, json=advanced(limit_type="basic", expression="left over")).json()
        assert limit["expression"] == "left over"
        assert client.put(f"{URL}/{limit['id']}", json={"events": 5}).status_code == 200
        assert client.put(f"{URL}/{limit['id']}", json={"limit_type": "advanced"}).status_code == 400

    def test_reads_a_risk_ruleset(self, client, db):
        db.add(RiskRuleset(name="Bots", slug="bots"))
        db.commit()
        assert client.post(URL, json=advanced(expression="risk.bots.score > 5")).status_code == 200
        r = client.post(URL, json=advanced(name="other", expression="risk.nope.score > 5"))
        assert r.status_code == 400 and "Unknown risk ruleset" in r.json()["detail"]

    def test_protects_the_list_it_reads(self, client, db):
        lst = NetworkList(name="office")
        db.add(lst)
        db.commit()
        limit = client.post(URL, json=advanced(expression="not ip.src in $network:office")).json()
        r = client.delete(f"/api/v1/security-lists/network/{lst.id}")
        assert r.status_code == 409 and "rate limit 'heads'" in r.json()["detail"]
        client.put(f"{URL}/{limit['id']}", json={"limit_type": "basic"})
        assert client.delete(f"/api/v1/security-lists/network/{lst.id}").status_code == 200

    def test_off_while_its_fingerprint_is_not_captured(self, client, db):
        ja4 = client.post(URL, json=advanced(expression='http.request.ja4 = "t13d1516h2_abc"')).json()["id"]
        other = client.post(URL, json=advanced(name="other")).json()["id"]
        for value, on in (("false", False), ("true", True)):
            assert client.put("/api/v1/settings/ja4_enabled", json={"value": value}).status_code == 200
            db.expire_all()
            assert db.get(RateLimit, ja4).enabled is on
            assert db.get(RateLimit, other).enabled is True


class TestHaproxyConditions:
    """Rows from before 2026-12 hold HAProxy conditions."""

    @pytest.mark.parametrize(
        ("old", "new"),
        [
            ("{ method HEAD }", HEAD),
            ("method HEAD", HEAD),
            ("!{ method HEAD }", f"not {HEAD}"),
            ("{ method HEAD GET }", f'{HEAD} or http.request.method = "GET"'),
            ("{ method HEAD } { path_beg /api }", f'{HEAD} and http.request.uri.path starts_with "/api"'),
            (
                "{ path_beg /a /b } !{ hdr(X-Key) -m found }",
                'http.request.uri.path starts_with "/a" and not http.request.headers["x-key"] exists or '
                'http.request.uri.path starts_with "/b" and not http.request.headers["x-key"] exists',
            ),
            (r'{ path_reg ^/"x"\d+$ }', r'http.request.uri.path ~ "^/\"x\"\\d+$"'),
            ("{ hdr(x-n) gt 5 }", 'http.request.headers["x-n"] > 5'),
        ],
    )
    def test_shown_and_saved_in_the_new_syntax(self, client, db, old, new):
        limit = make_rate_limit(db, limit_type="advanced", expression=old)
        before = haproxy_acl_to_ast(old)
        assert gate(db) == before
        assert [r["expression"] for r in client.get(URL).json()] == [new]
        assert db.get(RateLimit, limit.id).expression == old

        r = client.put(f"{URL}/{limit.id}", json={"expression": new, "events": 7})
        assert r.status_code == 200, r.text
        db.expire_all()
        assert db.get(RateLimit, limit.id).expression == new
        assert _meaning(gate(db)) == _meaning(before)
        # A script that still sends the old one.
        assert client.post(URL, json=advanced(name="again", expression=old)).json()["expression"] == new

    @pytest.mark.parametrize("old", ["{ src 10.0.0.0/8 }", "src 10.0.0.0/8", "{ dst 10.0.0.1 }", "{ ssl_fc }"])
    def test_kept_without_an_equivalent(self, client, db, old):
        limit = make_rate_limit(db, limit_type="advanced", expression=old)
        assert client.get(URL).json()[0]["expression"] == old
        r = client.put(f"{URL}/{limit.id}", json={"expression": old, "events": 7})
        assert r.status_code == 200 and r.json()["events"] == 7
        assert gate(db) == haproxy_acl_to_ast(old)

    def test_unreadable_never_matches_but_can_be_changed(self, client, db):
        broken = "{ nope }"
        limit = make_rate_limit(db, limit_type="advanced", expression=broken)
        assert gate(db) == {"type": "literal", "value": False}
        # The form sends all fields, also the ones that did not change.
        [shown] = client.get(URL).json()
        r = client.put(f"{URL}/{limit.id}", json={**shown, "name": "renamed", "enabled": False})
        assert r.status_code == 200, r.text
        assert (r.json()["name"], r.json()["enabled"], r.json()["expression"]) == ("renamed", False, broken)
        assert client.put(f"{URL}/{limit.id}", json={"expression": broken + " x"}).status_code == 400

    def test_unreadable_is_checked_when_it_comes_into_use(self, client, db):
        limit = make_rate_limit(db, limit_type="basic", expression="{ nope }")
        assert client.put(f"{URL}/{limit.id}", json={"events": 7}).status_code == 200
        assert client.put(f"{URL}/{limit.id}", json={"limit_type": "advanced"}).status_code == 400
