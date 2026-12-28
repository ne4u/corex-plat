import json
import os
import time
from datetime import UTC, datetime

import pytest
from app.models.models import WafMetric, WafRule
from app.services import policy_agent
from tests.factories import (
    make_backend,
    make_listener,
    make_waf_exception,
    make_waf_rule,
)


def test_list_waf_rules(client, db):
    rule = make_waf_rule(db, name="waf")
    res = client.get("/api/v1/waf-rules")
    print("RESPONSE:", res.status_code, res.text)
    assert res.status_code == 200
    data = res.json()
    assert len(data) == 1
    assert data[0]["name"] == rule.name


def test_create_waf_rule(client, db):
    res = client.post(
        "/api/v1/waf-rules",
        json={
            "name": "new-waf",
            "action": "block",
            "rule_set": "coraza",
            "engine": "On",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["name"] == "new-waf"
    # Legacy coraza-spoa-era values normalize to 'crs'.
    assert data["rule_set"] == "crs"
    assert db.query(WafRule).count() == 1


def test_update_waf_rule(client, db):
    rule = make_waf_rule(db, name="waf", action="block")
    res = client.put(
        f"/api/v1/waf-rules/{rule.id}",
        json={"action": "allow"},
    )
    assert res.status_code == 200
    assert res.json()["action"] == "allow"


def test_create_waf_rule_normalizes_captcha_to_challenge(client, db):
    # The former "captcha" action is converged into "challenge"; old clients
    # that still send "captcha" should be accepted and normalized.
    res = client.post(
        "/api/v1/waf-rules",
        json={"name": "legacy-captcha", "action": "captcha"},
    )
    assert res.status_code == 200
    assert res.json()["action"] == "challenge"


def test_create_waf_rule_rejects_unknown_action(client, db):
    res = client.post(
        "/api/v1/waf-rules",
        json={"name": "bad-action", "action": "tarpit"},
    )
    assert res.status_code == 422


def test_create_waf_rule_rejects_rate_enabled_with_allow(client, db):
    # Rate-based counting is a no-op for the "allow" action (the generator
    # short-circuits before the counters), so the combination is rejected.
    res = client.post(
        "/api/v1/waf-rules",
        json={"name": "allow-rate", "action": "allow", "rate_enabled": True},
    )
    assert res.status_code == 422


def test_create_waf_rule_normalizes_rate_action_captcha(client, db):
    res = client.post(
        "/api/v1/waf-rules",
        json={"name": "legacy-rate", "action": "block", "rate_enabled": True, "rate_action": "captcha"},
    )
    assert res.status_code == 200
    assert res.json()["rate_action"] == "challenge"


def test_delete_waf_rule(client, db):
    rule = make_waf_rule(db, name="waf")
    res = client.delete(f"/api/v1/waf-rules/{rule.id}")
    assert res.status_code == 200
    assert db.query(WafRule).count() == 0


def test_waf_exception_crud(client, db):
    rule = make_waf_rule(db, name="waf")
    payload = {
        "waf_rule_id": rule.id,
        "name": "ex",
        "rule_id": "123",
        "action": "remove",
    }
    res = client.post("/api/v1/waf-exceptions", json=payload)
    assert res.status_code == 200
    ex_id = res.json()["id"]

    res = client.get("/api/v1/waf-exceptions")
    assert res.status_code == 200
    assert len(res.json()) == 1

    res = client.put(f"/api/v1/waf-exceptions/{ex_id}", json={"name": "updated"})
    assert res.status_code == 200
    assert res.json()["name"] == "updated"

    res = client.delete(f"/api/v1/waf-exceptions/{ex_id}")
    assert res.status_code == 200


def test_waf_rule_version_snapshot_and_restore(client, db):
    rule = make_waf_rule(db, name="waf", action="block")
    res = client.post(f"/api/v1/waf/rules/{rule.id}/snapshot?version=v1")
    assert res.status_code == 200
    version_id = res.json()["id"]
    assert res.json()["version"] == "v1"

    res = client.put(f"/api/v1/waf-rules/{rule.id}", json={"action": "allow"})
    assert res.status_code == 200

    res = client.post(f"/api/v1/waf/rules/{rule.id}/restore/{version_id}")
    assert res.status_code == 200
    assert res.json()["action"] == "block"

    res = client.get("/api/v1/waf/rule-versions")
    assert res.status_code == 200
    assert len(res.json()) == 1


def test_waf_rule_version_auto_prune(client, db):
    rule = make_waf_rule(db, name="waf-prune", action="block")
    # Lower the per-rule max to 3
    res = client.put("/api/v1/waf/rule-versions/max", json={"value": "3"})
    assert res.status_code == 200
    assert res.json()["value"] == "3"

    for i in range(5):
        res = client.post(f"/api/v1/waf/rules/{rule.id}/snapshot?version=v{i}")
        assert res.status_code == 200

    res = client.get("/api/v1/waf/rule-versions", params={"waf_rule_id": rule.id})
    assert res.status_code == 200
    versions = res.json()
    assert len(versions) == 3
    # The 3 newest (v2, v3, v4) are kept; v0 and v1 are pruned
    kept = {v["version"] for v in versions}
    assert kept == {"v2", "v3", "v4"}


def test_waf_rule_version_max_zero_unlimited(client, db):
    rule = make_waf_rule(db, name="waf-unlimited", action="block")
    res = client.put("/api/v1/waf/rule-versions/max", json={"value": "0"})
    assert res.status_code == 200
    assert res.json()["value"] == "0"

    for i in range(5):
        res = client.post(f"/api/v1/waf/rules/{rule.id}/snapshot?version=v{i}")
        assert res.status_code == 200

    res = client.get("/api/v1/waf/rule-versions", params={"waf_rule_id": rule.id})
    assert res.status_code == 200
    assert len(res.json()) == 5


def test_waf_rule_version_delete(client, db):
    rule = make_waf_rule(db, name="waf-delete", action="block")
    res = client.post(f"/api/v1/waf/rules/{rule.id}/snapshot?version=v1")
    assert res.status_code == 200
    vid = res.json()["id"]

    res = client.delete(f"/api/v1/waf/rule-versions/{vid}")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    # Second delete returns 404
    res = client.delete(f"/api/v1/waf/rule-versions/{vid}")
    assert res.status_code == 404

    # Gone from list
    res = client.get("/api/v1/waf/rule-versions", params={"waf_rule_id": rule.id})
    assert res.status_code == 200
    assert len(res.json()) == 0


def test_waf_rule_version_max_get_set_validation(client, db):
    # Default is 10 from env/config
    res = client.get("/api/v1/waf/rule-versions/max")
    assert res.status_code == 200
    assert res.json()["value"] == "10"

    # Set to 5
    res = client.put("/api/v1/waf/rule-versions/max", json={"value": "5"})
    assert res.status_code == 200
    assert res.json()["value"] == "5"

    # Persists
    res = client.get("/api/v1/waf/rule-versions/max")
    assert res.status_code == 200
    assert res.json()["value"] == "5"

    # Negative rejected
    res = client.put("/api/v1/waf/rule-versions/max", json={"value": "-1"})
    assert res.status_code == 400

    # Non-integer rejected
    res = client.put("/api/v1/waf/rule-versions/max", json={"value": "abc"})
    assert res.status_code == 400

    # 0 is allowed (unlimited)
    res = client.put("/api/v1/waf/rule-versions/max", json={"value": "0"})
    assert res.status_code == 200
    assert res.json()["value"] == "0"


def test_waf_rules_export_import(client, db):
    make_waf_rule(db, name="waf")
    res = client.get("/api/v1/waf/rules/export")
    assert res.status_code == 200
    data = res.json()
    assert len(data["rules"]) == 1

    # Rename before re-import so the unique name constraint does not fire
    data["rules"][0]["name"] = "waf-copy"
    res = client.post("/api/v1/waf/rules/import", json=data)
    assert res.status_code == 200
    assert db.query(WafRule).count() == 2


def test_import_brings_the_exceptions_of_each_rule_along(client, db):
    """They kept the ids of the export, which are other rules here, or none."""
    make_waf_rule(db, name="other")
    rule = make_waf_rule(db, name="shop")
    rule.priority, rule.rule_set_last_updated_at = 3, datetime(2026, 1, 2)
    db.commit()
    make_waf_exception(db, waf_rule_id=rule.id, name="own", rule_id="942100")
    make_waf_exception(db, waf_rule_id=None, name="all", rule_id="942200")
    data = client.get("/api/v1/waf/rules/export").json()
    data["rules"] = [r | {"name": f"{r['name']} 2"} for r in data["rules"]]

    res = client.post("/api/v1/waf/rules/import", json=data)
    assert res.json() == {"status": "ok", "rules": 2, "exceptions": 2, "left_out": []}
    rules = {r["id"]: r["name"] for r in client.get("/api/v1/waf-rules").json()}
    assert list(rules.values()) == ["other", "shop", "other 2", "shop 2"]
    added = client.get("/api/v1/waf-exceptions").json()[-2:]
    assert {e["name"]: rules.get(e["waf_rule_id"]) for e in added} == {"own": "shop 2", "all": None}


@pytest.mark.parametrize(
    ("entries", "status", "why"),
    [
        ({"rules": [{"name": "new"}, {"name": "waf"}]}, 409, "already"),
        ({"rules": [{"name": "new"}, {"name": "x", "paranoia_level": 9}]}, 400, "paranoia_level"),
        ({"rules": [{"name": "new"}, {"name": "x", "listener_id": 99}]}, 400, "listener"),
        ({"rules": [{"name": "new"}], "exceptions": [{"name": "e", "rule_id": "1", "waf_rule_id": 9}]}, 400, "missing"),
        ({"rules": [{"name": "new"}], "exceptions": [{"name": "e", "action": "open"}]}, 400, "action"),
        ({"rules": ["new"]}, 400, "new"),
        ({"other": []}, 400, "not an export"),
    ],
)
def test_import_adds_all_or_nothing(client, db, entries, status, why):
    make_waf_rule(db, name="waf")
    db.commit()
    res = client.post("/api/v1/waf/rules/import", json=entries)
    assert res.status_code == status
    assert why in res.json()["detail"]
    assert [r["name"] for r in client.get("/api/v1/waf-rules").json()] == ["waf"]


def test_waf_rule_names_are_taken_once(client, db):
    for name in ("one", "two"):
        assert client.post("/api/v1/waf-rules", json={"name": f" {name} "}).json()["name"] == name
    res = client.post("/api/v1/waf-rules", json={"name": "one"})
    assert (res.status_code, res.json()["detail"]) == (409, "There is already a WAF policy called “one”")
    rid = client.get("/api/v1/waf-rules").json()[1]["id"]
    assert client.put(f"/api/v1/waf-rules/{rid}", json={"name": "one"}).status_code == 409
    assert client.put(f"/api/v1/waf-rules/{rid}", json={"name": "two", "engine": "Off"}).status_code == 200


@pytest.mark.parametrize(
    "fields",
    [
        {"name": " "},
        {"path_pattern": "^/api"},
        {"content_types": "json; charset"},
        {"rate_events": 0},
        {"rate_duration_seconds": -1},
        {"inbound_anomaly_threshold": -5},
    ],
)
def test_waf_rules_that_cannot_work_are_refused(client, db, fields):
    assert client.post("/api/v1/waf-rules", json={"name": "waf", **fields}).status_code == 422
    # Rows from before still show.
    rule = make_waf_rule(db, name="old")
    for key, value in fields.items():
        setattr(rule, key, value)
    db.commit()
    assert client.get("/api/v1/waf-rules").status_code == 200


def test_deleting_a_waf_rule_takes_what_belongs_to_it(client, db):
    """Postgres refused it, and without their rule exceptions would be for all."""
    from app.models.models import WafException, WafRuleVersion

    rule = make_waf_rule(db, name="waf")
    make_waf_exception(db, waf_rule_id=rule.id, name="own", rule_id="1")
    make_waf_exception(db, waf_rule_id=None, name="all", rule_id="1")
    client.post(f"/api/v1/waf/rules/{rule.id}/snapshot?version=v1")
    assert client.delete(f"/api/v1/waf-rules/{rule.id}").status_code == 200
    assert [e.name for e in db.query(WafException)] == ["all"]
    assert db.query(WafRuleVersion).count() == 0


def test_what_was_saved_before_there_were_checks_can_come_back(client, db):
    """One old limit or exception made the whole import or version useless."""
    old = {"path_pattern": "^/api", "content_types": "json; charset"}
    entries = {"rules": [{"id": 5, "name": "old", **old}, {"id": 6, "name": "new"}], "waf_limits_work": True}
    entries["exceptions"] = [{"name": "e", "rule_id": "abc", "waf_rule_id": 5}, {"name": "f", "rule_id": "942100"}]
    assert client.post("/api/v1/waf/rules/import", json=entries).status_code == 200
    rule = client.get("/api/v1/waf-rules").json()[0]
    assert {k: rule[k] for k in old} == old
    problems = {e["name"]: e["problem"] for e in client.get("/api/v1/waf-exceptions").json()}
    assert problems["f"] is None
    assert "not a signature ID" in problems["e"]

    version = client.post(f"/api/v1/waf/rules/{rule['id']}/snapshot?version=v1").json()["id"]
    client.put(f"/api/v1/waf-rules/{rule['id']}", json={"path_pattern": "/api", "content_types": None})
    restored = client.post(f"/api/v1/waf/rules/{rule['id']}/restore/{version}")
    assert (restored.status_code, restored.json()["path_pattern"]) == (200, "^/api")


def test_restore_keeps_name_place_and_switch(client, db):
    make_waf_rule(db, name="first")
    rule = make_waf_rule(db, name="waf", paranoia_level=3)
    version = client.post(f"/api/v1/waf/rules/{rule.id}/snapshot?version=v1").json()["id"]
    client.put(f"/api/v1/waf-rules/{rule.id}", json={"name": "renamed", "enabled": False, "paranoia_level": 1})
    client.put("/api/v1/waf-rules/reorder", json={"ordered_ids": [rule.id]})

    restored = client.post(f"/api/v1/waf/rules/{rule.id}/restore/{version}").json()
    assert restored["paranoia_level"] == 3
    assert (restored["name"], restored["enabled"], restored["priority"]) == ("renamed", False, 0)


@pytest.mark.parametrize("field", ["condition_operator", "matcher"])
def test_an_old_way_to_compare_does_not_keep_an_exception_from_being_changed(client, db, field):
    ex = make_waf_exception(db, name="old", rule_id="942100", zone="ARGS", variable="q", value="a",
                            condition_variable="REQUEST_URI", condition_value="/a")
    setattr(ex, field, "is")
    db.commit()
    url = f"/api/v1/waf-exceptions/{ex.id}"
    saved = client.get("/api/v1/waf-exceptions").json()[0]
    # The page sends all fields.
    for change in ({"name": "new"}, {**saved, "name": "newer"}):
        res = client.put(url, json=change)
        assert (res.status_code, res.json().get(field)) == (200, "is"), res.text
    assert client.put(url, json={field: "like"}).status_code == 400
    # Nor can it move to the other one.
    other = "matcher" if field == "condition_operator" else "condition_operator"
    assert client.put(url, json={other: "is"}).status_code == 400


def test_exceptions_that_do_nothing_are_refused(client, db):
    res = client.post("/api/v1/waf-exceptions", json={"name": "ex", "action": "remove"})
    assert (res.status_code, res.json()["detail"]) == (400, "Choose the signatures that the exception is for")
    assert client.post("/api/v1/waf-exceptions", json={"name": "ex", "rule_id": "1", "waf_rule_id": 9}).status_code == 400

    eid = client.post("/api/v1/waf-exceptions", json={"name": "ex", "rule_id": "942100"}).json()["id"]
    assert client.put(f"/api/v1/waf-exceptions/{eid}", json={"rule_id": ""}).status_code == 400
    assert client.get("/api/v1/waf-exceptions").json()[0]["rule_id"] == "942100"
    preview = client.post("/api/v1/waf/exceptions/preview", json={"rule_id": "abc"}).json()
    assert "not a signature ID" in preview["problem"]


def test_waf_rule_refresh_rule_set_success(client, db, tmp_path, monkeypatch):
    """POST /waf/rules/{id}/refresh-rule-set triggers a download."""
    from app.services import rule_set_downloader

    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    rule = make_waf_rule(db, name="remote-waf", rule_set="remote", rule_set_url="https://example.com/rules.conf")

    from unittest.mock import MagicMock, patch

    mock_resp = MagicMock()
    mock_resp.text = 'SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"'
    mock_resp.raise_for_status = MagicMock()

    with patch("app.services.rule_set_downloader.requests.get", return_value=mock_resp):
        with patch("app.services.rule_set_downloader.has_unapplied_changes", return_value=True):
            res = client.post(f"/api/v1/waf/rules/{rule.id}/refresh-rule-set")

    assert res.status_code == 200
    assert res.json()["ok"] is True


def test_waf_rule_refresh_rule_set_not_remote(client, db):
    """POST /waf/rules/{id}/refresh-rule-set returns 400 for non-remote rules."""
    rule = make_waf_rule(db, name="crs-waf", rule_set="crs")
    res = client.post(f"/api/v1/waf/rules/{rule.id}/refresh-rule-set")
    assert res.status_code == 400


def test_waf_rule_refresh_rule_set_no_url(client, db):
    """POST /waf/rules/{id}/refresh-rule-set returns 400 when no URL is set."""
    rule = make_waf_rule(db, name="remote-waf", rule_set="remote", rule_set_url=None)
    res = client.post(f"/api/v1/waf/rules/{rule.id}/refresh-rule-set")
    assert res.status_code == 400


def test_waf_health(client, db, temp_agent_paths, tmp_path, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr("app.core.database.SessionLocal", lambda: db)
    monkeypatch.setattr(get_settings(), "ANGIE_CONFIG_PATH", str(tmp_path / "angie.conf"))
    with open(temp_agent_paths["cfg"], "w") as f:
        f.write("applied")
    res = client.get("/api/v1/waf/health")
    assert res.status_code == 200
    data = res.json()
    # The agent loads the file when it changes, so this would apply every pending change.
    with open(temp_agent_paths["cfg"]) as f:
        assert f.read() == "applied"
    assert data["config_generated"] is True
    assert data["status"] in ("ok", "degraded")
    assert "agent_reachable" in data
    assert "config_present" in data
    assert "log_present" in data


def test_waf_logs(client, temp_agent_paths):
    log_path = temp_agent_paths["log"]
    with open(log_path, "w") as f:
        f.write('{"action":"deny"}\n')
    res = client.get("/api/v1/waf/logs")
    assert res.status_code == 200
    data = res.json()
    assert len(data["events"]) == 1
    assert data["events"][0]["raw"] == '{"action":"deny"}'


def _write_events(path, *events):
    with open(path, "w") as f:
        f.writelines(json.dumps(e, separators=(",", ":")) + "\n" for e in events)


def _uris(client, query=""):
    res = client.get(f"/api/v1/waf/logs?{query}")
    assert res.status_code == 200, res.text
    return [e["uri"] for e in res.json()["events"]]


def test_waf_logs_have_all_protections(client, temp_agent_paths):
    """The page was empty where only bans, rate limits or rules had something to do."""
    modules = ["waf", "rules", "ratelimit", "bans", "policy", "armor", "req_fp", "logic", "leak_watch", "governance"]
    _write_events(temp_agent_paths["log"], *({"action": "deny", "module": m, "uri": f"/{m}"} for m in modules))
    events = client.get("/api/v1/waf/logs").json()["events"]
    assert [e["module"] for e in events] == modules[::-1]
    for m in modules:
        assert _uris(client, f"module={m}") == [f"/{m}"]
    # A typo must not look as if nothing had happened.
    assert client.get("/api/v1/waf/logs?module=ban").status_code == 422


def test_waf_logs_find_what_the_waf_did_among_many_bans(client, temp_agent_paths):
    """Bans and rate limits come in crowds. They pushed out what the WAF did."""
    detail = {"profile": "listener_7", "rules": [], "score": 3, "threshold": 5, "noticed": True}
    waf = {"action": "deny", "module": "waf", "uri": "/a", "host": "example.com", "detail": detail}
    ban = {"action": "deny", "module": "bans", "uri": '/?x="module":"waf"'}
    _write_events(temp_agent_paths["log"], {**waf, "uri": "/old"}, waf, *[ban] * 200)
    (event,) = client.get("/api/v1/waf/logs?limit=1&module=waf").json()["events"]
    assert (event["uri"], event["host"], event["listener_id"]) == ("/a", "example.com", 7)
    assert (event["score"], event["threshold"], event["noticed"]) == (3, 5, True)
    assert _uris(client, "limit=1") == [ban["uri"]]


def test_waf_logs_find_what_was_blocked_among_many_hits_that_were_not(client, temp_agent_paths):
    """Exceptions are made from what was blocked. Hits below the limit are far more."""
    hit = {"action": "pass", "module": "waf", "detail": {"noticed": True}}
    _write_events(
        temp_agent_paths["log"],
        {"action": "deny", "module": "waf", "uri": "/blocked"},
        {"action": "pass", "module": "waf", "uri": "/detected"},
        {"action": "pass", "module": "rules", "uri": "/allowed"},
        {"action": "redirect", "module": "rules", "uri": "/moved"},
        {"action": "challenge", "module": "ratelimit", "uri": "/asked"},
        *[{**hit, "uri": "/hit"}] * 50,
    )
    found = {r: _uris(client, f"limit=2&result={r}") for r in ("blocked", "wouldBlock", "passed", "redirected", "challenged", "noticed")}
    assert found == {
        "blocked": ["/blocked"],
        "wouldBlock": ["/detected"],
        "passed": ["/allowed"],
        "redirected": ["/moved"],
        "challenged": ["/asked"],
        "noticed": ["/hit", "/hit"],
    }


def test_waf_logs_find_a_listener_and_a_word_among_many_other_events(client, temp_agent_paths):
    """The links of a policy that only detects, and of the hits of a virtual patch."""
    rule = {"rule_id": "9000001", "severity": "CRITICAL", "msg": "CVE-2026-1234", "target": "ARGS:Comment"}
    hit = {"action": "pass", "module": "waf", "uri": "/hit", "client_ip": "192.0.2.1", "detail": {"profile": "listener_1"}}
    patch = {**hit, "uri": "/Patched", "ja4": "t13d1516h2_8daaf6152771", "detail": {"profile": "listener_2", "rules": [rule]}}
    # Only the WAF has signatures: the page does not show the ID of another rule, either.
    other = {"action": "deny", "module": "rules", "uri": "/other", "rule_id": "9000001"}
    _write_events(temp_agent_paths["log"], patch, *[hit] * 50, other)
    for query in ("listener=2", "search=9000001", "search=cve-2026-1234", "search=args:comment", "search=critical", "search=T13D1516H2", "search=%20/PATCHED%20"):
        assert _uris(client, f"limit=1&{query}") == ["/Patched"], query
    assert _uris(client, "listener=2&search=/hit") == []
    assert _uris(client, "limit=2&search=192.0.2.1") == ["/hit", "/hit"]


def test_waf_logs_have_only_decisions(client, temp_agent_paths):
    """An agent that started looked like a request that would have been blocked."""
    _write_events(temp_agent_paths["log"], {"level": "info", "message": "Starting policy-agent"}, {"action": "pass", "uri": "/a"})
    assert _uris(client) == ["/a"]
    assert _uris(client, "result=wouldBlock") == ["/a"]


def test_waf_logs_go_on_when_the_log_is_rotated(client, temp_agent_paths):
    """The page was empty after each rotation."""
    log = temp_agent_paths["log"]
    assert _uris(client) == []
    _write_events(log + ".1", {"action": "deny", "uri": "/1"}, {"action": "deny", "uri": "/2"})
    assert _uris(client) == ["/2", "/1"]
    _write_events(log, {"action": "deny", "uri": "/3"})
    assert _uris(client) == ["/3", "/2", "/1"]
    assert _uris(client, "limit=2&module=waf") == ["/3", "/2"]


def test_waf_logs_name_the_fields_that_matched(client, temp_agent_paths):
    """An exception for one field needs its name."""
    line = """{"time": 1, "module": "waf", "action": "deny", "client_ip": "192.0.2.1", "uri": "/a", "unique_id": "u",
        "rule_id": "942100", "detail": {"rules": [{"rule_id": "942100", "severity": "CRITICAL", "msg": "SQLi",
        "target": "ARGS:comment"}, {"rule_id": "920350", "severity": null, "msg": "Host"}]}}"""
    with open(policy_agent.settings.POLICY_AGENT_LOG_PATH, "w") as f:
        f.write(line.replace("\n", "") + "\n")
    (event,) = client.get("/api/v1/waf/logs").json()["events"]
    assert [(r["rule_id"], r["target"]) for r in event["rules"]] == [("942100", "ARGS:comment"), ("920350", None)]


def test_waf_logs_coraza_spoa_match_format(client, temp_agent_paths):
    """Coraza SPOA main emits zerolog JSON with a nested "match" object."""
    import json

    log_path = temp_agent_paths["log"]
    line = json.dumps(
        {
            "level": "error",
            "time": "2025-06-30T17:18:08Z",
            "match": {
                "client": "192.168.1.50",
                "file": "@owasp_crs/REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
                "line": 2810,
                "rule_id": 920420,
                "msg": "Request content type is not allowed by policy",
                "data": "|application/dns-message|",
                "severity": "critical",
                "version": "OWASP_CRS/4.18.0-dev",
                "tags": ["attack-protocol"],
                "server": "10.1.1.2",
                "uri": "/",
                "unique_id": "ABCDEF123456",
                "disruptive": True,
                "phase": "request-headers",
            },
        }
    )
    with open(log_path, "w") as f:
        f.write(line + "\n")
    res = client.get("/api/v1/waf/logs")
    assert res.status_code == 200
    data = res.json()
    assert len(data["events"]) == 1
    event = data["events"][0]
    assert event["action"] == "deny"
    assert event["rule_id"] == "920420"
    assert event["severity"] == "critical"
    assert event["client"] == "192.168.1.50"
    assert event["uri"] == "/"
    assert event["unique_id"] == "ABCDEF123456"
    assert event["msg"] == "Request content type is not allowed by policy"


def test_waf_haproxy_stats(client, db):
    now = datetime.now(UTC)
    db.add(
        WafMetric(
            captured_at=now.replace(tzinfo=None),
            action="deny",
            rule_id="1",
            severity="CRITICAL",
            msg="XSS",
            client="1.2.3.4",
            country="US",
            uri="/a",
        )
    )
    db.add(
        WafMetric(
            captured_at=now.replace(tzinfo=None),
            action="drop",
            rule_id="2",
            severity="HIGH",
            msg="SQLi",
            client="5.6.7.8",
            country="CA",
            uri="/b",
        )
    )
    db.commit()
    res = client.get("/api/v1/waf/haproxy-stats?from=2020-01-01T00:00:00&to=2099-01-01T00:00:00&breakdown=action")
    assert res.status_code == 200
    data = res.json()
    assert data["breakdown"] == "action"
    assert data["totals"] == {"deny": 1, "drop": 1}


class _FakeValkey:
    """Minimal in-memory stand-in for the Valkey client used by the captcha
    challenge/verify tests. Supports the subset of commands exercised by the
    endpoints: GET, SET (ex/nx), INCR (rate limiter), and DEL."""

    def __init__(self):
        self.store = {}

    def get(self, key):
        return self.store.get(key)

    def set(self, key, value, ex=None, nx=False):
        if nx and key in self.store:
            return None
        self.store[key] = value
        return True

    def incr(self, key):
        self.store[key] = int(self.store.get(key, 0)) + 1
        return self.store[key]

    def delete(self, *keys):
        removed = 0
        for key in keys:
            if key in self.store:
                del self.store[key]
                removed += 1
        return removed


def _use_fake_valkey(monkeypatch):
    """Route all valkey_client helpers through an in-memory fake."""

    fake = _FakeValkey()
    monkeypatch.setattr("app.core.valkey_client._get_client", lambda: fake)
    return fake


def _seed_cid(fake, cid, context):
    import json as _json

    fake.set(f"cap:cid:{cid}", _json.dumps(context))


def test_captcha_challenge_page(client, monkeypatch):
    # Test that the challenge page is served for a cid that resolves to a real
    # Valkey context, and that the only hidden field is the cid token itself —
    # rule details and the redirect target stay server-side.
    test_cid = "test_token_12345"
    context = {"i": 1, "t": "waf", "n": "test_rule", "r": "req_123", "u": "/foo"}
    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, test_cid, context)

    res = client.get(f"/api/v1/waf/captcha?cid={test_cid}")
    assert res.status_code == 200
    assert "Security Check" in res.text
    assert 'name="cid"' in res.text
    assert f'value="{test_cid}"' in res.text


def test_captcha_challenge_page_valid_cid_logs_issued_event(client, db, monkeypatch):
    # A challenge page served with a cid that resolves to a real Valkey
    # context must log an "issued" ChallengeEvent tied to the rule.
    from app.models.waf import ChallengeEvent

    test_cid = "valid_ctx_token"
    context = {"i": 9, "t": "security", "n": "risky", "r": "req_abc", "u": "/bar"}
    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, test_cid, context)

    res = client.get(f"/api/v1/waf/captcha?cid={test_cid}")
    assert res.status_code == 200
    events = db.query(ChallengeEvent).all()
    assert len(events) == 1
    assert events[0].event_type == "issued"
    assert events[0].rule_type == "security"
    assert events[0].rule_id == 9
    assert events[0].rule_name == "risky"
    assert events[0].request_id == "req_abc"


def test_captcha_challenge_page_rerender_logs_issued_once(client, db, monkeypatch):
    # Refreshing or re-rendering the same challenge page must not log a second
    # "issued" event — the context is marked with "l" on first render.
    from app.models.waf import ChallengeEvent

    test_cid = "rerender_token"
    context = {"i": 9, "t": "security", "n": "risky", "r": "req_abc", "u": "/bar"}
    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, test_cid, context)

    res = client.get(f"/api/v1/waf/captcha?cid={test_cid}")
    assert res.status_code == 200
    res = client.get(f"/api/v1/waf/captcha?cid={test_cid}")
    assert res.status_code == 200
    events = db.query(ChallengeEvent).all()
    assert len(events) == 1
    assert events[0].event_type == "issued"


def test_captcha_challenge_page_invalid_cid_rejected(client, db, monkeypatch):
    # A cid that does not resolve to a Valkey context (expired TTL,
    # already-solved token, or fabricated) must get an error page instead of a
    # solvable challenge — otherwise anyone could mint a _cv bypass cookie
    # without a rule ever matching their traffic.
    from app.models.waf import ChallengeEvent

    _use_fake_valkey(monkeypatch)

    res = client.get("/api/v1/waf/captcha?cid=nonexistent_token")
    assert res.status_code == 400
    assert "Challenge Expired" in res.text
    assert db.query(ChallengeEvent).count() == 0


def test_captcha_challenge_page_no_cid_rejected(client, db):
    # Direct access to the captcha URL without a cid gets an error page, not a
    # solvable challenge.
    from app.models.waf import ChallengeEvent

    res = client.get("/api/v1/waf/captcha")
    assert res.status_code == 400
    assert "Challenge Expired" in res.text
    assert db.query(ChallengeEvent).count() == 0


def test_verify_captcha_without_context_rejected(client, db, monkeypatch):
    # Verify submissions without a live challenge context (no cid, or a cid
    # that doesn't resolve) are refused — no event logged, no _cv cookie.
    from app.models.waf import ChallengeEvent
    from app.services.captcha_providers import CapProvider

    async def mock_verify(self, token, secret, remote_ip=None):
        return True

    monkeypatch.setattr(CapProvider, "verify", mock_verify)
    _use_fake_valkey(monkeypatch)

    res = client.post("/api/v1/waf/verify-captcha", data={"cap_token": "tok"})
    assert res.status_code == 400
    assert "Challenge Expired" in res.text
    assert "_cv=" not in res.headers.get("set-cookie", "")

    res = client.post(
        "/api/v1/waf/verify-captcha",
        data={"cid": "fabricated", "cap_token": "tok"},
        follow_redirects=False,
    )
    assert res.status_code == 400
    assert "_cv=" not in res.headers.get("set-cookie", "")
    assert db.query(ChallengeEvent).count() == 0


def test_verify_captcha_with_rule_logs_solved_event(client, db, monkeypatch):
    # A solved submission bound to a real challenge context logs a "solved"
    # ChallengeEvent with the context's rule attribution and redirects to the
    # context's stored URL — not to client-supplied fields.
    from app.models.waf import ChallengeEvent
    from app.services.captcha_providers import CapProvider

    async def mock_verify(self, token, secret, remote_ip=None):
        return True

    monkeypatch.setattr(CapProvider, "verify", mock_verify)

    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, "ctx_solve", {"i": 9, "t": "security", "n": "risky", "r": "req_xyz", "u": "/protected"})

    res = client.post(
        "/api/v1/waf/verify-captcha",
        data={"cid": "ctx_solve", "cap_token": "tok"},
        follow_redirects=False,
    )
    assert res.status_code == 302
    assert res.headers["location"] == "/protected"
    events = db.query(ChallengeEvent).all()
    assert len(events) == 1
    assert events[0].event_type == "solved"
    assert events[0].rule_type == "security"
    assert events[0].rule_id == 9
    assert events[0].rule_name == "risky"


def test_verify_captcha_redirect_same_origin(client, db, monkeypatch):
    # The post-solve redirect target comes from the stored context "u" field,
    # which HAProxy built from the original request's Host header — a field an
    # attacker controls on listeners without host restrictions. Cross-origin
    # or non-HTTP targets must fall back to "/" so a crafted challenge link
    # can't be used as an open redirect.
    from app.services.captcha_providers import CapProvider

    async def mock_verify(self, token, secret, remote_ip=None):
        return True

    monkeypatch.setattr(CapProvider, "verify", mock_verify)
    fake = _use_fake_valkey(monkeypatch)

    cases = [
        ("offsite", "https://evil.example/x", "/"),
        ("proto_rel", "//evil.example/x", "/"),
        ("userinfo", "https://testserver@evil.example/x", "/"),
        ("bad_scheme", "javascript:alert(1)", "/"),
        ("same_host", "https://testserver/deep?x=1", "https://testserver/deep?x=1"),
        ("relative", "/some/path?q=1", "/some/path?q=1"),
    ]
    for i, (name, target, expected) in enumerate(cases):
        cid = f"ctx_redir_{name}"
        _seed_cid(fake, cid, {"i": 9, "t": "security", "n": "risky", "r": "", "u": target})
        res = client.post(
            "/api/v1/waf/verify-captcha",
            data={"cid": cid, "cap_token": "tok"},
            follow_redirects=False,
        )
        assert res.status_code == 302, name
        assert res.headers["location"] == expected, name


def test_verify_captcha_consumes_token(client, db, monkeypatch):
    # A successful solve deletes the cid token so the same challenge cannot
    # mint a second _cv cookie.
    from app.services.captcha_providers import CapProvider

    async def mock_verify(self, token, secret, remote_ip=None):
        return True

    monkeypatch.setattr(CapProvider, "verify", mock_verify)

    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, "ctx_once", {"i": 9, "t": "security", "n": "risky", "r": "req_1", "u": "/p"})

    res = client.post(
        "/api/v1/waf/verify-captcha",
        data={"cid": "ctx_once", "cap_token": "tok"},
        follow_redirects=False,
    )
    assert res.status_code == 302
    assert f"cap:cid:ctx_once" not in fake.store

    res = client.post(
        "/api/v1/waf/verify-captcha",
        data={"cid": "ctx_once", "cap_token": "tok"},
        follow_redirects=False,
    )
    assert res.status_code == 400
    assert "_cv=" not in res.headers.get("set-cookie", "")


def test_verify_captcha_failed_attempt_keeps_token(client, db, monkeypatch):
    # A failed solve leaves the cid token in place so the user can retry
    # within the solve window.
    from app.services.captcha_providers import CapProvider

    calls = {"n": 0}

    async def mock_verify(self, token, secret, remote_ip=None):
        calls["n"] += 1
        return calls["n"] > 1

    monkeypatch.setattr(CapProvider, "verify", mock_verify)

    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, "ctx_retry", {"i": 9, "t": "security", "n": "risky", "r": "req_2", "u": "/p"})

    res = client.post(
        "/api/v1/waf/verify-captcha",
        data={"cid": "ctx_retry", "cap_token": "bad"},
        follow_redirects=False,
    )
    assert res.status_code == 403
    assert "cap:cid:ctx_retry" in fake.store

    res = client.post(
        "/api/v1/waf/verify-captcha",
        data={"cid": "ctx_retry", "cap_token": "good"},
        follow_redirects=False,
    )
    assert res.status_code == 302
    assert "cap:cid:ctx_retry" not in fake.store


def test_verify_captcha_stores_client_binding_hash(client, db, monkeypatch):
    """The verify-captcha endpoint must store a client-binding hash (IP +
    User-Agent + JA4) in Valkey, not just a static "1" value. This binds
    the _cv cookie to the client that solved the challenge so it cannot be
    replayed from a different client."""
    from app.services.captcha_providers import CapProvider, compute_cv_binding_hash

    # Mock the Cap provider's verify to succeed without a network call
    async def mock_verify(self, token, secret, remote_ip=None):
        return True

    monkeypatch.setattr(CapProvider, "verify", mock_verify)

    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, "ctx_bind", {"i": 1, "t": "waf", "n": "test_rule", "r": "", "u": "/protected"})

    # Ensure captcha settings are configured (conftest already sets CAPTCHA_SECRET)
    from app.services.settings import set_setting

    set_setting(db, "captcha_valid_seconds", "3600")

    res = client.post(
        "/api/v1/waf/verify-captcha",
        data={
            "cid": "ctx_bind",
            "cap_token": "fake-cap-token",
        },
        headers={
            "User-Agent": "Mozilla/5.0 (Test Browser)",
            "X-JA4-Fingerprint": "t13d1516h2_8daaf6152771_b186095e22b6",
        },
        follow_redirects=False,
    )

    assert res.status_code == 302
    assert res.headers["location"] == "/protected"
    # The _cv cookie should be set in the response
    cookies = res.headers.get("set-cookie", "")
    assert "_cv=" in cookies

    # The binding hash must have been stored under cap:_cv:<cookie token>, and
    # it must match the hash computed from the test request's client IP +
    # UA + JA4.
    cv_token = cookies.split("_cv=")[1].split(";")[0]
    stored_hash = fake.get(f"cap:_cv:{cv_token}")
    assert stored_hash is not None and len(stored_hash) == 32

    # The TestClient connects from 127.0.0.1 (testclient default)
    expected_hash = compute_cv_binding_hash(
        "testclient",  # FastAPI TestClient uses "testclient" as the host
        "Mozilla/5.0 (Test Browser)",
        "t13d1516h2_8daaf6152771_b186095e22b6",
    )
    assert stored_hash == expected_hash


@pytest.mark.skip(reason="requires containerized HAProxy/Coraza stack")
def test_config_apply_generates_waf_config(client, db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="waf", listener_id=listener.id)
    res = client.post("/api/v1/config/apply")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


# ---- CRS management endpoints ----


def _make_crs_zip_bytes(version: str = "4.0.0") -> bytes:
    """Build a minimal CRS ZIP in memory for testing."""
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        top = f"coreruleset-{version}-minimal"
        zf.writestr(f"{top}/crs-setup.conf.example", "# CRS setup\n")
        zf.writestr(f"{top}/rules/REQUEST-901-INITIALIZATION.conf", "# rule\n")
        zf.writestr(f"{top}/rules/REQUEST-949-BLOCKING-EVALUATION.conf", "# rule\n")
    return buf.getvalue()


def _mock_github_api(tag: str = "v4.0.0"):
    from unittest.mock import MagicMock

    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {
        "tag_name": tag,
        "assets": [
            {
                "name": f"coreruleset-{tag.lstrip('v')}-minimal.zip",
                "browser_download_url": f"https://example.com/crs/{tag}/minimal.zip",
            },
        ],
    }
    resp.raise_for_status = MagicMock()
    return resp


def _mock_zip_response(zip_bytes: bytes):
    from unittest.mock import MagicMock

    resp = MagicMock()
    resp.content = zip_bytes
    resp.raise_for_status = MagicMock()
    return resp


def test_crs_status_none(client, db):
    """GET /waf/crs/status returns none mode when no active version."""
    res = client.get("/api/v1/waf/crs/status")
    assert res.status_code == 200
    data = res.json()
    assert data["mode"] == "none"
    assert data["active_version"] is None


def test_crs_download_success(client, db, tmp_path, monkeypatch):
    """POST /waf/crs/download downloads and extracts CRS."""
    from unittest.mock import patch

    from app.services import crs_downloader

    monkeypatch.setattr(crs_downloader.settings, "CRS_DIR", str(tmp_path))
    zip_bytes = _make_crs_zip_bytes("4.0.0")

    with patch(
        "app.services.crs_downloader.requests.get",
        side_effect=[_mock_github_api("v4.0.0"), _mock_zip_response(zip_bytes)],
    ):
        with patch("app.services.config.has_unapplied_changes", return_value=True):
            res = client.post("/api/v1/waf/crs/download")

    assert res.status_code == 200
    data = res.json()
    assert data["ok"] is True
    assert data["version"] == "v4.0.0"

    # Verify status changed
    res2 = client.get("/api/v1/waf/crs/status")
    assert res2.json()["mode"] == "filesystem"
    assert res2.json()["active_version"] == "4.0.0"


def test_crs_download_github_rate_limit(client, db, tmp_path, monkeypatch):
    """POST /waf/crs/download returns 400 on GitHub API rate limit."""
    from unittest.mock import MagicMock, patch

    from app.services import crs_downloader

    monkeypatch.setattr(crs_downloader.settings, "CRS_DIR", str(tmp_path))

    api_resp = MagicMock()
    api_resp.status_code = 403
    api_resp.json.return_value = {}
    api_resp.raise_for_status = MagicMock()

    with patch("app.services.crs_downloader.requests.get", return_value=api_resp):
        res = client.post("/api/v1/waf/crs/download")

    assert res.status_code == 400
    assert "rate limit" in res.json()["detail"].lower()


def test_crs_list_snapshots(client, db):
    """GET /waf/crs/snapshots returns snapshot list."""
    import json

    from app.services.settings import set_setting

    set_setting(
        db,
        "crs_snapshot_1",
        json.dumps(
            {
                "id": 1,
                "version": "v4.0.0",
                "dir_version": "4.0.0",
                "file_hash": "abc",
                "file_path": "/x",
                "created_at": "2024-01-01T00:00:00",
                "created_by": "tester",
            }
        ),
    )
    res = client.get("/api/v1/waf/crs/snapshots")
    assert res.status_code == 200
    data = res.json()
    assert len(data) == 1
    assert data[0]["version"] == "v4.0.0"


def test_crs_rollback_success(client, db, tmp_path, monkeypatch):
    """POST /waf/crs/rollback/{id} switches active version."""
    import json
    from unittest.mock import patch

    from app.services import crs_downloader
    from app.services.settings import set_setting

    monkeypatch.setattr(crs_downloader.settings, "CRS_DIR", str(tmp_path))

    # Create two version dirs
    for v in ["3.3.0", "4.0.0"]:
        d = os.path.join(str(tmp_path), v)
        os.makedirs(d)
        with open(os.path.join(d, "crs-setup.conf.example"), "w") as f:
            f.write("# setup\n")

    set_setting(
        db,
        "crs_snapshot_1",
        json.dumps(
            {
                "id": 1,
                "version": "v3.3.0",
                "dir_version": "3.3.0",
                "file_hash": "aaa",
                "file_path": "/x",
                "created_at": "2024-01-01T00:00:00",
                "created_by": "a",
            }
        ),
    )
    set_setting(db, "crs_active_version", "4.0.0")

    with patch("app.services.config.has_unapplied_changes", return_value=True):
        res = client.post("/api/v1/waf/crs/rollback/1")

    assert res.status_code == 200
    assert res.json()["ok"] is True
    assert res.json()["version"] == "3.3.0"


def test_crs_rollback_not_found(client, db):
    """POST /waf/crs/rollback/{id} returns 400 for invalid snapshot."""
    res = client.post("/api/v1/waf/crs/rollback/999")
    assert res.status_code == 400


def test_crs_delete_snapshot(client, db, tmp_path, monkeypatch):
    """DELETE /waf/crs/snapshots/{id} removes the snapshot."""
    import json

    from app.services import crs_downloader
    from app.services.settings import set_setting

    monkeypatch.setattr(crs_downloader.settings, "CRS_DIR", str(tmp_path))
    set_setting(
        db,
        "crs_snapshot_1",
        json.dumps(
            {
                "id": 1,
                "version": "v3.3.0",
                "dir_version": "3.3.0",
                "file_hash": "aaa",
                "file_path": "/x",
                "created_at": "2024-01-01T00:00:00",
                "created_by": "a",
            }
        ),
    )
    set_setting(db, "crs_active_version", "4.0.0")

    res = client.delete("/api/v1/waf/crs/snapshots/1")
    assert res.status_code == 200
    assert res.json()["ok"] is True

    # Verify snapshot is gone
    res2 = client.get("/api/v1/waf/crs/snapshots")
    assert len(res2.json()) == 0


def test_crs_delete_active_snapshot_fails(client, db, tmp_path, monkeypatch):
    """DELETE /waf/crs/snapshots/{id} returns 400 for active version."""
    import json

    from app.services import crs_downloader
    from app.services.settings import set_setting

    monkeypatch.setattr(crs_downloader.settings, "CRS_DIR", str(tmp_path))
    set_setting(
        db,
        "crs_snapshot_1",
        json.dumps(
            {
                "id": 1,
                "version": "v4.0.0",
                "dir_version": "4.0.0",
                "file_hash": "aaa",
                "file_path": "/x",
                "created_at": "2024-01-01T00:00:00",
                "created_by": "a",
            }
        ),
    )
    set_setting(db, "crs_active_version", "4.0.0")

    res = client.delete("/api/v1/waf/crs/snapshots/1")
    assert res.status_code == 400


def test_crs_set_pinned_version(client, db):
    """PUT /waf/crs/pinned-version sets the pinned version."""
    res = client.put("/api/v1/waf/crs/pinned-version", json={"value": "4.1.0"})
    assert res.status_code == 200
    assert res.json()["value"] == "4.1.0"

    # Verify status reflects the pin
    res2 = client.get("/api/v1/waf/crs/status")
    assert res2.json()["pinned_version"] == "4.1.0"


def test_crs_set_pinned_version_empty(client, db):
    """PUT /waf/crs/pinned-version with empty value clears the pin."""
    from app.services.settings import set_setting

    set_setting(db, "crs_pinned_version", "4.0.0")
    res = client.put("/api/v1/waf/crs/pinned-version", json={"value": ""})
    assert res.status_code == 200
    res2 = client.get("/api/v1/waf/crs/status")
    assert res2.json()["pinned_version"] is None or res2.json()["pinned_version"] == ""


def test_waf_exception_options(client, db, monkeypatch):
    """GET /waf/exception-options returns the merged suggestion catalog."""
    # Bypass the Valkey-backed @cache wrapper so a running local Valkey can't
    # serve stale results across test runs.
    from app.services import waf_exception_options

    monkeypatch.setattr(
        waf_exception_options, "get_exception_options", waf_exception_options.get_exception_options.__wrapped__
    )
    make_waf_exception(db, rule_id="942100", zone="ARGS", variable="q")
    res = client.get("/api/v1/waf/exception-options")
    assert res.status_code == 200
    data = res.json()
    assert "ARGS" in data["zones"]
    assert "REQUEST_URI" in data["condition_variables"]
    assert any(r["id"] == "942100" for r in data["rules"])
    assert any(v == {"zone": "ARGS", "key": "q"} for v in data["variables"])


def test_waf_exception_preview_remove(client):
    """POST /waf/exceptions/preview renders unconditional directives."""
    res = client.post(
        "/api/v1/waf/exceptions/preview",
        json={"name": "ex", "rule_id": "942100,942200", "action": "remove"},
    )
    assert res.status_code == 200
    data = res.json()
    assert "SecRuleRemoveById 942100" in data["unconditional"]
    assert "SecRuleRemoveById 942200" in data["unconditional"]
    assert data["conditional"] == []


def test_waf_exception_preview_conditional(client):
    """Preview renders a conditional ctl: rule for a scoped exception."""
    res = client.post(
        "/api/v1/waf/exceptions/preview",
        json={
            "name": "ex",
            "rule_id": "942100",
            "action": "remove",
            "condition_variable": "REQUEST_URI",
            "condition_operator": "contains",
            "condition_value": "/api/",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert any("ctl:ruleRemoveById=942100" in line for line in data["conditional"])
    assert any('REQUEST_URI "@contains /api/"' in line for line in data["conditional"])
    assert data["unconditional"] == []


def test_waf_exception_preview_does_not_persist(client, db):
    """Preview must not write a WafException row."""
    res = client.post(
        "/api/v1/waf/exceptions/preview",
        json={"name": "ghost", "rule_id": "942100", "action": "remove"},
    )
    assert res.status_code == 200
    from app.models.models import WafException

    assert db.query(WafException).filter(WafException.name == "ghost").count() == 0


def test_reorder_waf_rules(client, db):
    r1 = client.post("/api/v1/waf-rules", json={"name": "w1", "rule_set": "crs", "engine": "On"}).json()
    r2 = client.post("/api/v1/waf-rules", json={"name": "w2", "rule_set": "crs", "engine": "On"}).json()
    r3 = client.post("/api/v1/waf-rules", json={"name": "w3", "rule_set": "crs", "engine": "On"}).json()
    assert [r1["priority"], r2["priority"], r3["priority"]] == [0, 1, 2]

    resp = client.put("/api/v1/waf-rules/reorder", json={"ordered_ids": [r3["id"], r1["id"], r2["id"]]})
    assert resp.status_code == 200
    rules = client.get("/api/v1/waf-rules").json()
    assert [r["name"] for r in rules] == ["w3", "w1", "w2"]
    assert [r["priority"] for r in rules] == [0, 1, 2]


def test_create_waf_rule_after_reorder_appends_at_end(client, db):
    r1 = client.post("/api/v1/waf-rules", json={"name": "w1", "rule_set": "crs", "engine": "On"}).json()
    r2 = client.post("/api/v1/waf-rules", json={"name": "w2", "rule_set": "crs", "engine": "On"}).json()
    client.put("/api/v1/waf-rules/reorder", json={"ordered_ids": [r2["id"], r1["id"]]})
    r3 = client.post("/api/v1/waf-rules", json={"name": "w3", "rule_set": "crs", "engine": "On"}).json()
    rules = client.get("/api/v1/waf-rules").json()
    assert [r["name"] for r in rules] == ["w2", "w1", "w3"]
    assert r3["priority"] == 2


def test_reorder_waf_exceptions(client, db):
    e1 = client.post("/api/v1/waf-exceptions", json={"name": "e1", "rule_id": "942100", "action": "remove"}).json()
    e2 = client.post("/api/v1/waf-exceptions", json={"name": "e2", "rule_id": "942110", "action": "remove"}).json()
    e3 = client.post("/api/v1/waf-exceptions", json={"name": "e3", "rule_id": "942120", "action": "remove"}).json()
    assert [e1["priority"], e2["priority"], e3["priority"]] == [0, 1, 2]

    resp = client.put("/api/v1/waf-exceptions/reorder", json={"ordered_ids": [e3["id"], e1["id"], e2["id"]]})
    assert resp.status_code == 200
    exceptions = client.get("/api/v1/waf-exceptions").json()
    assert [e["name"] for e in exceptions] == ["e3", "e1", "e2"]
    assert [e["priority"] for e in exceptions] == [0, 1, 2]


def test_exception_order_changes_generated_config(client, db):
    """Reordering exceptions must change the emitted agent bundle directives."""
    listener = make_listener(db)
    make_waf_rule(db, name="waf-ordered", listener_id=listener.id)
    make_waf_exception(db, name="ex-first", rule_id="942100")
    make_waf_exception(db, name="ex-second", rule_id="942110")
    from app.models.models import WafException

    before = policy_agent.generate_bundle(db)
    exceptions = client.get("/api/v1/waf-exceptions").json()
    client.put("/api/v1/waf-exceptions/reorder", json={"ordered_ids": [e["id"] for e in reversed(exceptions)]})
    after = policy_agent.generate_bundle(db)
    assert before != after
    assert db.query(WafException).count() == 2


def test_waf_rule_ha_rate_controls_roundtrip(client):
    res = client.post(
        "/api/v1/waf-rules",
        json={
            "name": "ha-rate-controls",
            "action": "block",
            "rate_enabled": True,
            "rate_consistency": "local",
            "rate_algorithm": "gcra",
        },
    )
    assert res.status_code == 200
    assert res.json()["rate_consistency"] == "local"
    assert res.json()["rate_algorithm"] == "gcra"


def test_waf_rule_update_rejects_invalid_rate_controls_without_committing(client):
    res = client.post(
        "/api/v1/waf-rules",
        json={"name": "ha-rate-update-guard", "rate_enabled": True, "rate_consistency": "local", "rate_algorithm": "gcra"},
    )
    assert res.status_code == 200
    rid = res.json()["id"]
    for payload in (
        {"rate_algorithm": "token"},
        {"rate_consistency": "sometimes"},
        {"rate_algorithm": None},
        {"rate_consistency": None},
    ):
        resp = client.put(f"/api/v1/waf-rules/{rid}", json=payload)
        assert resp.status_code == 422, payload
    rules = client.get("/api/v1/waf-rules").json()
    row = next(x for x in rules if x["id"] == rid)
    assert row["rate_algorithm"] == "gcra"
    assert row["rate_consistency"] == "local"


@pytest.mark.parametrize("zone", ["UTC", "America/Los_Angeles", "Asia/Kolkata"])
def test_captcha_statistics_have_the_right_hours_in_any_time_zone(client, db, monkeypatch, zone):
    from app.models.waf import ChallengeEvent

    now = int(time.time())
    for ago, kind in ((0, "issued"), (0, "solved"), (7200, "issued")):
        at = datetime.fromtimestamp(now - ago, UTC).replace(tzinfo=None)
        db.add(ChallengeEvent(created_at=at, rule_type="waf", rule_id=1, event_type=kind))
    db.commit()
    with monkeypatch.context() as server:
        server.setenv("TZ", zone)
        time.tzset()
        points = client.get("/api/v1/captcha/stats/waf/1").json()
    time.tzset()

    hour = now // 3600 * 3600
    assert len(points) == 24 and all(p["bucket"] % 3600 == 0 for p in points)
    assert [(p["bucket"], p["issued"], p["solved"]) for p in points if p["issued"]] == [
        (hour - 7200, 1, 0),
        (hour, 1, 1),
    ]


def test_exceptions_from_before_the_checks_say_what_is_wrong(client, db):
    make_waf_exception(db, name="fine", rule_id="942100")
    make_waf_exception(db, name="old", rule_msg="SQLi", condition_variable="REQUEST_URI", condition_value="/a")
    fine, old = client.get("/api/v1/waf-exceptions").json()
    assert fine["problem"] is None
    assert "Choose them by ID" in old["problem"]


@pytest.mark.parametrize("field", ["condition_operator", "matcher"])
def test_an_unknown_comparison_is_refused(client, db, field):
    """The WAF took it for "equals", and nobody was told."""
    new = {"name": "e", "rule_id": "942100", "condition_variable": "REQUEST_FILENAME", "condition_value": "/a"}
    res = client.post("/api/v1/waf-exceptions", json=new | {field: "endsWith"})
    assert (res.status_code, "endsWith" in res.text) == (400, True)
    # One that is there goes on as it was.
    old = make_waf_exception(db, **new)
    setattr(old, field, "endsWith")
    db.commit()
    assert client.get("/api/v1/waf-exceptions").json()[0]["problem"] is None


def test_signatures_that_do_nothing_are_refused(client, db):
    bad = 'SecRulle ARGS "@rx evil" "id:1,phase:2,deny"'
    good = 'SecRule ARGS "@rx evil" "id:1,phase:2,block"'
    assert client.post("/api/v1/waf-rules", json={"name": "a", "rule_set": "custom", "sec_rules": bad}).status_code == 400
    rid = client.post("/api/v1/waf-rules", json={"name": "a", "rule_set": "custom", "sec_rules": good}).json()["id"]
    assert client.put(f"/api/v1/waf-rules/{rid}", json={"sec_rules": bad}).status_code == 400
    # `block` works alone, but not next to the CRS.
    res = client.put(f"/api/v1/waf-rules/{rid}", json={"rule_set": "crs"})
    assert res.status_code == 400 and "deny" in res.json()["detail"]


def test_an_old_policy_with_a_bad_signature_can_be_changed_and_says_so(client, db):
    bad = 'SecRule ARGS "@rx (?=a)b" "id:1,phase:2,deny"'
    rule = make_waf_rule(db, name="old", rule_set="custom", sec_rules=bad)
    res = client.put(f"/api/v1/waf-rules/{rule.id}", json={"enabled": False, "sec_rules": bad})
    assert res.status_code == 200
    assert "never matches" in res.json()["signature_problem"]
    assert "never matches" in client.get("/api/v1/waf-rules").json()[0]["signature_problem"]


def test_an_imported_remote_policy_is_not_downloaded_yet(client, db):
    rule = {"name": "feed", "rule_set": "remote", "rule_set_url": "https://example.com/a",
            "rule_set_last_updated_at": "2026-01-01T00:00:00", "rule_set_last_error": "old"}
    assert client.post("/api/v1/waf/rules/import", json={"rules": [rule]}).status_code == 200
    got = client.get("/api/v1/waf-rules").json()[0]
    assert got["rule_set_last_updated_at"] is None and got["rule_set_last_error"] is None
