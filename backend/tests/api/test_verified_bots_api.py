"""/verified-bots CRUD, core-entry locking, feed auto-subscribe, test endpoint, bundle."""

import json
from unittest.mock import patch

from app.models.models import DynamicFeed, VerifiedBot
from app.services import verified_bots as vb
from app.services.feed_fetch import FeedFetchResult
from app.services.policy_agent import generate_bundle

FETCH = "app.services.security_list_feeds.fetch_feed_url"
_RANGES = '{"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}]}'


def _fetch_ok():
    return patch(FETCH, side_effect=lambda url, **kw: FeedFetchResult(text=_RANGES))


def _core(db, slug):
    vb.seed_core_pack(db)
    return db.query(VerifiedBot).filter_by(slug=slug).one()


def test_list_returns_core_pack_disabled(client, db):
    vb.seed_core_pack(db)
    res = client.get("/api/v1/verified-bots")
    assert res.status_code == 200
    rows = res.json()
    assert {r["slug"] for r in rows} >= {"googlebot", "gptbot", "chatgpt-agent", "google-agent"}
    assert all(r["source"] == "core" and r["enabled"] is False for r in rows)


def test_enable_core_bot_subscribes_feed(client, db):
    g = _core(db, "googlebot")
    with _fetch_ok():
        res = client.put(f"/api/v1/verified-bots/{g.id}", json={"enabled": True, "notes": "go"})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["enabled"] is True and body["notes"] == "go"
    assert body["feeds"][0]["catalog_id"] == "googlebot" and body["feeds"][0]["created"]
    assert db.query(DynamicFeed).filter_by(catalog_id="googlebot").one().enabled

    # re-saving notes on an enabled bot does not touch feeds again
    res = client.put(f"/api/v1/verified-bots/{g.id}", json={"notes": "again"})
    assert res.json()["feeds"] == []


def test_turning_on_again_loads_a_list_that_failed(client, db):
    g = _core(db, "googlebot")
    with patch(FETCH, side_effect=OSError("no route")):
        first = client.put(f"/api/v1/verified-bots/{g.id}", json={"enabled": True}).json()
    assert first["enabled"] is True and first["feeds"][0]["refresh_ok"] is False
    with _fetch_ok():
        again = client.put(f"/api/v1/verified-bots/{g.id}", json={"enabled": True}).json()
    assert again["feeds"][0]["refresh_ok"] is True
    assert db.query(DynamicFeed).filter_by(catalog_id="googlebot").one().last_entry_count == 1


def test_test_endpoint_refuses_what_is_no_address(client):
    res = client.post("/api/v1/verified-bots/test", json={"user_agent": "Googlebot/2.1", "ip": "example.com"})
    assert res.status_code == 422 and "not an IP address" in res.json()["detail"]


def test_core_bot_definition_is_locked(client, db):
    g = _core(db, "googlebot")
    res = client.put(f"/api/v1/verified-bots/{g.id}", json={"user_agent_patterns": ["x"]})
    assert res.status_code == 422
    assert "user_agent_patterns" in res.json()["detail"]
    assert client.delete(f"/api/v1/verified-bots/{g.id}").status_code == 422


def test_custom_bot_crud_and_validation(client, db):
    body = {
        "slug": "uptime-probe",
        "name": "Uptime probe",
        "category": "monitoring",
        "user_agent_patterns": [r"UptimeProbe/\d+"],
        "rdns_suffixes": ["Probes.Example.NET"],
    }
    res = client.post("/api/v1/verified-bots", json=body)
    assert res.status_code == 200, res.text
    created = res.json()
    assert created["source"] == "custom" and created["rdns_suffixes"] == [".probes.example.net"]
    assert client.post("/api/v1/verified-bots", json=body).status_code == 409

    res = client.put(f"/api/v1/verified-bots/{created['id']}", json={"user_agent_patterns": ["(?=x)"]})
    assert res.status_code == 422
    res = client.put(f"/api/v1/verified-bots/{created['id']}", json={"rdns_suffixes": []})
    assert res.status_code == 422 and "verification method" in res.json()["detail"]
    res = client.put(f"/api/v1/verified-bots/{created['id']}", json={"feed_catalog_ids": ["nope"]})
    assert res.status_code == 422

    assert client.delete(f"/api/v1/verified-bots/{created['id']}").json() == {"status": "ok"}
    assert db.query(VerifiedBot).filter_by(slug="uptime-probe").count() == 0


def test_custom_bot_requires_identity(client):
    res = client.post("/api/v1/verified-bots", json={"slug": "x", "name": "X", "rdns_suffixes": [".x.example"]})
    assert res.status_code == 422


def test_test_endpoint_reports_feed_match(client, db):
    g = _core(db, "googlebot")
    with _fetch_ok():
        client.put(f"/api/v1/verified-bots/{g.id}", json={"enabled": True})
    with patch.object(vb, "_reverse_lookup", side_effect=OSError("nx")):
        ok = client.post("/api/v1/verified-bots/test", json={"user_agent": "Googlebot/2.1", "ip": "66.249.64.1"})
        spoof = client.post("/api/v1/verified-bots/test", json={"user_agent": "Googlebot/2.1", "ip": "198.51.100.1"})
    assert ok.status_code == 200
    assert ok.json()["verified"] is True and ok.json()["method"] == "ip_feed"
    assert spoof.json()["matched"] is True and spoof.json()["verified"] is False

    wba = client.post(
        "/api/v1/verified-bots/test",
        json={"user_agent": "Mozilla/5.0", "ip": "1.2.3.4", "include_disabled": True,
              "headers": {"Signature-Agent": '"https://chatgpt.com"', "Signature": "x", "Signature-Input": "y"}},
    ).json()
    assert wba["slug"] == "chatgpt-agent" and wba["verified"] is False
    assert wba["checks"]["web_bot_auth"]["signature_present"] is True


def test_bundle_carries_enabled_bots(client, db):
    g = _core(db, "googlebot")
    with _fetch_ok():
        client.put(f"/api/v1/verified-bots/{g.id}", json={"enabled": True})
    bundle = json.loads(generate_bundle(db))
    assert [b["slug"] for b in bundle["verified_bots"]] == ["googlebot"]
    assert bundle["verified_bots"][0]["list_names"] == ["corex_googlebot"]
    assert "network:corex_googlebot" in bundle["lists"]


def test_explicit_null_list_is_rejected_and_listing_survives(client, db):
    body = {"slug": "probe", "name": "Probe", "user_agent_patterns": ["Probe/1"],
            "rdns_suffixes": [".probe.example"], "signature_agents": ["https://probe.example"]}
    bot_id = client.post("/api/v1/verified-bots", json=body).json()["id"]
    res = client.put(f"/api/v1/verified-bots/{bot_id}", json={"rdns_suffixes": None})
    assert res.status_code == 422
    assert client.put(f"/api/v1/verified-bots/{bot_id}", json={"notes": None}).status_code == 200
    listing = client.get("/api/v1/verified-bots")
    assert listing.status_code == 200
    assert next(b for b in listing.json() if b["id"] == bot_id)["rdns_suffixes"] == [".probe.example"]


def test_test_endpoint_accepts_dictionary_signature_agent(client, db):
    vb.seed_core_pack(db)
    res = client.post(
        "/api/v1/verified-bots/test",
        json={"user_agent": "Mozilla/5.0 Chrome/131", "ip": "1.2.3.4", "include_disabled": True,
              "headers": {"Signature-Agent": 'sig1="https://chatgpt.com"'}},
    )
    assert res.status_code == 200 and res.json()["slug"] == "chatgpt-agent"


def test_test_endpoint_times_out_on_catastrophic_pattern(client, db, monkeypatch):
    db.add(VerifiedBot(slug="slow", name="Slow", category="custom", source="custom", enabled=True,
                       user_agent_patterns=["^(a+)+$"], rdns_suffixes=[".slow.example"],
                       feed_catalog_ids=[], signature_agents=[]))
    db.commit()
    monkeypatch.setattr(vb, "UA_MATCH_TIMEOUT_SECONDS", 0.3)
    res = client.post("/api/v1/verified-bots/test", json={"user_agent": "a" * 40 + "!", "ip": "1.2.3.4"})
    assert res.status_code == 422 and "timed out" in res.json()["detail"]
