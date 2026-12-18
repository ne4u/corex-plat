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
