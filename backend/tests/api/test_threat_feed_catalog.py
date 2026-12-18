"""Tests for the curated threat feed catalog (services/threat_feed_catalog.py)."""

from unittest.mock import patch

import pytest
from app.services import threat_feed_catalog as catalog
from app.services.feed_fetch import FeedFetchResult
from app.services.security_lists import _get_validator, parse_feed_text

FETCH = "app.services.security_list_feeds.fetch_feed_url"


def _fetch_returning(bodies: dict[str, str] | str):
    def fake(url, **kw):
        text = bodies if isinstance(bodies, str) else bodies[url]
        return FeedFetchResult(text=text)

    return patch(FETCH, side_effect=fake)


# --- catalog integrity --------------------------------------------------------


def test_catalog_entries_are_well_formed():
    from app.schemas.security_lists import DynamicFeedBase, FeedParserConfig

    ids = [e["id"] for e in catalog.CATALOG]
    assert len(ids) == len(set(ids))
    for e in catalog.CATALOG:
        assert e["category"] in catalog.CATEGORIES, e["id"]
        assert e["list_type"] in ("network", "asn", "ja4"), e["id"]
        assert e["source"] in ("url", "builtin"), e["id"]
        assert set(e["allowed_actions"]) <= set(catalog.STARTER_ACTIONS), e["id"]
        assert e["recommended_use"] in e["allowed_actions"], e["id"]
        assert isinstance(e["version"], int) and e["version"] >= 1
        assert e["license"] and e["attribution"]
        if e.get("parser"):
            FeedParserConfig.model_validate(e["parser"])
        DynamicFeedBase(name=e["id"], list_type=e["list_type"], url=e["urls"][0], extra_urls=e["urls"][1:] or None)
        if e["source"] == "builtin":
            assert all(u.startswith("builtin:") for u in e["urls"])
        else:
            assert all(u.startswith("https://") for u in e["urls"]), e["id"]


@pytest.mark.parametrize("entry", [e for e in catalog.CATALOG if e["source"] == "builtin"], ids=lambda e: e["id"])
def test_builtin_lists_parse_and_validate(entry):
    text = catalog.read_builtin_list(entry["urls"][0].split(":", 1)[1])
    rows = parse_feed_text(text, entry["list_type"], entry.get("parser"))
    validator = _get_validator(entry["list_type"])
    assert rows
    for value, note in rows:
        validator(value)
        assert note


def test_read_builtin_list_rejects_traversal():
    with pytest.raises(ValueError):
        catalog.read_builtin_list("../../core/config")
    with pytest.raises(ValueError):
        catalog.read_builtin_list("nope")


# --- API --------------------------------------------------------------------------


def test_get_catalog_lists_entries_unsubscribed(client, db):
    res = client.get("/api/v1/security-lists/catalog")
    assert res.status_code == 200
    data = res.json()
    assert data["version"] == catalog.CATALOG_VERSION
    ids = {e["id"] for e in data["entries"]}
    assert {"tor_exits", "spamhaus_drop", "cloud_asns", "foxio_ja4_malware"} <= ids
    assert all(e["subscription"] is None for e in data["entries"])
    tor = next(e for e in data["entries"] if e["id"] == "tor_exits")
    assert tor["list_name"] == "corex_tor_exits"
    assert tor["starter_expression"] == "ip.src in $network:corex_tor_exits"


def test_subscribe_tor_creates_managed_feed_and_list(client, db):
    with _fetch_returning("# tor\n171.25.193.25\n80.67.167.81\n"):
        res = client.post("/api/v1/security-lists/catalog/tor_exits/subscribe", json={})
    assert res.status_code == 200, res.text
    body = res.json()
    feed = body["feed"]
    assert feed["catalog_id"] == "tor_exits"
    assert feed["name"] == "corex_tor_exits"
    assert feed["update_interval_hours"] == 1
    assert feed["last_entry_count"] == 2
    assert body["starter_rule"] is None
    lists = client.get("/api/v1/security-lists/network").json()
    assert any(l["name"] == "corex_tor_exits" and l["entry_count"] == 2 for l in lists)

    cat = client.get("/api/v1/security-lists/catalog").json()
    tor = next(e for e in cat["entries"] if e["id"] == "tor_exits")
    assert tor["subscription"]["feed_id"] == feed["id"]
    assert tor["subscription"]["outdated"] is False

    again = client.post("/api/v1/security-lists/catalog/tor_exits/subscribe", json={})
    assert again.status_code == 409


def test_subscribe_spamhaus_merges_v4_and_v6_jsonl(client, db):
    bodies = {
        "https://www.spamhaus.org/drop/drop_v4.json": (
            '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"type":"metadata","records":1}\n'
        ),
        "https://www.spamhaus.org/drop/drop_v6.json": (
            '{"cidr":"2a06:e480::/29","sblid":"SBL301771","rir":"ripencc"}\n{"type":"metadata","records":1}\n'
        ),
    }
    with _fetch_returning(bodies):
        res = client.post(
            "/api/v1/security-lists/catalog/spamhaus_drop/subscribe",
            json={"starter_rule": "block", "interval_hours": 24},
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["feed"]["last_entry_count"] == 2
    assert body["feed"]["update_interval_hours"] == 24
    assert body["feed"]["extra_urls"] == ["https://www.spamhaus.org/drop/drop_v6.json"]
    assert body["starter_rule"]["ok"] is True
    assert body["starter_rule"]["kind"] == "security_rule"
    rules = client.get("/api/v1/security-rules").json()
    rule = next(r for r in rules if r["id"] == body["starter_rule"]["id"])
    assert rule["action"] == "block"
    assert rule["expression"] == "ip.src in $network:corex_spamhaus_drop"
    lid = body["feed"]["target_list_id"]
    entries = client.get(f"/api/v1/security-lists/network/{lid}/entries").json()
    assert {e["note"] for e in entries} == {"SBL256894", "SBL301771"}


def test_subscribe_builtin_cloud_asns_without_network(client, db):
    with patch(FETCH, side_effect=AssertionError("builtin feeds must not fetch")):
        res = client.post("/api/v1/security-lists/catalog/cloud_asns/subscribe", json={"starter_rule": "score"})
    assert res.status_code == 200, res.text
    body = res.json()
    expected = len(parse_feed_text(catalog.read_builtin_list("cloud_asns"), "asn"))
    assert body["feed"]["last_entry_count"] == expected
    assert body["feed"]["url"] == "builtin:cloud_asns"
    assert body["starter_rule"]["kind"] == "risk_rule"

    from app.models.models import RiskRule

    rule = db.get(RiskRule, body["starter_rule"]["id"])
    assert rule.expression == "ip.geoip.asnum in $asn:corex_cloud_asns"
    assert rule.points == 20


def test_subscribe_rejects_disallowed_starter_action(client, db):
    res = client.post("/api/v1/security-lists/catalog/tor_exits/subscribe", json={"starter_rule": "allow"})
    assert res.status_code == 400
    res = client.post("/api/v1/security-lists/catalog/googlebot/subscribe", json={"starter_rule": "block"})
    assert res.status_code == 400


def test_subscribe_unknown_entry(client, db):
    res = client.post("/api/v1/security-lists/catalog/nope/subscribe", json={})
    assert res.status_code == 404


def test_catalog_feed_source_is_read_only(client, db):
    with _fetch_returning("1.2.3.4\n"):
        feed = client.post("/api/v1/security-lists/catalog/tor_exits/subscribe", json={}).json()["feed"]
    res = client.put(f"/api/v1/security-lists/feeds/{feed['id']}", json={"url": "https://evil.example/x"})
    assert res.status_code == 400
    res = client.put(f"/api/v1/security-lists/feeds/{feed['id']}", json={"update_interval_hours": 6, "enabled": False})
    assert res.status_code == 200
    assert res.json()["update_interval_hours"] == 6
    assert res.json()["enabled"] is False


def test_unsubscribe_via_feed_delete_with_list(client, db):
    with _fetch_returning("1.2.3.4\n"):
        feed = client.post("/api/v1/security-lists/catalog/tor_exits/subscribe", json={}).json()["feed"]
    assert client.delete(f"/api/v1/security-lists/feeds/{feed['id']}?delete_list=true").status_code == 200
    cat = client.get("/api/v1/security-lists/catalog").json()
    assert next(e for e in cat["entries"] if e["id"] == "tor_exits")["subscription"] is None
    with _fetch_returning("1.2.3.4\n"):
        assert client.post("/api/v1/security-lists/catalog/tor_exits/subscribe", json={}).status_code == 200


def test_sync_catalog_feeds_updates_outdated_sources(db):
    from app.models.models import DynamicFeed

    with _fetch_returning("1.2.3.4\n"):
        result = catalog.subscribe(db, "tor_exits")
    feed = result["feed"]
    feed.url = "https://old.example/torlist"
    feed.catalog_version = 0
    feed.etag = '"old"'
    feed.update_interval_hours = 7
    db.commit()

    assert catalog.sync_catalog_feeds(db) == 1
    db.refresh(feed)
    assert feed.url == "https://check.torproject.org/torbulkexitlist"
    assert feed.catalog_version == catalog.get_entry("tor_exits")["version"]
    assert feed.etag is None
    assert feed.update_interval_hours == 7
    assert feed.next_attempt_at is not None
    assert catalog.sync_catalog_feeds(db) == 0
    assert db.query(DynamicFeed).count() == 1


def test_sync_marks_builtin_feeds_due(db):
    result = catalog.subscribe(db, "known_bad_ja4")
    feed = result["feed"]
    assert feed.next_attempt_at is None
    assert catalog.sync_catalog_feeds(db) == 1
    db.refresh(feed)
    assert feed.next_attempt_at is not None


def test_orphaned_catalog_subscription_reported(client, db):
    from app.models.models import DynamicFeed, NetworkList

    lst = NetworkList(name="legacy")
    db.add(lst)
    db.flush()
    db.add(
        DynamicFeed(
            name="legacy", list_type="network", url="https://x.example/a", target_list_id=lst.id, catalog_id="gone"
        )
    )
    db.commit()
    data = client.get("/api/v1/security-lists/catalog").json()
    assert data["orphaned"] == [{"feed_id": data["orphaned"][0]["feed_id"], "catalog_id": "gone", "name": "legacy"}]


def test_subscribe_refuses_to_overwrite_hand_maintained_list(client, db):
    from app.models.models import NetworkList, NetworkListEntry

    lst = NetworkList(name="corex_tor_exits", description="my own list")
    db.add(lst)
    db.flush()
    db.add(NetworkListEntry(list_id=lst.id, value="10.9.9.9"))
    db.commit()
    with _fetch_returning("171.25.193.25\n"):
        res = client.post("/api/v1/security-lists/catalog/tor_exits/subscribe", json={})
    assert res.status_code == 409
    assert "not created by the catalog" in res.json()["detail"]
    db.refresh(lst)
    assert [e.value for e in lst.entries] == ["10.9.9.9"]


@pytest.mark.parametrize("catalog_created", [False, True])
def test_subscribe_adopts_empty_or_catalog_created_list(client, db, catalog_created):
    from app.models.models import NetworkList, NetworkListEntry

    entry = catalog.get_entry("tor_exits")
    description = f"{entry['name']} (managed by threat feed catalog)" if catalog_created else None
    lst = NetworkList(name="corex_tor_exits", description=description)
    db.add(lst)
    db.flush()
    if catalog_created:
        db.add(NetworkListEntry(list_id=lst.id, value="10.9.9.9"))
    db.commit()
    with _fetch_returning("171.25.193.25\n"):
        res = client.post("/api/v1/security-lists/catalog/tor_exits/subscribe", json={})
    assert res.status_code == 200, res.text
    assert res.json()["feed"]["target_list_id"] == lst.id


def test_score_starter_reports_inactive_scoring(client, db):
    from app.services.settings import set_setting

    set_setting(db, "req_fp_enabled", "false")
    assert client.get("/api/v1/security-lists/catalog").json()["risk_scoring_inactive_reason"] == "fingerprinting_off"
    res = client.post("/api/v1/security-lists/catalog/cloud_asns/subscribe", json={"starter_rule": "score"})
    assert res.status_code == 200, res.text
    assert res.json()["starter_rule"]["scoring_inactive"] == "fingerprinting_off"

    set_setting(db, "req_fp_enabled", "true")
    assert client.get("/api/v1/security-lists/catalog").json()["risk_scoring_inactive_reason"] is None
