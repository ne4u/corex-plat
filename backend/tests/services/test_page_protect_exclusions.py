"""Page Protect exclusion rules: matching, validation, ingest, hashing, recommender, purge, API."""

import hashlib
from unittest.mock import patch

import pytest
from app.models.page_protect import PageProtectScript, PageProtectScriptAnalysis, PageProtectScriptVariant
from app.services import page_protect_exclusions as ex
from app.services import page_protect_grouping as grouping
from app.services.page_protect import store_beacon_resources, upsert_script_inventory
from app.services.page_protect_exclusions import ExclusionError, ExclusionRule
from app.services.page_protect_hasher import FetchResult, check_all_scripts


@pytest.fixture(autouse=True)
def _fresh_caches():
    ex.clear_cache()
    grouping.clear_first_party_cache()
    yield
    ex.clear_cache()
    grouping.clear_first_party_cache()


def _rule(match_type, pattern, rtype=None, action="drop"):
    p, r = ex.normalize_rule(match_type, pattern, rtype, action)
    return ExclusionRule(1, match_type, p, r, action)


def _add(db, match_type, pattern, rtype=None, action="drop", **extra):
    return ex.create_rule(
        db, {"match_type": match_type, "pattern": pattern, "resource_type": rtype, "action": action, **extra}, "tester"
    )


def _seen(db, url, rtype="script", source="csp"):
    return upsert_script_inventory(db, url, rtype, None, source=source)


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("match_type", "pattern", "url", "expected"),
    [
        ("exact", "https://a.com/x.js", "https://A.com/x.js", True),
        ("exact", "https://a.com/x.js", "https://a.com/x.js?v=1", False),
        ("exact", "a.com/x.js", "https://a.com/x.js", True),
        ("starts_with", "https://cdn.a.com/v1/", "https://cdn.a.com/v1/app.js", True),
        ("starts_with", "cdn.a.com/v1/", "https://cdn.a.com/v1/app.js", True),
        ("starts_with", "cdn.a.com/v1/", "https://cdn.a.com/v2/app.js", False),
        ("ends_with", ".map", "https://a.com/app.js.map", True),
        ("ends_with", ".map", "https://a.com/app.js.map?x=1", True),
        ("ends_with", ".map", "https://a.com/app.js", False),
        ("contains", "/wp-json/", "https://a.com/wp-json/v2/x", True),
        ("contains", "/wp-json/", "https://a.com/other", False),
        ("wildcard", "https://*.a.com/*.js", "https://cdn.a.com/x/y.js", True),
        ("wildcard", "https://*.a.com/*.js", "https://cdn.a.com/x/y.css", False),
        ("wildcard", "*.a.com/*.js", "https://cdn.a.com/y.js", True),
        ("domain", "a.com", "https://a.com/x.js", True),
        ("domain", "a.com", "https://cdn.a.com/x.js", True),
        ("domain", "a.com", "https://nota.com/x.js", False),
        ("domain", "a.com", "https://a.com.evil.io/x.js", False),
    ],
)
def test_match_types(match_type, pattern, url, expected):
    assert _rule(match_type, pattern).matches(url) is expected


def test_resource_type_scoping():
    rule = _rule("domain", "a.com", rtype="img")
    assert rule.matches("https://a.com/p.gif", "img")
    assert not rule.matches("https://a.com/app.js", "script")
    # untyped input counts as "other"
    assert not rule.matches("https://a.com/p.gif")


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("match_type", "pattern"),
    [
        ("contains", ""),
        ("contains", "  "),
        ("starts_with", "https://"),
        ("contains", "ab"),
        ("wildcard", "***"),
        ("wildcard", "*" * 11 + "abc"),
        ("wildcard", "a[bc]d.js"),
        ("wildcard", "a?c.js"),
        ("contains", "has space"),
        ("contains", "x" * 501),
        ("domain", "not a domain"),
        ("regex", "a.*"),
    ],
)
def test_bad_patterns_rejected(match_type, pattern):
    with pytest.raises(ExclusionError):
        ex.normalize_rule(match_type, pattern, None, "drop")


def test_bad_action_and_resource_type_rejected():
    with pytest.raises(ExclusionError):
        ex.normalize_rule("contains", "/x/", None, "nuke")
    with pytest.raises(ExclusionError):
        ex.normalize_rule("contains", "/x/", "bogus", "drop")


def test_patterns_are_lowercased_and_domain_normalised():
    assert ex.normalize_rule("contains", "/Wp-JSON/", "", "drop") == ("/wp-json/", None)
    assert ex.normalize_rule("domain", "https://CDN.Example.com/", None, "drop")[0] == "cdn.example.com"


def test_duplicate_rule_rejected_but_different_type_allowed(db):
    _add(db, "contains", "/x/")
    with pytest.raises(ExclusionError, match="already exists"):
        _add(db, "contains", "/X/")
    _add(db, "contains", "/x/", rtype="img")


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------


def test_drop_rule_prevents_new_rows(db):
    _add(db, "starts_with", "https://tracker.example.net/")
    assert _seen(db, "https://tracker.example.net/t.js") is None
    assert db.query(PageProtectScript).count() == 0
    assert _seen(db, "https://app.example.net/t.js") is not None


def test_ignore_rule_records_row_flagged_ignored(db):
    _add(db, "ends_with", ".woff2", action="ignore")
    s = _seen(db, "https://a.com/f.woff2", "font")
    assert s is not None and s.ignored is True


def test_disabled_rule_has_no_effect(db):
    _add(db, "contains", "/ads/", enabled=False)
    assert _seen(db, "https://a.com/ads/x.js") is not None


def test_drop_beats_ignore_when_both_match(db):
    _add(db, "contains", "/x/", action="ignore")
    _add(db, "contains", "/x/y", action="drop")
    assert _seen(db, "https://a.com/x/y.js") is None


def test_manual_rows_are_exempt_on_create_and_update(db):
    _add(db, "domain", "a.com")
    manual = _seen(db, "https://a.com/m.js", source="manual")
    assert manual is not None and not manual.ignored
    assert _seen(db, "https://a.com/m.js", source="csp").id == manual.id


def test_existing_rows_freeze_once_a_rule_matches(db):
    row = _seen(db, "https://a.com/keep.js")
    before = row.hit_count if hasattr(row, "hit_count") else None
    _add(db, "domain", "a.com")
    again = _seen(db, "https://a.com/keep.js")
    assert again.id == row.id
    if before is not None:
        assert again.hit_count == before


def test_rule_changes_take_effect_immediately(db):
    assert _seen(db, "https://a.com/1.js") is not None
    rule = _add(db, "domain", "a.com")
    assert _seen(db, "https://a.com/2.js") is None
    ex.update_rule(db, rule, {"enabled": False})
    assert _seen(db, "https://a.com/2.js") is not None
    ex.update_rule(db, rule, {"enabled": True})
    assert _seen(db, "https://a.com/3.js") is None
    ex.delete_rule(db, rule)
    assert _seen(db, "https://a.com/3.js") is not None


def test_beacon_count_only_includes_recorded_resources(db):
    _add(db, "domain", "ads.example.net")
    n = store_beacon_resources(
        db,
        [
            {"url": "https://ads.example.net/a.js", "resource_type": "script"},
            {"url": "https://ok.example.org/b.js", "resource_type": "script"},
        ],
    )
    assert n == 1
    assert [s.url for s in db.query(PageProtectScript).all()] == ["https://ok.example.org/b.js"]


# ---------------------------------------------------------------------------
# Hasher and recommender
# ---------------------------------------------------------------------------


def test_hasher_skips_rows_matching_a_rule_not_yet_purged(db):
    keep = _seen(db, "https://ok.example.org/a.js")
    skip = _seen(db, "https://skip.example.org/a.js")
    _add(db, "domain", "skip.example.org")
    fetched = []

    def fake(url, *a, **k):
        fetched.append(getattr(url, "url", url))
        return FetchResult(hash=hashlib.sha256(b"x").hexdigest(), content="x", content_type="text/javascript")

    with patch("app.services.page_protect_hasher.hash_script", side_effect=fake):
        check_all_scripts(db, force=True)
    assert keep.url in " ".join(fetched) and skip.url not in " ".join(fetched)


def test_recommender_leaves_excluded_origins_out(db):
    from app.services.page_protect import recommend_policy

    _seen(db, "https://ok.example.org/a.js")
    _seen(db, "https://skip.example.net/a.js")
    _add(db, "domain", "skip.example.net")
    result = recommend_policy(db)
    text = str(result)
    assert "ok.example.org" in text
    assert "skip.example.net" not in text


# ---------------------------------------------------------------------------
# Purge
# ---------------------------------------------------------------------------


def _seed_for_purge(db):
    drop = _seen(db, "https://ads.example.net/a.js")
    ign = _seen(db, "https://fonts.example.net/f.woff2", "font")
    manual = _seen(db, "https://ads.example.net/m.js", source="manual")
    other = _seen(db, "https://ok.example.org/a.js")
    db.add(PageProtectScriptVariant(script_id=drop.id, url=drop.url))
    db.add(PageProtectScriptAnalysis(script_id=drop.id, content_hash="abc"))
    drop.hash_changed = True
    db.commit()
    _add(db, "domain", "ads.example.net")
    _add(db, "domain", "fonts.example.net", action="ignore")
    return drop, ign, manual, other


def test_purge_dry_run_reports_without_changing(db):
    _seed_for_purge(db)
    r = ex.purge_existing(db, dry_run=True)
    assert r["dry_run"] and r["removed"] == 1 and r["ignored"] == 1
    assert r["kept_manual"] == 1 and r["with_change_alerts"] == 1
    assert db.query(PageProtectScript).count() == 4


def test_purge_removes_drops_ignores_and_keeps_manual(db):
    drop, ign, manual, other = _seed_for_purge(db)
    drop_id, ign_id, manual_id, other_id = drop.id, ign.id, manual.id, other.id
    r = ex.purge_existing(db, dry_run=False)
    assert r["removed"] == 1 and r["ignored"] == 1
    db.expire_all()
    assert db.get(PageProtectScript, drop_id) is None
    assert db.query(PageProtectScriptAnalysis).filter_by(script_id=drop_id).count() == 0
    assert db.query(PageProtectScriptVariant).filter_by(script_id=drop_id).count() == 0
    assert db.get(PageProtectScript, ign_id).ignored is True
    assert db.get(PageProtectScript, manual_id) is not None
    assert db.get(PageProtectScript, other_id).ignored is False
    # idempotent
    again = ex.purge_existing(db, dry_run=False)
    assert again["removed"] == 0 and again["ignored"] == 0


def test_purge_with_no_rules_is_a_noop(db):
    _seen(db, "https://a.com/x.js")
    assert ex.purge_existing(db, dry_run=False)["matched"] == 0


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

BASE = "/api/v1/page-protect/exclusions"


def test_api_crud_test_and_purge(client, db):
    _seen(db, "https://ads.example.net/a.js")
    r = client.post(BASE, json={"match_type": "domain", "pattern": "ads.example.net"})
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["action"] == "drop" and created["matching_scripts"] == 1

    assert client.post(BASE, json={"match_type": "domain", "pattern": "ads.example.net"}).status_code == 409
    assert client.post(BASE, json={"match_type": "contains", "pattern": "ab"}).status_code == 400
    assert client.post(BASE, json={"match_type": "regex", "pattern": "a.*"}).status_code == 422

    listed = client.get(BASE).json()
    assert [x["id"] for x in listed] == [created["id"]] and listed[0]["matching_scripts"] == 1

    t = client.post(f"{BASE}/test", json={"url": "https://x.ads.example.net/p.js", "resource_type": "script"}).json()
    assert t["excluded"] and t["rule"]["id"] == created["id"]
    assert client.post(f"{BASE}/test", json={"url": "https://fine.example.org/p.js"}).json() == {
        "excluded": False,
        "rule": None,
    }

    dry = client.post(f"{BASE}/purge", json={}).json()
    assert dry["dry_run"] and dry["removed"] == 1
    assert db.query(PageProtectScript).count() == 1
    done = client.post(f"{BASE}/purge", json={"dry_run": False}).json()
    assert done["removed"] == 1
    db.expire_all()
    assert db.query(PageProtectScript).count() == 0

    u = client.put(f"{BASE}/{created['id']}", json={"enabled": False, "note": "paused"})
    assert u.status_code == 200 and u.json()["enabled"] is False and u.json()["note"] == "paused"
    assert client.put(f"{BASE}/999", json={"enabled": True}).status_code == 404
    assert client.delete(f"{BASE}/{created['id']}").status_code == 200
    assert client.delete(f"{BASE}/{created['id']}").status_code == 404
    assert client.get(BASE).json() == []
