"""Grouping dynamic-URL variants: ingest, per-variant change detection, consolidation, API."""

import hashlib
from unittest.mock import patch

import pytest
from app.models.models import Certificate
from app.models.page_protect import PageProtectScript, PageProtectScriptAnalysis, PageProtectScriptVariant
from app.services import page_protect_grouping as grouping
from app.services.page_protect import update_page_protect_settings, upsert_script_inventory
from app.services.page_protect_hasher import FetchResult, check_all_scripts, check_script, reset_script_hash

VITE_A = "https://firestop.dev/assets/CheckResultView-BQ1GWyz6.js"
VITE_B = "https://firestop.dev/assets/CheckResultView-Zq9LmN2x.js"
VITE_C = "https://firestop.dev/assets/CheckResultView-Pk4RtU7w.js"


@pytest.fixture(autouse=True)
def _fresh_first_party_cache():
    grouping.clear_first_party_cache()
    yield
    grouping.clear_first_party_cache()


def _seen(db, url, rtype="script", source="csp"):
    return upsert_script_inventory(db, url, rtype, None, source=source)


def _fetch(content):
    return FetchResult(hash=hashlib.sha256(content.encode()).hexdigest(), content=content, content_type="text/javascript")


def _check(db, script, content):
    with patch("app.services.page_protect_hasher.hash_script", return_value=_fetch(content)):
        return check_script(db, script)


def _h(content):
    return hashlib.sha256(content.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------


def test_variants_group_into_one_row_with_newest_as_representative(db):
    first = _seen(db, VITE_A)
    assert first.url_key == "firestop.dev/assets/CheckResultView-[hash].js" and first.variant_count == 1
    again = _seen(db, VITE_A)
    assert again.id == first.id and again.occurrence_count == 2

    second = _seen(db, VITE_B)
    assert second.id == first.id
    assert second.url == VITE_B and second.variant_count == 2 and second.last_variant_at is not None
    assert second.occurrence_count == 3
    assert db.query(PageProtectScript).count() == 1

    # Re-sighting the older variant (cached pages) must not flip the representative back.
    old = _seen(db, VITE_A)
    assert old.url == VITE_B and old.variant_count == 2
    variants = {v.url: v for v in db.query(PageProtectScriptVariant).all()}
    assert set(variants) == {VITE_A, VITE_B} and variants[VITE_A].occurrence_count >= 2


def test_new_representative_drops_the_outgoing_variants_client_hash(db):
    first = _seen(db, VITE_A)
    first.client_hash, first.client_hash_at, first.client_hash_mismatch = "aa" * 32, first.last_seen, True
    db.commit()
    group = _seen(db, VITE_B)
    assert group.url == VITE_B
    assert group.client_hash is None and group.client_hash_at is None and group.client_hash_mismatch is False


def test_new_representative_drops_the_outgoing_variants_content_and_analysis(db):
    first = _seen(db, VITE_A)
    _check(db, first, "v1")
    first.analysis_category, first.analysis_risk_score, first.analysis_risk_level = "suspicious", 80, "high"
    first.analysis_behavior_count, first.analyzed_at = 3, first.last_seen
    db.commit()
    assert first.content == "v1" and first.last_hash == _h("v1")
    group = _seen(db, VITE_B)
    assert group.url == VITE_B
    assert group.content is None and group.last_hash is None and group.last_hash_at is None
    assert group.analysis_category is None and group.analysis_risk_score is None
    assert group.analysis_risk_level is None and group.analyzed_at is None
    assert group.first_hash == _h("v1")  # group baseline survives
    variant_a = db.query(PageProtectScriptVariant).filter_by(url=VITE_A).one()
    assert variant_a.last_hash == _h("v1")


def test_excluded_group_is_not_unfrozen_by_a_new_variant(db):
    from app.services.page_protect_exclusions import create_rule

    first = _seen(db, VITE_A)
    db.commit()
    create_rule(db, {"match_type": "exact", "pattern": VITE_A, "action": "ignore"}, "test")
    group = _seen(db, VITE_B)
    assert group.id == first.id and group.url == VITE_A and group.variant_count == 1


def test_purge_matches_a_groups_older_variant_urls(db):
    from app.services.page_protect_exclusions import create_rule, purge_existing

    _seen(db, VITE_A)
    group = _seen(db, VITE_B)
    db.commit()
    assert group.url == VITE_B
    create_rule(db, {"match_type": "exact", "pattern": VITE_A, "action": "ignore"}, "test")
    result = purge_existing(db, dry_run=False)
    db.refresh(group)
    assert result["ignored"] == 1 and group.ignored is True


def test_deleting_a_script_removes_its_child_rows(db):
    from app.models.page_protect import PageProtectHashObservation
    from app.services.page_protect_exclusions import create_rule, purge_existing

    group = _seen(db, VITE_A)
    _seen(db, VITE_B)
    db.add(PageProtectScriptAnalysis(script_id=group.id, content_hash="x", status="done", behaviors=[]))
    db.add(PageProtectHashObservation(script_id=group.id, hash="bb" * 32, reporter_count=1))
    db.commit()
    db.delete(group)
    db.commit()
    for model in (PageProtectScriptVariant, PageProtectScriptAnalysis, PageProtectHashObservation):
        assert db.query(model).count() == 0, model.__name__

    other = _seen(db, "https://cdn.example.org/drop-me.js")
    db.add(PageProtectHashObservation(script_id=other.id, hash="cc" * 32, reporter_count=1))
    db.commit()
    create_rule(db, {"match_type": "domain", "pattern": "cdn.example.org", "action": "drop"}, "test")
    purge_existing(db, dry_run=False)
    assert db.query(PageProtectHashObservation).count() == 0


def test_distinct_assets_stay_separate_rows(db):
    _seen(db, VITE_A)
    _seen(db, "https://firestop.dev/assets/OtherView-BQ1GWyz6.js")
    _seen(db, "https://other.example.com/assets/CheckResultView-BQ1GWyz6.js")
    assert db.query(PageProtectScript).count() == 3


def test_pixels_group_by_path_and_cache_busters_collapse(db):
    a = _seen(db, "https://www.facebook.com/tr?id=1&ev=PageView&rnd=111", "img")
    b = _seen(db, "https://www.facebook.com/tr?id=1&ev=Purchase&rnd=222", "img")
    assert a.id == b.id and b.variant_count == 2
    s1 = _seen(db, "https://x.com/app.js?v=1734567890")
    s2 = _seen(db, "https://x.com/app.js?v=1734567999")
    assert s1.id == s2.id


def test_variant_history_is_capped_and_keeps_the_representative(db):
    for i in range(grouping.MAX_VARIANTS_PER_SCRIPT + 10):
        _seen(db, f"https://x.com/assets/chunk-Ab{i:03d}Cd9.js")
    script = db.query(PageProtectScript).one()
    assert script.variant_count == grouping.MAX_VARIANTS_PER_SCRIPT + 10  # true total is retained
    urls = {v.url for v in db.query(PageProtectScriptVariant).all()}
    assert len(urls) == grouping.MAX_VARIANTS_PER_SCRIPT and script.url in urls


def test_hash_dirs_group_only_for_first_party_hosts(db):
    url_a, url_b = "https://domain.com/a91f3c2e5b7d/script.js", "https://domain.com/b82e4d3f6c8a/script.js"
    _seen(db, url_a)
    _seen(db, url_b)
    assert db.query(PageProtectScript).count() == 2  # not first-party: could be tenants

    grouping.clear_first_party_cache()
    db.add(Certificate(name="c", domain="domain.com", subject_cn="domain.com"))
    db.commit()
    url_c, url_d = "https://domain.com/c73f5e4a7d9b/other.js", "https://domain.com/d64a6f5b8e0c/other.js"
    a = _seen(db, url_c)
    b = _seen(db, url_d)
    assert a.id == b.id and b.url_key == "domain.com/[hash]/other.js"


def test_grouping_can_be_turned_off(db):
    update_page_protect_settings(db, {"group_dynamic_urls": False})
    _seen(db, VITE_A)
    _seen(db, VITE_B)
    assert db.query(PageProtectScript).count() == 2


def test_legacy_row_without_key_is_adopted_on_exact_match(db):
    db.add(PageProtectScript(url=VITE_A, resource_type="script", domain="firestop.dev", occurrence_count=5))
    db.commit()
    script = _seen(db, VITE_A)
    assert script.url_key == "firestop.dev/assets/CheckResultView-[hash].js" and script.occurrence_count == 6


# ---------------------------------------------------------------------------
# Hasher
# ---------------------------------------------------------------------------


def test_new_variant_is_baselined_silently_but_tampering_with_a_known_variant_is_flagged(db):
    script = _seen(db, VITE_A)
    _check(db, script, "v1")
    assert script.first_hash == _h("v1") and script.hash_changed is False

    _seen(db, VITE_B)  # a deploy ships a new chunk name
    assert script.hash_checked_at is None  # due for the next hasher pass
    _check(db, script, "v2")
    assert script.hash_changed is False and script.last_hash == _h("v2") and script.first_hash == _h("v1")
    assert script.content == "v2"

    _check(db, script, "v2")  # same bytes: still fine
    assert script.hash_changed is False

    _check(db, script, "v2-tampered")  # same URL, different bytes
    assert script.hash_changed is True and script.last_hash == _h("v2-tampered")


def test_existing_baseline_is_preserved_when_a_group_forms(db):
    script = _seen(db, VITE_A)
    _check(db, script, "v1")
    _seen(db, VITE_B)
    old = db.query(PageProtectScriptVariant).filter_by(url=VITE_A).one()
    assert old.last_hash == _h("v1")  # seeded from the script's own baseline


def test_unresolved_change_alert_survives_a_new_variant(db):
    script = _seen(db, VITE_A)
    _check(db, script, "v1")
    _check(db, script, "evil")
    assert script.hash_changed is True
    _seen(db, VITE_B)
    _check(db, script, "v2")
    assert script.hash_changed is True


def test_reset_hash_rebaselines_a_grouped_script(db):
    script = _seen(db, VITE_A)
    _check(db, script, "v1")
    _seen(db, VITE_B)
    _check(db, script, "v2")
    _check(db, script, "v2-changed")
    assert script.hash_changed is True
    reset_script_hash(db, script)
    _check(db, script, "v2-changed")
    assert script.hash_changed is False and script.first_hash == _h("v2-changed")


def test_ungrouped_scripts_behave_as_before_and_create_no_variant_rows(db):
    script = _seen(db, "https://cdn.example.com/lib.js")
    _check(db, script, "a")
    _check(db, script, "b")
    assert script.hash_changed is True
    assert db.query(PageProtectScriptVariant).count() == 0


def test_background_checks_skip_auto_discovered_pixels_apis_and_fonts_but_not_manual(db, monkeypatch):
    monkeypatch.setattr(
        "app.services.page_protect_hasher.get_page_protect_settings",
        lambda db: {"change_detection_enabled": True, "change_detection_interval_hours": 24},
    )
    js = _seen(db, "https://cdn.example.com/a.js")
    img = _seen(db, "https://cdn.example.com/p.gif", "img")
    api = _seen(db, "https://api.example.com/v1/ping", "connect")
    font = _seen(db, "https://cdn.example.com/f.woff2", "font")
    manual_api = _seen(db, "https://api.example.com/v1/manual", "connect", source="manual")
    db.commit()
    with patch("app.services.page_protect_hasher.hash_script", return_value=_fetch("x")) as fetch:
        assert check_all_scripts(db, force=True) == 2
    assert fetch.call_count == 2
    assert js.last_hash and manual_api.last_hash
    assert img.last_hash is None and api.last_hash is None and font.last_hash is None


# ---------------------------------------------------------------------------
# Consolidation
# ---------------------------------------------------------------------------


def _legacy(db, url, **kw):
    s = PageProtectScript(url=url, resource_type="script", domain="firestop.dev", **kw)
    db.add(s)
    db.commit()
    return s


def _legacy_group(db):
    from datetime import datetime, timedelta

    t0 = datetime(2026, 1, 1)
    a = _legacy(db, VITE_A, occurrence_count=3, first_seen=t0, last_seen=t0 + timedelta(days=1), last_hash="ha",
                first_hash="ha", ignored=True, notes="deploy 1", analysis_category="framework",
                analysis_risk_score=5, analysis_risk_level="low", analyzed_at=t0)
    b = _legacy(db, VITE_B, occurrence_count=4, first_seen=t0 + timedelta(days=7), last_seen=t0 + timedelta(days=8),
                last_hash="hb", first_hash="hb", hash_changed=True, notes="deploy 2")
    c = _legacy(db, VITE_C, occurrence_count=1, first_seen=t0 + timedelta(days=14), last_seen=t0 + timedelta(days=14),
                last_hash="hc", first_hash="hc", ignored=True)
    other = _legacy(db, "https://firestop.dev/assets/Solo-BQ1GWyz6.js", occurrence_count=2)
    db.add(PageProtectScriptAnalysis(script_id=a.id, content_hash="ha", status="done", category="framework"))
    db.add(PageProtectScriptAnalysis(script_id=b.id, content_hash="hb", status="done", category="framework"))
    db.add(PageProtectScriptAnalysis(script_id=c.id, content_hash="ha", status="done", category="framework"))  # dup of a
    db.commit()
    return a, b, c, other


def test_consolidate_dry_run_reports_without_changing_anything(db):
    _legacy_group(db)
    r = grouping.consolidate_scripts(db, dry_run=True)
    assert (r["rows_before"], r["rows_after"], r["groups_merged"], r["rows_merged"]) == (4, 2, 1, 2)
    assert r["examples"][0]["count"] == 3
    db.expire_all()
    assert db.query(PageProtectScript).count() == 4
    assert all(s.url_key is None for s in db.query(PageProtectScript))


def test_consolidate_merges_rows_and_preserves_history_and_alerts(db):
    a, b, c, other = _legacy_group(db)
    other_id = other.id
    r = grouping.consolidate_scripts(db, dry_run=False)
    assert r["rows_merged"] == 2
    db.expire_all()

    rows = db.query(PageProtectScript).all()
    assert len(rows) == 2
    survivor = next(s for s in rows if s.id != other_id)
    assert survivor.id == c.id and survivor.url == VITE_C  # newest variant represents the group
    assert survivor.url_key == "firestop.dev/assets/CheckResultView-[hash].js"
    assert survivor.variant_count == 3 and survivor.occurrence_count == 8
    assert survivor.first_seen == a.first_seen and survivor.last_seen == c.last_seen
    assert survivor.hash_changed is True  # alert from one member is never dropped
    assert survivor.ignored is False  # only ignored when every member was
    assert survivor.notes == "deploy 1\ndeploy 2"
    assert survivor.analysis_category == "framework" and survivor.analyzed_at is not None
    variants = {v.url: v for v in db.query(PageProtectScriptVariant).filter_by(script_id=survivor.id)}
    assert set(variants) == {VITE_A, VITE_B, VITE_C} and variants[VITE_A].last_hash == "ha"
    hashes = sorted(x.content_hash for x in db.query(PageProtectScriptAnalysis).filter_by(script_id=survivor.id))
    assert hashes == ["ha", "hb"]  # duplicate version dropped, others carried over
    solo = db.get(PageProtectScript, other_id)
    assert solo.url_key == "firestop.dev/assets/Solo-[hash].js" and solo.variant_count == 1

    again = grouping.consolidate_scripts(db, dry_run=False)
    assert again["rows_merged"] == 0


def test_consolidated_group_keeps_per_variant_change_detection(db):
    _legacy_group(db)
    grouping.consolidate_scripts(db, dry_run=False)
    survivor = db.query(PageProtectScript).filter(PageProtectScript.url == VITE_C).one()
    survivor.hash_changed = False
    db.commit()
    _check(db, survivor, "same-as-before")  # VITE_C had baseline "hc": different bytes at the same URL
    assert survivor.hash_changed is True


def test_manual_source_wins_when_merging(db):
    _legacy(db, VITE_A, source="manual")
    _legacy(db, VITE_B, source="csp")
    grouping.consolidate_scripts(db, dry_run=False)
    assert db.query(PageProtectScript).one().source == "manual"


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


def test_api_variants_and_consolidate(client, db):
    _legacy_group(db)
    r = client.post("/api/v1/page-protect/scripts/consolidate", json={})
    assert r.status_code == 200 and r.json()["dry_run"] is True and r.json()["rows_merged"] == 2
    r = client.post("/api/v1/page-protect/scripts/consolidate", json={"dry_run": False})
    assert r.json()["dry_run"] is False
    scripts = client.get("/api/v1/page-protect/scripts").json()
    grouped = next(s for s in scripts if s["variant_count"] == 3)
    assert grouped["url_key"].endswith("CheckResultView-[hash].js")
    variants = client.get(f"/api/v1/page-protect/scripts/{grouped['id']}/variants").json()
    assert [v["url"] for v in variants][0] == VITE_C and variants[0]["is_current"] is True
    assert {v["url"] for v in variants} == {VITE_A, VITE_B, VITE_C}
    assert client.get("/api/v1/page-protect/scripts/99999/variants").status_code == 404


def test_api_variants_for_ungrouped_legacy_row_shows_the_single_url(client, db):
    s = _legacy(db, "https://cdn.example.com/lib.js", occurrence_count=2, last_hash="x")
    variants = client.get(f"/api/v1/page-protect/scripts/{s.id}/variants").json()
    assert len(variants) == 1 and variants[0]["is_current"] and variants[0]["last_hash"] == "x"


def test_api_manual_add_rejects_a_variant_of_a_tracked_asset(client, db):
    _seen(db, VITE_A)
    db.commit()
    r = client.post("/api/v1/page-protect/scripts", json={"url": VITE_B})
    assert r.status_code == 409 and "variant" in r.json()["detail"]
    ok = client.post("/api/v1/page-protect/scripts", json={"url": "https://firestop.dev/assets/Fresh-Aa11Bb22.js"})
    assert ok.status_code == 201 and ok.json()["url_key"].endswith("Fresh-[hash].js")


def test_api_settings_expose_group_toggle(client):
    current = client.get("/api/v1/page-protect/settings").json()
    assert current["group_dynamic_urls"] is True
    updated = client.put("/api/v1/page-protect/settings", json={**current, "group_dynamic_urls": False}).json()
    assert updated["group_dynamic_urls"] is False
