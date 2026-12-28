"""Tests for cache API endpoints (CRUD + clear + metrics)."""

from datetime import UTC, datetime, timedelta

from tests.factories import (
    make_backend,
    make_cache_config,
    make_cache_metric_snapshot,
    make_server,
)


def test_list_empty(client):
    """Listing cache configs when none exist returns an empty list."""
    r = client.get("/api/v1/cache/configs")
    assert r.status_code == 200
    assert r.json() == []


def test_create_cache_config(client, db):
    """Creating a cache config returns 201 and the config."""
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    r = client.post(
        "/api/v1/cache/configs",
        json={
            "backend_id": backend.id,
            "haproxy_enabled": True,
            "haproxy_total_max_size": 200,
            "haproxy_max_age": 600,
        },
    )
    assert r.status_code == 201
    data = r.json()
    assert data["backend_id"] == backend.id
    assert data["backend_name"] == "web"
    assert data["haproxy_enabled"] is True
    assert data["haproxy_total_max_size"] == 200


def test_create_duplicate_returns_409(client, db):
    """Creating a second cache config for the same backend returns 409."""
    backend = make_backend(db)
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    r = client.post(
        "/api/v1/cache/configs",
        json={
            "backend_id": backend.id,
            "haproxy_enabled": True,
        },
    )
    assert r.status_code == 409


def test_create_for_tcp_backend_returns_400(client, db):
    """Creating a cache config for a TCP backend returns 400."""
    backend = make_backend(db, protocol="tcp", mode="tcp")
    make_server(db, backend.id)
    r = client.post(
        "/api/v1/cache/configs",
        json={
            "backend_id": backend.id,
            "haproxy_enabled": True,
        },
    )
    assert r.status_code == 400
    assert "TCP" in r.json()["detail"]


def test_create_disk_cache_without_global_toggle_returns_400(client, db):
    """Creating a disk cache config when the global toggle is off returns 400."""
    from app.services.settings import set_setting

    set_setting(db, "disk_cache_enabled", "false")
    backend = make_backend(db)
    make_server(db, backend.id)
    r = client.post(
        "/api/v1/cache/configs",
        json={
            "backend_id": backend.id,
            "disk_cache_enabled": True,
        },
    )
    assert r.status_code == 400
    assert "Disk cache" in r.json()["detail"]


def test_get_cache_config(client, db):
    """Getting a cache config by backend_id returns the config."""
    backend = make_backend(db, name="api")
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True, haproxy_max_age=120)
    r = client.get(f"/api/v1/cache/configs/{backend.id}")
    assert r.status_code == 200
    data = r.json()
    assert data["backend_name"] == "api"
    assert data["haproxy_max_age"] == 120


def test_get_nonexistent_returns_404(client, db):
    """Getting a cache config for a backend without one returns 404."""
    backend = make_backend(db)
    r = client.get(f"/api/v1/cache/configs/{backend.id}")
    assert r.status_code == 404


def test_update_cache_config(client, db):
    """Updating a cache config changes the specified fields."""
    backend = make_backend(db)
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=False, haproxy_max_age=300)
    r = client.put(
        f"/api/v1/cache/configs/{backend.id}",
        json={
            "haproxy_enabled": True,
            "haproxy_max_age": 600,
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["haproxy_enabled"] is True
    assert data["haproxy_max_age"] == 600


def test_delete_cache_config(client, db):
    """Deleting a cache config removes it."""
    backend = make_backend(db)
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    r = client.delete(f"/api/v1/cache/configs/{backend.id}")
    assert r.status_code == 200
    # Verify it's gone
    r2 = client.get(f"/api/v1/cache/configs/{backend.id}")
    assert r2.status_code == 404


def test_cache_status(client, db):
    """The status endpoint returns the global disk cache toggle state."""
    from app.services.settings import set_setting

    set_setting(db, "disk_cache_enabled", "false")
    r = client.get("/api/v1/cache/status")
    assert r.status_code == 200
    assert r.json()["disk_cache_globally_enabled"] is False


def test_cache_status_enabled(client, db):
    """The status endpoint returns True when the global toggle is on."""
    from app.services.settings import set_setting

    set_setting(db, "disk_cache_enabled", "true")
    r = client.get("/api/v1/cache/status")
    assert r.status_code == 200
    assert r.json()["disk_cache_globally_enabled"] is True


def test_clear_backend_cache(client, db, monkeypatch):
    """Clearing a backend cache returns a response (even if no HAProxy running)."""
    # Mock the zone purge so the test doesn't try to reach a real dataplane
    monkeypatch.setattr("app.services.cache._purge_zone", lambda zone: True)
    backend = make_backend(db)
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    r = client.post(f"/api/v1/cache/{backend.id}/clear")
    assert r.status_code == 200
    data = r.json()
    assert "message" in data
    assert "memory_cleared" in data
    assert "disk_cleared" in data


def test_clear_backend_cache_uses_zone_name(db, monkeypatch):
    """clear_backend_cache must purge the path the angie.py cache emitter
    uses, ``cache_<_safe_name(name)>``, not the raw backend name."""
    from app.services import cache as cache_service

    backend = make_backend(db, name="api.example.com")
    make_server(db, backend.id)
    make_cache_config(db, backend.id, disk_cache_enabled=True)
    db.commit()

    captured = []

    def fake_purge_zone(zone):
        captured.append(zone)
        return True

    monkeypatch.setattr(cache_service, "_purge_zone", fake_purge_zone)
    result = cache_service.clear_backend_cache(db, backend.id)
    assert result["disk_cleared"] is True
    assert len(captured) == 1
    assert captured[0] == "cache_api.example.com"


def test_clear_backend_cache_memory_purges_zone(db, monkeypatch):
    """The shared-memory and disk tiers live in the same proxy_cache zone, so
    clearing the memory cache is the same zone PURGE — no reload needed."""
    from app.services import cache as cache_service

    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    db.commit()

    captured = []
    monkeypatch.setattr(cache_service, "_purge_zone", lambda z: captured.append(z) or True)
    result = cache_service.clear_backend_cache(db, backend.id)
    assert result["memory_cleared"] is True
    assert captured == ["cache_web"]
    assert "cleared" in result["message"].lower()


def test_clear_backend_cache_memory_purge_failure(db, monkeypatch):
    """When the zone PURGE fails, memory_cleared must be False and the
    failure must be surfaced in the message."""
    from app.services import cache as cache_service

    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    db.commit()

    monkeypatch.setattr(cache_service, "_purge_zone", lambda z: False)
    result = cache_service.clear_backend_cache(db, backend.id)
    assert result["memory_cleared"] is False
    assert "failed" in result["message"].lower()
    assert result["failed"] == [backend.name]


def test_clear_backend_cache_only_disk(db, monkeypatch):
    """When only disk cache is enabled (no memory tier), the zone PURGE
    reports disk_cleared only."""
    from app.services import cache as cache_service

    backend = make_backend(db, name="disk_only")
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=False, disk_cache_enabled=True)
    db.commit()

    captured = []
    monkeypatch.setattr(cache_service, "_purge_zone", lambda z: captured.append(z) or True)
    result = cache_service.clear_backend_cache(db, backend.id)
    assert result["disk_cleared"] is True
    assert result["memory_cleared"] is False
    assert captured == ["cache_disk_only"]


def test_clear_all_caches(client, db, monkeypatch):
    """Clearing all caches returns a summary response."""
    from app.services import cache as cache_service
    monkeypatch.setattr(cache_service, "_purge_zone", lambda z: True)
    backend = make_backend(db)
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    r = client.post("/api/v1/cache/clear-all")
    assert r.status_code == 200
    data = r.json()
    assert "message" in data


def test_clear_all_names_the_backends_that_failed(client, db, monkeypatch):
    """One that worked must not hide it."""
    from app.services import cache as cache_service
    monkeypatch.setattr(cache_service, "_purge_zone", lambda zone: zone == "cache_good")
    for name in ("good", "worse", "bad"):
        make_cache_config(db, make_backend(db, name=name).id, haproxy_enabled=True)

    data = client.post("/api/v1/cache/clear-all").json()
    assert data["memory_cleared"] is True
    assert data["failed"] == ["bad", "worse"]


def test_cache_metrics_empty(client, db):
    """The metrics endpoint returns empty snapshots when no data exists."""
    r = client.get("/api/v1/cache/metrics")
    assert r.status_code == 200
    data = r.json()
    assert "snapshots" in data
    assert "summary" in data
    assert data["snapshots"] == []


def _counters(hits, misses, bytes_saved=0):
    return {"hits": hits, "misses": misses, "refreshes": 0, "bytes_saved": bytes_saved}


def _samples(db, backend, *samples, tier="haproxy_stats"):
    """A row for each (minutes ago, counters)."""
    now = datetime.now(UTC).replace(tzinfo=None)
    for minutes, counters in samples:
        make_cache_metric_snapshot(db, backend.id, now - timedelta(minutes=minutes), **{tier: counters})
    db.commit()


def _metrics(client, query="step=300"):
    r = client.get(f"/api/v1/cache/metrics?{query}")
    assert r.status_code == 200
    return r.json()


def test_cache_metrics_are_what_was_added(client, db):
    """The counters run since Angie started: the API returns how much they rose, not their sum."""
    _samples(db, make_backend(db, name="delta_be"),
             (10, _counters(10, 5, 1000)), (5, _counters(25, 8, 2500)), (0, _counters(40, 12, 4000)))

    data = _metrics(client)

    summary = data["summary"]
    assert (summary["total_haproxy_hits"], summary["total_haproxy_miss"]) == (30, 7)
    assert summary["haproxy_hit_rate"] == round(30 / 37 * 100, 2)
    assert summary["total_memory_cache_bytes_saved"] == summary["total_bandwidth_saved"] == 3000
    assert summary["total_disk_hits"] == 0
    for snap in data["snapshots"]:
        assert snap["haproxy_cache_hit"] <= 30 and snap["haproxy_cache_miss"] <= 7


def test_cache_metrics_add_up_the_backends(client, db):
    one, two = make_backend(db, name="disk_be1"), make_backend(db, name="disk_be2")
    _samples(db, one, (10, _counters(100, 20, 500)), (5, _counters(150, 30, 900)), tier="disk_cache_stats")
    _samples(db, two, (10, _counters(7, 0, 0)), (5, _counters(10, 1, 50)), tier="disk_cache_stats")

    summary = _metrics(client)["summary"]
    assert (summary["total_disk_hits"], summary["total_disk_miss"]) == (53, 11)
    assert summary["total_disk_cache_bytes_saved"] == 450

    summary = _metrics(client, f"step=300&backend_id={two.id}")["summary"]
    assert (summary["total_disk_hits"], summary["total_disk_miss"]) == (3, 1)


def test_cache_metrics_when_a_backend_changes_the_tier(client, db):
    """It keeps its zone in Angie, and the counters go on."""
    backend = make_backend(db, name="tier_be")
    _samples(db, backend, (10, _counters(100, 10)), (5, _counters(120, 11)))
    _samples(db, backend, (4, _counters(125, 13)), tier="disk_cache_stats")

    summary = _metrics(client)["summary"]
    assert (summary["total_haproxy_hits"], summary["total_haproxy_miss"]) == (20, 1)
    assert (summary["total_disk_hits"], summary["total_disk_miss"]) == (5, 2)


def test_cache_metrics_count_a_cache_once(client, db):
    """Also one that is in memory and on disk: its hits are not missing because they count for the disk cache."""
    both, memory = make_backend(db, name="both_be"), make_backend(db, name="memory_be")
    _samples(db, both, (10, _counters(0, 0)), (5, _counters(30, 10, 300)), tier="disk_cache_stats")
    _samples(db, memory, (10, _counters(0, 0)), (5, _counters(50, 10, 500)))

    data = _metrics(client)
    summary = data["summary"]
    assert (summary["total_hits"], summary["total_misses"], summary["hit_rate"]) == (80, 20, 80.0)
    assert summary["total_cache_bytes_saved"] == summary["total_bandwidth_saved"] == 800
    assert sum(s["cache_hit"] for s in data["snapshots"]) == 80
    assert sum(s["cache_bytes_saved"] for s in data["snapshots"]) == 800
    assert [(b["backend_id"], b["hits"], b["misses"], b["hit_rate"]) for b in data["backends"]] == [
        (both.id, 30, 10, 75.0), (memory.id, 50, 10, 83.33)]


def _filled(memory_used, disk_used):
    return {**_counters(0, 0), "memory_used": memory_used, "memory_size": 1000, "disk_used": disk_used, "disk_size": 5000}


def test_cache_metrics_show_how_full_the_caches_are(client, db):
    """The last sample counts, not the sum of the samples, and all backends together."""
    one, two = make_backend(db, name="full_be1"), make_backend(db, name="full_be2")
    now = datetime.now(UTC).replace(tzinfo=None)
    start = now.replace(minute=now.minute // 5 * 5, second=0, microsecond=0) - timedelta(minutes=15)
    for minutes, sizes in [(0, (100, 10)), (1, (200, 20)), (5, (300, 30))]:
        make_cache_metric_snapshot(db, one.id, start + timedelta(minutes=minutes), disk_cache_stats=_filled(*sizes))
        make_cache_metric_snapshot(db, two.id, start + timedelta(minutes=minutes), haproxy_stats=_filled(5, 1))
    db.commit()

    data = _metrics(client)
    assert [(s["memory_used"], s["disk_used"]) for s in data["snapshots"]] == [(205, 21), (305, 31)]
    keys = ("memory_used", "memory_size", "disk_used", "disk_size")
    assert [data["summary"][k] for k in keys] == [305, 2000, 31, 10000]
    assert [[b[k] for k in keys] for b in data["backends"]] == [[300, 1000, 30, 5000], [5, 1000, 1, 5000]]


def test_cache_metrics_of_older_samples_have_no_usage(client, db):
    """They were taken before it was measured. 0 would mean that the cache was empty."""
    _samples(db, make_backend(db, name="before_be"), (10, _counters(1, 1)), (5, _counters(2, 1)))

    data = _metrics(client)
    for part in (data["summary"], *data["snapshots"], *data["backends"]):
        assert part["memory_used"] is None and part["disk_size"] is None


def test_cache_metrics_after_an_update(client, db):
    """What older versions stored is no reading of 0: all since Angie started would count as new."""
    backend = make_backend(db, name="old_be")
    _samples(db, backend,
             (20, {"cache_hit": 0, "cache_miss": 0}), (15, {"hits": 6000, "misses": 900, "bytes_saved": 0}),
             (10, _counters(5000, 100)), (5, _counters(5001, 100)))

    summary = _metrics(client)["summary"]
    assert (summary["total_haproxy_hits"], summary["total_haproxy_miss"]) == (1, 0)


def test_cache_metrics_without_requests_have_no_hit_rate(client, db):
    """0 % would mean that every request missed."""
    _samples(db, make_backend(db, name="idle_be"), (10, _counters(5, 5)), (5, _counters(5, 5)))

    data = _metrics(client)
    for part in (data["summary"], *data["snapshots"]):
        assert part["haproxy_hit_rate"] is None and part["disk_hit_rate"] is None


def test_cache_metrics_counter_reset(client, db):
    """After a restart of Angie the new reading counts, not a large negative."""
    _samples(db, make_backend(db, name="reset_be"),
             (10, _counters(100, 50)), (5, _counters(5, 2)), (0, _counters(15, 6)))

    summary = _metrics(client)["summary"]
    assert (summary["total_haproxy_hits"], summary["total_haproxy_miss"]) == (15, 6)


def test_cache_metrics_what_compression_and_webp_saved(client, db):
    """How much the counters of each backend rose, and from 0 after a restart of Angie."""
    one, two = make_backend(db, name="saved_be1"), make_backend(db, name="saved_be2")
    _samples(db, one, (10, {"compress": 1000, "gzip": 10}), (5, {"compress": 5000, "gzip": 30}),
             (0, {"compress": 200, "gzip": 5}), tier="bytes_saved")
    # An older version stored the sum of all backends, under another name.
    _samples(db, two, (10, {"brotli_zstd_bytes_saved": 9, "webp_bytes_saved": 9}), (5, {"webp": 70_000}),
             (0, {"webp": 90_000}), tier="bytes_saved")
    _samples(db, two, (10, _counters(0, 0, 0)), (5, _counters(1, 0, 600)))

    data = _metrics(client)
    names = ("brotli_zstd", "native_compression", "webp", "cache")
    assert [data["summary"][f"total_{n}_bytes_saved"] for n in names] == [4200, 25, 20_000, 600]
    assert [sum(s[f"{n}_bytes_saved"] for s in data["snapshots"]) for n in names] == [4200, 25, 20_000, 600]
    assert data["summary"]["total_bandwidth_saved"] == 24_825
    assert sum(s["total_bandwidth_saved"] for s in data["snapshots"]) == 24_825
    # That is the list of the caches.
    assert [b["backend_id"] for b in data["backends"]] == [two.id]
    # And this of all that saved something, the most first.
    assert [(b["name"], b["total_bandwidth_saved"], b["webp_bytes_saved"], b["cache_bytes_saved"]) for b in data["savings"]] == [
        ("saved_be2", 20_600, 20_000, 600), ("saved_be1", 4225, 0, 0)]

    summary = _metrics(client, f"step=300&backend_id={one.id}")["summary"]
    assert (summary["total_bandwidth_saved"], summary["hit_rate"]) == (4225, None)


def test_cache_metrics_per_bucket_hit_rate(client, db):
    """Each snapshot bucket includes a per-bucket hit_rate field."""
    # Bucket 1: 80 hits, 20 misses (80%); Bucket 2: 40 hits, 60 misses (40%)
    now = datetime.now(UTC).replace(tzinfo=None)
    start = now.replace(minute=now.minute // 5 * 5, second=0, microsecond=0) - timedelta(minutes=15)
    backend = make_backend(db, name="rate_be")
    for minutes, counters in [(0, _counters(0, 0)), (1, _counters(80, 20)), (5, _counters(80, 20)), (6, _counters(120, 80))]:
        make_cache_metric_snapshot(db, backend.id, start + timedelta(minutes=minutes), haproxy_stats=counters)
    db.commit()

    snaps = sorted(_metrics(client)["snapshots"], key=lambda s: s["timestamp"])
    assert [s["haproxy_hit_rate"] for s in snaps] == [80.0, 40.0]


# Cacheability rules
# ---------------------------------------------------------------------------


def _config_for(client, db, name="rules_be"):
    backend = make_backend(db, name=name)
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    db.commit()
    return backend


def test_list_rules_empty(client, db):
    backend = _config_for(client, db)
    r = client.get(f"/api/v1/cache/configs/{backend.id}/rules")
    assert r.status_code == 200
    assert r.json() == []


def test_list_rules_without_config_returns_404(client, db):
    backend = make_backend(db, name="no_cfg")
    db.commit()
    r = client.get(f"/api/v1/cache/configs/{backend.id}/rules")
    assert r.status_code == 404


def test_create_rule_normalizes_pattern(client, db):
    """Patterns are stored canonically so '/downloads/*' and '*.png' work as typed."""
    backend = _config_for(client, db, name="norm_be")
    r = client.post(
        f"/api/v1/cache/configs/{backend.id}/rules",
        json={"match_type": "path", "pattern": "/downloads/*", "action": "cache", "tier": "memory"},
    )
    assert r.status_code == 201
    assert r.json()["pattern"] == "/downloads/"

    r = client.post(
        f"/api/v1/cache/configs/{backend.id}/rules",
        json={"match_type": "extension", "pattern": "*.PNG", "action": "cache", "tier": "memory"},
    )
    assert r.status_code == 201
    assert r.json()["pattern"] == "png"


def test_create_rule_rejects_invalid_pattern(client, db):
    backend = _config_for(client, db, name="bad_be")
    r = client.post(
        f"/api/v1/cache/configs/{backend.id}/rules",
        json={"match_type": "path", "pattern": "downloads/", "action": "cache", "tier": "memory"},
    )
    assert r.status_code == 422


def test_create_rule_rejects_invalid_action(client, db):
    backend = _config_for(client, db, name="badact_be")
    r = client.post(
        f"/api/v1/cache/configs/{backend.id}/rules",
        json={"match_type": "extension", "pattern": "png", "action": "explode", "tier": "memory"},
    )
    assert r.status_code == 422


def test_create_rule_appends_to_end(client, db):
    backend = _config_for(client, db, name="append_be")
    for ext in ("png", "jpg", "gif"):
        client.post(
            f"/api/v1/cache/configs/{backend.id}/rules",
            json={"match_type": "extension", "pattern": ext, "tier": "memory"},
        )
    rules = client.get(f"/api/v1/cache/configs/{backend.id}/rules").json()
    assert [x["pattern"] for x in rules] == ["png", "jpg", "gif"]


def test_update_rule_partial_renormalizes(client, db):
    """Changing only the pattern still normalizes against the stored match_type."""
    backend = _config_for(client, db, name="upd_be")
    created = client.post(
        f"/api/v1/cache/configs/{backend.id}/rules",
        json={"match_type": "extension", "pattern": "png", "tier": "memory"},
    ).json()
    r = client.put(f"/api/v1/cache/configs/{backend.id}/rules/{created['id']}", json={"pattern": "*.WEBP"})
    assert r.status_code == 200
    assert r.json()["pattern"] == "webp"


def test_update_rule_invalid_pattern_returns_400(client, db):
    backend = _config_for(client, db, name="updbad_be")
    created = client.post(
        f"/api/v1/cache/configs/{backend.id}/rules", json={"match_type": "path", "pattern": "/a/", "tier": "memory"}
    ).json()
    r = client.put(f"/api/v1/cache/configs/{backend.id}/rules/{created['id']}", json={"pattern": "relative/"})
    assert r.status_code == 400


def test_delete_rule(client, db):
    backend = _config_for(client, db, name="del_be")
    created = client.post(
        f"/api/v1/cache/configs/{backend.id}/rules",
        json={"match_type": "extension", "pattern": "png", "tier": "memory"},
    ).json()
    assert client.delete(f"/api/v1/cache/configs/{backend.id}/rules/{created['id']}").status_code == 200
    assert client.get(f"/api/v1/cache/configs/{backend.id}/rules").json() == []


def test_reorder_rules(client, db):
    backend = _config_for(client, db, name="reorder_be")
    ids = [
        client.post(
            f"/api/v1/cache/configs/{backend.id}/rules",
            json={"match_type": "extension", "pattern": e, "tier": "memory"},
        ).json()["id"]
        for e in ("png", "jpg", "gif")
    ]
    r = client.post(f"/api/v1/cache/configs/{backend.id}/rules/reorder", json={"rule_ids": list(reversed(ids))})
    assert r.status_code == 200
    assert [x["pattern"] for x in r.json()] == ["gif", "jpg", "png"]


def test_reorder_rejects_incomplete_list(client, db):
    backend = _config_for(client, db, name="badorder_be")
    ids = [
        client.post(
            f"/api/v1/cache/configs/{backend.id}/rules",
            json={"match_type": "extension", "pattern": e, "tier": "memory"},
        ).json()["id"]
        for e in ("png", "jpg")
    ]
    r = client.post(f"/api/v1/cache/configs/{backend.id}/rules/reorder", json={"rule_ids": ids[:1]})
    assert r.status_code == 400


def test_rules_are_scoped_to_their_backend(client, db):
    """A rule id from another backend must not be reachable."""
    a = _config_for(client, db, name="scope_a")
    b = _config_for(client, db, name="scope_b")
    rule = client.post(
        f"/api/v1/cache/configs/{a.id}/rules", json={"match_type": "extension", "pattern": "png", "tier": "memory"}
    ).json()
    assert client.put(f"/api/v1/cache/configs/{b.id}/rules/{rule['id']}", json={"enabled": False}).status_code == 404
    assert client.delete(f"/api/v1/cache/configs/{b.id}/rules/{rule['id']}").status_code == 404
