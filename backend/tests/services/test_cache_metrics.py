"""The counters of Angie's cache zones on their way into the database."""

import io
import re
import urllib.error

import pytest
from app.models.observability import CacheMetricSnapshot
from app.services import angie, cache_metrics, stats
from app.services.settings import set_setting
from tests.factories import make_backend, make_cache_config, make_cache_rule, make_listener, make_server


def _zone(**states):
    """A zone as Angie reports it under /status/http/caches."""
    served = {"responses": 0, "bytes": 0}
    fetched = {**served, "responses_written": 0, "bytes_written": 0}
    zone = {"size": 4096, "max_size": 104857600, "cold": False}
    for state in ("hit", "stale", "updating", "revalidated"):
        zone[state] = dict(served)
    for state in ("miss", "expired", "bypass"):
        zone[state] = dict(fetched)
    for state, (responses, size) in states.items():
        zone[state] |= {"responses": responses, "bytes": size}
    return zone


def _row(hits, misses, refreshes, bytes_saved, **memory):
    """What is stored for a `_zone`. Without `slabs`, the memory is not known."""
    return {"hits": hits, "misses": misses, "refreshes": refreshes, "bytes_saved": bytes_saved,
            "memory_used": 0, "memory_size": 0, "disk_used": 4096, "disk_size": 104857600, **memory}


@pytest.fixture
def sample(db, monkeypatch):
    """Take a sample of what Angie reports, and return the rows for it."""
    monkeypatch.setattr(cache_metrics, "SessionLocal", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)

    def take(tree, slabs=None, saved=None):
        answers = {"http/caches": tree, "slabs": slabs or {}, "http/metric_zones/0cx_saved/metrics": saved or {}}
        monkeypatch.setattr(stats, "_fetch_status", lambda path="": answers.get(path, {}))
        monkeypatch.setattr(stats, "get_cache_zone_stats", stats.get_cache_zone_stats.__wrapped__)
        db.query(CacheMetricSnapshot).delete()
        cache_metrics.sample_cache_metrics()
        return db.query(CacheMetricSnapshot).order_by(CacheMetricSnapshot.backend_id).all()

    return take


def _cached(db, name, **config):
    backend = make_backend(db, name=name)
    make_server(db, backend.id)
    make_cache_rule(db, make_cache_config(db, backend.id, **config).id, match_type="extension", pattern="png")
    return backend


def test_a_backend_gets_the_counters_of_its_zone(db, sample):
    backends = [_cached(db, "web", haproxy_enabled=True), _cached(db, "my api.v2", haproxy_enabled=True)]
    make_listener(db, backend=backends[0])
    zones = re.findall(r"keys_zone=([^:]+):", angie.generate_config(db))
    assert len(zones) == 2

    rows = sample({zones[0]: _zone(hit=(5, 500), miss=(3, 300)), zones[1]: _zone(hit=(1, 10)), "other": _zone(hit=(9, 9))})

    assert [(row.backend_id, row.haproxy_stats, row.disk_cache_stats) for row in rows] == [
        (backends[0].id, _row(5, 3, 0, 500), {}),
        (backends[1].id, _row(1, 0, 0, 10), {}),
    ]


def test_what_counts_as_a_hit(db, sample):
    """What a visitor got from the cache does. Neither hit nor miss is what no rule allows to be cached, and
    what Angie renews in the background after the visitor got the old copy (`stale`)."""
    _cached(db, "web", haproxy_enabled=True)

    [row] = sample({"0cx_cache_web": _zone(
        hit=(1, 10), stale=(40, 400), updating=(4, 40), revalidated=(8, 80),
        miss=(16, 1000), expired=(32, 320), bypass=(64, 1000))})

    assert row.haproxy_stats == _row(45, 16, 40, 450)


@pytest.mark.parametrize("memory, disk, globally, column", [
    (True, False, "true", "haproxy_stats"),
    (False, True, "true", "disk_cache_stats"),
    (True, True, "true", "disk_cache_stats"),
    (True, True, "false", "haproxy_stats"),
    (False, True, "false", None),
])
def test_the_tier_a_zone_counts_for(db, sample, memory, disk, globally, column):
    """Only one of them, or everything would count twice."""
    set_setting(db, "disk_cache_enabled", globally)
    _cached(db, "web", haproxy_enabled=memory, disk_cache_enabled=disk)

    rows = sample({"0cx_cache_web": _zone(hit=(1, 10))})

    counters = _row(1, 0, 0, 10)
    assert [(row.haproxy_stats, row.disk_cache_stats) for row in rows] == (
        [] if column is None else [(counters, {}) if column == "haproxy_stats" else ({}, counters)])


def test_the_memory_of_a_cache_is_measured(db, sample):
    """Pages of 4 KB in the zone's shared memory, as Angie reports them under /status/slabs."""
    set_setting(db, "disk_cache_enabled", "true")
    _cached(db, "web", haproxy_enabled=True, disk_cache_enabled=True)

    [row] = sample({"0cx_cache_web": _zone(hit=(1, 10))}, slabs={
        "0cx_cache_web": {"pages": {"used": 12, "free": 25438}, "slots": {}},
        "web": {"pages": {"used": 1, "free": 1}, "slots": {}}})

    assert row.disk_cache_stats == _row(1, 0, 0, 10, memory_used=12 * 4096, memory_size=25450 * 4096)


def test_no_answer_is_not_a_reading_of_zero(db, sample):
    """The next one would count everything since Angie started."""
    _cached(db, "web", haproxy_enabled=True)
    assert sample({}) == []


def test_what_compression_and_webp_save(db, sample):
    """By backend, also for one without a cache."""
    backends = [make_backend(db, name="plain"), _cached(db, "web", haproxy_enabled=True), make_backend(db, name="idle")]
    plain, web = backends[0].id, backends[1].id

    rows = sample({"0cx_cache_web": _zone(hit=(1, 10))}, saved={
        f"{plain}.compress": 7000, f"{plain}.gzip": 50, f"{web}.webp": 1.5e12, "999.gzip": 1, "other": 3})

    assert [(row.backend_id, row.bytes_saved, row.haproxy_stats) for row in rows] == [
        (plain, {"compress": 7000, "gzip": 50}, {}),
        (web, {"webp": 1_500_000_000_000}, _row(1, 0, 0, 10)),
    ]


def test_a_config_without_counters_is_no_problem(caplog, monkeypatch):
    """Angie then answers 404, every 30 seconds."""
    def missing(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found", None, io.BytesIO())

    monkeypatch.setattr(stats.urllib.request, "urlopen", missing)
    with caplog.at_level("INFO"):
        assert stats.get_bytes_saved() == {}
        assert not caplog.records
        # But a wrong address of the status API is one.
        stats._fetch_status()
        assert len(caplog.records) == 1
