"""The counters of Angie's cache zones on their way into the database."""

import re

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


@pytest.fixture
def sample(db, monkeypatch):
    """Take a sample of what Angie reports, and return the rows for it."""
    monkeypatch.setattr(cache_metrics, "SessionLocal", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)

    def take(tree):
        monkeypatch.setattr(stats, "_fetch_status", lambda path="": tree if path == "http/caches" else {})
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
        (backends[0].id, {"hits": 5, "misses": 3, "refreshes": 0, "bytes_saved": 500}, {}),
        (backends[1].id, {"hits": 1, "misses": 0, "refreshes": 0, "bytes_saved": 10}, {}),
    ]


def test_what_counts_as_a_hit(db, sample):
    """What a visitor got from the cache does. Neither hit nor miss is what no rule allows to be cached, and
    what Angie renews in the background after the visitor got the old copy (`stale`)."""
    _cached(db, "web", haproxy_enabled=True)

    [row] = sample({"0cx_cache_web": _zone(
        hit=(1, 10), stale=(40, 400), updating=(4, 40), revalidated=(8, 80),
        miss=(16, 1000), expired=(32, 320), bypass=(64, 1000))})

    assert row.haproxy_stats == {"hits": 45, "misses": 16, "refreshes": 40, "bytes_saved": 450}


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

    counters = {"hits": 1, "misses": 0, "refreshes": 0, "bytes_saved": 10}
    assert [(row.haproxy_stats, row.disk_cache_stats) for row in rows] == (
        [] if column is None else [(counters, {}) if column == "haproxy_stats" else ({}, counters)])


def test_no_answer_is_not_a_reading_of_zero(db, sample):
    """The next one would count everything since Angie started."""
    _cached(db, "web", haproxy_enabled=True)
    assert sample({}) == []
