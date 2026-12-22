"""Cache purge locations and caching on TCP backends. Reproduced with `angie -t`."""

import re
from types import SimpleNamespace

import pytest
from app.models.cache import CacheRule
from app.services import angie
from app.services import cache as cache_service
from tests.factories import make_backend, make_cache_config, make_listener, make_server


def _cached(db, name, tcp=False, port=80):
    mode = {"protocol": "tcp", "mode": "tcp"} if tcp else {}
    backend = make_backend(db, name=name, **mode)
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    make_listener(db, backend=backend, name=f"l{port}", bind_port=port, **mode)
    return backend


def test_purge_location_only_accepts_purge(db):
    """`limit_except` does not know PURGE (`[emerg] invalid method "PURGE"`),
    and without a guard even a GET empties the cache."""
    _cached(db, "web")
    cfg = angie.generate_config(db)
    location = cfg.split("location = /_purge/cache_web {", 1)[1].split("location", 1)[0]
    guard = "if ($request_method != PURGE) { return 405; }"
    assert guard in location
    assert location.index(guard) < location.index("proxy_cache_purge")
    assert not re.search(r"limit_except\s+PURGE", cfg)


def test_purging_needs_the_key(db, monkeypatch):
    """The status port is often published, and its password is optional."""
    backend = _cached(db, "web")
    sent = []
    monkeypatch.setattr(cache_service.requests, "request", lambda method, url, headers, timeout: (
        sent.append((method, headers)) or SimpleNamespace(status_code=200)))

    assert cache_service._purge_zone(cache_service._zone_for_backend(backend))

    key = sent[0][1]["X-Corex-Purge-Key"]
    assert re.fullmatch("[0-9a-f]{64}", key)
    location = angie.generate_config(db).split("location = /_purge/cache_web {", 1)[1].split("location", 1)[0]
    guard = f'if ($http_x_corex_purge_key != "{key}") {{ return 403; }}'
    assert location.index(guard) < location.index("proxy_cache_purge")

    monkeypatch.setattr(angie.settings, "SECRET_KEY", "x" * 32)
    assert angie.cache_purge_key() != key


def test_purged_responses_are_not_kept_open(db):
    """Busy responses were still served for 30s after a purge."""
    _cached(db, "web")
    cfg = angie.generate_config(db)
    cached = cfg.split("proxy_cache  0cx_cache_web;", 1)[1].split("}", 1)[0]
    assert "open_file_cache  max=" in cfg
    assert "open_file_cache  off;" in cached


def test_tcp_backend_with_cache_config_has_no_cache(db):
    """The purge location used a zone that is never declared
    (`[emerg] zero size shared memory zone`)."""
    _cached(db, "pg", tcp=True)
    cfg = angie.generate_config(db)
    assert "cache_pg" not in cfg
    assert "/_purge/" not in cfg


@pytest.mark.parametrize("pattern, statuses, matches", [
    ("5xx", "502", True),
    ("5xx", "200", False),
    # Angie lists one status per try. The last one is that of the response.
    ("5xx", "502, 502", True),
    ("5xx", "415 : 502", True),
    ("5xx", "502, 200", False),
    ("404,5xx", "502, 404", True),
])
def test_status_cache_rule_looks_at_the_final_status(pattern, statuses, matches):
    rule = CacheRule(match_type="status_code", pattern=pattern)
    regex = angie._cache_resp_regex(rule)
    assert " " not in regex  # goes into a `map` unquoted
    assert bool(re.search(regex, f"text/html|{statuses}")) is matches


@pytest.mark.parametrize("purge_ok, message", [(True, "Cleared 1 cache zone(s)"), (False, "Cache clear failed for: web")])
def test_clearing_caches_skips_tcp_backends(db, monkeypatch, purge_ok, message):
    _cached(db, "web")
    pg = _cached(db, "pg", tcp=True, port=81)
    db.commit()
    purged = []
    monkeypatch.setattr(cache_service, "_purge_zone", lambda cache_id: purged.append(cache_id) or purge_ok)

    assert cache_service.clear_all_caches(db)["message"] == message
    assert cache_service.clear_backend_cache(db, pg.id)["message"] == "No cache enabled for this backend"
    assert purged == ["cache_web"]
