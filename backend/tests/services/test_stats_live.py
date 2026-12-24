"""Tests for the structured live status view (Metrics -> Status tab)."""

import pytest
from app.core import valkey_client
from app.services import stats
from app.services.settings import set_setting


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    monkeypatch.setattr(valkey_client, "_get_client", lambda: None)
    stats._last_dropped.clear()


def _tree(**overrides):
    root = {
        "angie": {"version": "1.9.0", "generation": 3, "load_time": "2026-01-01T00:00:00Z"},
        "connections": {"accepted": 100, "dropped": 0, "active": 4, "idle": 2},
        "slabs": {
            "zone_ok": {"pages": {"used": 10, "free": 90}},
            "zone_full": {"pages": {"used": 98, "free": 2}},
        },
        "http": {
            "server_zones": {
                "site": {
                    "requests": {"processing": 1, "total": 50, "discarded": 2},
                    "responses": {"200": 40, "404": 5, "502": 1, "total": 46},
                    "data": {"received": 1000, "sent": 5000},
                    "ssl": {"handshaked": 9, "reused": 3, "timedout": 0, "failed": 1},
                }
            },
            "upstreams": {
                "app": {
                    "zone": "app_zone",
                    "peers": {
                        "10.0.0.1:80": {
                            "server": "10.0.0.1:80",
                            "state": "up",
                            "weight": 2,
                            "max_conns": 5,
                            "selected": {"current": 5, "total": 20},
                            "health": {"fails": 1, "response_time": 12, "header_time": 4},
                            "responses": {"200": 10, "500": 2},
                            "data": {"received": 10, "sent": 20},
                        },
                        "10.0.0.2:80": {"server": "10.0.0.2:80", "state": "down", "backup": True},
                    },
                },
                "dead": {"peers": {"10.0.1.1:80": {"state": "down"}}},
            },
            "caches": {
                "web": {
                    "size": 960,
                    "max_size": 1000,
                    "cold": False,
                    "hit": {"responses": 75, "bytes": 100},
                    "miss": {"responses": 25, "bytes": 50},
                }
            },
        },
    }
    root.update(overrides)
    return root


def _live(monkeypatch, root):
    monkeypatch.setattr(stats, "_fetch_status", lambda path="": root if not path else root.get(path, {}))
    return stats.get_live_status()


def test_unavailable_when_status_tree_empty(monkeypatch):
    assert _live(monkeypatch, {}) == {"available": False}


def test_structure_and_peer_fields(monkeypatch):
    live = _live(monkeypatch, _tree())
    assert live["available"] is True
    assert live["angie"]["version"] == "1.9.0"
    assert live["connections"]["active"] == 4

    app = next(u for u in live["upstreams"] if u["name"] == "app")
    assert app["status"] == "degraded"
    assert app["peers_up"] == 1
    up = next(p for p in app["peers"] if p["state"] == "up")
    assert up["weight"] == 2
    assert up["busy"] is True  # 5 current >= max_conns 5
    assert up["response_time_ms"] == 12
    assert up["responses"]["2xx"] == 10
    assert up["responses"]["5xx"] == 2
    backup = next(p for p in app["peers"] if p["state"] == "down")
    assert backup["backup"] is True

    zone = live["server_zones"][0]
    assert zone["requests_total"] == 50
    assert zone["discarded"] == 2
    assert zone["responses"]["4xx"] == 5
    assert zone["ssl"]["failed"] == 1


def test_the_limit_for_connections_is_that_of_all_workers(db, monkeypatch):
    """Angie counts the connections of all workers together."""
    set_setting(db, "angie_worker_processes", "3")
    db.commit()

    assert _live(monkeypatch, _tree())["connections"]["max"] == 3 * 65_535
    assert stats.get_process_info()["Maxconn"] == str(3 * 65_535)


def test_shared_zones_and_caches(monkeypatch):
    live = _live(monkeypatch, _tree())
    zones = {z["name"]: z for z in live["shared_zones"]}
    assert zones["zone_ok"]["percent_used"] == 10
    assert zones["zone_full"]["percent_used"] == 98
    assert zones["zone_full"]["pages_total"] == 100

    cache_zone = live["caches"][0]
    assert cache_zone["hit_ratio"] == 75.0
    assert cache_zone["percent_used"] == 96


def test_alerts(monkeypatch):
    live = _live(monkeypatch, _tree())
    kinds = {(i["kind"], i["target"]) for i in live["alerts"]["items"]}
    assert ("upstream_down", "dead") in kinds
    assert ("peer_down", "app / 10.0.0.2:80") in kinds
    assert ("peer_busy", "app / 10.0.0.1:80") in kinds
    assert ("zone_full", "zone_full") in kinds
    assert ("cache_full", "web") in kinds
    assert live["alerts"]["problems"] == 3
    assert live["alerts"]["warnings"] == 2
    # an all-down upstream reports once, not once per peer
    assert not any(i["target"].startswith("dead /") for i in live["alerts"]["items"])


def test_dropped_connections_alert_only_when_rising(monkeypatch):
    first = _live(monkeypatch, _tree(connections={"accepted": 1, "dropped": 5, "active": 1, "idle": 0}))
    assert not any(i["kind"] == "connections_dropped" for i in first["alerts"]["items"])

    second = _live(monkeypatch, _tree(connections={"accepted": 2, "dropped": 8, "active": 1, "idle": 0}))
    dropped = [i for i in second["alerts"]["items"] if i["kind"] == "connections_dropped"]
    assert dropped and dropped[0]["value"] == 3

    third = _live(monkeypatch, _tree(connections={"accepted": 3, "dropped": 8, "active": 1, "idle": 0}))
    assert not any(i["kind"] == "connections_dropped" for i in third["alerts"]["items"])


def _conns(dropped):
    return _tree(connections={"accepted": 1, "dropped": dropped, "active": 1, "idle": 0})


def _dropped_alerts(live):
    return [i for i in live["alerts"]["items"] if i["kind"] == "connections_dropped"]


def test_dropped_counter_reset_rebaselines_without_alert(monkeypatch):
    _live(monkeypatch, _conns(50))
    # Angie restarted: the cumulative counter fell back towards zero.
    assert not _dropped_alerts(_live(monkeypatch, _conns(2)))
    rising = _dropped_alerts(_live(monkeypatch, _conns(6)))
    assert rising and rising[0]["value"] == 4


def test_dropped_baseline_is_shared_across_workers(monkeypatch):
    store: dict[str, object] = {}
    monkeypatch.setattr(stats, "cache_get", lambda key: store.get(key))
    monkeypatch.setattr(stats, "cache_set", lambda key, value, ttl=60: store.__setitem__(key, value) or True)

    _live(monkeypatch, _conns(5))
    # A different worker has no process-local baseline but reads the shared one.
    stats._last_dropped.clear()
    rising = _dropped_alerts(_live(monkeypatch, _conns(9)))
    assert rising and rising[0]["value"] == 4


def test_cache_misses_count_only_the_miss_bucket(monkeypatch):
    root = _tree()
    root["http"]["caches"]["web"]["bypass"] = {"responses": 10, "bytes": 0}
    root["http"]["caches"]["web"]["expired"] = {"responses": 5, "bytes": 0}
    cache_zone = _live(monkeypatch, root)["caches"][0]
    assert cache_zone["hits"] == 75
    assert cache_zone["misses"] == 25
    assert cache_zone["hit_ratio"] == round(75 * 100 / 115, 1)


def test_live_endpoint(client, monkeypatch):
    from app.api.v1 import system as system_module

    monkeypatch.setattr(system_module, "get_live_status", lambda: {"available": False})
    resp = client.get("/api/v1/stats/live")
    assert resp.status_code == 200, resp.text
    assert resp.json()["available"] is False
