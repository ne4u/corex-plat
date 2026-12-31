"""HAProxy's statistics on the pages that were made for Angie's."""

import pytest
from app.models.models import CacheConfig
from app.services import cache as cache_service
from app.services import dataplane, haproxy, haproxy_stats, stats, stick_tables
from tests.factories import make_backend

# Real output of HAProxy 3.5.2, with fewer columns. `web:h2` is a second section
# of the same backend.
STAT = """# pxname,svname,scur,slim,stot,bin,bout,dreq,econ,eresp,status,weight,bck,chkdown,lastchg,downtime,lbtot,type,\
hrsp_2xx,hrsp_4xx,hrsp_5xx,req_tot,comp_in,comp_out,comp_rsp,rtime,ttime,addr,cache_lookups,cache_hits,ssl_sess,
cx:policy,a1,11,,11,0,0,,0,0,no check,1,0,,346,,11,2,,,,,,,,0,0,unix,,,0,
cx:policy,BACKEND,11,1,11,0,0,0,0,0,UP,1,0,0,346,0,11,1,,,,,0,0,0,0,0,,0,0,0,
edge,FRONTEND,1,4096,20,1400,6660,2,,,OPEN,,,,,,,0,19,1,0,20,0,0,0,,,,0,0,7,
edge:redirect,FRONTEND,0,4096,3,100,40,0,,,OPEN,,,,,,,0,0,0,0,3,0,0,0,,,,0,0,0,
web,s1,0,10000,20,1400,6660,,0,1,UP,1,0,0,346,0,20,2,20,0,0,20,,,,4,5,10.77.0.9:8080,,,0,
web,s2,0,10000,0,0,0,,0,0,MAINT,1,0,1,346,346,0,2,0,0,0,0,,,,0,0,10.77.0.9:8081,,,0,
web,s3,0,10000,0,0,0,,0,0,no check,1,1,0,346,0,0,2,0,0,0,0,,,,0,0,10.77.0.9:8082,,,0,
web,BACKEND,0,410,20,1400,6660,0,0,0,UP,1,0,0,346,0,20,1,20,0,0,20,3000,1000,4,0,1,,12,3,0,
web:h2,s1,0,10000,5,50,60,,0,0,UP,1,0,0,346,0,5,2,5,0,0,5,,,,0,1,10.77.0.9:8080,,,0,
web:h2,BACKEND,0,410,5,50,60,0,0,0,UP,1,0,0,346,0,5,1,5,0,0,5,0,0,0,0,1,,0,0,0,
"""
INFO = "Name: HAProxy\nVersion: 3.5.2\nPid: 15\nUptime_sec: 60\nMaxconn: 4096\nCurrConns: 3\nCumConns: 693\nCumReq: 1735\nTotalBytesOut: 412525\nPoolUsed_MB: 6\n"


@pytest.fixture
def running(db, monkeypatch):
    backend = make_backend(db, name="web")
    db.add(CacheConfig(backend_id=backend.id, haproxy_enabled=True, haproxy_total_max_size=100))
    db.commit()
    caches = f"0xffffa2b6f080: cache_{backend.id} (shctx:0xffffa2b6f000, available blocks:51200)\n"
    monkeypatch.setattr("app.services.proxy_engine.is_haproxy", lambda *args: True)
    monkeypatch.setattr(haproxy_stats, "_texts", lambda: {"show info": INFO, "show cache": caches, "show stat": STAT})
    return backend


def test_the_status_page_has_the_numbers_of_haproxy(running):
    live = stats.get_live_status()
    assert (live["available"], live["engine"], live["angie"]["generation"]) == (True, "haproxy", None)
    assert live["connections"] == {"active": 3, "idle": 0, "accepted": 693, "dropped": 0, "max": 4096}
    # Without coreX's own sections, and one zone for a listener with its redirect.
    [zone] = live["server_zones"]
    assert (zone["name"], zone["requests_total"], zone["bytes_in"], zone["ssl"]["handshaked"]) == ("edge", 23, 1500, 7)
    [upstream] = live["upstreams"]
    assert (upstream["name"], upstream["status"], upstream["peers_up"]) == ("web", "degraded", 2)
    s1, s2, s3 = upstream["peers"]
    assert (s1["server"], s1["address"], s1["state"], s1["selected_total"], s1["bytes_in"]) == (
        "s1", "10.77.0.9:8080", "up", 25, 6720)
    assert s1["responses"]["2xx"] == 25 and s1["fails"] == 1
    assert (s2["state"], s2["downtime_ms"]) == ("down", 346000) and s2["downstart"]
    # Not checked, so in use.
    assert (s3["state"], s3["backup"]) == ("up", True)
    assert [(i["kind"], i["target"]) for i in live["alerts"]["items"]] == [("peer_down", "web / s2")]
    [zone] = live["caches"]
    assert (zone["hits"], zone["misses"], zone["percent_used"], zone["max_size"]) == (3, 9, 50, 100 << 20)
    assert zone["hit_ratio"] == 25.0


def test_the_metrics_have_the_numbers_of_haproxy(running):
    from app.services.angie import _cache_zone

    info = stats.get_process_info()
    # HAProxy has no counter for all bytes that it received.
    assert (info["CumInBytes"], info["TotalBytesOut"], info["PoolUsed_MB"]) == ("1500", "412525", "6")
    assert {row["pxname"] for row in stats.get_backend_stats()} == {"edge", "web"}
    counters = stats.get_cache_zone_stats()[_cache_zone("web")]
    assert (counters["hits"], counters["misses"], counters["memory_used"]) == (3, 9, 50 << 20)
    assert (counters["memory_size"], counters["disk_used"], counters["disk_size"]) == (100 << 20, 0, 0)
    assert counters["bytes_saved"] == 6720 * 3 // 25
    assert stats.get_bytes_saved() == {running.id: {"compress": 2000}}


def test_the_tables_include_the_caches(running, monkeypatch):
    monkeypatch.setattr(stick_tables, "_agent_zones", dict)
    monkeypatch.setattr(stick_tables, "_haproxy_zones", dict)
    [table] = stick_tables.list_tables()
    assert (table["type"], table["used"], table["size"]) == ("cache", 50 << 20, 100 << 20)


def test_nothing_is_there_while_haproxy_does_not_answer(db, monkeypatch):
    monkeypatch.setattr("app.services.proxy_engine.is_haproxy", lambda *args: True)
    monkeypatch.setattr(haproxy_stats, "_texts", dict)
    assert stats.get_live_status() == {"available": False}
    assert (stats.get_backend_stats(), stats.get_cache_zone_stats(), stats.get_bytes_saved()) == ([], {}, {})


def test_a_swarm_node_is_asked_through_its_receiver(monkeypatch):
    monkeypatch.setattr(haproxy_stats.settings, "SWARM_MODE", True)
    monkeypatch.setattr(dataplane, "get_runtime_texts", lambda: {"show info": INFO, "show stat": STAT})
    assert haproxy_stats.process_info()["Version"] == "3.5.2"


@pytest.mark.parametrize("status, cleared", [("ok", True), ("error", False)])
def test_a_purge_is_a_reload_and_says_so(db, running, monkeypatch, status, cleared):
    """It sent a command that HAProxy does not have, and called that a success."""
    reloads = []
    monkeypatch.setattr(haproxy, "reload_haproxy", lambda **kwargs: reloads.append(1) or {"status": status})
    other = make_backend(db, name="shop")
    db.add(CacheConfig(backend_id=other.id, haproxy_enabled=True))
    db.commit()
    one = cache_service.clear_backend_cache(db, running.id)
    assert (one["memory_cleared"], one["disk_cleared"], one["failed"]) == (cleared, False, [] if cleared else ["web"])
    assert ("all caches at once" in one["message"]) is cleared
    reloads.clear()
    every = cache_service.clear_all_caches(db)
    assert (every["memory_cleared"], every["failed"]) == (cleared, [] if cleared else ["shop", "web"])
    assert reloads == [1]
