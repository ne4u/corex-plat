"""Tests for the shared-zone viewer (Angie /status/ + policy-agent debug API)."""

import pytest
from app.services import stick_tables


@pytest.fixture(autouse=True)
def _no_valkey(monkeypatch):
    monkeypatch.setattr(stick_tables.valkey_client, "_get_client", lambda: None)


def _status_tree(**overrides):
    root = {
        "http": {
            "limit_reqs": {"rl_zone": {"pass": 10, "rejected": 2}},
            "limit_conns": {},
            "caches": {"cache_web": {"size": 1048576, "used": 4096, "hit": 5, "miss": 3}},
            "xngin": {"groups": {"policy": {"requests": 7}}},
        },
        "slabs": {"zone_one": {"pages": {"used": 3, "free": 5}}},
    }
    for k, v in overrides.items():
        root[k] = v
    return root


def _mock_status(monkeypatch, root=None):
    monkeypatch.setattr(stick_tables, "_fetch_status", lambda: root or _status_tree())


def _mock_agent(monkeypatch, responses):
    """responses: {path: json-or-None} for the debug API."""

    class FakeClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, path, headers=None):
            resp = responses.get(path)
            if resp is None:
                raise RuntimeError("agent unreachable")

            class R:
                def raise_for_status(self):
                    pass

                def json(self):
                    return resp

            return R()

        def post(self, path, json=None, headers=None):
            calls.append((path, json))

            class R:
                def raise_for_status(self):
                    pass

            return R()

    calls = []
    monkeypatch.setattr(stick_tables.httpx, "Client", FakeClient)
    return calls


class TestZones:
    def test_engine_zones_from_status_tree(self, monkeypatch):
        _mock_status(monkeypatch)
        zones = stick_tables._zones()
        assert zones["limit_req:rl_zone"]["type"] == "limit_req"
        assert zones["limit_req:rl_zone"]["used"] == 12
        assert zones["cache:cache_web"]["size"] == 1048576
        assert zones["slab:zone_one"]["size"] == 8
        assert zones["xngin:policy"]["type"] == "xngin_group"

    def test_the_size_of_a_cache_is_its_limit(self, monkeypatch):
        """Angie's `size` is what it takes now."""
        _mock_status(monkeypatch, {"http": {"caches": {"web": {"size": 12288, "max_size": 1048576}}}})
        zone = stick_tables._zones()["cache:web"]
        assert (zone["used"], zone["size"]) == (12288, 1048576)

    def test_missing_sections_ok(self, monkeypatch):
        monkeypatch.setattr(stick_tables, "_fetch_status", lambda: {"http": {}, "slabs": {}})
        assert stick_tables._zones() == {}

    def test_flatten_counters(self):
        out = stick_tables._flatten_counters({"a": {"b": 1, "c": "x"}})
        assert out == {"a.b": "1", "a.c": "x"}


class TestAgentZones:
    def test_agent_tables_present(self, monkeypatch):
        _mock_status(monkeypatch)
        _mock_agent(monkeypatch, {
            "/debug/bans": {"ips": [["1.2.3.4", 55]], "ja4s": [], "keys": []},
            "/debug/ratelimits": {
                "entries": [
                    {"ns": "rl", "rule": "r1", "key": "9.9.9.9", "count": 3, "newest_age_secs": 1}
                ],
                "shared_entries": [
                    {"ns": "req", "rule": "strict1", "key_hash": "abcdef0123456789", "count": 7, "algorithm": "sliding"},
                    {"ns": "req", "rule": "gcra1", "key_hash": "0011223344556677", "count": None, "algorithm": "gcra"},
                ],
            },
            "/debug/page_protect": {"trusted_ips": [["5.6.7.8", 300]], "live_cxids": 2},
        })
        zones = stick_tables._agent_zones()
        assert zones["agent:bans"]["used"] == 1
        assert zones["agent:bans"]["counters"]["ip:1.2.3.4"] == "expires_in=55s"
        assert zones["agent:rate_limits"]["counters"]["rl|r1|9.9.9.9"].startswith("count=3")
        assert zones["agent:rate_limits"]["counters"]["shared|req|strict1|abcdef012345"] == (
            "shared_count=7 algorithm=sliding"
        )
        assert zones["agent:rate_limits"]["counters"]["shared|req|gcra1|001122334455"] == (
            "shared_count=unknown algorithm=gcra"
        )
        assert zones["agent:beacon_trust"]["counters"]["cxids"] == "2"
        # The number of sessions is not an entry.
        assert zones["agent:beacon_trust"]["used"] == 1

    def test_agent_unreachable_no_agent_tables(self, monkeypatch):
        _mock_status(monkeypatch)
        _mock_agent(monkeypatch, {})
        assert stick_tables._agent_zones() == {}
        tables = stick_tables.list_tables()
        assert all(not t["name"].startswith("agent:") for t in tables)


class TestPublicApi:
    def test_list_tables_merges_engine_and_agent(self, monkeypatch):
        _mock_status(monkeypatch)
        _mock_agent(monkeypatch, {
            "/debug/bans": {"ips": [["1.2.3.4", 55]], "ja4s": [], "keys": []},
            "/debug/ratelimits": None,
            "/debug/page_protect": None,
        })
        names = [t["name"] for t in stick_tables.list_tables()]
        assert names == sorted(names)
        assert "agent:bans" in names
        assert "limit_req:rl_zone" in names

    def test_get_table_pagination_and_search(self, monkeypatch):
        _mock_status(monkeypatch)
        _mock_agent(monkeypatch, {
            "/debug/bans": {"ips": [[f"10.0.0.{i}", 60] for i in range(10)], "ja4s": [], "keys": []},
            "/debug/ratelimits": None,
            "/debug/page_protect": None,
        })
        page = stick_tables.get_table("agent:bans", limit=3, offset=4)
        assert page["total"] == 10
        assert len(page["entries"]) == 3
        hit = stick_tables.get_table("agent:bans", search="10.0.0.5")
        assert hit["total"] == 1
        assert hit["entries"][0]["key"] == "ip:10.0.0.5"

    def test_get_table_unknown_returns_empty(self, monkeypatch):
        _mock_status(monkeypatch)
        _mock_agent(monkeypatch, {})
        out = stick_tables.get_table("nope")
        assert out["entries"] == [] and out["total"] == 0

    def test_clear_table_agent(self, monkeypatch):
        _mock_status(monkeypatch)
        calls = _mock_agent(monkeypatch, {
            "/debug/bans": {"ips": [["1.2.3.4", 55]], "ja4s": [], "keys": []},
            "/debug/ratelimits": None,
            "/debug/page_protect": None,
        })
        res = stick_tables.clear_table("agent:bans")
        assert res["ok"] is True and res["cleared"] == 1
        assert ("/debug/clear", {"table": "bans"}) in calls

    def test_clear_table_engine_zone_read_only(self, monkeypatch):
        _mock_status(monkeypatch)
        _mock_agent(monkeypatch, {})
        assert stick_tables.clear_table("limit_req:rl_zone") == {"ok": False, "cleared": 0}

    def test_clear_entry_never_supported(self, monkeypatch):
        _mock_status(monkeypatch)
        _mock_agent(monkeypatch, {})
        assert stick_tables.clear_entry("agent:bans", "ip:1.2.3.4") == {"ok": False, "cleared": 0}
