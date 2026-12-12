"""Tests for the beacon_trust_persist service (agent debug API export,
Valkey round-trip, re-seed via the seed endpoint).
"""

from unittest.mock import MagicMock

from app.services import beacon_trust_persist


class _Resp:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self._body


class _Client:
    def __init__(self, get_body=None, post_body=None, calls=None, get_error=None, post_error=None):
        self._get_body = get_body
        self._post_body = post_body or {"status": "ok"}
        self._calls = calls if calls is not None else []
        self._get_error = get_error
        self._post_error = post_error

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, path, headers=None):
        self._calls.append(("GET", path))
        if self._get_error:
            raise self._get_error
        return _Resp(self._get_body)

    def post(self, path, json=None, headers=None):
        self._calls.append(("POST", path, json))
        if self._post_error:
            raise self._post_error
        return _Resp(self._post_body)


def _patch_client(monkeypatch, **kw):
    calls = []
    monkeypatch.setattr(
        beacon_trust_persist.httpx, "Client",
        lambda *a, **k: _Client(calls=calls, **kw),
    )
    return calls


class TestExportTrustTable:
    def test_export_stores_ips(self, monkeypatch):
        calls = _patch_client(monkeypatch, get_body={
            "enabled": True,
            "trusted_ips": [["192.168.1.5", 800], ["10.0.0.1", 300]],
            "live_cxids": 0,
        })
        mock_set = MagicMock()
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_set", mock_set)

        ips = beacon_trust_persist.export_trust_table()

        assert ips == ["192.168.1.5", "10.0.0.1"]
        assert ("GET", "/debug/page_protect") in calls
        key, val, ttl = mock_set.call_args[0][0], mock_set.call_args[0][1], mock_set.call_args[1]["ttl"]
        assert key == "beacon_trust:ips"
        assert val == ips
        assert ttl > 900

    def test_export_empty_table(self, monkeypatch):
        _patch_client(monkeypatch, get_body={"trusted_ips": [], "live_cxids": 0})
        mock_set = MagicMock()
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_set", mock_set)

        assert beacon_trust_persist.export_trust_table() == []
        mock_set.assert_not_called()

    def test_export_agent_unreachable(self, monkeypatch):
        _patch_client(monkeypatch, get_error=RuntimeError("down"))
        mock_set = MagicMock()
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_set", mock_set)

        assert beacon_trust_persist.export_trust_table() == []
        mock_set.assert_not_called()


class TestSeedBeaconTrustTable:
    def test_seed_posts_ips(self, monkeypatch):
        monkeypatch.setattr(
            beacon_trust_persist.valkey_client, "cache_get",
            lambda k: ["192.168.1.5", "10.0.0.1"],
        )
        calls = _patch_client(monkeypatch, post_body={"status": "ok", "seeded": 2})

        assert beacon_trust_persist.seed_beacon_trust_table() == 2
        assert ("POST", "/debug/page_protect/seed",
                {"ips": ["192.168.1.5", "10.0.0.1"]}) in calls

    def test_seed_no_snapshot(self, monkeypatch):
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_get", lambda k: None)
        calls = _patch_client(monkeypatch)

        assert beacon_trust_persist.seed_beacon_trust_table() == 0
        assert calls == []

    def test_seed_agent_unreachable(self, monkeypatch):
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_get", lambda k: ["1.2.3.4"])
        _patch_client(monkeypatch, post_error=RuntimeError("down"))

        assert beacon_trust_persist.seed_beacon_trust_table() == 0


class TestRoundTrip:
    def test_export_seed_round_trip(self, monkeypatch):
        """IPs exported to Valkey come back through the seed endpoint."""
        store = {}
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_set",
                            lambda k, v, ttl=None: store.__setitem__(k, v))
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_get",
                            lambda k: store.get(k))

        _patch_client(monkeypatch, get_body={"trusted_ips": [["1.1.1.1", 500]], "live_cxids": 0})
        beacon_trust_persist.export_trust_table()
        assert store["beacon_trust:ips"] == ["1.1.1.1"]

        calls = _patch_client(monkeypatch, post_body={"status": "ok", "seeded": 1})
        assert beacon_trust_persist.seed_beacon_trust_table() == 1
        assert ("POST", "/debug/page_protect/seed", {"ips": ["1.1.1.1"]}) in calls


class TestSharedStateMode:
    def test_export_skipped_when_shared_state_active(self, monkeypatch):
        monkeypatch.setattr(beacon_trust_persist, "_shared_policy_state_active", lambda: True)
        calls = _patch_client(monkeypatch, get_body={"trusted_ips": [["1.1.1.1", 500]]})
        mock_set = MagicMock()
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_set", mock_set)

        assert beacon_trust_persist.export_trust_table() == []
        assert calls == []
        mock_set.assert_not_called()

    def test_seed_skipped_when_shared_state_active(self, monkeypatch):
        monkeypatch.setattr(beacon_trust_persist, "_shared_policy_state_active", lambda: True)
        monkeypatch.setattr(beacon_trust_persist.valkey_client, "cache_get", lambda k: ["1.1.1.1"])
        calls = _patch_client(monkeypatch, post_body={"status": "ok", "seeded": 1})

        assert beacon_trust_persist.seed_beacon_trust_table() == 0
        assert calls == []
