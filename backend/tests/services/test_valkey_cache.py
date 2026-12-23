"""Tests for the Valkey cache helpers: deterministic key hashing, invalidation,
single-key delete and the memory warning."""

from unittest.mock import MagicMock

from app.core import valkey_client

# ---------------------------------------------------------------------------
# _hash_key determinism
# ---------------------------------------------------------------------------


def test_hash_key_is_deterministic_for_equal_args():
    a = valkey_client._hash_key(("foo", 1), {"x": 1})
    b = valkey_client._hash_key(("foo", 1), {"x": 1})
    assert a == b


def test_hash_key_stable_across_kwarg_order():
    a = valkey_client._hash_key((), {"a": 1, "b": 2})
    b = valkey_client._hash_key((), {"b": 2, "a": 1})
    assert a == b


def test_hash_key_differs_for_different_args():
    a = valkey_client._hash_key(("foo",), {})
    b = valkey_client._hash_key(("bar",), {})
    assert a != b


def test_hash_key_skips_sqlalchemy_session():
    from sqlalchemy.orm import Session

    sess = MagicMock(spec=Session)
    # A Session arg must not change the digest (it's not part of cache identity).
    a = valkey_client._hash_key(("foo",), {})
    b = valkey_client._hash_key(("foo", sess), {})
    assert a == b


def test_hash_key_handles_unhashable_args():
    # Lists/dicts are unhashable but must not raise; they're stringified.
    a = valkey_client._hash_key(({"nested": [1, 2]},), {})
    assert isinstance(a, str) and len(a) == 64  # sha256 hex


# ---------------------------------------------------------------------------
# Degradation when Valkey is unavailable
# ---------------------------------------------------------------------------


def test_cache_get_returns_none_when_valkey_down(monkeypatch):
    monkeypatch.setattr(valkey_client, "_get_client", lambda: None)
    assert valkey_client.cache_get("anything") is None


def test_cache_set_returns_false_when_valkey_down(monkeypatch):
    monkeypatch.setattr(valkey_client, "_get_client", lambda: None)
    assert valkey_client.cache_set("k", {"v": 1}, ttl=5) is False


def test_cache_delete_returns_false_when_valkey_down(monkeypatch):
    monkeypatch.setattr(valkey_client, "_get_client", lambda: None)
    assert valkey_client.cache_delete("k") is False


def test_invalidate_returns_zero_when_valkey_down(monkeypatch):
    monkeypatch.setattr(valkey_client, "_get_client", lambda: None)
    assert valkey_client.invalidate("prefix") == 0


# ---------------------------------------------------------------------------
# invalidate + cache_delete with a mock client
# ---------------------------------------------------------------------------


def test_invalidate_scans_and_deletes_matching_keys(monkeypatch):
    client = MagicMock()
    # Two SCAN batches: first returns 2 keys + cursor 1, second returns 1 key + cursor 0.
    client.scan.side_effect = [
        (1, ["prefix:a", "prefix:b"]),
        (0, ["prefix:c"]),
    ]
    # delete returns the number of keys deleted per call: 2 then 1.
    client.delete.side_effect = [2, 1]
    monkeypatch.setattr(valkey_client, "_get_client", lambda: client)

    deleted = valkey_client.invalidate("prefix")
    assert deleted == 3
    # SCAN was called with the prefix:* pattern.
    assert client.scan.call_args_list[0].kwargs["match"] == "prefix:*"
    # delete was called with the matching keys of each batch.
    client.delete.assert_any_call("prefix:a", "prefix:b")
    client.delete.assert_any_call("prefix:c")


def test_cache_delete_calls_client_delete(monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(valkey_client, "_get_client", lambda: client)
    assert valkey_client.cache_delete("the-key") is True
    client.delete.assert_called_once_with("the-key")




def test_queued_task_ids_parses_valid_entries(monkeypatch):
    client = MagicMock()
    client.lrange.return_value = [
        '{"task_id": 42, "task": "apply_config"}',
        '{"task_id": "43", "task": "not-an-int"}',
        'not-json',
    ]
    monkeypatch.setattr(valkey_client, "_get_client", lambda: client)

    assert valkey_client.queued_task_ids("corex_tasks") == {42}
    client.lrange.assert_called_once_with("queue:corex_tasks", 0, -1)


def test_queued_task_ids_returns_empty_when_valkey_down(monkeypatch):
    monkeypatch.setattr(valkey_client, "_get_client", lambda: None)
    assert valkey_client.queued_task_ids("corex_tasks") == set()

# ---------------------------------------------------------------------------
# Memory limit
# ---------------------------------------------------------------------------


def test_nearly_full_valkey_is_reported_and_logged_once(monkeypatch, caplog):
    client = MagicMock()
    client.info.return_value = {"used_memory": 90, "maxmemory": 100}
    monkeypatch.setattr(valkey_client, "_get_client", lambda: client)
    monkeypatch.setattr(valkey_client, "_memory_logged_at", None)

    memory = valkey_client.health()["memory"]
    assert memory == {"used_bytes": 90, "max_bytes": 100, "used_percent": 90.0, "warning": True}

    valkey_client.log_memory_pressure()
    valkey_client.log_memory_pressure()
    assert caplog.text.count("Valkey uses 90.0% of its memory limit") == 1
