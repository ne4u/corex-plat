"""Tests for lightweight /config/status generation counters."""

import pytest
from app.services import config as config_service


@pytest.fixture(autouse=True)
def _reset_generations(monkeypatch):
    monkeypatch.setattr(config_service, "_config_generation", 0)
    monkeypatch.setattr(config_service, "_applied_generation", 0)
    yield
    monkeypatch.setattr(config_service, "_config_generation", 0)
    monkeypatch.setattr(config_service, "_applied_generation", 0)


def test_get_config_status_uses_generation_counter(db, monkeypatch):
    monkeypatch.setattr(config_service, "_config_generation", 0)
    monkeypatch.setattr(config_service, "_applied_generation", 0)
    # Avoid DB seed path flipping counters.
    monkeypatch.setattr(config_service, "_ensure_generation_seeded", lambda _db: None)

    assert config_service.get_config_status(db) is False
    config_service.invalidate_config_status()
    assert config_service.get_config_status(db) is True
    config_service.mark_config_applied(None)
    assert config_service.get_config_status(db) is False


def test_invalidate_bumps_without_full_regen(db, monkeypatch):
    calls = []

    def _boom(_db):
        calls.append(1)
        raise AssertionError("_config_status_data must not run for status polls")

    monkeypatch.setattr(config_service, "_config_status_data", _boom)
    monkeypatch.setattr(config_service, "_ensure_generation_seeded", lambda _db: None)
    monkeypatch.setattr(config_service, "_config_generation", 1)
    monkeypatch.setattr(config_service, "_applied_generation", 0)

    assert config_service.get_config_status(db) is True
    assert calls == []


def test_mark_config_applied_persists_setting(db, monkeypatch):
    stored: dict[str, str] = {}

    def _set(_db, key, value):
        stored[key] = value

    monkeypatch.setattr(config_service, "set_setting", _set)
    monkeypatch.setattr(config_service, "_config_generation", 7)
    monkeypatch.setattr(config_service, "_applied_generation", 0)
    config_service.mark_config_applied(db)
    assert stored.get("config_applied_generation") == "7"
    assert config_service._applied_generation == 7
