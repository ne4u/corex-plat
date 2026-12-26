"""Tests for lightweight /config/status generation counters."""

import threading

import pytest
from app.services import config as config_service


@pytest.fixture(autouse=True)
def _isolated_generation(monkeypatch, tmp_path):
    gen_file = tmp_path / ".config_generation"
    monkeypatch.setattr(config_service, "_generation_file_path", lambda: str(gen_file))
    config_service._write_generation(0)
    config_service._applied_generation = None
    config_service._generation_seeded = False
    yield
    config_service._applied_generation = None
    config_service._generation_seeded = False


def test_get_config_status_matches_generation(db):
    config_service._ensure_generation_seeded(db)
    assert config_service.get_config_status(db) is False
    config_service.invalidate_config_status()
    assert config_service.get_config_status(db) is True


def test_mark_config_applied_clears_unapplied(db):
    config_service._ensure_generation_seeded(db)
    config_service.invalidate_config_status()
    config_service.mark_config_applied(db)
    assert config_service.get_config_status(db) is False


def test_invalidate_config_status_is_non_blocking(db):
    config_service._ensure_generation_seeded(db)

    def _slow_mark():
        config_service.mark_config_applied(db)

    t = threading.Thread(target=_slow_mark)
    t.start()
    config_service.invalidate_config_status()
    t.join(timeout=2)
    assert config_service.get_config_status(db) is True


def test_generation_survives_process_style_reread(db):
    config_service._ensure_generation_seeded(db)
    config_service.invalidate_config_status()
    config_service.invalidate_config_status()
    assert config_service._read_generation() == 2
    config_service.mark_config_applied(db)
    assert config_service._read_generation() == 2
    assert config_service.get_config_status(db) is False
    config_service.invalidate_config_status()
    assert config_service.get_config_status(db) is True


@pytest.fixture
def live_config(monkeypatch, tmp_path):
    path = tmp_path / "angie.conf"
    monkeypatch.setattr(config_service.get_settings(), "ANGIE_CONFIG_PATH", str(path))
    return path


def test_an_upgrade_that_changes_the_config_shows_it_as_unapplied(db, live_config):
    """Before, coreX kept Page Protect events off Angie's stdout if there was a
    log sink. The proxy did so until the next Apply, and nobody was told."""
    live_config.write_text(config_service.generate_config(db).replace("if=$cx_log_write;", "if=$cx_log_stdout;"))
    config_service.flag_outdated_config(db)
    assert config_service.get_config_status(db) is True


def test_a_restart_without_an_upgrade_leaves_the_config_applied(db, live_config):
    live_config.write_text(config_service.generate_config(db))
    config_service.flag_outdated_config(db)
    assert config_service.get_config_status(db) is False


def test_a_new_install_has_no_outdated_config(db, live_config):
    config_service.flag_outdated_config(db)
    assert config_service.get_config_status(db) is False


def test_an_outdated_config_is_not_marked_again_while_changes_are_pending(db, live_config):
    live_config.write_text("from an older version")
    config_service.invalidate_config_status()
    config_service.flag_outdated_config(db)
    assert config_service._read_generation() == 1
