"""A global setting allowed the disk cache. Without it, a backend that had it on
to no effect must not start to write to the disk."""

import importlib.util
import json
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from app.core.config import get_settings
from app.models.auth import Setting
from app.models.cache import CacheConfig
from app.services import angie, backup, snapshots
from app.services.settings import set_setting
from tests.factories import make_backend, make_cache_config, make_server

KEY = "disk_cache_enabled"


def _migrate(db, step):
    path = Path(__file__).resolve().parents[2] / "app/db/versions/d1i2s3k4o5n6_disk_cache_without_a_switch.py"
    spec = importlib.util.spec_from_file_location("disk_cache_migration", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    db.commit()
    with Operations.context(MigrationContext.configure(db.connection())):
        getattr(module, step)()
    db.commit()
    db.expire_all()


def _backends(db):
    for name, tiers in {"both": (True, True), "disk": (False, True), "memory": (True, False)}.items():
        backend = make_backend(db, name=name)
        make_server(db, backend.id)
        make_cache_config(db, backend.id, haproxy_enabled=tiers[0], disk_cache_enabled=tiers[1])
    db.commit()


def _tiers(db):
    return [(c.haproxy_enabled, c.disk_cache_enabled) for c in db.query(CacheConfig).order_by(CacheConfig.id)]


def _switch(db):
    return db.query(Setting.value).filter(Setting.key == KEY).scalar()


ON = [(True, True), (False, True), (True, False)]
OFF = [(True, False), (False, False), (True, False)]


@pytest.mark.parametrize("saved, environment, tiers", [
    ("true", "false", ON), ("True", None, ON), ("1", None, ON),
    ("false", "true", OFF), ("", None, OFF),
    (None, "true", ON), (None, "false", OFF),
    # The variable was in the compose file, which no longer has it.
    (None, None, ON),
])
def test_the_update_changes_nothing(db, monkeypatch, saved, environment, tiers):
    monkeypatch.delenv("DISK_CACHE_ENABLED", raising=False)
    if environment is not None:
        monkeypatch.setenv("DISK_CACHE_ENABLED", environment)
    if saved is not None:
        set_setting(db, KEY, saved)
    set_setting(db, "max_snapshots", "7")
    _backends(db)
    _migrate(db, "upgrade")
    assert _tiers(db) == tiers
    assert [s.key for s in db.query(Setting)] == ["max_snapshots"]


@pytest.mark.parametrize("saved", ["true", "false"])
def test_going_back_changes_nothing_either(db, saved):
    set_setting(db, KEY, saved)
    _backends(db)
    _migrate(db, "upgrade")
    _migrate(db, "downgrade")
    assert _switch(db) == ("true" if saved == "true" else None)


@pytest.fixture
def files(tmp_path, monkeypatch):
    for key, name in {"ANGIE_CONFIG_PATH": "angie.conf", "POLICY_AGENT_CONFIG_PATH": "agent.json",
                      "SECURITY_LISTS_DIR": "lists"}.items():
        monkeypatch.setattr(get_settings(), key, str(tmp_path / name))
    monkeypatch.setattr(angie, "validate_config_text", lambda text: (True, ""))
    monkeypatch.setattr(angie, "reload_angie", lambda **kw: {"status": "ok", "message": "ok"})


@pytest.mark.parametrize("old, saved, tiers", [
    (True, "false", OFF), (True, "true", ON), (True, None, ON),
    # Set again after the update, by Terraform for example. It has no effect.
    (False, "false", ON),
])
def test_a_saved_state_that_comes_back(db, files, old, saved, tiers):
    if saved is not None:
        set_setting(db, KEY, saved)
    _backends(db)
    angie.write_config(db)
    if old:
        path = Path(snapshots._snapshot_path())
        state = json.loads(path.read_text())
        assert state.pop(snapshots.DISK_CACHE_MARK) is True
        path.write_text(json.dumps(state))
    db.query(CacheConfig).delete()
    db.commit()

    angie.revert_to_applied_config(db)

    assert _tiers(db) == tiers
    assert _switch(db) is None


@pytest.mark.parametrize("old", [True, False])
def test_a_backup_that_comes_back(db, files, monkeypatch, old):
    set_setting(db, KEY, "false")
    _backends(db)
    if old:
        monkeypatch.setattr(backup, "DISK_CACHE_MARK", "from_before")
    export = Path(backup.create_export(db)[0])
    archive = export.read_bytes()
    export.unlink()

    backup.restore_export(db, archive, apply_config=False)

    assert _tiers(db) == (OFF if old else ON)
    assert _switch(db) is None
