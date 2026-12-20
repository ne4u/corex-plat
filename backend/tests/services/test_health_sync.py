"""Health-check transitions must update Angie ``down`` flags without applying pending edits."""

from pathlib import Path

import pytest
from app.services import angie, health_sync
from app.services import config as config_svc
from app.services.policy_agent import generate_bundle
from app.services.resp_transform import generate_resp_transform_file_contents
from tests.factories import make_backend, make_server

APPLIED = """http {
    upstream corex {
        zone corex 1m;
        server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s down;
    }
    upstream other {
        zone other 1m;
        server 10.1.1.17:8080;
    }
}
"""

COREX_CHECK = {
    "backend": "corex",
    "server_name": "origin",
    "address": "10.1.1.16",
    "port": 8080,
}
OTHER_CHECK = {
    "backend": "other",
    "server_name": "spare",
    "address": "10.1.1.17",
    "port": 8080,
}


@pytest.fixture(autouse=True)
def _reset_health_sync_state():
    health_sync._reload_pending = False
    yield
    health_sync._reload_pending = False


def _write_applied(path: Path, text: str) -> None:
    path.write_text(text)
    Path(f"{path}.applied").write_text(text)


def _isolate_angie_paths(tmp_path: Path, monkeypatch) -> Path:
    cfg = tmp_path / "angie.conf"
    bundle = tmp_path / "policy-agent.json"
    monkeypatch.setattr(health_sync.settings, "ANGIE_CONFIG_PATH", str(cfg))
    monkeypatch.setattr(health_sync.settings, "POLICY_AGENT_CONFIG_PATH", str(bundle))
    monkeypatch.setattr(angie.settings, "ANGIE_CONFIG_PATH", str(cfg))
    monkeypatch.setattr(config_svc.get_settings(), "ANGIE_CONFIG_PATH", str(cfg))
    monkeypatch.setattr(config_svc.get_settings(), "POLICY_AGENT_CONFIG_PATH", str(bundle))
    monkeypatch.setattr(config_svc.get_settings(), "RESP_TRANSFORM_DIR", str(tmp_path / "resp-transform"))
    return cfg


def _write_applied_bundle(db, tmp_path: Path) -> None:
    _write_applied(tmp_path / "policy-agent.json", generate_bundle(db))


def test_apply_health_down_flags_clears_recovered_server():
    patched = health_sync.apply_health_down_flags(APPLIED, [COREX_CHECK, OTHER_CHECK], set())

    assert "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s;" in patched
    assert " down;" not in patched
    assert "server 10.1.1.17:8080;" in patched


def test_apply_health_down_flags_marks_failed_server():
    healthy = APPLIED.replace(" fail_timeout=30s down;", " fail_timeout=30s;")

    patched = health_sync.apply_health_down_flags(healthy, [COREX_CHECK], {"corex/origin"})

    assert "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s down;" in patched


def test_apply_health_down_flags_matches_check_port_by_host():
    healthy = APPLIED.replace(" fail_timeout=30s down;", " fail_timeout=30s;")
    other_line = "        server 10.1.1.17:8080;\n"
    healthy = healthy.replace(other_line, other_line + "        server 10.1.1.18:8080;\n")
    checks = [
        {**COREX_CHECK, "port": 8081},
        OTHER_CHECK,
    ]

    patched = health_sync.apply_health_down_flags(healthy, checks, {"corex/origin"})

    assert "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s down;" in patched
    assert "server 10.1.1.18:8080;" in patched


def test_sync_updates_applied_config_without_writing_pending_server_edits(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex")
    server = make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, APPLIED)
    _write_applied_bundle(db, tmp_path)
    monkeypatch.setattr(health_sync, "validate_config_text", lambda text: (True, "ok"))
    reloads: list[bool] = []
    monkeypatch.setattr(
        health_sync,
        "reload_angie",
        lambda reload_agent=True: reloads.append(reload_agent) or {"status": "ok", "message": "ok"},
    )
    monkeypatch.setattr(
        health_sync,
        "_agent_health_snapshot",
        lambda: {"corex/origin": {"up": True}},
    )

    server.address = "10.9.9.9"
    db.flush()

    assert health_sync.sync_health_down_flags(db) is True
    written = cfg.read_text()
    assert "10.1.1.16:8080" in written
    assert "10.9.9.9" not in written
    assert " down;" not in written
    assert Path(f"{cfg}.applied").read_text() == written
    assert reloads == [False]


def test_sync_keeps_down_when_pending_rename_changes_health_key(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex")
    server = make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, APPLIED)
    _write_applied_bundle(db, tmp_path)
    monkeypatch.setattr(health_sync, "validate_config_text", lambda text: (True, "ok"))
    monkeypatch.setattr(
        health_sync,
        "reload_angie",
        lambda reload_agent=True: (_ for _ in ()).throw(AssertionError("reload should not run")),
    )
    monkeypatch.setattr(
        health_sync,
        "_agent_health_snapshot",
        lambda: {"corex/origin": {"up": False}},
    )

    server.name = "renamed"
    db.flush()

    assert health_sync.sync_health_down_flags(db) is False
    assert "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s down;" in cfg.read_text()


def test_sync_marks_failed_server_down(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    healthy = APPLIED.replace(" fail_timeout=30s down;", " fail_timeout=30s;")
    _write_applied(cfg, healthy)
    _write_applied_bundle(db, tmp_path)
    monkeypatch.setattr(health_sync, "validate_config_text", lambda text: (True, "ok"))
    monkeypatch.setattr(
        health_sync,
        "reload_angie",
        lambda reload_agent=True: {"status": "ok", "message": "ok"},
    )
    monkeypatch.setattr(
        health_sync,
        "_agent_health_snapshot",
        lambda: {"corex/origin": {"up": False}},
    )

    assert health_sync.sync_health_down_flags(db) is True
    assert "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s down;" in cfg.read_text()


def test_sync_skips_when_agent_is_unreachable(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, APPLIED)
    monkeypatch.setattr(health_sync, "_agent_health_snapshot", lambda: None)
    monkeypatch.setattr(
        health_sync,
        "reload_angie",
        lambda reload_agent=True: (_ for _ in ()).throw(AssertionError("reload should not run")),
    )

    assert health_sync.sync_health_down_flags(db) is False
    assert " down;" in cfg.read_text()


def test_sync_skips_when_applied_bundle_is_missing(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, APPLIED)
    monkeypatch.setattr(
        health_sync,
        "_agent_health_snapshot",
        lambda: {"corex/origin": {"up": True}},
    )
    monkeypatch.setattr(
        health_sync,
        "reload_angie",
        lambda reload_agent=True: (_ for _ in ()).throw(AssertionError("reload should not run")),
    )

    assert health_sync.sync_health_down_flags(db) is False
    assert " down;" in cfg.read_text()


def test_config_status_ignores_runtime_down_flag_drift(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    monkeypatch.setattr(angie, "_agent_health_snapshot", lambda: {"corex/origin": {"up": True}})
    angie._HEALTH_CACHE.update(ts=0.0, down=set())

    generated = angie.generate_config(db)
    bundle = generate_bundle(db)
    applied = generated.replace(
        "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s;",
        "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s down;",
        1,
    )
    assert " down;" in applied
    _write_applied(cfg, applied)
    _write_applied(tmp_path / "policy-agent.json", bundle)
    resp_dir = tmp_path / "resp-transform"
    resp_dir.mkdir()
    for name, text in generate_resp_transform_file_contents(db).items():
        _write_applied(resp_dir / name, text)

    unapplied, current, generated_map = config_svc._config_status_data(db)

    assert " down;" in current["angie.conf"]
    assert health_sync.normalize_angie_runtime_health(current["angie.conf"]) == health_sync.normalize_angie_runtime_health(
        generated_map["angie.conf"]
    )
    assert unapplied is False
    diff = config_svc.get_config_diff(db)
    assert diff["unapplied"] is False
    assert " down" not in diff["diff"]
