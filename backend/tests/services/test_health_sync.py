"""Health-check transitions: peer-controlled HTTP upstreams use runtime xngin
peer-down/up (no reload); stream{} and other uncontrolled upstreams use health_sync."""

import json
from pathlib import Path

import pytest
from app.services import angie, health_sync
from app.services import config as config_svc
from app.services.policy_agent import generate_bundle
from app.services.resp_transform import generate_resp_transform_file_contents
from tests.factories import make_backend, make_listener, make_server

HTTP_APPLIED = """http {
    upstream corex {
        zone corex 1m;
        server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s;
    }
    upstream other {
        zone other 1m;
        server 10.1.1.17:8080;
    }
}
"""

STREAM_APPLIED = """http {
    upstream corex_http {
        zone corex_http 1m;
        server 10.1.1.15:8080;
    }
}

stream {
    upstream corex {
        zone corex 1m;
        server 10.1.1.16:5432 max_conns=10000 max_fails=3 fail_timeout=30s down;
    }
    upstream other {
        zone other 1m;
        server 10.1.1.17:5432;
    }
}
"""

COREX_STREAM_CHECK = {
    "backend": "corex",
    "server_name": "origin",
    "upstream": None,
    "peer": None,
    "address": "10.1.1.16",
    "port": 5432,
}
OTHER_STREAM_CHECK = {
    "backend": "other",
    "server_name": "spare",
    "upstream": None,
    "peer": None,
    "address": "10.1.1.17",
    "port": 5432,
}
HTTP_CHECK = {
    "backend": "corex_http",
    "server_name": "web1",
    "upstream": "corex_http",
    "peer": "10.1.1.15:8080",
    "address": "10.1.1.15",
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


def test_http_failure_does_not_patch_config_or_reload_angie(db, tmp_path, monkeypatch):
    """HTTP upstreams use xngin peer-down/peer-up — health_sync must never write `down` or reload."""
    backend = make_backend(db, name="corex")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, HTTP_APPLIED)
    _write_applied_bundle(db, tmp_path)
    monkeypatch.setattr(
        health_sync,
        "_agent_health_snapshot",
        lambda: (_ for _ in ()).throw(AssertionError("HTTP-only clean config should not even poll /debug/health")),
    )
    monkeypatch.setattr(
        health_sync,
        "reload_angie",
        lambda reload_agent=True: (_ for _ in ()).throw(AssertionError("reload should not run for HTTP failure")),
    )

    assert health_sync.sync_health_down_flags(db) is False
    assert cfg.read_text() == HTTP_APPLIED


def test_apply_health_down_flags_never_sets_http_down_and_clears_legacy_http_down():
    legacy_http = HTTP_APPLIED.replace(" fail_timeout=30s;", " fail_timeout=30s down;")
    corex_http_check = {
        "backend": "corex",
        "server_name": "origin",
        "upstream": "corex",
        "peer": "10.1.1.16:8080",
        "address": "10.1.1.16",
        "port": 8080,
    }

    # Even when corex/origin is reported down, http{} must clear legacy `down` so
    # xngin peer-down/peer-up can own the server's state at runtime.
    patched = health_sync.apply_health_down_flags(legacy_http, [corex_http_check], {"corex/origin"})
    assert " down;" not in patched


def test_apply_health_down_flags_marks_http_server_without_peer_control():
    srv_http_check = {
        "backend": "corex",
        "server_name": "origin",
        "upstream": None,
        "peer": None,
        "address": "10.1.1.16",
        "port": 8080,
    }

    patched = health_sync.apply_health_down_flags(HTTP_APPLIED, [srv_http_check], {"corex/origin"})

    assert "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s down;" in patched
    assert "server 10.1.1.17:8080;" in patched


def test_sync_marks_failed_http_server_down_when_upstream_has_service_server(db, tmp_path, monkeypatch):
    """`service=` upstreams are excluded from upstream_control, so health_sync must keep `down`."""
    backend = make_backend(
        db,
        name="corex",
        haproxy_options=[{"directive": "server", "value": "app.svc.local service=_http._tcp resolve"}],
    )
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    db.flush()
    assert angie.upstream_allows_peer_control(backend) is False
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, HTTP_APPLIED)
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
        lambda: {"corex/origin": {"up": False}},
    )

    assert health_sync.sync_health_down_flags(db) is True
    assert "server 10.1.1.16:8080 max_conns=10000 max_fails=3 fail_timeout=30s down;" in cfg.read_text()
    assert reloads == [False]


def test_apply_health_down_flags_clears_recovered_stream_server():
    patched = health_sync.apply_health_down_flags(
        STREAM_APPLIED,
        [COREX_STREAM_CHECK, OTHER_STREAM_CHECK, HTTP_CHECK],
        {"corex_http/web1"},
    )

    assert "server 10.1.1.16:5432 max_conns=10000 max_fails=3 fail_timeout=30s;" in patched
    assert " down;" not in patched
    assert "server 10.1.1.17:5432;" in patched


def test_apply_health_down_flags_marks_failed_stream_server_only():
    healthy = STREAM_APPLIED.replace(" fail_timeout=30s down;", " fail_timeout=30s;")

    patched = health_sync.apply_health_down_flags(
        healthy,
        [COREX_STREAM_CHECK, HTTP_CHECK],
        {"corex/origin", "corex_http/web1"},
    )

    assert "server 10.1.1.16:5432 max_conns=10000 max_fails=3 fail_timeout=30s down;" in patched
    assert "server 10.1.1.15:8080;" in patched


def test_apply_health_down_flags_matches_stream_check_port_by_host():
    healthy = STREAM_APPLIED.replace(" fail_timeout=30s down;", " fail_timeout=30s;")
    other_line = "        server 10.1.1.17:5432;\n"
    healthy = healthy.replace(other_line, other_line + "        server 10.1.1.18:5432;\n")
    checks = [
        {**COREX_STREAM_CHECK, "port": 8081},
        OTHER_STREAM_CHECK,
    ]

    patched = health_sync.apply_health_down_flags(healthy, checks, {"corex/origin"})

    assert "server 10.1.1.16:5432 max_conns=10000 max_fails=3 fail_timeout=30s down;" in patched
    assert "server 10.1.1.18:5432;" in patched


def test_down_flag_goes_to_the_server_that_failed(db, monkeypatch):
    """The checked servers need not be the ones in the upstream block: "source"
    balancing has no backup servers, and a server can have no health check."""
    monkeypatch.setattr(angie, "_agent_down_servers", set)
    backend = make_backend(db, name="pg", protocol="tcp", mode="tcp", algorithm="source")
    make_server(db, backend.id, name="v6", address="2001:db8::1", port=5432)
    make_server(db, backend.id, name="standby", address="10.0.0.2", port=5432).backup = True
    make_server(db, backend.id, name="unchecked", address="10.0.0.2", port=5433).check = False
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.commit()
    config = angie.generate_config(db)
    checks = json.loads(generate_bundle(db, version=1))["health_checks"]
    assert [c["server_name"] for c in checks] == ["v6", "standby"]

    def down(*failed):
        patched = health_sync.apply_health_down_flags(config, checks, set(failed))
        return [line.split()[1] for line in patched.splitlines() if line.endswith(" down;")]

    assert down("pg/v6") == ["[2001:db8::1]:5432"]
    assert down("pg/standby") == []


def test_sync_updates_stream_config_without_writing_pending_server_edits(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex", protocol="tcp", mode="tcp")
    server = make_server(db, backend.id, name="origin", address="10.1.1.16", port=5432)
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, STREAM_APPLIED)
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
    assert "10.1.1.16:5432" in written
    assert "10.9.9.9" not in written
    assert " down;" not in written
    assert Path(f"{cfg}.applied").read_text() == written
    assert reloads == [False]


def test_sync_keeps_stream_down_when_pending_rename_changes_health_key(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex", protocol="tcp", mode="tcp")
    server = make_server(db, backend.id, name="origin", address="10.1.1.16", port=5432)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, STREAM_APPLIED)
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
    assert "server 10.1.1.16:5432 max_conns=10000 max_fails=3 fail_timeout=30s down;" in cfg.read_text()


def test_sync_marks_failed_stream_server_down(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex", protocol="tcp", mode="tcp")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=5432)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    healthy = STREAM_APPLIED.replace(" fail_timeout=30s down;", " fail_timeout=30s;")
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
    assert "server 10.1.1.16:5432 max_conns=10000 max_fails=3 fail_timeout=30s down;" in cfg.read_text()


def test_sync_skips_when_agent_is_unreachable(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex", protocol="tcp", mode="tcp")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=5432)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, STREAM_APPLIED)
    monkeypatch.setattr(health_sync, "_agent_health_snapshot", lambda: None)
    monkeypatch.setattr(
        health_sync,
        "reload_angie",
        lambda reload_agent=True: (_ for _ in ()).throw(AssertionError("reload should not run")),
    )

    assert health_sync.sync_health_down_flags(db) is False
    assert " down;" in cfg.read_text()


def test_sync_skips_when_applied_bundle_is_missing(db, tmp_path, monkeypatch):
    backend = make_backend(db, name="corex", protocol="tcp", mode="tcp")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=5432)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    _write_applied(cfg, STREAM_APPLIED)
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
    backend = make_backend(db, name="corex", protocol="tcp", mode="tcp")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=5432)
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    monkeypatch.setattr(angie, "_agent_health_snapshot", lambda: {"corex/origin": {"up": True}})
    angie._HEALTH_CACHE.update(ts=0.0, down=set())

    generated = angie.generate_config(db)
    bundle = generate_bundle(db)
    applied = generated.replace(
        "server 10.1.1.16:5432 max_conns=10000 max_fails=3 fail_timeout=30s;",
        "server 10.1.1.16:5432 max_conns=10000 max_fails=3 fail_timeout=30s down;",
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


@pytest.mark.parametrize("up", [True, False])
def test_sync_covers_an_http_backend_behind_a_tcp_listener(db, tmp_path, monkeypatch, up):
    """xngin takes servers out of the http{} upstream at runtime. It cannot
    reach the stream{} upstream of the same backend, which needs `down`."""
    backend = make_backend(db, name="pool")
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=8080)
    make_listener(db, backend=backend, name="web_in", bind_port=80)
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()
    cfg = _isolate_angie_paths(tmp_path, monkeypatch)
    monkeypatch.setattr(angie, "_agent_health_snapshot", lambda: {"pool/origin": {"up": not up}})
    angie._HEALTH_CACHE.update(ts=0.0, down=set())
    _write_applied(cfg, angie.generate_config(db))
    _write_applied_bundle(db, tmp_path)
    monkeypatch.setattr(health_sync, "validate_config_text", lambda text: (True, "ok"))
    monkeypatch.setattr(health_sync, "reload_angie", lambda reload_agent=True: {"status": "ok"})
    monkeypatch.setattr(health_sync, "_agent_health_snapshot", lambda: {"pool/origin": {"up": up}})

    assert health_sync.sync_health_down_flags(db) is True
    http, stream = cfg.read_text().split("\nstream {", 1)
    assert " down;" not in http
    assert (" down;" in stream) is not up
    # Nothing left to do on the next pass.
    assert health_sync.sync_health_down_flags(db) is False
