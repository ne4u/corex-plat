"""HAProxy takes failed servers out itself."""

import json

from app.services import health_sync
from app.services.haproxy import generate_config
from tests.factories import make_backend, make_listener, make_server

CHECK = {"backend": "db", "server_name": "origin", "upstream": None, "peer": "10.1.1.16:5432",
         "address": "10.1.1.16", "port": 5432}


def test_a_failed_server_does_not_change_the_config(db, tmp_path, monkeypatch):
    """It got the word `down`, which HAProxy does not know: the config was tested
    and refused every two seconds. A reload would also empty its caches."""
    config = tmp_path / "haproxy.cfg.applied"
    config.write_text("backend db\n    mode tcp\n    server origin 10.1.1.16:5432 check\n")
    bundle = tmp_path / "policy-agent.json.applied"
    bundle.write_text(json.dumps({"health_checks": [CHECK]}))
    monkeypatch.setattr(health_sync, "is_haproxy", lambda db=None: True)
    monkeypatch.setattr(health_sync, "config_path", lambda db=None: str(tmp_path / "haproxy.cfg"))
    monkeypatch.setattr(health_sync.settings, "POLICY_AGENT_CONFIG_PATH", str(tmp_path / "policy-agent.json"))
    monkeypatch.setattr(health_sync, "_agent_health_snapshot", lambda: {"db/origin": {"up": False}})
    before = config.read_text()

    def used(*args, **kwargs):
        raise AssertionError("not with HAProxy")
    for name in ("validate_config_text", "reload_angie"):
        monkeypatch.setattr(health_sync, name, used)
    assert health_sync.sync_health_down_flags(db) is False
    assert config.read_text() == before and not (tmp_path / "haproxy.cfg").exists()


def test_haproxy_checks_the_servers_that_the_agent_cannot_take_out(db):
    backend = make_backend(db, name="db", protocol="tcp", health_check_enabled=True)
    make_server(db, backend.id, name="origin", address="10.1.1.16", port=5432)
    make_listener(db, backend=backend, name="pg", protocol="tcp", bind_port=5432)
    server = next(line for line in generate_config(db).splitlines() if line.startswith("    server origin "))
    assert " check inter " in server
