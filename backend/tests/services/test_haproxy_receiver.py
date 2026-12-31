"""HAProxy receiver reload uses the master CLI, not a changing master PID."""

import base64
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


def _load(proxy="haproxy"):
    spec = importlib.util.spec_from_file_location(f"{proxy}_receiver", ROOT / proxy / "receiver.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_successful_reload_does_not_depend_on_a_new_master_pid(tmp_path, monkeypatch):
    receiver = _load()
    config = tmp_path / "haproxy.cfg"
    config.write_text("global\n")
    monkeypatch.setattr(receiver, "CONFIG_PATH", str(config))
    monkeypatch.setattr(receiver, "_validate", lambda path: (True, ""))
    monkeypatch.setattr(receiver, "_master_pid", lambda: 4242)
    monkeypatch.setattr(receiver, "_master_reload", lambda: "Success=1\n--\nLoading success.\n")

    result = receiver._reload()

    assert result == {"status": "ok", "message": "reloaded"}


def test_rejected_reload_restores_the_previous_config(tmp_path, monkeypatch):
    receiver = _load()
    config = tmp_path / "haproxy.cfg"
    config.write_text("old\n")
    incoming = tmp_path / "haproxy.cfg.receiver-new"
    incoming.write_text("new\n")
    monkeypatch.setattr(receiver, "CONFIG_PATH", str(config))
    monkeypatch.setattr(receiver, "_validate", lambda path: (True, ""))
    monkeypatch.setattr(receiver, "_master_reload", lambda: "Success=0\n--\nFatal errors found in configuration.\n")

    result = receiver._install(str(incoming))

    assert result["status"] == "error"
    assert result["rejected"] is True
    assert config.read_text() == "old\n"


def test_backend_reload_treats_master_success_zero_as_rejected(db, monkeypatch):
    from app.services import haproxy

    seen = {}

    class Runtime:
        def reload_agent(self):
            return None

        def dataplane_exec(self, command, timeout=15):
            seen["command"] = command
            seen["timeout"] = timeout
            return 0, "Success=0\n--\nFatal errors found in configuration.\n"

    monkeypatch.setattr(haproxy.settings, "SWARM_MODE", False)
    monkeypatch.setattr("app.services.runtime.get_runtime", lambda: Runtime())

    result = haproxy.reload_haproxy(reload_agent=False)

    assert result["status"] == "error"
    assert result["rejected"] is True
    assert "socat -t 25" in seen["command"][-1]
    assert seen["timeout"] == 30


@pytest.mark.parametrize("proxy", ["angie", "haproxy"])
@pytest.mark.parametrize("user, password, login, allowed", [
    (None, None, None, True),
    ("admin", None, None, False),
    ("admin", None, "admin:", False),
    (None, "secret", ":secret", True),
    ("admin", "secret", None, False),
    ("admin", "secret", "admin:", False),
    ("admin", "secret", "admin:wrong", False),
    ("admin", "secret", "other:secret", False),
    ("admin", "secret", "admin:secret", True),
    ("admin", "pässwörd", "admin:pässwörd", True),
    ("admin", "with:colon", "admin:with:colon", True),
])
def test_a_user_without_a_password_is_no_login(monkeypatch, proxy, user, password, login, allowed):
    """docker-swarm.yml publishes the port and sets only the user by default."""
    receiver = _load(proxy)
    monkeypatch.setattr(receiver, "USER", user)
    monkeypatch.setattr(receiver, "PASSWORD", password)
    handler = object.__new__(receiver.Handler)
    handler.headers = {} if login is None else {"Authorization": "Basic " + base64.b64encode(login.encode()).decode()}
    assert handler._auth_ok() is allowed


@pytest.mark.parametrize("proxy", ["angie", "haproxy"])
def test_a_login_that_cannot_be_read_is_refused(monkeypatch, proxy):
    receiver = _load(proxy)
    monkeypatch.setattr(receiver, "USER", "admin")
    monkeypatch.setattr(receiver, "PASSWORD", "secret")
    handler = object.__new__(receiver.Handler)
    for value in ("Bearer x", "Basic a", "Basic /w==", "Basic ä"):
        handler.headers = {"Authorization": value}
        assert handler._auth_ok() is False


def test_the_control_plane_gets_the_texts_of_the_socket(monkeypatch):
    receiver = _load()
    monkeypatch.setattr(receiver, "_socket_command", lambda command: f"answer to {command}")
    sent = []
    handler = object.__new__(receiver.Handler)
    handler.path = "/runtime"
    for name in [n for n in dir(handler) if "auth" in n.lower()]:
        monkeypatch.setattr(receiver.Handler, name, lambda self: True)
    monkeypatch.setattr(receiver.Handler, "_send", lambda self, status, body: sent.append((status, body)))
    handler.do_GET()
    commands = ("show info", "show cache", "show stat")
    assert sent == [(200, {"status": "ok", "texts": {c: f"answer to {c}" for c in commands}})]
