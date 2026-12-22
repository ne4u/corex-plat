"""Angie can reject a config that passed `angie -t`, and then keeps the old one.

Its status API shows that: `generation` and `load_time` do not change.
"""

import importlib.util
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from app.core.config import get_settings
from app.models.models import Task
from app.services import angie, dataplane, ha, health_sync, runtime, stats
from app.services import tasks as tasks_mod

OLD = {"generation": 4, "load_time": "2026-12-22T10:00:00.000Z"}
NEW = {"generation": 5, "load_time": "2026-12-22T11:00:00.000Z"}
RESTARTED = {"generation": 4, "load_time": "2026-12-22T11:00:00.000Z"}
BIND_ERROR = "bind() to 0.0.0.0:7000 failed (98: Address already in use)"


def _log(text, age=0):
    at = datetime.now(UTC) - timedelta(seconds=age)
    return f"{at:%Y-%m-%dT%H:%M:%S}.123456789Z {at:%Y/%m/%d %H:%M:%S} {text}"


class _Clock:
    """Stands in for the `time` module, so that no test really waits."""

    now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class _Runtime:
    """The Angie container: `after` is what its status API says after SIGHUP."""

    def __init__(self, after, before=OLD, log=()):
        self.status, self.after, self.log = before, list(after), log
        self.reloads = 0

    def reload_dataplane(self):
        self.reloads += 1
        self.status = None
        return True

    def reload_agent(self):
        return True

    def dataplane_logs(self, tail=None, since=None, timestamps=False):
        assert since and timestamps
        assert tail is None  # on a busy site the reason would be cut off
        return "\n".join(self.log)

    def fetch_status(self, path=""):
        assert path == "angie"
        if self.reloads:
            self.status = self.after.pop(0) if len(self.after) > 1 else self.after[0]
        return self.status


@pytest.fixture
def container(monkeypatch):
    monkeypatch.setattr(angie, "time", _Clock())
    monkeypatch.setattr(angie.settings, "SWARM_MODE", False)

    def use(*args, **kw):
        fake = _Runtime(*args, **kw)
        monkeypatch.setattr(runtime, "get_runtime", lambda: fake)
        monkeypatch.setattr(stats, "_fetch_status", fake.fetch_status)
        return fake
    return use


# --------------------------------------------------------------- one node ----

@pytest.mark.parametrize("after", [[NEW], [OLD, NEW], [{}, NEW], [RESTARTED]])
def test_accepted_reload(container, after):
    container(after)
    assert angie.reload_angie() == {"status": "ok", "message": "Angie reloaded"}


def test_rejected_reload_is_an_error_with_the_reason(container):
    container([OLD], log=[
        _log("[emerg] 1#1: an error from an earlier reload", age=60),
        '{"user_agent": "[emerg] 1#1: from a visitor"}',
        _log("[warn] 1#1: something else"),
        _log(f"[emerg] 1#1: {BIND_ERROR}"),
        _log("[emerg] 1#1: still could not bind()"),
    ])

    result = angie.reload_angie()

    assert result["status"] == "error"
    assert result["message"].startswith(
        f"Angie rejected the new configuration and still runs the previous one: {BIND_ERROR}.")
    assert "restart Angie" in result["message"]


@pytest.mark.parametrize("log, reason", [
    (['[emerg] 1#1: cannot load certificate "/x.pem"'], 'cannot load certificate "/x.pem"'),
    (['{"user_agent": "2026/12/22 10:00:00 [emerg] 1#1: bind() (98: x)"}'], "The Angie log has the reason"),
    ([], "The Angie log has the reason"),
])
def test_no_advice_to_restart_after_other_errors(container, log, reason):
    """A restart would stop every site."""
    container([OLD], log=[_log(text) for text in log])
    message = angie.reload_angie()["message"]
    assert reason in message
    assert "restart" not in message


def test_a_failed_bind_can_still_succeed(container):
    container([OLD] * 8 + [NEW], log=[_log(f"[emerg] 1#1: {BIND_ERROR}")])
    assert angie.reload_angie()["status"] == "ok"


def test_the_log_shows_a_rejection_without_the_status_api(container):
    container([{}], before={}, log=[_log(f"[emerg] 1#1: {BIND_ERROR}"), _log("[emerg] 1#1: still could not bind()")])
    result = angie.reload_angie()
    assert result["status"] == "error"
    assert BIND_ERROR in result["message"]


def test_kubernetes_gets_the_age_of_the_log_lines(monkeypatch):
    from app.services.runtime.kubernetes_runtime import KubernetesRuntime

    asked = {}
    api = SimpleNamespace(read_namespaced_pod_log=lambda **kw: asked.update(kw) or "x")
    for name, value in {"_api": api, "_pod_name": "pod", "_namespace": "ns", "_angie_container": "angie",
                        "_ready": lambda self: True}.items():
        monkeypatch.setattr(KubernetesRuntime, name, value, raising=False)

    KubernetesRuntime.__new__(KubernetesRuntime).dataplane_logs(since=int(datetime.now(UTC).timestamp()) - 60, timestamps=True)

    assert 60 <= asked["since_seconds"] <= 63


@pytest.mark.parametrize("before, after", [({}, NEW), (OLD, {}), ({"generation": 4}, NEW)])
def test_reload_that_cannot_be_checked(container, before, after):
    fake = container([after], before=before)

    result = angie.reload_angie()

    assert fake.reloads == 1
    assert result["status"] == "ok"
    assert "not known whether Angie uses the new configuration" in result["notice"]
    assert "ANGIE_STATS_PASS" in result["notice"]


def test_apply_fails_when_angie_rejects_the_config(container, db, monkeypatch):
    monkeypatch.setattr(tasks_mod.angie, "write_config", lambda *a, **k: "")
    monkeypatch.setattr(tasks_mod.angie, "left_out_listeners", lambda db: ["listener 'a'"])

    def apply():
        task = Task(task_type="apply_config", status="pending", payload={})
        db.add(task)
        db.commit()
        tasks_mod._run_task(task, db)
        return task

    container([OLD])
    task = apply()
    assert task.status == "failed"
    assert "still runs the previous one" in task.result["message"]

    container([{}])
    task = apply()
    assert task.status == "success"
    assert "status API did not answer" in task.result["notice"]
    assert "Left out of the configuration: listener 'a'." in task.result["notice"]


@pytest.mark.parametrize("result, pending", [
    ({"status": "ok"}, False),
    ({"status": "error", "rejected": True}, False),
    ({"status": "error"}, True),
])
def test_health_sync_does_not_repeat_a_rejected_reload(db, tmp_path, monkeypatch, result, pending):
    """It runs every 2 seconds, and Angie would reject the config every time."""
    config = tmp_path / "angie.conf"
    config.write_text("http {}\n")
    bundle = tmp_path / "policy-agent.json"
    Path(f"{bundle}.applied").write_text('{"health_checks": []}')
    monkeypatch.setattr(health_sync.settings, "ANGIE_CONFIG_PATH", str(config))
    monkeypatch.setattr(health_sync.settings, "POLICY_AGENT_CONFIG_PATH", str(bundle))
    monkeypatch.setattr(health_sync, "_agent_health_snapshot", lambda: {"targets": []})
    monkeypatch.setattr(health_sync, "_reload_pending", True)
    monkeypatch.setattr(health_sync, "reload_angie", lambda reload_agent=True: result)

    health_sync.sync_health_down_flags(db)

    assert health_sync._reload_pending is pending


# ----------------------------------------------------------- remote nodes ----

@pytest.fixture
def receiver(monkeypatch):
    path = Path(__file__).resolve().parents[3] / "angie" / "receiver.py"
    spec = importlib.util.spec_from_file_location("angie_receiver", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "time", _Clock())
    monkeypatch.setattr(module, "_validate", lambda path: (True, ""))
    monkeypatch.setattr(module, "_master_pid", lambda: 1)
    monkeypatch.setattr(module.os, "kill", lambda pid, sig: None)
    return module


def _answers(monkeypatch, receiver, *infos):
    infos = list(infos)

    def status(path="", timeout=5):
        info = infos.pop(0) if len(infos) > 1 else infos[0]
        if info is None:
            raise OSError("unreachable")
        return info
    monkeypatch.setattr(receiver, "_status", status)


def test_receiver_tells_an_accepted_from_a_rejected_reload(receiver, monkeypatch):
    _answers(monkeypatch, receiver, OLD, OLD, NEW)
    assert receiver._reload() == (True, "reloaded", None)

    _answers(monkeypatch, receiver, OLD)
    ok, message, notice = receiver._reload()
    assert (ok, notice) == (False, None)
    assert "still runs the previous one" in message


@pytest.mark.parametrize("infos", [[None], [OLD, None], [None, NEW]])
def test_receiver_says_when_it_cannot_check(receiver, monkeypatch, infos):
    _answers(monkeypatch, receiver, *infos)
    ok, _, notice = receiver._reload()
    assert ok
    assert "not known whether Angie uses the new configuration" in notice


def test_receiver_uses_the_status_password(receiver, monkeypatch):
    seen = []

    def urlopen(req, timeout):
        seen.append((req.full_url, req.get_header("Authorization")))
        raise OSError
    monkeypatch.setattr(receiver.urllib.request, "urlopen", urlopen)

    receiver._config_in_use()
    monkeypatch.setattr(receiver, "STATUS_USER", "u")
    monkeypatch.setattr(receiver, "STATUS_PASSWORD", "p")
    receiver._config_in_use()

    url = "http://127.0.0.1:8404/status/angie"
    assert seen == [(url, None), (url, "Basic dTpw")]


def test_the_backend_waits_longer_than_the_receiver(receiver):
    """`angie -t` in the receiver may take 15 s before the reload."""
    spec = importlib.util.spec_from_file_location("r", receiver.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    with dataplane._client(user="u", password="p") as client:
        assert client.timeout.read > 15 + fresh.RELOAD_TIMEOUT


@pytest.mark.parametrize("user, password", [(None, None), ("", ""), ("u", "p"), (None, "p"), ("u", None)])
def test_backend_and_receiver_agree_on_the_login(receiver, monkeypatch, tmp_path, user, password):
    """Without a username, the client used to raise a TypeError."""
    monkeypatch.setattr(receiver, "USER", user or None)
    monkeypatch.setattr(receiver, "PASSWORD", password or None)
    monkeypatch.setattr(receiver, "BUNDLE_PATH", str(tmp_path / "bundle.json"))
    monkeypatch.setattr(receiver.Handler, "log_message", lambda *a: None)
    monkeypatch.setattr(dataplane.settings, "REMOTE_NODE_API_USER", user)
    monkeypatch.setattr(dataplane.settings, "REMOTE_NODE_API_PASSWORD", password)
    server = receiver.ThreadingHTTPServer(("127.0.0.1", 0), receiver.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        assert dataplane.push_bundle("{}", base_url=url)["status"] == "ok"
        # What a node has of its own comes first.
        refused = dataplane.push_bundle("{}", base_url=url, user="x", password="y")["status"] == "error"
        assert refused is bool(user or password)
    finally:
        server.shutdown()
        server.server_close()


def _nodes(monkeypatch, **answers):
    """`answers`: node name → (HTTP status, JSON body) of its receiver."""
    def handle(request):
        code, body = answers[request.url.host]
        return httpx.Response(code, json=body)
    monkeypatch.setattr(dataplane, "_client", lambda base_url, user, password: httpx.Client(
        base_url=base_url, transport=httpx.MockTransport(handle)))
    monkeypatch.setattr(ha, "get_haproxy_instances", lambda db: [
        ha.HaproxyInstance(name, f"http://{name}") for name in answers])
    monkeypatch.setattr(get_settings(), "SWARM_MODE", True)
    return angie.reload_angie()


OK = (200, {"status": "ok", "message": "reloaded"})
REJECTED = (500, {"status": "error", "message": "Angie rejected the new configuration"})
UNKNOWN = (200, {"status": "ok", "message": "told to reload", "notice": "not known"})


def test_remote_nodes(monkeypatch):
    assert "notice" not in _nodes(monkeypatch, n1=OK, n2=OK)

    result = _nodes(monkeypatch, n1=REJECTED, n2=REJECTED)
    assert result["status"] == "error"
    assert "Angie rejected the new configuration" in result["message"]

    result = _nodes(monkeypatch, n1=OK, n2=REJECTED, n3=UNKNOWN)
    assert result["status"] == "ok"
    assert result["notice"] == (
        "n2: Remote node reload failed: Angie rejected the new configuration n3: not known")
