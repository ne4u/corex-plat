"""The policy agent can refuse a bundle, and then keeps the old one.

Its debug API shows that: `reloads` has the hashes of the running and of the refused bundle.
"""

import hashlib
import threading
from pathlib import Path

import pytest
from app.api.v1 import ha as ha_api
from app.core.config import get_settings
from app.models.models import ConfigSnapshot, Task
from app.services import angie, ha, page_protect, policy_agent, runtime, stick_tables
from app.services import tasks as tasks_mod
from app.services.config import get_config_status
from app.services.policy_agent import reload_and_wait  # before conftest.py replaces it
from app.services.settings import get_setting
from tests.factories import make_backend

REASON = "invalid type: null, expected a string at line 1 column 23"


class _Clock:
    """Stands in for the `time` module, so that no test really waits."""

    now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class _Agent:
    """The agent and Angie. `verdict(n)` is what the agent does with a new bundle when it is asked the nth time:
    accept or refuse it, still load it, or give no answer."""

    def __init__(self, bundle: Path, clock, verdict):
        self.bundle, self.clock, self.verdict = bundle, clock, verdict
        self.running = self.refused = self.last_error = None
        self.asked = 0
        self.calls = []

    def reload_agent(self):
        self.calls.append("agent")
        self.asked = 0
        return True

    def reload_dataplane(self):
        self.calls.append("angie")
        return True

    def debug_api(self, path):
        assert path == "/debug/stats"
        self.asked += 1
        on_disk = hashlib.sha256(self.bundle.read_bytes()).hexdigest() if self.bundle.exists() else None
        if on_disk == self.running:
            self.refused = None
        else:
            match self.verdict(self.asked):
                case "accept":
                    self.running, self.refused = on_disk, None
                case "refuse":
                    self.refused, self.last_error = on_disk, REASON
                case "silent":
                    self.clock.now += 3  # the timeout of the request
                    return None
        return {"reloads": {
            "running_sha256": self.running, "pending_bad_sha256": self.refused, "last_error": self.last_error}}


@pytest.fixture
def files(monkeypatch, tmp_path):
    """Real applies into a directory of their own. Returns its content."""
    for key, name in {"ANGIE_CONFIG_PATH": "angie.conf", "POLICY_AGENT_CONFIG_PATH": "agent.json",
                      "SECURITY_LISTS_DIR": "lists", "PAGE_PROTECT_BEACON_JS_PATH": "beacon.js"}.items():
        monkeypatch.setattr(get_settings(), key, str(tmp_path / name))
    monkeypatch.setattr(angie, "validate_config_text", lambda text: (True, ""))
    return lambda: {
        str(f.relative_to(tmp_path)): f.read_text() for f in tmp_path.rglob("*")
        if f.is_file() and "lists" not in f.parts and not f.name.startswith(".config_")
    }


@pytest.fixture
def agent(files, monkeypatch, tmp_path):
    clock = _Clock()
    fake = _Agent(tmp_path / "agent.json", clock, lambda n: "accept")
    monkeypatch.setattr(policy_agent, "time", clock)
    monkeypatch.setattr(policy_agent, "reload_and_wait", reload_and_wait)
    monkeypatch.setattr(runtime, "get_runtime", lambda: fake)
    monkeypatch.setattr(stick_tables, "_agent_get", fake.debug_api)
    monkeypatch.setattr(angie, "_config_in_use", lambda: (len(fake.calls), ""))
    monkeypatch.setattr(angie, "_await_reload", lambda *a: (True, None))
    monkeypatch.setattr(angie.settings, "SWARM_MODE", False)
    return fake


def _state(db):
    return (policy_agent.current_bundle_version(db), get_setting(db, "last_applied_at"),
            [i for (i,) in db.query(ConfigSnapshot.id).order_by(ConfigSnapshot.id)])


def _applied(db, agent, name="one"):
    """A first apply that everybody accepts, then a change that is not applied yet."""
    make_backend(db, name=name)
    db.commit()
    assert angie.apply_config(db) == {"status": "ok", "message": "Angie reloaded"}
    agent.calls.clear()
    make_backend(db, name="two")
    db.commit()


@pytest.mark.parametrize("answers", [["accept"], ["load", "load", "accept"], ["silent", "accept"]])
def test_an_accepted_bundle(db, agent, files, answers):
    _applied(db, agent)
    agent.verdict = lambda n: answers[min(n, len(answers)) - 1]
    assert angie.apply_config(db) == {"status": "ok", "message": "Angie reloaded"}
    assert agent.calls == ["agent", "angie"]
    assert agent.running == hashlib.sha256(files()["agent.json"].encode()).hexdigest()


@pytest.mark.parametrize("answers", [["refuse"], ["load", "load", "refuse"]])
def test_a_refused_bundle_is_an_error_and_leaves_what_runs(db, agent, files, answers):
    _applied(db, agent)
    before, state = files(), _state(db)
    agent.verdict = lambda n: answers[min(n, len(answers)) - 1]

    result = angie.apply_config(db)

    assert result["status"] == "error" and result["rejected"]
    assert "policy agent" in result["message"] and REASON in result["message"]
    # Angie never saw the new config, and a restart of the agent finds a bundle that it can load.
    assert agent.calls == ["agent", "agent"]
    assert files() == before and _state(db) == state
    assert get_config_status(db) is True  # not applied
    agent.debug_api("/debug/stats")
    assert agent.refused is None


def test_the_beacon_script_belongs_to_the_applied_config(db, agent, files, monkeypatch):
    """The bundle has the hash of the script in its URL, and browsers keep it for long."""
    script = ["old"]
    monkeypatch.setattr(page_protect, "beacon_js_for", lambda db: script[0])
    _applied(db, agent)
    assert files()["beacon.js"] == "old"

    script[0] = "new"
    agent.verdict = lambda n: "refuse"
    assert angie.apply_config(db)["rejected"]
    assert files()["beacon.js"] == "old"

    agent.verdict = lambda n: "accept"
    agent.running = None
    assert angie.apply_config(db)["status"] == "ok"
    assert files()["beacon.js"] == "new"


def test_an_apply_does_not_need_the_beacon_script(db, agent, monkeypatch, tmp_path):
    (tmp_path / "file").write_text("")
    monkeypatch.setattr(get_settings(), "PAGE_PROTECT_BEACON_JS_PATH", str(tmp_path / "file" / "beacon.js"))
    _applied(db, agent)


def test_the_start_of_the_api_does_not_apply_changes(db, agent, files):
    """The agent loads the file as soon as it changes."""
    policy_agent.write_startup_bundle(db)  # the first start
    assert "agent.json" in files()

    make_backend(db, name="one")
    db.commit()
    angie.apply_config(db)
    applied = files()["agent.json"]
    Path(get_settings().POLICY_AGENT_CONFIG_PATH).write_text("from an older version")
    policy_agent.write_startup_bundle(db)  # nothing is pending: new code or env variables may change it
    assert files()["agent.json"] == applied

    agent.verdict = lambda n: "refuse"
    make_backend(db, name="two")
    db.commit()
    assert angie.apply_config(db)["rejected"]
    policy_agent.write_startup_bundle(db)
    assert files()["agent.json"] == applied


def test_a_bundle_that_cannot_be_put_back(db, agent, monkeypatch):
    _applied(db, agent)
    agent.verdict = lambda n: "refuse"
    monkeypatch.setattr(angie, "undo_apply", lambda *a: 1 / 0)
    message = angie.apply_config(db)["message"]
    assert REASON in message
    assert "do not restart Angie or the policy agent before the next successful Apply" in message


@pytest.mark.parametrize("verdict, text, limit", [
    (lambda n: "silent", "did not answer", 12),
    (lambda n: "load" if n < 5 else "silent", "did not answer", 20),  # it crashed
    (lambda n: "load", "still loading", 35),
])
def test_no_verdict_is_not_a_refusal(db, agent, files, verdict, text, limit):
    _applied(db, agent)
    agent.verdict = verdict
    start = agent.clock.now

    result = angie.apply_config(db)

    assert result["status"] == "ok" and "rejected" not in result
    assert text in result["notice"] and "policy agent" in result["notice"].lower()
    assert agent.clock.now - start <= limit
    assert agent.calls == ["agent", "angie"]
    assert "two" in files()["angie.conf"]


def test_an_agent_without_the_hashes_is_not_waited_for(db, agent, monkeypatch):
    """An image from before `reloads`, for example during an update."""
    _applied(db, agent)
    monkeypatch.setattr(stick_tables, "_agent_get", lambda path: {"bundle_version": 1})
    start = agent.clock.now
    result = angie.apply_config(db)
    assert result["status"] == "ok" and "notice" in result
    assert agent.clock.now - start <= 1


def test_notices_of_angie_and_the_agent_are_both_shown(db, agent, monkeypatch):
    _applied(db, agent)
    agent.verdict = lambda n: "silent"
    monkeypatch.setattr(angie, "_await_reload", lambda *a: (None, None))
    notice = angie.apply_config(db)["notice"]
    assert "policy agent did not answer" in notice.lower() and "ANGIE_STATS_PASS" in notice


@pytest.mark.parametrize("other", [
    lambda: angie.apply_config("second"),
    lambda: ha_api.apply_ha_config(db="second", user=None),
    lambda: policy_agent.write_bundle("second"),
])
def test_other_writers_wait_for_the_end_of_an_apply(agent, monkeypatch, tmp_path, other):
    """Or the refusal of their bundle counts for that apply, and they go back to files that are not settled yet."""
    events, threads = [], []

    def refuse():
        if not threads:
            threads.append(threading.Thread(target=other, daemon=True))
            threads[0].start()
            threads[0].join(0.3)
        return REASON, None

    monkeypatch.setattr(policy_agent, "reload_and_wait", refuse)
    monkeypatch.setattr(angie, "applied_config", lambda db: events.append(f"{db} starts"))
    monkeypatch.setattr(angie, "write_config", lambda db, **k: events.append(f"{db} writes"))
    monkeypatch.setattr(angie, "undo_apply", lambda db, *a: events.append(f"{db} is undone"))
    monkeypatch.setattr(ha, "push_config_to_all_instances", lambda *a: {})
    monkeypatch.setattr(policy_agent, "generate_bundle", lambda db: events.append(f"{db} writes") or "{}")
    monkeypatch.setattr(page_protect, "beacon_js_for", lambda db: "")
    monkeypatch.setattr(get_settings(), "PAGE_PROTECT_BEACON_JS_PATH", str(tmp_path / "beacon.js"))

    angie.apply_config("first")
    threads[0].join(10)

    assert events[:3] == ["first starts", "first writes", "first is undone"]
    assert "second writes" in events


def test_a_bundle_that_is_replaced_while_it_waits(db, agent, files):
    """Restoring a backup does that. The agent may skip the replaced one."""
    _applied(db, agent)
    later = []

    def verdict(n):
        if not later:
            later.append(None)
            angie.write_config(db)
            later[0] = files()
        return "accept" if n > 1 else "load"
    agent.verdict = verdict

    assert angie.apply_config(db) == {"status": "ok", "message": "Angie reloaded"}
    assert files() == later[0]


def test_the_apply_task_fails(db, agent):
    _applied(db, agent)
    agent.verdict = lambda n: "refuse"
    task = Task(task_type="apply_config", status="pending", payload={})
    db.add(task)
    db.commit()
    tasks_mod._run_task(task, db)
    assert task.status == "failed" and REASON in task.result["message"]


def test_agents_of_remote_nodes_are_not_asked(db, monkeypatch):
    monkeypatch.setattr(angie.settings, "SWARM_MODE", True)
    monkeypatch.setattr(angie, "write_config", lambda *a, **k: "")
    monkeypatch.setattr(angie, "reload_angie", lambda **k: {"status": "ok", "message": "reloaded"})
    monkeypatch.setattr(policy_agent, "reload_and_wait", lambda: pytest.fail("only the local agent can be asked"))
    assert angie.apply_config(db) == {"status": "ok", "message": "reloaded"}
