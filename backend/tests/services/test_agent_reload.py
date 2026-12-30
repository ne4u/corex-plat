"""The policy agent can refuse a bundle, and then keeps the old one.

Its debug API shows that: `reloads` has the hashes of the running and of the refused bundle.
"""

import hashlib
import io
import os
import threading
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from app.api.v1 import ha as ha_api
from app.core.config import get_settings
from app.models.models import ConfigSnapshot, Task
from app.services import (
    angie,
    crs_downloader,
    ha,
    page_protect,
    policy_agent,
    rule_set_downloader,
    runtime,
    stick_tables,
)
from app.services import tasks as tasks_mod
from app.services.config import get_config_status
from app.services.policy_agent import reload_and_wait  # before conftest.py replaces it
from app.services.settings import get_setting
from tests.factories import make_backend, make_listener, make_waf_rule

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


def test_the_beacon_script_is_readable_by_angie(tmp_path, monkeypatch):
    """Workers run as angie, so a 0600 script is served as Angie's 403."""
    path = tmp_path / "beacon.js"
    path.write_text("old")
    path.chmod(0o600)
    monkeypatch.setattr(get_settings(), "PAGE_PROTECT_BEACON_JS_PATH", str(path))
    policy_agent.write_beacon_js("/*! beacon */")
    assert path.read_text() == "/*! beacon */"
    assert path.stat().st_mode & 0o777 == 0o644
    old = os.umask(0o077)
    try:
        policy_agent.write_beacon_js("/*! beacon 2 */")
    finally:
        os.umask(old)
    assert path.read_text() == "/*! beacon 2 */"
    assert path.stat().st_mode & 0o777 == 0o644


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


# --- Updates of rule sets, which do not wait for an Apply unless there are other changes ---

def _zip(content):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("crs/crs-setup.conf.example", "")
        z.writestr("crs/rules/REQUEST-901-INITIALIZATION.conf", content)
        z.writestr("crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf", content)
    return buffer.getvalue()


def _rules(name):
    return f'SecAction "id:1,phase:1,pass,msg:\'{name}\'"'


@pytest.fixture
def rule_sets(db, client, agent, monkeypatch, tmp_path):
    """A remote rule set and CRS 3, both applied, and newer ones on the servers. → {kind: update it}"""
    for key, name in {"CUSTOM_RULES_DIR": "rule-sets", "CRS_DIR": "crs", "RESP_TRANSFORM_DIR": "transforms"}.items():
        monkeypatch.setattr(get_settings(), key, str(tmp_path / name))
    monkeypatch.setattr(rule_set_downloader, "_refused", {})
    served = {"rules": _rules("old"), "tag": "v3"}

    def get(url, **kwargs):
        release = {"tag_name": served["tag"], "assets": [{"name": "minimal.zip", "browser_download_url": "zip"}]}
        return MagicMock(status_code=200, text=served["rules"], content=_zip(served["tag"]), json=lambda: release)

    monkeypatch.setattr("requests.get", get)
    make_listener(db, backend=make_backend(db, name="one"))
    rule = make_waf_rule(db, name="remote", rule_set="remote", rule_set_url="https://example.com/a.conf")
    rule.rule_set_auto_update = True
    make_waf_rule(db, name="crs", rule_set="crs")
    db.commit()
    rule_set_downloader.download_rule_set(db, rule)
    crs_downloader.download_crs(db)
    assert angie.apply_config(db)["status"] == "ok"

    def scheduled():
        rule.rule_set_last_updated_at = None  # due
        db.commit()
        rule_set_downloader.RuleSetUpdater()._update_due_rules(db)

    def post(path):
        return lambda: client.post(f"/api/v1/waf/{path}")

    served.update(rules=_rules("new") + "\r\n", tag="v4")
    agent.calls.clear()
    return SimpleNamespace(rule=rule, served=served, file=f"rule-sets/policy.{rule.id}.conf", update={
        "scheduled": scheduled, "refresh": post(f"rules/{rule.id}/refresh-rule-set"),
        "crs": post("crs/download"), "crs rollback": post("crs/rollback/1")})


def _on_disk(files, rule_sets):
    where, _, text = files()[rule_sets.file].partition("\n")
    assert where.startswith("# Downloaded for ")
    return text


@pytest.mark.parametrize("kind", ["scheduled", "refresh", "crs"])
def test_a_rule_set_update_reaches_the_agent(db, agent, files, rule_sets, kind):
    """The bundle only has the path of a remote rule set, and the agent skips a bundle that it runs already."""
    before = files()["agent.json"]
    answer = rule_sets.update[kind]()
    assert agent.calls == ["agent", "angie"]
    assert files()["agent.json"] == files()["agent.json.applied"] != before
    assert agent.running == hashlib.sha256(files()["agent.json"].encode()).hexdigest()
    assert get_config_status(db) is False
    if answer:
        assert answer.json()["ok"] and answer.json()["applied"]

    agent.calls.clear()
    if kind != "crs":
        rule_sets.update[kind]()  # nothing new
        assert agent.calls == []


@pytest.mark.parametrize("kind", ["refresh", "crs", "crs rollback"])
def test_a_manual_update_does_not_apply_other_changes(db, agent, files, rule_sets, kind):
    if kind == "crs rollback":
        crs_downloader.download_crs(db)
        agent.calls.clear()
    make_backend(db, name="not-applied")
    db.commit()
    live = files()["agent.json"]
    answer = rule_sets.update[kind]()
    assert answer.json()["ok"] and answer.json()["applied"] is False
    assert agent.calls == [] and files()["agent.json"] == live
    assert get_config_status(db) is True

    assert angie.apply_config(db)["status"] == "ok"
    assert files()["agent.json"] != live


def test_a_scheduled_update_waits_for_the_apply_of_other_changes(db, agent, files, rule_sets):
    make_backend(db, name="not-applied")
    db.commit()
    before = files()
    rule_sets.update["scheduled"]()
    assert agent.calls == [] and files() == before
    assert "not applied" in rule_sets.rule.rule_set_last_error
    assert get_config_status(db) is True

    angie.apply_config(db)
    rule_sets.update["scheduled"]()
    assert _on_disk(files, rule_sets) == _rules("new") + "\n" and rule_sets.rule.rule_set_last_error is None
    assert get_config_status(db) is False


def test_a_new_rule_does_not_go_live_with_its_first_download(db, agent, files, rule_sets):
    rule = make_waf_rule(db, name="not-applied", rule_set="remote", rule_set_url="https://example.com/b.conf")
    db.commit()
    live = files()["agent.json"]
    rule_set_downloader.RuleSetUpdater()._update_due_rules(db)
    assert f"rule-sets/policy.{rule.id}.conf" in files()  # so that the next Apply has the rules
    assert agent.calls == [] and files()["agent.json"] == live
    assert get_config_status(db) is True


@pytest.mark.parametrize("kind", ["scheduled", "refresh", "crs"])
def test_a_refused_rule_set_is_put_back(db, agent, files, rule_sets, kind):
    """A restart of the agent would load the files."""
    before = files()
    agent.verdict = lambda n: "refuse"
    answer = rule_sets.update[kind]()
    after = files()
    if kind == "crs":
        assert answer.status_code == 400 and REASON in answer.json()["detail"]
        assert crs_downloader.get_active_crs_version(db) == "3"
        after = {name: text for name, text in after.items() if not name.startswith("crs/4/")}
    else:
        assert REASON in rule_sets.rule.rule_set_last_error
    if kind == "refresh":
        assert answer.json()["ok"] is False and REASON in answer.json()["error"]
    assert after == before
    assert get_config_status(db) is False  # nothing is left to apply

    agent.calls.clear()
    if kind == "scheduled":
        rule_sets.update[kind]()  # not every five minutes
        assert agent.calls == []
        rule_sets.served["rules"], agent.verdict = _rules("repaired"), lambda n: "accept"
        rule_sets.update[kind]()
        assert _on_disk(files, rule_sets) == _rules("repaired") and rule_sets.rule.rule_set_last_error is None


def test_the_crs_version_that_runs_cannot_be_deleted(db, rule_sets):
    make_backend(db, name="not-applied")
    db.commit()
    crs_downloader.download_crs(db)
    assert crs_downloader.get_active_crs_version(db) == "4"  # it waits, and 3 still runs
    assert crs_downloader.delete_crs_snapshot(db, 1)["ok"] is False
    assert angie.apply_config(db)["status"] == "ok"
    assert crs_downloader.delete_crs_snapshot(db, 1)["ok"] is True
