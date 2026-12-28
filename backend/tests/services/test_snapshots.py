"""Rollback and revert bring back the configuration, not the state of the system:
the snapshot history and logs used to lose everything newer than the snapshot."""

import io
import json
import secrets
import zipfile
from pathlib import Path

import bcrypt
import pytest
from app.core.config import get_settings
from app.core.database import Base
from app.models.agent_governance import AgentEvent, ApprovalRequest
from app.models.auth import Setting, User, UserPreference
from app.models.business_logic import LogicEvent
from app.models.mcp import AgentIdentity, Team, UserTeam
from app.models.models import AuditEvent, Backend, ConfigSnapshot, Server, WafException, WafRule, WafRuleVersion
from app.services import agent_tokens, angie, backup, policy_agent, snapshots, waf_before_limits
from app.services.config import list_config_snapshots
from app.services.settings import get_setting, set_setting
from tests.factories import make_backend, make_server, make_waf_exception, make_waf_rule


@pytest.fixture
def apply(db, tmp_path, monkeypatch):
    """Applies with real files. Each one adds a backend called like its comment."""
    for key, name in {"ANGIE_CONFIG_PATH": "angie.conf", "POLICY_AGENT_CONFIG_PATH": "agent.json",
                      "SECURITY_LISTS_DIR": "lists"}.items():
        monkeypatch.setattr(get_settings(), key, str(tmp_path / name))
    monkeypatch.setattr(angie, "validate_config_text", lambda text: (True, ""))
    monkeypatch.setattr(angie, "reload_angie", lambda **kw: {"status": "ok", "message": "ok"})

    def run(*names):
        for name in names:
            make_backend(db, name=name)
            db.commit()
            angie.write_config(db, comment=name)
    return run


def _history(db):
    return [s.comment for s in db.query(ConfigSnapshot).order_by(ConfigSnapshot.id)]


def _backends(db):
    return [b.name for b in db.query(Backend).order_by(Backend.id)]


def _id(db, comment):
    return db.query(ConfigSnapshot.id).filter(ConfigSnapshot.comment == comment).scalar()


def test_rollback_keeps_the_history_and_can_be_undone(db, apply):
    apply("one", "two", "three")
    first, last = _id(db, "one"), _id(db, "three")

    angie.rollback_to_snapshot(db, first)
    assert _backends(db) == ["one"]
    assert _history(db) == ["one", "two", "three", f"Rollback to snapshot {first}"]

    angie.rollback_to_snapshot(db, last)
    assert _backends(db) == ["one", "two", "three"]
    assert _history(db)[3:] == [f"Rollback to snapshot {first}", f"Rollback to snapshot {last}"]


def test_revert_keeps_the_history(db, apply):
    apply("one", "two")
    make_backend(db, name="not applied")
    db.commit()

    angie.revert_to_applied_config(db)

    assert _backends(db) == ["one", "two"]
    assert _history(db) == ["one", "two", None]


def test_snapshots_from_before_the_fix(db, apply):
    """Their files contain the history and the logs of their time."""
    apply("one", "two")
    path = Path(db.get(ConfigSnapshot, _id(db, "one")).snapshot_path)
    content = json.loads(path.read_text())
    assert "config_snapshots" not in content
    path.write_text(json.dumps({**content, "config_snapshots": [], "agent_events": [{"id": 9}]}))

    angie.rollback_to_snapshot(db, _id(db, "one"))

    assert _history(db)[:2] == ["one", "two"]
    assert db.query(AgentEvent).count() == 0


def test_rollback_keeps_logs(db, apply):
    apply("one", "two")
    last = _id(db, "two")
    db.add_all([AgentEvent(), LogicEvent(), ApprovalRequest(id="apr_1"),
                AuditEvent(action="create", method="POST", path="/", snapshot_id=last)])
    db.commit()

    angie.rollback_to_snapshot(db, _id(db, "one"))

    assert [db.query(m).count() for m in (AgentEvent, LogicEvent, ApprovalRequest)] == [1, 1, 1]
    assert db.query(AuditEvent.snapshot_id).scalar() == last


def test_rollback_keeps_the_size_of_the_history(db, apply):
    """The old limit would delete the newest snapshots that it did not know."""
    set_setting(db, "max_snapshots", "1")
    apply("one")
    set_setting(db, "max_snapshots", "10")
    apply("two", "three")

    angie.rollback_to_snapshot(db, _id(db, "one"))

    assert get_setting(db, "max_snapshots") == "10"
    assert all(s.snapshot_path and Path(s.snapshot_path).exists() for s in db.query(ConfigSnapshot))


@pytest.mark.parametrize("failure", ["refused by angie -t", "rejected on reload"])
def test_a_failed_rollback_does_not_forget_the_last_apply(db, apply, monkeypatch, failure):
    """The audit log would show changes as pending that Angie already uses."""
    apply("one", "two", "three")

    def state():
        return get_setting(db, "last_applied_at"), policy_agent.current_bundle_version(db), _history(db)
    before = state()
    if failure == "rejected on reload":
        monkeypatch.setattr(angie, "reload_angie", lambda **kw: {"status": "error", "rejected": True, "message": ""})
        monkeypatch.setattr("app.services.runtime.get_runtime", lambda: type("R", (), {"reload_agent": bool})())
        assert angie.rollback_to_snapshot(db, _id(db, "one"))["rejected"]
    else:
        monkeypatch.setattr(angie, "validate_config_text", lambda text: (False, "no"))
        with pytest.raises(ValueError, match="failed validation"):
            angie.rollback_to_snapshot(db, _id(db, "one"))

    assert state() == before


@pytest.mark.parametrize("restore", ["rollback", "revert"])
def test_a_retired_signing_key_does_not_come_back(db, apply, monkeypatch, restore):
    """It may have leaked. The new key was no longer published either, so agent
    tokens signed with it stopped working."""
    retired = agent_tokens.ensure_issuer_key(db)["kid"]
    apply("one")
    new = agent_tokens.rotate_issuer_key(db)["kid"]
    # Other processes can use the keys as soon as the old configuration is saved.
    seen = []
    monkeypatch.setattr(snapshots, "_reset_sequences",
                        lambda db, _: seen.append(agent_tokens.ensure_issuer_key(db)["kid"]))

    if restore == "rollback":
        angie.rollback_to_snapshot(db, _id(db, "one"))
    else:
        angie.revert_to_applied_config(db)

    assert seen == [new]
    assert agent_tokens.ensure_issuer_key(db)["kid"] == new
    # Tokens from just before the rotation stay valid until they expire.
    assert [k["kid"] for k in agent_tokens.public_jwks(db)["keys"]] == [new, retired]


@pytest.mark.parametrize("restore", ["rollback", "revert", "backup"])
def test_slow_starts_from_when_they_were_in_milliseconds(db, apply, restore):
    """"Discard changes" right after the update brought them back."""
    backend = make_backend(db, name="app")
    for i, saved in enumerate([None, 30, 900, 950, 30_000, 7_200_000]):
        make_server(db, backend.id, name=f"s{i}").slowstart = saved
    apply("one")
    export = Path(backup.create_export(db)[0])
    archive = export.read_bytes()
    export.unlink()
    db.query(Server).update({"slowstart": 1})
    db.commit()

    if restore == "rollback":
        angie.rollback_to_snapshot(db, _id(db, "one"))
    elif restore == "revert":
        angie.revert_to_applied_config(db)
    else:
        backup.restore_export(db, archive, apply_config=False)

    assert [s.slowstart for s in db.query(Server).order_by(Server.name)] == [None, 30, 900, 1, 30, 900]


@pytest.mark.parametrize("restore", ["rollback", "revert", "backup"])
@pytest.mark.parametrize("old", [True, False])
def test_waf_limits_from_before_they_worked(db, apply, restore, old):
    """"Discard changes" right after the update switched the WAF off for these."""
    make_waf_rule(db, name="shop", path_pattern="/api")
    ex = make_waf_exception(db, name="office", condition_variable="REMOTE_ADDR", condition_value="198.51.100.0/24")
    ex.condition_operator = "ipMatch"
    apply("one")
    export = Path(backup.create_export(db)[0])
    archive = export.read_bytes()
    export.unlink()
    if old:
        for path in {snapshots._snapshot_path(), db.get(ConfigSnapshot, _id(db, "one")).snapshot_path}:
            saved = json.loads(Path(path).read_text())
            del saved[waf_before_limits.MARK]
            Path(path).write_text(json.dumps(saved))
        archive = _without_mark(archive)

    if restore == "rollback":
        angie.rollback_to_snapshot(db, _id(db, "one"))
    elif restore == "revert":
        angie.revert_to_applied_config(db)
    else:
        backup.restore_export(db, archive, apply_config=False)

    assert db.query(WafRule).one().path_pattern == (None if old else "/api")
    assert db.query(WafException).one().condition_value == (None if old else "198.51.100.0/24")
    limited = [v.snapshot["path_pattern"] for v in db.query(WafRuleVersion)]
    assert limited == (["/api"] if old else [])


@pytest.mark.parametrize("restore", ["rollback", "revert"])
def test_saved_versions_of_waf_policies_are_kept(db, apply, restore):
    """They are there to go back to, and "Discard changes" deleted all of them."""
    def save(rule, version):
        db.add(WafRuleVersion(waf_rule_id=rule.id, version=version, snapshot={"name": rule.name}, created_by="ann"))
        db.commit()

    rule = make_waf_rule(db, name="shop")
    save(rule, "before")
    apply("one")
    save(rule, "after")
    save(make_waf_rule(db, name="not applied"), "gone with its policy")
    before = {v.id: (v.waf_rule_id, v.version, v.created_at) for v in db.query(WafRuleVersion).filter_by(waf_rule_id=rule.id)}

    if restore == "rollback":
        angie.rollback_to_snapshot(db, _id(db, "one"))
    else:
        angie.revert_to_applied_config(db)

    assert {v.id: (v.waf_rule_id, v.version, v.created_at) for v in db.query(WafRuleVersion)} == before
    assert len(before) == 2
    save(db.query(WafRule).one(), "next")
    # Doing it again adds none.
    angie.revert_to_applied_config(db)
    assert db.query(WafRuleVersion).count() == 3


def test_a_policy_with_the_id_of_another_does_not_get_its_versions(db, apply):
    """SQLite uses the ID of a deleted row again."""
    rule = make_waf_rule(db, name="shop")
    apply("one")
    rule_id = rule.id
    db.delete(rule)
    db.commit()
    other = make_waf_rule(db, name="other")
    assert other.id == rule_id
    db.add(WafRuleVersion(waf_rule_id=other.id, version="of other", snapshot={}))
    db.commit()
    angie.revert_to_applied_config(db)
    assert db.query(WafRule).one().name == "shop"
    assert db.query(WafRuleVersion).count() == 0


def _without_mark(archive):
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(archive)) as zf, zipfile.ZipFile(out, "w") as new:
        for name in zf.namelist():
            data = zf.read(name)
            if name == "db.json":
                saved = json.loads(data)
                assert saved.pop(waf_before_limits.MARK) is True
                data = json.dumps(saved).encode()
            new.writestr(name, data)
    return out.getvalue()


def _agent(db, name, **kw):
    team = db.query(Team).first() or Team(name="t", slug="t")
    db.add(team)
    db.flush()
    agent = AgentIdentity(team_id=team.id, name=name, kind="pat", **kw)
    db.add(agent)
    db.commit()
    return agent.id


def _new_token(db, agent_id):
    """What the API does when it issues a token, which replaces the last one."""
    prefix = f"mcp_{secrets.token_hex(4)}"
    token = f"{prefix}.secret"
    agent = db.get(AgentIdentity, agent_id)
    agent.pat_prefix, agent.pat_hash = prefix, bcrypt.hashpw(token.encode(), bcrypt.gensalt(4)).decode()
    db.commit()
    return token


def _agent_with(db, token):
    agent = agent_tokens._pat_identity(db, token)
    return agent and agent.name


@pytest.mark.parametrize("restore", ["rollback", "revert"])
def test_a_replaced_agent_token_does_not_come_back(db, apply, restore):
    agent_id = _agent(db, "bot")
    replaced = _new_token(db, agent_id)
    apply("one")
    token = _new_token(db, agent_id)
    db.get(AgentIdentity, agent_id).name = "renamed"
    db.commit()

    if restore == "rollback":
        apply("two")
        angie.rollback_to_snapshot(db, _id(db, "one"))
    else:
        angie.revert_to_applied_config(db)

    assert _agent_with(db, replaced) is None
    assert _agent_with(db, token) == "bot"  # the rest of the agent is restored


def test_a_deleted_agent_comes_back_without_its_token(db, apply):
    agent_id = _agent(db, "bot")
    token = _new_token(db, agent_id)
    apply("one")
    db.delete(db.get(AgentIdentity, agent_id))
    db.commit()
    # Without AUTOINCREMENT, SQLite gives the ID to the next agent
    other = _new_token(db, _agent(db, "other", id=agent_id))
    apply("two")

    angie.rollback_to_snapshot(db, _id(db, "one"))

    assert [(a.name, a.pat_hash, a.pat_prefix) for a in db.query(AgentIdentity)] == [("bot", None, None)]
    # Else the other agent's token would now have the rights of this one
    assert _agent_with(db, token) is None and _agent_with(db, other) is None


def _secrets_in(bundle_text):
    found = []

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in policy_agent.BUNDLE_SECRET_KEYS and isinstance(item, str) and item:
                    found.append(item)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
    walk(json.loads(bundle_text))
    return found


def test_the_history_does_not_show_credentials(db, apply, monkeypatch, tmp_path):
    """Every user can read it."""
    monkeypatch.setattr(policy_agent, "_valkey_url", lambda: "valkey://default:hunter2@valkey:6379/0")
    _new_token(db, _agent(db, "bot"))
    apply("one", "two")
    bundle = (tmp_path / "agent.json").read_text()
    credentials = [*_secrets_in(bundle), "hunter2"]
    assert len(credentials) > 2 and all(c in bundle for c in credentials)

    stored = [diff for (diff,) in db.query(ConfigSnapshot.diff)]
    assert '"token": "********"' in stored[0]
    assert not [c for c in credentials if c in "".join(stored)]


def test_credentials_in_older_history_entries_are_hidden(db, apply):
    old = ('--- policy-agent.json ---\n@@ -1,4 +1,5 @@\n {\n-      "token": "a\\"b1",\n+      "token": "b2",\n'
           '   "password": "b3"\n+  "jwt_secret": null,\n+  "url": "valkey://u:b4@valkey:6379/0",\n+  "name": "kept"')
    db.add(ConfigSnapshot(diff=old, snapshot_path=""))
    db.commit()

    shown = list_config_snapshots(db)[0].diff
    exported = backup._serialize_db(db, include_secrets=False, include_metrics=False)["config_snapshots"][0]["diff"]

    assert shown == exported == (
        '--- policy-agent.json ---\n@@ -1,4 +1,5 @@\n {\n-      "token": "********",\n+      "token": "********",\n'
        '   "password": "********"\n+  "jwt_secret": null,\n+  "url": "valkey://********@valkey:6379/0",\n+  "name": "kept"')
    assert db.query(ConfigSnapshot.diff).scalar() == old
    full = backup._serialize_db(db, include_secrets=True, include_metrics=False)
    assert full["config_snapshots"][0]["diff"] == old


def test_kept_settings_do_not_take_the_place_of_others(db, apply):
    """The snapshot can use the ID that a kept setting has now."""
    set_setting(db, "crowdsec_enabled", "true")
    apply("one")
    agent_tokens.ensure_issuer_key(db)
    kept_id = db.query(Setting.id).filter(Setting.key == "agent_issuer_keys").scalar()
    path = Path(db.get(ConfigSnapshot, _id(db, "one")).snapshot_path)
    content = json.loads(path.read_text())
    next(r for r in content["settings"] if r["key"] == "crowdsec_enabled")["id"] = kept_id
    path.write_text(json.dumps(content))
    key = agent_tokens.ensure_issuer_key(db)["kid"]

    angie.rollback_to_snapshot(db, _id(db, "one"))

    assert get_setting(db, "crowdsec_enabled") == "true"
    assert agent_tokens.ensure_issuer_key(db)["kid"] == key
    set_setting(db, "a new setting", "x")
    assert db.query(Setting.id).distinct().count() == db.query(Setting).count()


def test_a_pruned_snapshot_is_not_restored(db, apply):
    """It has no file any more. The last applied one was restored instead."""
    set_setting(db, "max_snapshots", "1")
    apply("one", "two")
    make_backend(db, name="not applied")
    db.commit()

    with pytest.raises(ValueError, match="only kept as a history entry"):
        angie.rollback_to_snapshot(db, _id(db, "one"))

    assert _backends(db) == ["one", "two", "not applied"]


def test_new_applies_after_a_rollback_get_new_ids(db, apply):
    apply("one", "two")
    angie.rollback_to_snapshot(db, _id(db, "one"))
    apply("three")
    ids = [i for (i,) in db.query(ConfigSnapshot.id).order_by(ConfigSnapshot.created_at)]
    assert ids == sorted(set(ids)) and len(ids) == 4


def test_users_that_were_deleted_since(db, apply):
    """PostgreSQL refused the whole rollback, because their rows came back."""
    team = Team(name="t", slug="t")
    stays, goes = User(username="stays", hashed_password="x"), User(username="goes", hashed_password="x")
    db.add_all([team, stays, goes])
    db.flush()
    db.add_all([UserTeam(user_id=u.id, team_id=team.id) for u in (stays, goes)])
    db.add(UserPreference(user_id=stays.id, theme="light"))
    apply("one", "two")
    db.query(UserTeam).delete()
    db.delete(goes)
    db.query(UserPreference).update({"theme": "dark"})
    db.commit()

    angie.rollback_to_snapshot(db, _id(db, "one"))

    assert [m.user_id for m in db.query(UserTeam)] == [stays.id]
    assert [p.theme for p in db.query(UserPreference)] == ["dark"]


def test_a_full_export_still_contains_the_history(db, apply):
    apply("one")
    with zipfile.ZipFile(io.BytesIO(), "w") as zf:
        backup._stream_db_json_to_zip(zf, db, include_secrets=False, include_metrics=False)
        with zf.open("db.json") as f:
            assert [row["comment"] for row in json.load(f)["config_snapshots"]] == ["one"]


def test_log_tables_do_not_depend_on_the_configuration():
    """Excluded rows with a required link to the configuration are deleted on
    every rollback, so nothing that has to be kept may have one."""
    for name in (
        "config_snapshots", "agent_events", "logic_events", "approval_requests", "credential_revocations", "user_preferences",
        "dns_nameserver_changes",
    ):
        assert name in snapshots._SNAPSHOT_EXCLUDED
        assert {fk.column.table.name for fk in Base.metadata.tables[name].foreign_keys} <= {"users"}
