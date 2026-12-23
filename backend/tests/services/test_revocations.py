"""Revocations survive an outage of Valkey and the loss of its data."""

import json
from datetime import timedelta

import pytest
from app.api.v1 import mcp as mcp_api
from app.core.security import create_access_token
from app.models.agent_governance import CredentialRevocation
from app.models.base import utcnow
from app.models.mcp import AgentIdentity, Team
from app.models.models import User
from app.services import revocations
from app.services.agent_governance import _marker_revokes, credential_revoked


class FakeValkey:
    def __init__(self):
        self.data = {}
        self.down = False

    def _check(self):
        if self.down:
            raise ConnectionError("valkey down")

    def get(self, key):
        self._check()
        return self.data.get(key)

    def mget(self, keys):
        self._check()
        return [self.data.get(k) for k in keys]

    def set(self, key, value):
        self._check()
        self.data[key] = value

    def delete(self, *keys):
        self._check()
        for key in keys:
            self.data.pop(key, None)

    def scan_iter(self, match, count):
        self._check()
        return [k for k in self.data if k.startswith(match.removesuffix("*"))]


@pytest.fixture
def valkey(monkeypatch):
    fake = FakeValkey()
    monkeypatch.setattr(mcp_api, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(mcp_api, "write_config_bundle", lambda db: "")
    return fake


@pytest.fixture
def identity(db):
    team = Team(name="t", slug="t")
    db.add(team)
    db.flush()
    ident = AgentIdentity(team_id=team.id, name="bot", kind="pat", pat_prefix="mcp_one", enabled=True)
    db.add(ident)
    db.commit()
    return ident.id


def _save(db, iid, prefix):
    revocations.save_identity(db, iid, prefix)
    db.commit()


def test_revoke_reports_that_valkey_is_down_and_catches_up(client, db, valkey, identity):
    valkey.down = True
    r = client.post(f"/api/v1/mcp/identities/{identity}/revoke")
    assert r.status_code == 503 and "saved" in r.json()["detail"]

    valkey.down = False
    assert revocations.sync(db, valkey) == 1
    assert credential_revoked(valkey, [identity], pat_prefix="mcp_one")
    assert revocations.sync(db, valkey) == 0
    assert client.post(f"/api/v1/mcp/identities/{identity}/revoke").status_code == 200


def test_revoke_without_a_client_is_reported(client, db, valkey, identity, monkeypatch):
    monkeypatch.setattr(mcp_api, "get_valkey_client", lambda: None)
    assert client.post(f"/api/v1/mcp/identities/{identity}/revoke").status_code == 503
    assert revocations.identities_revoked(db, [identity], pat_prefix="mcp_one")


def test_revoke_deletes_the_sessions_of_the_identity(client, valkey, identity):
    valkey.data["mcp:gw:sess:a"] = json.dumps({"identity_id": identity})
    valkey.data["mcp:gw:sess:b"] = json.dumps({"identity_id": identity + 1})
    assert client.post(f"/api/v1/mcp/identities/{identity}/revoke").status_code == 200
    assert "mcp:gw:sess:a" not in valkey.data and "mcp:gw:sess:b" in valkey.data


@pytest.mark.parametrize("change", ["disable", "delete", "rotate"])
def test_other_changes_succeed_and_are_published_later(client, db, valkey, identity, change):
    valkey.down = True
    url = f"/api/v1/mcp/identities/{identity}"
    if change == "disable":
        r = client.put(url, json={"enabled": False})
    elif change == "delete":
        r = client.delete(url)
    else:
        r = client.post(f"{url}/tokens")
        assert r.json()["pat"].startswith("mcp_")
    assert r.status_code == 200, r.text

    valkey.down = False
    revocations.sync(db, valkey)
    assert credential_revoked(valkey, [identity], pat_prefix="mcp_one")


def test_sync_restores_what_valkey_lost(db, valkey):
    for iid in range(1, 4):
        _save(db, iid, f"mcp_{iid}")
    assert revocations.sync(db, valkey) == 3
    before = dict(valkey.data)
    valkey.data.clear()
    assert revocations.sync(db, valkey) == 3
    assert valkey.data == before
    del valkey.data["mcp:gw:rev:identity:2"]
    assert revocations.sync(db, valkey) == 1
    assert valkey.data == before


def test_an_older_marker_in_valkey_is_replaced(db, valkey):
    _save(db, 1, "mcp_a")
    revocations.publish_identity(db, valkey, 1)
    _save(db, 1, "mcp_b")
    assert revocations.sync(db, valkey) == 1
    marker = valkey.data["cx:gov:rev:identity:1"]
    assert json.loads(marker)["pat_prefix"] == "mcp_b"
    assert _marker_revokes(marker, None, "mcp_a") and _marker_revokes(marker, None, "mcp_b")


def test_markers_from_before_are_imported(db, valkey):
    old = json.dumps({"ts": 1000.5, "pat_prefix": "mcp_old", "pat_prefixes": ["mcp_older", "mcp_old"]})
    valkey.data = {"cx:gov:rev:identity:1": old, "mcp:gw:rev:identity:2": "1700000000.5", "cx:gov:rev:jti:3": "1"}
    assert revocations.import_from_valkey(db, valkey) == 2
    assert revocations.import_from_valkey(db, valkey) == 0
    valkey.data.clear()
    revocations.sync(db, valkey)
    assert valkey.data["cx:gov:rev:identity:1"] == old
    assert credential_revoked(valkey, [2], token_iat=1_700_000_000)
    assert not credential_revoked(valkey, [2], token_iat=1_700_000_001)


def test_a_new_revocation_keeps_tokens_that_only_valkey_knew(db, valkey):
    valkey.data["cx:gov:rev:identity:1"] = json.dumps({"ts": 1000.5, "pat_prefix": "mcp_a", "pat_prefixes": ["mcp_a"]})
    _save(db, 1, "mcp_b")
    revocations.publish_identity(db, valkey, 1)
    valkey.data.clear()
    revocations.sync(db, valkey)
    marker = json.loads(valkey.data["cx:gov:rev:identity:1"])
    assert marker["pat_prefixes"] == ["mcp_a", "mcp_b"] and marker["pat_prefix"] == "mcp_b"


def test_logout_holds_without_valkey(client, db, monkeypatch):
    from app.core.dependencies import get_current_user
    from app.main import app

    monkeypatch.setattr("app.core.valkey_client._get_client", lambda: None)
    app.dependency_overrides.pop(get_current_user)
    db.add(User(username="alice", role="operator", hashed_password="x"))
    db.commit()
    token = create_access_token({"sub": "alice"})
    headers = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
    r = client.get("/api/v1/auth/me", headers=headers)
    assert r.status_code == 401 and "revoked" in r.json()["detail"]
    assert token not in db.query(CredentialRevocation.key).scalar()


def test_only_expired_sessions_are_pruned(db):
    revocations.revoke_token(db, "live", 60)
    db.add(CredentialRevocation(key="token:old", expires_at=utcnow() - timedelta(seconds=1)))
    _save(db, 1, None)
    revocations.prune(db)
    assert db.query(CredentialRevocation).count() == 2
    assert revocations.token_revoked(db, "live")


def test_a_backup_restore_adds_revocations_but_removes_none(db):
    from app.services.backup import _restore_db_from_snapshot, _serialize_row

    table = CredentialRevocation.__table__

    def saved():
        return {r["key"]: _serialize_row(r, table) for r in db.execute(table.select()).mappings()}

    revocations.save_identity(db, 1, "old-pat")
    revocations.save_identity(db, 2)
    db.commit()
    backup = saved()

    db.execute(table.delete().where(table.c.key == "identity:2"))
    revocations.save_identity(db, 1, "new-pat")
    revocations.save_identity(db, 3)
    db.commit()
    revocations.revoke_token(db, "session", 60)
    newer = saved()

    _restore_db_from_snapshot(db, {table.name: list(backup.values())})
    after = saved()
    assert set(after) == set(newer) | {"identity:2"}
    assert after["identity:3"] == newer["identity:3"]
    marker = json.loads(after["identity:1"]["marker"])
    assert marker["ts"] == json.loads(newer["identity:1"]["marker"])["ts"]
    assert set(marker["pat_prefixes"]) == {"old-pat", "new-pat"}
    assert revocations.token_revoked(db, "session")
