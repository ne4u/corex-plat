"""Human approvals: stream ingestion, atomic decisions in Valkey, agent
status polling, webhook signing and single-use decision links."""

import hashlib
import hmac
import json
import time

import bcrypt
import pytest
from app.services import agent_approvals as ap


class FakeValkey:
    """Implements the subset of commands the approval service uses; ``eval``
    mirrors ``DECIDE_LUA``."""

    def __init__(self):
        self.hashes: dict[str, dict[str, str]] = {}
        self.stream: list[tuple[str, dict[str, str]]] = []
        self.delivered = 0
        self.acked: list[str] = []
        self.group = False

    # what a data plane does on submit
    def engine_submit(self, aid, *, principal_id, team_id, ttl=600, target="mcp:fs/rm", preview='{"path":"/x"}'):
        now = int(time.time())
        self.hashes[ap.REQUEST_PREFIX + aid] = {
            "status": "pending", "principal_id": str(principal_id), "team_id": str(team_id),
            "chain": "alice > bot", "plane": "mcp", "target": target, "args_hash": "h" * 64,
            "preview": preview, "reason": "scope fs:admin requires approval",
            "exp": str(now + ttl), "uses": "1", "created": str(now),
        }
        self.stream.append((f"{len(self.stream) + 1}-0", {"id": aid}))

    def engine_consume(self, aid):
        h = self.hashes[ap.REQUEST_PREFIX + aid]
        assert h["status"] == "approved"
        h["uses"] = "0"
        h["status"] = "consumed"

    def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    def xgroup_create(self, stream, group, id="0", mkstream=False):
        if self.group:
            raise Exception("BUSYGROUP Consumer Group name already exists")
        self.group = True

    def xreadgroup(self, group, consumer, streams, count=None):
        new = self.stream[self.delivered :]
        self.delivered = len(self.stream)
        return [(ap.STREAM_KEY, new)] if new else []

    def xautoclaim(self, stream, group, consumer, min_idle_time, start_id, count=None):
        pending = [e for e in self.stream[: self.delivered] if e[0] not in self.acked]
        return ["0-0", pending, []]

    def xack(self, stream, group, *ids):
        self.acked.extend(ids)

    def eval(self, script, numkeys, key, status, approver, now):
        assert script == ap.DECIDE_LUA
        h = self.hashes.get(key)
        if not h:
            return ["missing"]
        exp = int(h.get("exp", "0"))
        if h["status"] == "pending" and 0 < exp < int(now):
            h["status"] = "expired"
            return ["expired"]
        if h["status"] != "pending":
            return [h["status"]]
        h.update({"status": status, "approver": approver, "decided": str(now)})
        return ["ok"]


@pytest.fixture
def fake(monkeypatch):
    f = FakeValkey()
    monkeypatch.setattr(ap, "_client", lambda: f)
    return f


@pytest.fixture(autouse=True)
def _no_bundle_write(monkeypatch):
    monkeypatch.setattr("app.services.mcp_config.write_config_bundle", lambda db: "")


def _team(db, slug="appr"):
    from app.models.models import Team

    team = Team(name=slug, slug=slug)
    db.add(team)
    db.commit()
    return team


def _pat(db, team, name="bot"):
    from app.models.mcp import AgentIdentity

    token = f"mcp_{name}.s3cret"
    ident = AgentIdentity(
        team_id=team.id, name=name, subject=name, kind="pat", pat_prefix=f"mcp_{name}",
        pat_hash=bcrypt.hashpw(token.encode(), bcrypt.gensalt(4)).decode(), enabled=True,
    )
    db.add(ident)
    db.commit()
    return ident, token


AID = "apr_0123456789abcdef0123"
AID2 = "apr_00000000000000000002"


def test_stream_ingest_is_idempotent_and_acks(db, fake):
    team = _team(db)
    fake.engine_submit(AID, principal_id=5, team_id=team.id)
    created = ap.ingest(db)
    assert [r.id for r in created] == [AID]
    assert fake.acked == ["1-0"]
    row = db.get(ap.ApprovalRequest, AID)
    assert row.status == "pending" and row.identity_id == 5 and row.plane == "mcp"
    assert row.principal_chain == "alice > bot"
    assert ap.ingest(db) == []
    # A redelivered id updates in place, it does not duplicate.
    fake.stream.append(("2-0", {"id": AID}))
    assert ap.ingest(db) == []
    assert db.query(ap.ApprovalRequest).count() == 1
    # Garbage ids never become keys.
    fake.stream.append(("3-0", {"id": "apr_../../x"}))
    assert ap.ingest(db) == []


def test_approve_flow_and_consumption_sync(client, db, fake):
    team = _team(db)
    fake.engine_submit(AID, principal_id=5, team_id=team.id)

    rows = client.get("/api/v1/agents/approvals", params={"status": "pending"}).json()
    assert [r["id"] for r in rows] == [AID]
    assert rows[0]["args_preview"] == '{"path":"/x"}'

    r = client.post(f"/api/v1/agents/approvals/{AID}/approve", json={"note": "ok for prod"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "approved" and r.json()["approver"] == "test-admin"
    assert fake.hashes[ap.REQUEST_PREFIX + AID]["status"] == "approved"

    # Deciding twice is a conflict, not a flip.
    r = client.post(f"/api/v1/agents/approvals/{AID}/deny")
    assert r.status_code == 409
    assert fake.hashes[ap.REQUEST_PREFIX + AID]["status"] == "approved"

    fake.engine_consume(AID)
    ap.refresh_open(db)
    assert db.get(ap.ApprovalRequest, AID).status == "consumed"


def test_deny_expired_and_missing(client, db, fake):
    team = _team(db)
    fake.engine_submit(AID, principal_id=5, team_id=team.id)
    assert client.post(f"/api/v1/agents/approvals/{AID}/deny").json()["status"] == "denied"

    fake.engine_submit(AID2, principal_id=5, team_id=team.id, ttl=-5)
    r = client.post(f"/api/v1/agents/approvals/{AID2}/approve")
    assert r.status_code == 409
    assert fake.hashes[ap.REQUEST_PREFIX + AID2]["status"] == "expired"

    assert client.post("/api/v1/agents/approvals/apr_ffff/approve").status_code == 404
    assert client.post("/api/v1/agents/approvals/not-an-id/approve").status_code == 404


def test_decisions_fail_closed_without_valkey(client, db, monkeypatch):
    monkeypatch.setattr(ap, "_client", lambda: None)
    team = _team(db)
    db.add(ap.ApprovalRequest(id=AID, team_id=team.id, status="pending"))
    db.commit()
    r = client.post(f"/api/v1/agents/approvals/{AID}/approve")
    assert r.status_code == 503
    assert db.get(ap.ApprovalRequest, AID).status == "pending"


def test_agent_polls_its_own_request_only(client, db, fake):
    from app.api.v1.agents import optional_user
    from app.main import app

    team = _team(db)
    bot, bot_tok = _pat(db, team, "bot")
    _, other_tok = _pat(db, team, "other")
    fake.engine_submit(AID, principal_id=bot.id, team_id=team.id)

    app.dependency_overrides[optional_user] = lambda: None
    r = client.get(f"/api/v1/agents/approvals/{AID}", headers={"Authorization": f"Bearer {bot_tok}"})
    assert r.status_code == 200, r.text
    assert r.json() == {
        "id": AID,
        "status": "pending",
        "reason": "scope fs:admin requires approval",
        "expires_at": r.json()["expires_at"],
    }
    assert "args_preview" not in r.json()
    r = client.get(f"/api/v1/agents/approvals/{AID}", headers={"Authorization": f"Bearer {other_tok}"})
    assert r.status_code == 404
    assert client.get(f"/api/v1/agents/approvals/{AID}").status_code == 401


def test_webhook_signed_and_links_single_use(client, db, fake, monkeypatch):
    from app.services.ai_secrets import store_secret
    from app.services.settings import set_setting

    team = _team(db)
    set_setting(db, "agent_approval_webhook_url", "https://hooks.example.com/corex")
    set_setting(db, "agent_approval_webhook_secret", store_secret("whsec"))
    set_setting(db, "agent_approval_link_base_url", "https://corex.example.com/")
    db.commit()
    monkeypatch.setattr("app.services.mcp_upstream.ssrf.is_url_safe", lambda url: (True, ""))

    sent = []

    class _Resp:
        status_code = 204

    def _post(url, content, headers, timeout, follow_redirects):
        sent.append((url, content, headers))
        return _Resp()

    monkeypatch.setattr("httpx.post", _post)
    fake.engine_submit(AID, principal_id=5, team_id=team.id, preview='{"password":"[redacted]"}')
    ap.ingest(db)

    assert len(sent) == 1
    url, body, headers = sent[0]
    assert url == "https://hooks.example.com/corex"
    expected = hmac.new(b"whsec", headers["X-Corex-Timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
    assert headers["X-Corex-Signature"] == f"sha256={expected}"
    payload = json.loads(body)
    assert payload["event"] == "approval.requested"
    assert payload["approval"]["id"] == AID
    approve = payload["actions"]["approve"]
    assert approve["url"] == "https://corex.example.com/api/v1/agents/approvals/decide"
    assert approve["method"] == "POST"

    # A link for one action cannot be replayed, and a forged one is refused.
    r = client.post("/api/v1/agents/approvals/decide", json={"token": approve["token"]})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "approved" and r.json()["approver"] == "webhook-link"
    r = client.post("/api/v1/agents/approvals/decide", json={"token": approve["token"]})
    assert r.status_code == 400
    r = client.post("/api/v1/agents/approvals/decide", json={"token": payload["actions"]["deny"]["token"]})
    assert r.status_code == 409
    body_part, sig = approve["token"].split(".", 1)
    assert client.post("/api/v1/agents/approvals/decide", json={"token": f"{body_part}.{sig[:-2]}xx"}).status_code == 400
    # Tokens are accepted in the body only, never in a loggable URL.
    assert client.post("/api/v1/agents/approvals/decide", params={"token": approve["token"]}).status_code == 422
    assert client.get("/api/v1/agents/approvals/decide").status_code in (401, 404, 405)


def test_decision_link_survives_a_failed_decision(client, db, fake, monkeypatch):
    team = _team(db)
    fake.engine_submit(AID, principal_id=5, team_id=team.id)
    token = ap.issue_link(AID, "approve", 600)
    monkeypatch.setattr(ap, "_client", lambda: None)
    assert client.post("/api/v1/agents/approvals/decide", json={"token": token}).status_code == 503
    monkeypatch.setattr(ap, "_client", lambda: fake)
    r = client.post("/api/v1/agents/approvals/decide", json={"token": token})
    assert r.status_code == 200, r.text
    assert client.post("/api/v1/agents/approvals/decide", json={"token": token}).status_code == 400


def test_stream_entries_of_a_crashed_worker_are_reclaimed(db, fake):
    team = _team(db)
    fake.engine_submit(AID, principal_id=5, team_id=team.id)
    fake.delivered = len(fake.stream)  # read by a worker that died before XACK
    created = ap.ingest(db)
    assert [r.id for r in created] == [AID]
    assert fake.acked == ["1-0"]


def test_settings_accept_link_base_url(client, db):
    r = client.put("/api/v1/agents/settings", json={"approval_link_base_url": "ftp://x"})
    assert r.status_code == 422
    r = client.put("/api/v1/agents/settings", json={"approval_link_base_url": "https://corex.example.com"})
    assert r.status_code == 200
    assert r.json()["approval_link_base_url"] == "https://corex.example.com"
