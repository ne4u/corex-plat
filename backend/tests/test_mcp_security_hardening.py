"""Focused backend companion tests for the mcp-gateway-rs hardening branch."""

import json

import pytest
from app.models.security import (
    AsnList,
    AsnListEntry,
    NetworkList,
    NetworkListEntry,
    PatternList,
    PatternListEntry,
)


def test_bundle_signature_uses_hkdf_canonical_format(monkeypatch):
    from app.services import mcp_config
    from app.services.mcp_secrets import canonical_bundle_json, verify_bundle_sig_aesgcm

    monkeypatch.setattr(mcp_config.settings, "MCP_SECRETS_KEY", "test-signing-key")
    bundle = {"servers": [], "nested": {"b": 2, "a": 1}}
    signed = mcp_config._sign_bundle(dict(bundle))

    assert "_sig" in signed
    assert "_signature" not in signed
    assert verify_bundle_sig_aesgcm(canonical_bundle_json(signed), signed["_sig"])

    tampered = dict(signed)
    tampered["servers"] = [{"id": 1}]
    assert not verify_bundle_sig_aesgcm(canonical_bundle_json(tampered), signed["_sig"])


def test_security_lists_included_in_bundle(db, monkeypatch):
    from app.services import mcp_config

    monkeypatch.setattr(mcp_config.settings, "MCP_ALLOWED_ORIGINS", "")
    network = NetworkList(name="corp-net")
    network.entries = [NetworkListEntry(value="10.0.0.0/8")]
    asn = AsnList(name="cloud")
    asn.entries = [AsnListEntry(value="AS13335")]
    patterns = PatternList(name="bad-agents")
    patterns.entries = [PatternListEntry(value="badbot")]
    db.add_all([network, asn, patterns])
    db.commit()

    bundle = mcp_config.build_config_bundle(db)
    assert bundle["security_lists"]["network"] == {"corp-net": ["10.0.0.0/8"]}
    assert bundle["security_lists"]["asn"] == {"cloud": ["AS13335"]}
    assert bundle["security_lists"]["pattern"] == {"bad-agents": ["badbot"]}
    assert bundle["security_lists"]["geo"] == {}
    assert bundle["security_lists"]["ja4"] == {}


def test_regex_validation_accepts_safe_alternation_and_rejects_rust_features(client):
    resp = client.post("/api/v1/mcp/validate-regex", json={"pattern": "(password|secret)", "flags": "i"})
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    resp = client.post("/api/v1/mcp/validate-regex", json={"pattern": "(?<=token)secret"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is False
    assert body["rust_compatible"] is False
    assert "lookbehind" in body["error"]


def test_gateway_status_sends_admin_token(client, monkeypatch):
    from app.core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "MCP_ADMIN_TOKEN", "admin-test-token")

    captured = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {
                "status": "ok",
                "configured": True,
                "metrics": {},
                "active_sessions": 0,
                "open_circuits": [],
                "catalog_freshness": [],
                "alerts": [],
            }

    import httpx

    def fake_get(url, headers=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(httpx, "get", fake_get)
    resp = client.get("/api/v1/mcp/gateway/status")
    assert resp.status_code == 200
    assert resp.json()["reachable"] is True
    assert captured["headers"]["authorization"] == "Bearer admin-test-token"


def test_canonical_json_preserves_utf8_like_serde_json():
    from app.services.mcp_secrets import canonical_bundle_json

    payload = {"z": "é🚀", "a": {"b": 1}}
    assert canonical_bundle_json(payload) == '{"a":{"b":1},"z":"é🚀"}'.encode()


def test_custom_dlp_and_guardrail_regex_are_validated_on_save(client):
    client.post("/api/v1/mcp/teams", json={"name": "Regex Team", "slug": "regex-team"})
    tid = client.get("/api/v1/mcp/teams").json()[0]["id"]

    bad_dlp = {
        "team_id": tid,
        "name": "bad-dlp",
        "detector": "custom",
        "find_regex": r"(?<=token)secret",
    }
    resp = client.post("/api/v1/mcp/dlp-rules", json=bad_dlp)
    assert resp.status_code == 400
    assert "lookbehind" in resp.json()["detail"]

    bad_guardrail = {
        "team_id": tid,
        "name": "bad-gr",
        "pack": "custom",
        "find_regex": r"(unclosed",
    }
    resp = client.post("/api/v1/mcp/guardrails", json=bad_guardrail)
    assert resp.status_code == 400
    assert "Invalid regex" in resp.json()["detail"]

    good_dlp = dict(bad_dlp, name="good-dlp", find_regex=r"(password|secret)")
    resp = client.post("/api/v1/mcp/dlp-rules", json=good_dlp)
    assert resp.status_code == 200
    rid = resp.json()["id"]
    resp = client.put(f"/api/v1/mcp/dlp-rules/{rid}", json={"find_regex": r"(?=secret)"})
    assert resp.status_code == 400
    assert "lookahead" in resp.json()["detail"]
    resp = client.put(f"/api/v1/mcp/dlp-rules/{rid}", json={"find_regex": r"token\Z"})
    assert resp.status_code == 400
    assert "end anchor" in resp.json()["detail"]


def test_bundle_generation_rejects_legacy_rust_incompatible_regex(db):
    from app.models.mcp import McpDlpRule, Team
    from app.services.mcp_config import build_config_bundle

    team = Team(name="Legacy Regex Team", slug="legacy-regex-team")
    db.add(team)
    db.commit()
    db.add(
        McpDlpRule(
            team_id=team.id,
            name="legacy-lookbehind",
            enabled=True,
            priority=0,
            direction="request",
            detector="custom",
            find_regex=r"(?<=token)secret",
            action="block",
        )
    )
    db.commit()

    with pytest.raises(ValueError, match="Rust-incompatible regex"):
        build_config_bundle(db)


def test_signed_bundle_uses_serde_float_spelling_and_rejects_nonfinite(monkeypatch):
    from app.services import mcp_config
    from app.services.mcp_secrets import canonical_bundle_json, normalize_bundle_json_numbers

    monkeypatch.setattr(mcp_config.settings, "MCP_SECRETS_KEY", "test-signing-key")
    signed = mcp_config._sign_bundle({"servers": [], "limit": 5.0, "nested": [1.0, "x"]})
    assert isinstance(signed["limit"], float)
    assert isinstance(signed["nested"][0], float)
    assert b'"limit":5.0' in canonical_bundle_json(signed)

    # serde_json/zmij spelling differs from Python json.dumps at the
    # fixed/scientific cutoff and in exponent zero padding.
    assert canonical_bundle_json({"small": 1e-5, "tiny": 1e-6, "large": 1e20}) == (
        b'{"large":1e+20,"small":0.00001,"tiny":1e-6}'
    )
    assert canonical_bundle_json({"fraction": 1.5}) == b'{"fraction":1.5}'
    with pytest.raises(ValueError, match="finite"):
        normalize_bundle_json_numbers({"bad": float("nan")})


class _FakeValkey:
    def __init__(self):
        self.values = {}
        self.zsets = {}

    def scan_iter(self, match="*", count=100):
        assert count == 200
        prefix = match[:-1] if match.endswith("*") else match
        return [key for key in list(self.values) if key.startswith(prefix)]

    def get(self, key):
        return self.values.get(key)

    def set(self, key, value):
        self.values[key] = value
        return True

    def setex(self, key, _ttl, value):
        self.values[key] = value
        return True

    def exists(self, key):
        return key in self.values

    def delete(self, *keys):
        removed = 0
        for key in keys:
            removed += int(self.values.pop(key, None) is not None)
            if key in self.zsets:
                self.zsets.pop(key, None)
                removed += 1
        return removed

    def zrem(self, key, *members):
        zset = self.zsets.setdefault(key, set())
        removed = 0
        for member in members:
            removed += int(member in zset)
            zset.discard(member)
        return removed


def test_sessions_use_rust_gateway_keys_and_normalize_shape(client, monkeypatch):
    import app.api.v1.mcp as mcp_api

    fake = _FakeValkey()
    fake.values["mcp:gw:sess:abc123"] = json.dumps(
        {
            "identity_id": 7,
            "team_id": 3,
            "created_at": 1_700_000_000.0,
            "upstreams": {"4": "upstream-session"},
        }
    )
    fake.zsets["mcp:gw:sess_by_identity:7"] = {"abc123"}
    monkeypatch.setattr(mcp_api, "get_valkey_client", lambda: fake)

    resp = client.get("/api/v1/mcp/sessions")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 1
    session = body["sessions"][0]
    assert session["session_id"] == "abc123"
    assert session["created_at"].startswith("2023-11-14T22:13:20")
    assert session["server_sessions"] == {"4": "upstream-session"}

    resp = client.delete("/api/v1/mcp/sessions/abc123")
    assert resp.status_code == 200
    assert "mcp:gw:sess:abc123" not in fake.values
    assert "abc123" not in fake.zsets["mcp:gw:sess_by_identity:7"]


def test_delete_identity_preserves_revoked_pat_generation(client, monkeypatch):
    from app.api.v1 import mcp as mcp_api

    client.post("/api/v1/mcp/teams", json={"name": "Identity Team", "slug": "identity-team"})
    tid = client.get("/api/v1/mcp/teams").json()[0]["id"]
    resp = client.post(
        "/api/v1/mcp/identities",
        json={"team_id": tid, "name": "bot", "kind": "pat", "enabled": True},
    )
    assert resp.status_code == 200
    iid = resp.json()["id"]
    resp = client.post(f"/api/v1/mcp/identities/{iid}/tokens")
    assert resp.status_code == 200
    prefix = resp.json()["prefix"]

    fake = _FakeValkey()
    monkeypatch.setattr(mcp_api, "get_valkey_client", lambda: fake)
    resp = client.delete(f"/api/v1/mcp/identities/{iid}")
    assert resp.status_code == 200
    marker = json.loads(fake.values[f"mcp:gw:rev:identity:{iid}"])
    assert marker["pat_prefix"] == prefix


def _pat_identity(client):
    client.post("/api/v1/mcp/teams", json={"name": "Push Team", "slug": "push-team"})
    tid = client.get("/api/v1/mcp/teams").json()[0]["id"]
    resp = client.post("/api/v1/mcp/identities", json={"team_id": tid, "name": "bot", "kind": "pat"})
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


def test_identity_changes_reach_the_gateway_without_apply(client, monkeypatch):
    """The gateway knows tokens only from its bundle: a new one must not wait for an unrelated push."""
    from app.api.v1 import mcp as mcp_api
    from app.core.security import verify_password
    from app.services.mcp_config import build_config_bundle

    pushed = []
    monkeypatch.setattr(mcp_api, "write_config_bundle", lambda db: pushed.append(build_config_bundle(db)))

    def in_gateway(iid):
        return next((i for i in pushed[-1]["identities"] if i["id"] == iid), None)

    iid = _pat_identity(client)
    assert len(pushed) == 1 and in_gateway(iid)

    token = client.post(f"/api/v1/mcp/identities/{iid}/tokens").json()
    assert len(pushed) == 2
    assert in_gateway(iid)["pat_prefix"] == token["prefix"]
    assert verify_password(token["pat"], in_gateway(iid)["pat_hash"])

    assert client.put(f"/api/v1/mcp/identities/{iid}", json={"enabled": False}).status_code == 200
    assert len(pushed) == 3 and not (in_gateway(iid) or {}).get("enabled")

    assert client.delete(f"/api/v1/mcp/identities/{iid}").status_code == 200
    assert len(pushed) == 4 and in_gateway(iid) is None


def test_token_is_issued_when_the_gateway_push_fails(client, monkeypatch):
    from app.api.v1 import mcp as mcp_api

    def fail(db):
        raise OSError("disk full")

    monkeypatch.setattr(mcp_api, "write_config_bundle", fail)
    iid = _pat_identity(client)
    resp = client.post(f"/api/v1/mcp/identities/{iid}/tokens")
    # The plaintext is shown once, so a failed push must not lose it.
    assert resp.status_code == 200 and resp.json()["pat"].startswith("mcp_")


def test_replacing_a_token_revokes_every_earlier_one(client, monkeypatch):
    """The HTTP plane keeps the token of the last Apply, which may be several replacements old."""
    from app.api.v1 import mcp as mcp_api
    from app.services.agent_governance import _marker_revokes

    fake = _FakeValkey()
    monkeypatch.setattr(mcp_api, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(mcp_api, "write_config_bundle", lambda db: "")
    iid = _pat_identity(client)

    def issue():
        return client.post(f"/api/v1/mcp/identities/{iid}/tokens").json()["prefix"]

    first = issue()
    assert not [k for k in fake.values if "rev:" in k], "a first token replaces nothing"
    second, third = issue(), issue()
    for key in (f"cx:gov:rev:identity:{iid}", f"mcp:gw:rev:identity:{iid}"):
        marker = fake.values[key]
        assert _marker_revokes(marker, None, first)
        assert _marker_revokes(marker, None, second)
        assert not _marker_revokes(marker, None, third)
        # Gateways on an older image only read the latest one.
        assert json.loads(marker)["pat_prefix"] == second


@pytest.mark.parametrize("before", ["1700000000.5", b"1700000000.5", "garbage", "[1]", '{"ts":1,"pat_prefixes":"x"}'])
def test_revocation_marker_replaces_unreadable_older_markers(db, before):
    from app.services.agent_governance import _marker_revokes
    from app.services.revocations import publish_identity, save_identity

    fake = _FakeValkey()
    fake.values["cx:gov:rev:identity:5"] = before
    save_identity(db, 5, "mcp_old")
    db.commit()
    publish_identity(db, fake, 5)
    marker = fake.values["cx:gov:rev:identity:5"]
    assert _marker_revokes(marker, None, "mcp_old") and not _marker_revokes(marker, None, "mcp_new")


def test_identity_revocation_writes_rust_gateway_key(db, monkeypatch):
    import app.api.v1.mcp as mcp_api

    fake = _FakeValkey()
    monkeypatch.setattr(mcp_api, "get_valkey_client", lambda: fake)

    mcp_api.save_identity(db, 42, "mcp_oldpat")
    db.commit()
    assert mcp_api._publish_revocation(db, 42)

    rust_marker = fake.values["mcp:gw:rev:identity:42"]
    import json

    marker = json.loads(rust_marker)
    assert marker["pat_prefix"] == "mcp_oldpat"
    assert marker["ts"] > 0
    # Legacy readers continue to receive the original numeric timestamp shape.
    assert float(fake.values["mcp:rev:identity:42"]) > 0


def test_server_catalog_reads_rust_gateway_key(client, db, monkeypatch):
    import app.api.v1.mcp as mcp_api
    from app.models.mcp import McpServer, Team

    db.add(Team(id=1, name="Team One", slug="team-one"))
    server = McpServer(team_id=1, name="catalog-server", namespace="catalog-server", enabled=True)
    db.add(server)
    db.commit()

    fake = _FakeValkey()
    fake.values[f"mcp:gw:catalog:{server.id}"] = json.dumps(
        {"tools": [{"name": "search"}], "resources": [], "prompts": [], "fetched_at": 1.0}
    )
    monkeypatch.setattr(mcp_api, "get_valkey_client", lambda: fake)

    resp = client.get(f"/api/v1/mcp/servers/{server.id}/catalog")
    assert resp.status_code == 200
    assert resp.json()["tools"] == [{"name": "search"}]


def test_policy_builder_resource_values_use_upstream_uri(client, db, monkeypatch):
    from app.models.mcp import McpServer, Team
    from app.services import mcp_policies

    team = Team(name="Resource Policy Team", slug="resource-policy-team")
    db.add(team)
    db.commit()
    server = McpServer(
        team_id=team.id,
        name="resource-server",
        namespace="resources",
        enabled=True,
    )
    db.add(server)
    db.commit()

    fake = _FakeValkey()
    fake.values[f"mcp:gw:catalog:{server.id}"] = json.dumps(
        {
            "tools": [],
            "resources": [{"uri": "issue://PROJ-123"}],
            "prompts": [],
            "fetched_at": 1.0,
        }
    )
    monkeypatch.setattr(mcp_policies, "_get_client", lambda: fake)

    data = mcp_policies.build_policy_builder_metadata(db, [team.id])
    assert "issue://PROJ-123" in data["resources"]
    assert not any(r.startswith("mcp://resources/") for r in data["resources"])


def test_atomic_config_write_ignores_predictable_symlink(tmp_path):
    from app.services.mcp_config import _write_file_atomically

    victim = tmp_path / "victim"
    victim.write_text("do-not-touch")
    target = tmp_path / "config.json"
    # A legacy predictable temp symlink must neither be followed nor influence
    # the random mkstemp path used by the atomic writer.
    (tmp_path / "config.json.tmp").symlink_to(victim)

    _write_file_atomically(str(target), b"bundle", 0o640)

    assert target.read_bytes() == b"bundle"
    assert victim.read_text() == "do-not-touch"
    assert (tmp_path / "config.json.tmp").is_symlink()


def test_shared_event_file_permission_helper_never_follows_symlinks(tmp_path, monkeypatch):
    from app.services import mcp_config

    target = tmp_path / "target"
    target.write_text("secret")
    link = tmp_path / "events.ndjson"
    link.symlink_to(target)

    calls = []
    monkeypatch.setattr(mcp_config.os, "fchown", lambda fd, uid, gid: calls.append(("chown", fd, uid, gid)))
    monkeypatch.setattr(mcp_config.os, "fchmod", lambda fd, mode: calls.append(("chmod", fd, mode)))

    mcp_config._secure_shared_file_no_follow(str(link), 10001)
    assert calls == []

    regular = tmp_path / "events.ndjson.1"
    regular.write_text("events")
    mcp_config._secure_shared_file_no_follow(str(regular), 10001)
    assert [c[0] for c in calls] == ["chown", "chmod"]
    assert calls[0][3] == 10001
    assert calls[1][2] == 0o660


def test_backend_catalog_refresh_writes_rust_and_legacy_keys(monkeypatch):
    from app.services import mcp_policies

    fake = _FakeValkey()
    monkeypatch.setattr(mcp_policies, "_get_client", lambda: fake)

    mcp_policies._store_server_catalog(77, {"tools": [], "resources": [], "prompts": []})

    assert "mcp:gw:catalog:77" in fake.values
    assert "mcp:catalog:77" in fake.values


def test_bundle_datetimes_are_rfc3339_even_when_db_values_are_naive():
    from datetime import datetime

    from app.services.mcp_config import _serialize_datetime

    assert _serialize_datetime(datetime(2026, 1, 2, 3, 4, 5)) == "2026-01-02T03:04:05+00:00"
