"""Focused backend companion tests for the mcp-gateway-rs hardening branch."""

import json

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


class _FakeValkey:
    def __init__(self):
        self.values = {}

    def scan_iter(self, pattern):
        prefix = pattern[:-1] if pattern.endswith("*") else pattern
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


def test_identity_revocation_writes_rust_gateway_key(monkeypatch):
    import app.api.v1.mcp as mcp_api

    fake = _FakeValkey()
    monkeypatch.setattr(mcp_api, "get_valkey_client", lambda: fake)

    mcp_api._write_identity_revocation(42)

    assert "mcp:gw:rev:identity:42" in fake.values
    assert "mcp:rev:identity:42" in fake.values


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
