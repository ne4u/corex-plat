"""Tests for the /ai API: credentials (org + personal), settings, status and the chat stream."""

import json

import pytest
from app.core.dependencies import get_current_user
from app.main import app
from app.models.models import AiCredential, User


def _make_user(db, username, role):
    user = User(username=username, role=role, is_admin=role == "admin", hashed_password="x")
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@pytest.fixture
def as_user(client, db):
    """Switch the authenticated principal to a persisted user with the given role."""

    def _as(username="alice", role="admin"):
        user = db.query(User).filter(User.username == username).first() or _make_user(db, username, role)
        app.dependency_overrides[get_current_user] = lambda: user
        return user

    return _as


@pytest.fixture
def safe_base_url(monkeypatch):
    from app.services import page_protect_fetch

    monkeypatch.setattr(page_protect_fetch, "is_hasher_url_safe", lambda url: (True, ""))


def _create_org_key(client, provider="openai", api_key="sk-org-key-0000abcd", **extra):
    r = client.post("/api/v1/ai/credentials", json={"provider": provider, "api_key": api_key, **extra})
    assert r.status_code == 201, r.text
    return r.json()


def _enable_chat(client, **extra):
    body = {"chat_enabled": True, "allow_user_keys": True, "chat_org_credential_id": None, "analysis_credential_id": None}
    body.update(extra)
    r = client.put("/api/v1/ai/settings", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_org_credential_is_encrypted_and_masked(client, db, as_user):
    as_user("root", "admin")
    data = _create_org_key(client, label="Main")
    assert data["key_last4"] == "abcd"
    assert data["configured"] is True
    assert "api_key" not in data and "api_key_enc" not in data
    row = db.get(AiCredential, data["id"])
    assert row.api_key_enc.startswith("enc:") and "sk-org-key" not in row.api_key_enc
    listed = client.get("/api/v1/ai/credentials").json()
    assert [c["id"] for c in listed] == [data["id"]]
    assert "sk-org-key" not in json.dumps(listed)


def test_org_credential_duplicate_provider_conflicts(client, as_user):
    as_user("root", "admin")
    _create_org_key(client)
    r = client.post("/api/v1/ai/credentials", json={"provider": "openai", "api_key": "sk-another-key-1234"})
    assert r.status_code == 409


def test_openai_compatible_requires_safe_base_url(client, as_user, monkeypatch):
    as_user("root", "admin")
    r = client.post("/api/v1/ai/credentials", json={"provider": "openai_compatible", "api_key": "sk-compat-123456"})
    assert r.status_code == 400
    r = client.post(
        "/api/v1/ai/credentials",
        json={"provider": "openai_compatible", "api_key": "sk-compat-123456", "base_url": "http://127.0.0.1:8080/v1"},
    )
    assert r.status_code == 400
    assert "base_url rejected" in r.json()["detail"]

    from app.services import page_protect_fetch

    monkeypatch.setattr(page_protect_fetch, "is_hasher_url_safe", lambda url: (True, ""))
    r = client.post(
        "/api/v1/ai/credentials",
        json={"provider": "openai_compatible", "api_key": "sk-compat-123456", "base_url": "https://llm.example.com/v1/"},
    )
    assert r.status_code == 201
    assert r.json()["base_url"] == "https://llm.example.com/v1"


def test_compatible_base_url_cannot_be_cleared_and_is_kept_when_omitted(client, db, as_user, safe_base_url):
    as_user("root", "admin")
    cred = _create_org_key(client, provider="openai_compatible", base_url="https://llm.example.com/v1")
    for cleared in ("", None):
        r = client.put(f"/api/v1/ai/credentials/{cred['id']}", json={"base_url": cleared})
        assert r.status_code == 400, r.text
    r = client.put(f"/api/v1/ai/credentials/{cred['id']}", json={"label": "Renamed"})
    assert r.status_code == 200 and r.json()["base_url"] == "https://llm.example.com/v1"
    db.expire_all()
    assert db.get(AiCredential, cred["id"]).base_url == "https://llm.example.com/v1"


def test_org_keys_are_unique_per_provider_in_the_database(db):
    from sqlalchemy.exc import IntegrityError

    db.add(AiCredential(scope="org", user_id=None, provider="openai", api_key_enc="enc:a"))
    db.commit()
    db.add(AiCredential(scope="org", user_id=None, provider="openai", api_key_enc="enc:b"))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_models_endpoint_reports_undecryptable_key_and_bad_provider(client, db, as_user, monkeypatch):
    as_user("root", "admin")
    org = _create_org_key(client)
    _enable_chat(client, chat_org_credential_id=org["id"])
    from app.services.ai.providers.base import ProviderError

    def boom(provider, api_key, base_url):
        raise ProviderError("Unsupported provider")

    monkeypatch.setattr("app.api.v1.ai.get_adapter", boom)
    r = client.get("/api/v1/ai/models")
    assert r.status_code == 502 and "Unsupported provider" in r.json()["detail"]
    assert client.post(f"/api/v1/ai/credentials/{org['id']}/test").json()["ok"] is False

    db.get(AiCredential, org["id"]).api_key_enc = "enc:not-a-valid-token"
    db.commit()
    r = client.get("/api/v1/ai/models")
    assert r.status_code == 500 and "decrypted" in r.json()["detail"]


def test_update_keeps_key_when_blank(client, db, as_user):
    as_user("root", "admin")
    data = _create_org_key(client)
    before = db.get(AiCredential, data["id"]).api_key_enc
    r = client.put(f"/api/v1/ai/credentials/{data['id']}", json={"label": "Renamed", "api_key": "", "enabled": False})
    assert r.status_code == 200
    db.expire_all()
    row = db.get(AiCredential, data["id"])
    assert row.api_key_enc == before and row.label == "Renamed" and row.enabled is False


def test_non_admin_cannot_manage_org_credentials(client, as_user):
    as_user("root", "admin")
    _create_org_key(client)
    as_user("vera", "viewer")
    assert client.get("/api/v1/ai/credentials").status_code == 403
    assert client.post("/api/v1/ai/credentials", json={"provider": "anthropic", "api_key": "sk-ant-12345678"}).status_code == 403
    assert client.get("/api/v1/ai/settings").status_code == 403
    as_user("otto", "operator")
    assert client.get("/api/v1/ai/credentials").status_code == 403


def test_settings_validate_credential_references_and_delete_clears(client, db, as_user):
    as_user("root", "admin")
    org = _create_org_key(client)
    r = client.put(
        "/api/v1/ai/settings",
        json={"chat_enabled": True, "allow_user_keys": True, "chat_org_credential_id": 9999, "analysis_credential_id": None},
    )
    assert r.status_code == 400
    _enable_chat(client, chat_org_credential_id=org["id"], analysis_credential_id=org["id"])
    assert client.delete(f"/api/v1/ai/credentials/{org['id']}").status_code == 200
    settings = client.get("/api/v1/ai/settings").json()
    assert settings["chat_org_credential_id"] is None and settings["analysis_credential_id"] is None


def test_personal_key_overrides_org_for_chat_status(client, as_user):
    as_user("root", "admin")
    _create_org_key(client)
    _enable_chat(client)

    as_user("vera", "viewer")
    status = client.get("/api/v1/ai/status").json()
    assert status["available"] is True and status["scope"] == "org" and status["can_write"] is False

    r = client.put("/api/v1/ai/me/credentials", json={"provider": "anthropic", "api_key": "sk-ant-personal-9999"})
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == "user" and r.json()["key_last4"] == "9999"
    status = client.get("/api/v1/ai/status").json()
    assert status["scope"] == "user" and status["provider"] == "anthropic"
    assert status["model"] == "claude-sonnet-4-5"

    # Saving again for the same provider replaces, not duplicates
    client.put("/api/v1/ai/me/credentials", json={"provider": "anthropic", "api_key": "sk-ant-personal-0000"})
    mine = client.get("/api/v1/ai/me/credentials").json()
    assert len(mine) == 1 and mine[0]["key_last4"] == "0000"


def test_grok_org_and_personal_keys(client, as_user):
    as_user("root", "admin")
    org = _create_org_key(client, provider="xai", api_key="xai-org-key-000wxyz")
    assert org["provider"] == "xai" and org["key_last4"] == "wxyz" and org["base_url"] is None
    _enable_chat(client)
    providers = {p["id"]: p for p in client.get("/api/v1/ai/status").json()["providers"]}
    assert providers["xai"] == {"id": "xai", "label": "xAI Grok", "default_model": "grok-4"}

    as_user("vera", "viewer")
    status = client.get("/api/v1/ai/status").json()
    assert status["provider"] == "xai" and status["model"] == "grok-4" and status["available"] is True
    r = client.put("/api/v1/ai/me/credentials", json={"provider": "xai", "api_key": "xai-personal-1234"})
    assert r.status_code == 200 and r.json()["provider"] == "xai"
    assert client.get("/api/v1/ai/status").json()["scope"] == "user"


@pytest.mark.parametrize("provider", ["openrouter", "mistral", "deepseek", "groq", "oneminai"])
def test_hosted_providers_listed_and_accept_org_and_personal_keys(client, as_user, provider):
    as_user("root", "admin")
    org = _create_org_key(client, provider=provider, api_key="key-org-123456")
    assert org["provider"] == provider and org["base_url"] is None
    _enable_chat(client)
    listed = {p["id"]: p for p in client.get("/api/v1/ai/status").json()["providers"]}
    assert listed[provider]["label"] and listed[provider]["default_model"]
    as_user("vera", "viewer")
    r = client.put("/api/v1/ai/me/credentials", json={"provider": provider, "api_key": "key-user-654321"})
    assert r.status_code == 200 and r.json()["key_last4"] == "4321"
    r = client.put(
        "/api/v1/ai/me/credentials",
        json={"provider": provider, "api_key": "key-user-654321", "base_url": "https://llm.example.com"},
    )
    assert r.status_code == 400


def test_personal_keys_cannot_set_base_url_or_compatible(client, as_user, safe_base_url):
    as_user("otto", "operator")
    r = client.put(
        "/api/v1/ai/me/credentials",
        json={"provider": "openai", "api_key": "sk-user-12345678", "base_url": "https://llm.example.com"},
    )
    assert r.status_code == 400
    r = client.put(
        "/api/v1/ai/me/credentials",
        json={"provider": "openai_compatible", "api_key": "sk-user-12345678"},
    )
    assert r.status_code == 400


def test_personal_keys_respect_admin_toggle_and_ownership(client, as_user):
    as_user("root", "admin")
    _enable_chat(client, allow_user_keys=False)
    as_user("vera", "viewer")
    r = client.put("/api/v1/ai/me/credentials", json={"provider": "openai", "api_key": "sk-user-12345678"})
    assert r.status_code == 403

    as_user("root", "admin")
    _enable_chat(client, allow_user_keys=True)
    as_user("vera", "viewer")
    vera_key = client.put("/api/v1/ai/me/credentials", json={"provider": "openai", "api_key": "sk-user-12345678"}).json()
    as_user("otto", "operator")
    assert client.delete(f"/api/v1/ai/me/credentials/{vera_key['id']}").status_code == 404
    assert client.get("/api/v1/ai/me/credentials").json() == []


def test_service_principal_is_rejected(client, as_user):
    from app.api.deps import MCP_SERVICE_USERNAME

    as_user(MCP_SERVICE_USERNAME, "admin")
    assert client.get("/api/v1/ai/status").status_code == 403
    assert client.post("/api/v1/ai/chat", json={"messages": [{"role": "user", "content": "hi"}]}).status_code == 403


def test_credential_test_endpoint_uses_list_models(client, as_user, monkeypatch):
    as_user("root", "admin")
    org = _create_org_key(client)

    from app.services.ai.providers.base import ProviderAdapter

    class FakeAdapter(ProviderAdapter):
        def __init__(self):
            super().__init__("k")

        async def list_models(self):
            return ["gpt-5", "gpt-5-mini"]

    seen = {}

    def fake_get_adapter(provider, api_key, base_url):
        seen["key"] = api_key
        return FakeAdapter()

    monkeypatch.setattr("app.api.v1.ai.get_adapter", fake_get_adapter)
    r = client.post(f"/api/v1/ai/credentials/{org['id']}/test")
    assert r.status_code == 200
    assert r.json()["ok"] is True and r.json()["models"] == ["gpt-5", "gpt-5-mini"]
    assert seen["key"] == "sk-org-key-0000abcd"


def test_chat_disabled_or_unconfigured(client, as_user):
    as_user("root", "admin")
    body = {"messages": [{"role": "user", "content": "hi"}]}
    assert client.post("/api/v1/ai/chat", json=body).status_code == 403
    _enable_chat(client)
    r = client.post("/api/v1/ai/chat", json=body)
    assert r.status_code == 400 and "No AI key" in r.json()["detail"]


def test_chat_streams_sse_events(client, db, as_user, monkeypatch):
    as_user("root", "admin")
    _create_org_key(client)
    _enable_chat(client)
    user = as_user("otto", "operator")
    captured = {}

    async def fake_run_chat(session, history, confirmation=None):
        captured.update(user=session.user, history=history, confirmation=confirmation, model=session.credential.model)
        yield {"type": "text", "delta": "Hi"}
        yield {"type": "message", "message": {"role": "assistant", "content": "Hi"}}
        yield {"type": "done", "status": "complete"}

    monkeypatch.setattr("app.api.v1.ai.run_chat", fake_run_chat)
    r = client.post(
        "/api/v1/ai/chat",
        json={"messages": [{"role": "user", "content": "hello"}], "model": "gpt-5", "confirmation": {"token": "t.s", "approved": False}},
    )
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")
    events = [json.loads(line[6:]) for line in r.text.split("\n\n") if line.startswith("data: ")]
    assert [e["type"] for e in events] == ["text", "message", "done"]
    assert captured["user"].user_id == user.id and captured["user"].role == "operator"
    assert captured["history"] == [{"role": "user", "content": "hello"}]
    assert captured["confirmation"] == {"token": "t.s", "approved": False}
    assert captured["model"] == "gpt-5"
    db.expire_all()
    assert db.query(AiCredential).first().last_used_at is not None


def test_ai_payloads_are_never_audited():
    """API keys and chat content must never land in audit payloads."""
    from app.services.audit import should_capture_payload

    for path in ("/api/v1/ai/credentials", "/api/v1/ai/credentials/3", "/api/v1/ai/me/credentials", "/api/v1/ai/chat"):
        assert should_capture_payload(path, "application/json") is False
    assert should_capture_payload("/api/v1/backends", "application/json") is True
