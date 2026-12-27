"""Tests for the coreX Manager MCP server (mcp-server/ package).

Exercises:
- Tool discovery (OpenAPI spec → MCP tool transform) with scope/denylist.
- Tool execution forwarded over HTTP (ASGI transport + service token).
- Path-param validation / injection rejection.
- Resource listing and reading.
- Prompt listing and fetching.
- JSON-RPC dispatch (initialize, tools/list, tools/call).
- Fail-closed auth and anonymous opt-in.
- Self-registration service (ensure_self_registration) against the DB.
"""

import importlib
import json as _json
import re
import sys
from pathlib import Path

import pytest

# Make the mcp-server package importable. It lives at the repo root.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_MCP_SERVER_DIR = _REPO_ROOT / "mcp-server"
if str(_MCP_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_MCP_SERVER_DIR))


# ---------------------------------------------------------------------------
# Tool discovery (OpenAPI spec → MCP tools)
# ---------------------------------------------------------------------------


@pytest.fixture
def openapi_spec():
    """The backend app's real OpenAPI spec, injected into discover_tools."""
    from app.main import app as backend_app

    return backend_app.openapi()


@pytest.fixture(autouse=True)
def _mcp_test_env(monkeypatch):
    """Default env for unit tests: anonymous edge auth + stubbed service token."""
    monkeypatch.setenv("COREX_MCP_ALLOW_ANONYMOUS", "true")
    monkeypatch.setenv("MCP_SERVICE_TOKEN", "test-mcp-service-token")
    monkeypatch.setenv("MCP_TOOL_SCOPE", "read")
    monkeypatch.setenv("MCP_BACKEND_URL", "https://api:8000")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "testserver,127.0.0.1,localhost,mcp-server")
    # Reload modules that cache env at import for auth helpers that re-read env.
    yield


@pytest.mark.asyncio
async def test_discover_tools_returns_non_empty_list(openapi_spec):
    import tools as mcp_tools

    discovered = await mcp_tools.discover_tools(spec=openapi_spec)
    assert isinstance(discovered, list)
    assert len(discovered) > 0, "expected backend v1 routes to produce MCP tools"


@pytest.mark.asyncio
async def test_browser_uploaded_content_not_exposed(openapi_spec):
    import tools as mcp_tools

    assert "/api/v1/page-protect/scripts/{sid}/client-content" in openapi_spec["paths"]
    names = {t["name"] for t in await mcp_tools.discover_tools(spec=openapi_spec)}
    assert "get_page_protect_script_content" in names
    assert "get_page_protect_script_client_content" not in names
    # Compares with what browsers uploaded, and decides where alerts go
    assert "/api/v1/page-protect/scripts/{sid}/changes" in openapi_spec["paths"]
    assert "get_page_protect_script_changes" not in names
    assert "/api/v1/page-protect/alerts/settings" in openapi_spec["paths"]
    assert "update_page_protect_alert_settings" not in names


@pytest.mark.asyncio
async def test_discover_tools_have_required_fields(openapi_spec):
    import tools as mcp_tools

    for t in await mcp_tools.discover_tools(spec=openapi_spec):
        assert "name" in t and isinstance(t["name"], str) and t["name"]
        assert "description" in t
        assert "inputSchema" in t and isinstance(t["inputSchema"], dict)
        assert t["inputSchema"].get("type") == "object"
        assert "annotations" in t
        assert t["annotations"]["readOnlyHint"] is True


@pytest.mark.asyncio
async def test_discover_tool_names_unique(openapi_spec):
    import tools as mcp_tools

    names = [t["name"] for t in await mcp_tools.discover_tools(spec=openapi_spec)]
    assert len(names) == len(set(names)), f"duplicate tool names: {names}"


@pytest.mark.asyncio
async def test_discover_tools_include_core_endpoints(openapi_spec):
    """A few well-known backend endpoints should be present as tools."""
    import tools as mcp_tools

    names = {t["name"] for t in await mcp_tools.discover_tools(spec=openapi_spec)}
    assert any("backend" in n for n in names), names
    assert any("listener" in n for n in names), names


@pytest.mark.asyncio
async def test_tool_names_match_operation_function_names(openapi_spec):
    """operationId suffix stripping should recover clean function names."""
    import tools as mcp_tools

    discovered = await mcp_tools.discover_tools(spec=openapi_spec)
    names = {t["name"] for t in discovered}
    assert "list_backends" in names
    assert "list_listener_endpoints" in names
    assert not any("_api_v1_" in n for n in names), [n for n in names if "_api_v1_" in n]


@pytest.mark.asyncio
async def test_tool_name_derivation_unit():
    import tools as mcp_tools

    assert mcp_tools._tool_name("list_backends_api_v1_backends_get", "/api/v1/backends", "GET") == "list_backends"
    assert mcp_tools._tool_name("customOp", "/api/v1/x", "GET") == "customOp"
    assert mcp_tools._tool_name("", "/api/v1/backends", "GET") == "get_api_v1_backends"


@pytest.mark.asyncio
async def test_path_and_query_params_mapped(openapi_spec):
    import tools as mcp_tools

    discovered = await mcp_tools.discover_tools(spec=openapi_spec)
    by_key = {(t["_method"], t["_path"]): t for t in discovered}
    tool = by_key.get(("GET", "/api/v1/backends/{bid}"))
    assert tool is not None, "expected GET /api/v1/backends/{bid} tool"
    props = tool["inputSchema"]["properties"]
    assert "bid" in props and props["bid"]["type"] == "integer"
    assert "bid" in tool["inputSchema"]["required"]
    assert "bid" in tool["_path_params"]


@pytest.mark.asyncio
async def test_json_body_schema_inlines_defs(openapi_spec, monkeypatch):
    """Body schemas must be self-contained ($defs inlined, refs rewritten)."""
    monkeypatch.setenv("MCP_TOOL_SCOPE", "write")
    import tools as mcp_tools

    importlib.reload(mcp_tools)
    discovered = await mcp_tools.discover_tools(spec=openapi_spec)
    body_tools = [t for t in discovered if t["_body_kind"] == "json"]
    assert body_tools, "expected at least one JSON-body tool"

    for t in body_tools:
        body_param = t.get("_body_param") or "body"
        blob = _json.dumps(t["inputSchema"]["properties"][body_param])
        assert "#/components/schemas/" not in blob, f"{t['name']}: unresolved component ref leaked into tool schema"


@pytest.mark.asyncio
async def test_denylist_excludes_auth_and_export(openapi_spec, monkeypatch):
    monkeypatch.setenv("MCP_TOOL_SCOPE", "write")
    import tools as mcp_tools

    importlib.reload(mcp_tools)
    discovered = await mcp_tools.discover_tools(spec=openapi_spec)
    paths = {(t["_method"], t["_path"]) for t in discovered}
    assert ("POST", "/api/v1/auth/token") not in paths
    assert not any(p.startswith("/api/v1/system/export") for _, p in paths)
    assert not any(p.startswith("/api/v1/users") for _, p in paths)
    assert not any(p.startswith("/api/v1/valkey") for _, p in paths)


@pytest.mark.asyncio
async def test_read_scope_excludes_mutations(openapi_spec, monkeypatch):
    monkeypatch.setenv("MCP_TOOL_SCOPE", "read")
    import tools as mcp_tools

    importlib.reload(mcp_tools)
    discovered = await mcp_tools.discover_tools(spec=openapi_spec)
    assert discovered
    assert all(t["_method"] == "GET" for t in discovered)


@pytest.mark.asyncio
async def test_file_upload_tools_skipped(openapi_spec, monkeypatch):
    """Operations whose only body is a file upload are not exposed as tools."""
    monkeypatch.setenv("MCP_TOOL_SCOPE", "write")
    import tools as mcp_tools

    importlib.reload(mcp_tools)
    discovered = await mcp_tools.discover_tools(spec=openapi_spec)
    for t in discovered:
        props = t["inputSchema"]["properties"]
        body_param = t.get("_body_param")
        if body_param and body_param in props and t["_body_kind"] == "form":
            assert '"binary"' not in _json.dumps(props[body_param]), t["name"]


@pytest.mark.asyncio
async def test_call_tool_via_asgi_transport(db, monkeypatch, openapi_spec):
    """call_tool forwards to the backend with the service token (no JWT)."""
    import httpx
    import tools as mcp_tools
    from app.api.deps import MCP_SERVICE_USERNAME
    from app.main import app as backend_app
    from app.models.models import User

    monkeypatch.setenv("MCP_SERVICE_TOKEN", "test-mcp-service-token")
    monkeypatch.setattr("app.api.deps.settings.MCP_SERVICE_TOKEN", "test-mcp-service-token")
    monkeypatch.setattr("app.core.middleware.settings.MCP_SERVICE_TOKEN", "test-mcp-service-token")
    importlib.reload(mcp_tools)

    db.add(User(username=MCP_SERVICE_USERNAME, hashed_password="x", role="admin", is_admin=True))
    db.commit()

    asgi_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=backend_app), base_url="http://test")
    monkeypatch.setattr(mcp_tools, "backend_request", asgi_client.request)

    discovered = await mcp_tools.discover_tools(spec=openapi_spec)
    tool = next(t for t in discovered if t["_method"] == "GET" and t["_path"] == "/api/v1/backends")
    text, is_error = await mcp_tools.call_tool(tool, {})
    assert not is_error, text
    assert isinstance(_json.loads(text), list)


@pytest.mark.asyncio
async def test_path_param_injection_rejected():
    import tools as mcp_tools

    tool = {
        "name": "get_backend",
        "inputSchema": {
            "type": "object",
            "properties": {"bid": {"type": "string"}},
            "required": ["bid"],
        },
        "_method": "GET",
        "_path": "/api/v1/backends/{bid}",
        "_path_params": ["bid"],
        "_query_params": [],
        "_body_kind": None,
    }
    for bad in ("../secrets", "1%2f../export", "1?x=1", "1#frag", "a/b"):
        with pytest.raises(ValueError):
            await mcp_tools.call_tool(tool, {"bid": bad})


@pytest.mark.asyncio
async def test_missing_required_args_rejected():
    import tools as mcp_tools

    tool = {
        "name": "get_backend",
        "inputSchema": {
            "type": "object",
            "properties": {"bid": {"type": "integer"}},
            "required": ["bid"],
        },
        "_method": "GET",
        "_path": "/api/v1/backends/{bid}",
        "_path_params": ["bid"],
        "_query_params": [],
        "_body_kind": None,
    }
    with pytest.raises(ValueError, match="Missing required"):
        await mcp_tools.call_tool(tool, {})


def test_validate_path_param_encodes():
    import tools as mcp_tools

    assert mcp_tools._validate_path_param("bid", "abc def") == "abc%20def"
    assert mcp_tools._validate_path_param("bid", 42) == "42"


def test_validate_backend_url_requires_https():
    import tools as mcp_tools

    assert mcp_tools.validate_backend_url("https://api:8000") == "https://api:8000"
    with pytest.raises(ValueError):
        mcp_tools.validate_backend_url("http://api:8000")


def test_tls_verify_rejects_disabled(monkeypatch, tmp_path):
    import tools as mcp_tools

    monkeypatch.setattr(mcp_tools, "_BACKEND_CA", "off")
    with pytest.raises(RuntimeError):
        mcp_tools._tls_verify(wait=False)

    ca = tmp_path / "api.crt"
    ca.write_text("dummy")
    monkeypatch.setattr(mcp_tools, "_BACKEND_CA", str(ca))
    assert mcp_tools._tls_verify(wait=False) == str(ca)


# ---------------------------------------------------------------------------
# Resources / prompts
# ---------------------------------------------------------------------------


def test_list_resources_returns_list():
    import resources as mcp_resources

    items = mcp_resources.list_resources()
    assert isinstance(items, list) and len(items) > 0
    assert all("uri" in r and "name" in r for r in items)


@pytest.mark.asyncio
async def test_read_unknown_resource_returns_none():
    import resources as mcp_resources

    assert await mcp_resources.read_resource("corex://nope") is None


@pytest.mark.asyncio
async def test_read_resource_surfaces_http_error(monkeypatch):
    import resources as mcp_resources
    import tools as mcp_tools

    class _Resp:
        status_code = 500
        headers = {"content-type": "application/json"}
        text = '{"detail":"boom"}'

        def json(self):
            return {"detail": "boom"}

    async def _request(method, path, headers=None):
        return _Resp()

    monkeypatch.setattr(mcp_tools, "backend_request", _request)
    monkeypatch.setattr(mcp_tools, "_backend_headers", lambda: {"X-MCP-Service-Token": "t"})
    result = await mcp_resources.read_resource("corex://health")
    assert result is not None
    text = result["contents"][0]["text"]
    assert "HTTP 500" in text


def test_list_prompts_returns_list():
    import prompts as mcp_prompts

    items = mcp_prompts.list_prompts()
    assert isinstance(items, list) and len(items) > 0


def test_get_prompt_corex_manager_guide():
    import prompts as mcp_prompts

    result = mcp_prompts.get_prompt("corex-manager-guide", {})
    assert result is not None
    text = result["messages"][0]["content"]["text"]
    assert "list_listener_endpoints" in text
    assert "list_listeners" not in text


def test_prompt_tool_names_use_real_endpoints():
    import prompts as mcp_prompts

    for name in ("diagnose-traffic", "security-review", "add-backend"):
        result = mcp_prompts.get_prompt(name, {"symptom": "x", "name": "y", "servers": "z"})
        assert result is not None
        blob = _json.dumps(result)
        assert "list_listeners`" not in blob
        if name == "security-review":
            assert "list_response_headers" in blob


def test_get_unknown_prompt_returns_none():
    import prompts as mcp_prompts

    assert mcp_prompts.get_prompt("no-such-prompt", {}) is None


# ---------------------------------------------------------------------------
# Setup wizard prompts (mirror frontend/src/wizards)
# ---------------------------------------------------------------------------

_WIZARD_PROMPT_ARGS = {
    "rate-limit-wizard": [
        {},
        {"target": "api", "strictness": "strict", "enforce": "true", "listener": "web"},
        {"target": "custom", "path": "/checkout"},
        {"target": "custom"},
    ],
    "security-rule-wizard": [
        {},
        {"template": "blockCountries", "label": "high risk", "values": "ru, kp"},
        {"template": "allowOnlyIps", "label": "office", "values": "203.0.113.10", "path": "/admin"},
        {"template": "blockAsns", "label": "hosting", "values": "14061"},
        {"template": "blockJa4", "label": "bad", "values": "t13d1516h2_8daaf6152771_02713d6af862"},
        {"template": "threatFeed", "feed": "tor_exits", "enforce": "true"},
        {"template": "threatFeed"},
    ],
    "bot-management-wizard": [{}, {"spoofer_action": "challenge", "ai_crawler_action": "block"}],
    "caching-wizard": [{}, {"profile": "downloads", "backend": "files"}, {"profile": "api", "bypass": "false"}],
    "certificate-wizard": [
        {},
        {"domain": "www.example.com"},
        {"domain": "*.example.com", "method": "dns", "dns_provider": "cloudflare"},
        {"domain": "example.com", "method": "upload", "listener": "https-443"},
    ],
    "api-armor-onboarding": [{}, {"enforce": "true", "listeners": "api"}],
    "protect-site": [
        {},
        {"site_type": "wordpress", "listener": "https-443"},
        {"site_type": "api", "strictness": "strict", "enforce": "true"},
        {"site_type": "static"},
    ],
}

_TOOL_REF = re.compile(
    r"`((?:list|get|create|update|delete|apply|issue|upload|validate|subscribe|download|bulk|run|reorder)_[a-z0-9_]+"
    r"|config_diff|config_status|system_health|discovery_diff)`"
)


def _wizard_texts():
    import prompts as mcp_prompts

    for name, variants in _WIZARD_PROMPT_ARGS.items():
        for args in variants:
            result = mcp_prompts.get_prompt(name, args)
            assert result is not None, name
            text = result["messages"][0]["content"]["text"]
            assert text.strip(), (name, args)
            yield name, args, text


def test_wizard_prompts_are_listed():
    import prompts as mcp_prompts

    names = {p["name"] for p in mcp_prompts.list_prompts()}
    assert set(_WIZARD_PROMPT_ARGS) <= names


@pytest.mark.asyncio
async def test_wizard_prompt_tool_names_exist(openapi_spec, monkeypatch):
    import prompts as mcp_prompts
    import tools as mcp_tools

    monkeypatch.setenv("MCP_TOOL_SCOPE", "write")
    known = {t["name"] for t in await mcp_tools.discover_tools(spec=openapi_spec)}
    referenced = {m for _, _, text in _wizard_texts() for m in _TOOL_REF.findall(text)}
    guide = mcp_prompts.get_prompt("corex-manager-guide", {})["messages"][0]["content"]["text"]
    referenced |= {
        name
        for name in _TOOL_REF.findall(guide)
        if "vpatch" in name or "feed_catalog" in name or "discovery" in name or name == "run_analysis"
    }
    assert referenced, "expected wizard prompts to reference tools"
    missing = sorted(referenced - known)
    assert not missing, f"wizard prompts reference unknown tools: {missing}"


def test_wizard_presets_match_frontend():
    import wizard_presets

    frontend = _json.loads((_REPO_ROOT / "frontend/src/wizards/presets.json").read_text())
    assert wizard_presets.load() == frontend
    dockerfile = (_MCP_SERVER_DIR / "Dockerfile").read_text()
    assert "frontend/src/wizards/presets.json /app/mcp-server/wizard_presets.json" in dockerfile


def test_wizard_payloads_match_frontend_builders():
    import wizard_prompts as wp

    login = wp.rate_limit_payload("login", "balanced", False, path="/wp-login.php", listener_name="https-443")
    assert login["name"] == "Wizard: rate limit login /wp-login.php on https-443"
    assert (login["events"], login["window_seconds"], login["action"], login["method"]) == (10, 60, "log", "POST")
    assert wp.rate_limit_payload("api", "strict", True)["action"] == "block"
    assert wp.rule_payload("threatFeed", feed="tor_exits", enforce=True)["challenge_mode"] == "pow"
    assert wp.rule_list_name("blockCountries", "High risk") == "wizard_blockcountries_high_risk"
    assert wp.normalize_list_value("asn", "14061") == "AS14061"
    assert wp.cert_payload("dns", "*.Example.com")["domain"] == "example.com"
    assert wp.spoofer_rule_payload("log")["name"] == "Wizard: bot spoofers"
    assert wp.protect_waf_payload("web", "strict", False)["paranoia_level"] == 2


def test_wizard_expressions_parse():
    import wizard_presets
    import wizard_prompts as wp
    from app.services.security_rules import parse_expression

    presets = wizard_presets.load()
    expressions = [
        wp.rule_expression(template, label="x", path="/admin")
        for template in presets["securityRule"]["templates"]
        if template != "threatFeed"
    ]
    expressions += [
        wp.rule_expression("threatFeed", feed=feed) for feed in presets["securityRule"]["templates"]["threatFeed"]["feeds"]
    ]
    expressions += [presets["bots"]["spoofer_expression"], presets["bots"]["ai_crawler_expression"]]
    for expression in expressions:
        assert parse_expression(expression), expression


def test_wizard_cache_patterns_are_canonical():
    import wizard_presets
    from app.services.cache_rules import MATCH_TYPES, normalize_pattern

    caching = wizard_presets.load()["caching"]
    rules = list(caching["bypass_rules"])
    for profile in caching["profiles"].values():
        rules += profile["rules"]
    for rule in rules:
        assert rule["match_type"] in MATCH_TYPES
        assert normalize_pattern(rule["match_type"], rule["pattern"]) == rule["pattern"], rule


def json_blob(messages):
    return _json.dumps(messages)


# ---------------------------------------------------------------------------
# JSON-RPC dispatch via the FastAPI app (TestClient)
# ---------------------------------------------------------------------------


@pytest.fixture
def mcp_app_client(monkeypatch, openapi_spec):
    """Spin up the mcp-server FastAPI app with anonymous auth and a fresh tool cache."""
    monkeypatch.setenv("COREX_MCP_ALLOW_ANONYMOUS", "true")
    monkeypatch.delenv("COREX_MCP_TOKEN", raising=False)
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "testserver,127.0.0.1,localhost,mcp-server")
    import tools as mcp_tools

    async def _fake_fetch():
        return openapi_spec

    monkeypatch.setattr(mcp_tools, "_fetch_openapi", _fake_fetch)
    monkeypatch.setattr(mcp_tools, "ensure_backend_ready", lambda: _async_noop())
    import server as mcp_server

    importlib.reload(mcp_server)
    mcp_server._tools_cache = None
    mcp_server._tools_cache_at = 0.0
    from fastapi.testclient import TestClient

    with TestClient(mcp_server.app) as c:
        yield c


async def _async_noop():
    return None


def _rpc(client, method, params=None, msg_id=1, headers=None):
    return client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}},
        headers=headers or {},
    )


def test_initialize(mcp_app_client):
    resp = _rpc(
        mcp_app_client,
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0.0"},
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["jsonrpc"] == "2.0"
    result = body["result"]
    assert result["serverInfo"]["name"] == "corex-manager"
    assert result["protocolVersion"] == "2025-11-25"
    assert "tools" in result["capabilities"]
    assert "resources" in result["capabilities"]
    assert "prompts" in result["capabilities"]


def test_initialize_falls_back_for_unsupported_version(mcp_app_client):
    """Unsupported client versions still get a successful negotiate to PROTOCOL_VERSION."""
    resp = _rpc(
        mcp_app_client,
        "initialize",
        {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0.0"},
        },
    )
    assert resp.status_code == 200
    assert "error" not in resp.json()
    assert resp.json()["result"]["protocolVersion"] == "2025-11-25"


def test_tools_list_via_rpc(mcp_app_client):
    resp = _rpc(mcp_app_client, "tools/list")
    assert resp.status_code == 200
    tools = resp.json()["result"]["tools"]
    assert len(tools) > 0
    names = {t["name"] for t in tools}
    assert any("backend" in n for n in names)
    assert all("annotations" in t for t in tools)


def test_resources_list_via_rpc(mcp_app_client):
    resp = _rpc(mcp_app_client, "resources/list")
    assert resp.status_code == 200
    resources = resp.json()["result"]["resources"]
    assert len(resources) > 0


def test_prompts_list_via_rpc(mcp_app_client):
    resp = _rpc(mcp_app_client, "prompts/list")
    assert resp.status_code == 200
    prompts = resp.json()["result"]["prompts"]
    names = {p["name"] for p in prompts}
    assert "corex-manager-guide" in names


def test_unknown_method_returns_error(mcp_app_client):
    resp = _rpc(mcp_app_client, "no/such/method")
    body = resp.json()
    assert "error" in body
    assert body["error"]["code"] == -32601


def test_batch_rejected(mcp_app_client):
    resp = mcp_app_client.post(
        "/mcp",
        json=[
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ],
    )
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == -32600


def test_healthz(mcp_app_client):
    resp = mcp_app_client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_tools_cache_prewarm_sets_module_cache(monkeypatch, openapi_spec):
    monkeypatch.setenv("COREX_MCP_ALLOW_ANONYMOUS", "true")
    import server as mcp_server
    import tools as mcp_tools

    async def _fake_fetch():
        return openapi_spec

    monkeypatch.setattr(mcp_tools, "_fetch_openapi", _fake_fetch)
    monkeypatch.setattr(mcp_tools, "ensure_backend_ready", lambda: _async_noop())
    importlib.reload(mcp_server)
    from fastapi.testclient import TestClient

    with TestClient(mcp_server.app):
        assert mcp_server._tools_cache is not None
        assert len(mcp_server._tools_cache) > 0


# ---------------------------------------------------------------------------
# Auth gating
# ---------------------------------------------------------------------------


def test_auth_required_when_token_set(monkeypatch, openapi_spec):
    monkeypatch.setenv("COREX_MCP_TOKEN", "secret-token-123")
    monkeypatch.delenv("COREX_MCP_ALLOW_ANONYMOUS", raising=False)
    monkeypatch.setenv("MCP_SERVICE_TOKEN", "svc")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "testserver,127.0.0.1,localhost")
    import tools as mcp_tools

    async def _fake_fetch():
        return openapi_spec

    monkeypatch.setattr(mcp_tools, "_fetch_openapi", _fake_fetch)
    monkeypatch.setattr(mcp_tools, "ensure_backend_ready", lambda: _async_noop())
    import server as mcp_server

    importlib.reload(mcp_server)
    mcp_server._tools_cache = None
    from fastapi.testclient import TestClient

    with TestClient(mcp_server.app) as c:
        resp = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert resp.status_code == 401
        assert resp.headers.get("www-authenticate", "").lower().startswith("bearer")
        resp = c.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            headers={"Authorization": "Bearer secret-token-123"},
        )
        assert resp.status_code == 200
        # Case-insensitive Bearer
        resp = c.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Authorization": "bearer secret-token-123"},
        )
        assert resp.status_code == 200


def test_startup_requires_token_without_anonymous(monkeypatch):
    monkeypatch.delenv("COREX_MCP_TOKEN", raising=False)
    monkeypatch.delenv("COREX_MCP_ALLOW_ANONYMOUS", raising=False)
    monkeypatch.setenv("MCP_SERVICE_TOKEN", "svc")
    import server as mcp_server

    importlib.reload(mcp_server)
    with pytest.raises(RuntimeError, match="COREX_MCP_TOKEN"):
        mcp_server._validate_startup_config()


# ---------------------------------------------------------------------------
# Backend MCP service credential
# ---------------------------------------------------------------------------


class _LifespanOff:
    """Suppress FastAPI lifespan so TestClient does not re-run init_db."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            message = await receive()
            assert message["type"] == "lifespan.startup"
            await send({"type": "lifespan.startup.complete"})
            message = await receive()
            assert message["type"] == "lifespan.shutdown"
            await send({"type": "lifespan.shutdown.complete"})
            return
        await self.app(scope, receive, send)


@pytest.fixture
def service_auth_client(db, monkeypatch):
    """TestClient that exercises real get_current_user (no auth override)."""
    from app.core.database import get_db
    from app.core.dependencies import get_current_user, rate_limit, rate_limit_by_ip
    from app.main import app
    from fastapi.testclient import TestClient

    monkeypatch.setattr("app.api.deps.settings.MCP_SERVICE_TOKEN", "svc-secret")
    monkeypatch.setattr("app.core.middleware.settings.MCP_SERVICE_TOKEN", "svc-secret")

    def _get_db():
        return db

    app.dependency_overrides.clear()
    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[rate_limit_by_ip] = lambda: None
    assert get_current_user not in app.dependency_overrides
    assert rate_limit not in app.dependency_overrides

    with TestClient(_LifespanOff(app)) as c:
        yield c
    app.dependency_overrides.clear()


def test_service_token_authenticates_without_jwt(db, monkeypatch, service_auth_client):
    """X-MCP-Service-Token alone authenticates as the mcp-service user."""
    from app.api.deps import MCP_SERVICE_USERNAME
    from app.models.models import User

    db.add(User(username=MCP_SERVICE_USERNAME, hashed_password="x", role="admin", is_admin=True))
    db.commit()

    resp = service_auth_client.get(
        "/api/v1/backends", headers={"X-MCP-Service-Token": "svc-secret"}
    )
    assert resp.status_code == 200


def test_service_token_mismatch_rejected(db, monkeypatch, service_auth_client):
    from app.api.deps import MCP_SERVICE_USERNAME
    from app.models.models import User

    db.add(User(username=MCP_SERVICE_USERNAME, hashed_password="x", role="admin", is_admin=True))
    db.commit()

    resp = service_auth_client.get(
        "/api/v1/backends", headers={"X-MCP-Service-Token": "wrong"}
    )
    assert resp.status_code == 401


def test_service_call_is_audited(db, monkeypatch, service_auth_client):
    from app.api.deps import MCP_SERVICE_USERNAME
    from app.models.models import AuditEvent, User

    db.add(User(username=MCP_SERVICE_USERNAME, hashed_password="x", role="admin", is_admin=True))
    db.commit()

    before = db.query(AuditEvent).count()
    resp = service_auth_client.post(
        "/api/v1/backends",
        headers={"X-MCP-Service-Token": "svc-secret"},
        json={"name": "mcp-audit-backend"},
    )
    assert resp.status_code < 400, resp.text
    db.expire_all()
    events = (
        db.query(AuditEvent)
        .filter(AuditEvent.username == MCP_SERVICE_USERNAME)
        .order_by(AuditEvent.id.desc())
        .all()
    )
    assert events, f"expected audit row for mcp-service (before={before})"
    payload = events[0].payload
    if isinstance(payload, dict):
        assert payload.get("actor") == "mcp-service"


def test_mcp_service_user_cannot_be_deleted_or_listed(db, client):
    from app.api.deps import MCP_SERVICE_USERNAME
    from app.models.models import User
    from app.services.users import delete_user, list_users

    svc = User(username=MCP_SERVICE_USERNAME, hashed_password="x", role="admin", is_admin=True)
    admin = User(username="admin", hashed_password="x", role="admin", is_admin=True)
    db.add_all([svc, admin])
    db.commit()
    db.refresh(svc)
    db.refresh(admin)

    names = {u.username for u in list_users(db)}
    assert MCP_SERVICE_USERNAME not in names
    assert "admin" in names

    import pytest
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        delete_user(db, svc.id, admin)
    assert exc.value.status_code == 403


def test_mcp_service_password_login_rejected(db):
    import pytest
    from app.api.deps import MCP_SERVICE_USERNAME
    from app.core.security import get_password_hash
    from app.models.models import User
    from app.services.auth import authenticate_user

    db.add(
        User(
            username=MCP_SERVICE_USERNAME,
            hashed_password=get_password_hash("password123!"),
            role="admin",
            is_admin=True,
        )
    )
    db.commit()
    with pytest.raises(ValueError, match="Invalid credentials"):
        authenticate_user(db, MCP_SERVICE_USERNAME, "password123!")


def test_oversized_content_length_rejected(mcp_app_client):
    resp = mcp_app_client.post(
        "/mcp",
        content=b"{}",
        headers={"Content-Type": "application/json", "Content-Length": str(2 * 1024 * 1024)},
    )
    assert resp.status_code == 413


# ---------------------------------------------------------------------------
# Self-registration service
# ---------------------------------------------------------------------------


def test_self_registration_skipped_when_gateway_disabled(db, monkeypatch):
    """When MCP_GATEWAY_ENABLED is False, ensure_self_registration is a no-op."""
    from app.models.mcp import McpServer
    from app.services.mcp_self_register import ensure_self_registration

    monkeypatch.setattr("app.services.mcp_self_register.settings.MCP_GATEWAY_ENABLED", False)
    ensure_self_registration(db)
    assert db.query(McpServer).filter(McpServer.namespace == "corex-manager").count() == 0


def test_self_registration_uses_db_gateway_feature_flag(db, monkeypatch):
    """The UI-managed mcp_gateway_enabled setting overrides the process env default."""
    from app.models.mcp import McpServer
    from app.services import mcp_self_register as mod
    from app.services.settings import set_setting

    monkeypatch.setattr(
        mod,
        "settings",
        type(
            "S",
            (),
            {
                "MCP_GATEWAY_ENABLED": False,
                "MCP_SELF_REGISTER": True,
                "MCP_SERVER_INTERNAL_HOST": "mcp-server",
                "MCP_SERVER_INTERNAL_PORT": 8082,
            },
        )(),
    )
    monkeypatch.setattr(mod, "has_secrets_key", lambda: True)
    monkeypatch.setattr(mod, "encrypt_secret", lambda raw: f"enc:{raw}")
    monkeypatch.setenv("COREX_MCP_TOKEN", "test-token")
    monkeypatch.setattr(
        "app.services.mcp_config.write_config_bundle",
        lambda _db: None,
        raising=False,
    )
    set_setting(db, "mcp_gateway_enabled", "true")

    mod.ensure_self_registration(db)

    assert db.query(McpServer).filter(McpServer.namespace == "corex-manager").count() == 1


def test_self_registration_requires_shared_mcp_token_for_new_server(db, monkeypatch):
    """A registration without COREX_MCP_TOKEN would never authenticate, so don't create it."""
    from app.models.mcp import McpServer
    from app.services import mcp_self_register as mod
    from app.services.settings import set_setting

    monkeypatch.setattr(
        mod,
        "settings",
        type(
            "S",
            (),
            {
                "MCP_GATEWAY_ENABLED": True,
                "MCP_SELF_REGISTER": True,
                "MCP_SERVER_INTERNAL_HOST": "mcp-server",
                "MCP_SERVER_INTERNAL_PORT": 8082,
            },
        )(),
    )
    monkeypatch.setattr(mod, "has_secrets_key", lambda: True)
    monkeypatch.delenv("COREX_MCP_TOKEN", raising=False)
    set_setting(db, "mcp_gateway_enabled", "true")

    mod.ensure_self_registration(db)

    assert db.query(McpServer).filter(McpServer.namespace == "corex-manager").count() == 0


def test_self_registration_creates_server_and_skill(db, monkeypatch):
    """With gateway enabled + secrets key set, registration creates the rows."""
    from app.models.mcp import McpServer, McpSkill, Team
    from app.services import mcp_self_register as mod

    monkeypatch.setattr(
        mod,
        "settings",
        type(
            "S",
            (),
            {
                "MCP_GATEWAY_ENABLED": True,
                "MCP_SELF_REGISTER": True,
                "MCP_SERVER_INTERNAL_HOST": "mcp-server",
                "MCP_SERVER_INTERNAL_PORT": 8082,
            },
        )(),
    )
    monkeypatch.setattr(mod, "has_secrets_key", lambda: True)
    monkeypatch.setattr(mod, "encrypt_secret", lambda raw: f"enc:{raw}")
    monkeypatch.setattr(
        "app.services.mcp_secrets.decrypt_secret",
        lambda raw: raw.split("enc:", 1)[-1] if raw else "",
    )
    monkeypatch.setenv("COREX_MCP_TOKEN", "test-token")
    monkeypatch.setattr(
        "app.services.mcp_config.write_config_bundle",
        lambda _db: None,
        raising=False,
    )

    mod.ensure_self_registration(db)

    server = db.query(McpServer).filter(McpServer.namespace == "corex-manager").first()
    assert server is not None
    assert server.enabled is True
    assert server.url == "http://mcp-server:8082/mcp"

    skill = db.query(McpSkill).filter(McpSkill.name == "corex-manager").first()
    assert skill is not None
    assert skill.enabled is True

    team = db.query(Team).filter(Team.slug == "platform").first()
    assert team is not None

    mod.ensure_self_registration(db)
    assert db.query(McpServer).filter(McpServer.namespace == "corex-manager").count() == 1
    assert db.query(McpSkill).filter(McpSkill.name == "corex-manager").count() == 1


# ---------------------------------------------------------------------------
# Delegated user tokens (in-UI AI chat)
# ---------------------------------------------------------------------------

_DELEGATION_SPEC = {
    "openapi": "3.1.0",
    "paths": {
        "/api/v1/backends": {
            "get": {"operationId": "list_backends_api_v1_backends_get", "summary": "List backends"},
            "post": {"operationId": "create_backend_api_v1_backends_post", "summary": "Create backend"},
        },
        "/api/v1/ai/chat": {"post": {"operationId": "chat_api_v1_ai_chat_post", "summary": "Chat"}},
        "/api/v1/ai/status": {"get": {"operationId": "status_api_v1_ai_status_get", "summary": "Status"}},
    },
}


def test_backend_headers_prefer_delegated_token(monkeypatch):
    import tools as mcp_tools

    monkeypatch.setenv("MCP_SERVICE_TOKEN", "svc-token")
    assert mcp_tools._backend_headers() == {"X-MCP-Service-Token": "svc-token"}
    ctx = mcp_tools.set_delegated_token("user.jwt.value")
    try:
        assert mcp_tools._backend_headers() == {"Authorization": "Bearer user.jwt.value"}
    finally:
        mcp_tools.reset_delegated_token(ctx)
    assert mcp_tools.delegated_token() is None
    assert mcp_tools._backend_headers() == {"X-MCP-Service-Token": "svc-token"}


@pytest.mark.asyncio
async def test_ai_routes_never_become_tools(monkeypatch):
    import tools as mcp_tools

    monkeypatch.setenv("MCP_TOOL_SCOPE", "read")
    read_names = {t["name"] for t in await mcp_tools.discover_tools(_DELEGATION_SPEC)}
    write_names = {t["name"] for t in await mcp_tools.discover_tools(_DELEGATION_SPEC, scope="write")}
    assert not any("ai" in n.split("_") for n in read_names | write_names)
    assert any("create_backend" in n for n in write_names)
    assert not any("create_backend" in n for n in read_names)


def test_oversized_delegated_token_rejected(mcp_app_client):
    resp = _rpc(mcp_app_client, "tools/list", headers={"X-Corex-Delegated-Token": "x" * 9000})
    assert resp.status_code == 400


def test_delegated_requests_see_write_tools(mcp_app_client, monkeypatch):
    import server as mcp_server

    monkeypatch.setenv("MCP_TOOL_SCOPE", "read")
    mcp_server._tools_cache = None
    mcp_server._delegated_tools_cache = None
    plain = {t["name"] for t in _rpc(mcp_app_client, "tools/list").json()["result"]["tools"]}
    delegated = _rpc(mcp_app_client, "tools/list", headers={"X-Corex-Delegated-Token": "a.b.c"}).json()["result"]["tools"]
    mcp_server._delegated_tools_cache = None
    writes = [t for t in delegated if t["name"] not in plain]
    assert writes, "delegated scope should expose write tools"
    assert all(t["annotations"].get("readOnlyHint") is False for t in writes)
    assert all(t["annotations"].get("readOnlyHint") is True for t in delegated if t["name"] in plain)


@pytest.mark.asyncio
async def test_delegated_token_enforces_user_role_end_to_end(client, db, monkeypatch):
    """A delegated viewer JWT forwarded by mcp-server can read but not write."""
    import httpx
    import tools as mcp_tools
    from app.core.dependencies import get_current_user
    from app.main import app as api_app
    from app.models.models import User
    from app.services.ai.corex_mcp import mint_delegated_token

    db.add(User(username="vera", role="viewer", is_admin=False, hashed_password="x"))
    db.commit()
    api_app.dependency_overrides.pop(get_current_user, None)

    api_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api_app), base_url="http://api")
    monkeypatch.setattr(mcp_tools, "backend_request", api_client.request)
    tools = {t["name"]: t for t in await mcp_tools.discover_tools(_DELEGATION_SPEC, scope="write")}
    list_tool = next(t for n, t in tools.items() if "list_backends" in n)
    create_tool = next(t for n, t in tools.items() if "create_backend" in n)

    ctx = mcp_tools.set_delegated_token(mint_delegated_token("vera", "viewer"))
    try:
        _text, is_error = await mcp_tools.call_tool(list_tool, {})
        assert is_error is False
        text, is_error = await mcp_tools.call_tool(create_tool, {})
        assert is_error is True
        assert "HTTP 403" in text, text
    finally:
        mcp_tools.reset_delegated_token(ctx)
        await api_client.aclose()


@pytest.mark.asyncio
async def test_chat_adds_a_pasted_list_with_one_approval(client, db, openapi_spec, monkeypatch):
    """From the model's tool call to the saved entries, through the generated tool and the real API."""
    import tools as mcp_tools
    from app.services.ai.chat import ChatSession, ChatUser, run_chat
    from app.services.ai.credentials import ResolvedCredential

    async def backend_request(method, path, **kwargs):
        return client.request(method, path, params=kwargs.get("params"), json=kwargs.get("json"))

    monkeypatch.setattr(mcp_tools, "backend_request", backend_request)
    catalog = {t["name"]: t for t in await mcp_tools.discover_tools(spec=openapi_spec, scope="write")}

    class Mcp:
        async def list_tools(self):
            return list(catalog.values())

        async def call_tool(self, name, arguments):
            return await mcp_tools.call_tool(catalog[name], arguments)

        async def get_prompt(self, _name):
            return ""

    class Model:
        def __init__(self, *events):
            self.events = events

        async def stream_chat(self, _messages, _tools, _model):
            for event in self.events:
                yield event

    def session(*events):
        credential = ResolvedCredential(id=1, scope="org", provider="openai", api_key="k", base_url=None, model="m")
        chat = ChatSession(ChatUser(user_id=1, username="alice", role="admin"), credential, mcp=Mcp())
        chat.adapter = Model(*events)
        return chat

    lid = client.post("/api/v1/security-lists/network", json={"name": "googlebot"}).json()["id"]
    networks = [f"192.178.4.{n}/27" for n in range(0, 256, 32)] + ["192.178.5.0/27", "192.178.6.0/27"]
    entries = [{"value": value, "note": "googlebot"} for value in networks]
    # As a string, which some models do for nested objects.
    arguments = _json.dumps({"kind": "network", "lid": lid, "body": {"entries": entries}})
    call = {"type": "tool_call", "id": "c1", "name": "call_tool"}
    call["arguments"] = {"name": "add_list_entries", "arguments": arguments}

    history = [{"role": "user", "content": "add these to the list"}]
    events = [e async for e in run_chat(session(call), history)]
    pending = [e for e in events if e["type"] == "confirm_required"]
    assert len(pending) == 1
    assert pending[0]["arguments"]["body"]["entries"] == entries
    assert pending[0]["destructive"] is False

    history += [e["message"] for e in events if e["type"] == "message"]
    approval = {"token": pending[0]["token"], "approved": True}
    events = [e async for e in run_chat(session({"type": "text", "delta": "Added."}), history, approval)]
    assert events[-1] == {"type": "done", "status": "complete"}
    saved = client.get(f"/api/v1/security-lists/network/{lid}/entries").json()
    assert [e["value"] for e in saved] == networks


# ---------------------------------------------------------------------------
# Results that are too long
# ---------------------------------------------------------------------------


def _json_part(text):
    import tools as mcp_tools

    assert text.endswith(mcp_tools._SHORTENED_NOTE)
    return _json.loads(text.removesuffix(mcp_tools._SHORTENED_NOTE))


def test_fit_json_leaves_a_short_result_alone():
    import tools as mcp_tools

    assert mcp_tools.fit_json({"a": [1, 2]}, 100) == '{"a":[1,2]}'


@pytest.mark.parametrize("limit", [2_000, 16_384, 100_000])
def test_fit_json_shows_every_list_even_after_a_huge_one(limit):
    import tools as mcp_tools

    entries = [{"id": i, "value": f"10.0.{i // 256}.{i % 256}/32", "note": "feed"} for i in range(5_000)]
    text = mcp_tools.fit_json([{"id": 1, "name": "feed", "entries": entries}, {"id": 2, "name": "googlebot", "entries": []}], limit)
    assert len(text) <= limit
    feed, googlebot = _json_part(text)
    assert googlebot == {"id": 2, "name": "googlebot", "entries": []}
    assert feed["entries"][-1] == f"... {5_000 - len(feed['entries']) + 1} more not shown"


def test_fit_json_uses_the_room_for_one_long_list():
    import tools as mcp_tools

    text = mcp_tools.fit_json({"total": 5_000, "items": [{"id": i} for i in range(5_000)]}, 16_384)
    data = _json_part(text)
    assert 14_000 < len(text) <= 16_384
    assert data["total"] == 5_000 and data["items"][-1] == f"... {5_000 - len(data['items']) + 1} more not shown"


def test_fit_json_cuts_a_long_text_but_keeps_the_rest():
    import tools as mcp_tools

    data = _json_part(mcp_tools.fit_json({"content": "x" * 100_000, "sha256": "abc"}, 16_384))
    assert data["sha256"] == "abc" and data["content"].endswith("[cut, 100000 characters in total]")


def test_fit_json_never_exceeds_the_limit():
    import tools as mcp_tools

    assert len(mcp_tools.fit_json({f"10.0.0.{i}": "x" * 50 for i in range(5_000)}, 1_000)) <= 1_000


@pytest.mark.asyncio
async def test_new_list_is_visible_next_to_a_large_one(client, openapi_spec, monkeypatch):
    import tools as mcp_tools

    async def backend_request(method, path, **kwargs):
        return client.request(method, path, params=kwargs.get("params"), json=kwargs.get("json"))

    monkeypatch.setattr(mcp_tools, "backend_request", backend_request)
    feed = [{"value": f"10.{i // 256}.{i % 256}.0/24", "note": "feed"} for i in range(400)]
    client.post("/api/v1/security-lists/network", json={"name": "a_feed", "entries": feed})
    client.post("/api/v1/security-lists/network", json={"name": "googlebot"})
    catalog = {t["name"]: t for t in await mcp_tools.discover_tools(spec=openapi_spec, scope="read")}
    text, is_error = await mcp_tools.call_tool(catalog["list_network_lists"], {}, max_chars=16_384)
    assert not is_error and len(text) <= 16_384
    assert {"a_feed", "googlebot"} <= {item["name"] for item in _json_part(text)}


def test_server_reads_the_requested_result_length():
    import server as mcp_server

    assert mcp_server._requested_max_chars({"_meta": {"corex/maxChars": 500}}) == 500
    for params in ({}, {"_meta": None}, {"_meta": {"corex/maxChars": "500"}}, {"_meta": {"corex/maxChars": -1}}):
        assert mcp_server._requested_max_chars(params) is None


# ---------------------------------------------------------------------------
# What the chat learns about the tools
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_risky_tools_are_marked_destructive(openapi_spec):
    import tools as mcp_tools

    tools = {t["name"]: t for t in await mcp_tools.discover_tools(spec=openapi_spec, scope="write")}
    assert mcp_tools._DESTRUCTIVE_TOOLS <= set(tools), "renamed or removed endpoint"
    marked = {n for n, t in tools.items() if t["annotations"]["destructiveHint"]}
    assert marked == mcp_tools._DESTRUCTIVE_TOOLS | {n for n, t in tools.items() if t["_method"] == "DELETE"}
    assert not any(tools[n]["annotations"]["readOnlyHint"] for n in marked)
    assert not {"create_backend", "add_list_entries", "apply_config"} & marked


@pytest.mark.asyncio
async def test_tools_say_when_they_need_confirm(openapi_spec):
    import tools as mcp_tools

    tools = await mcp_tools.discover_tools(spec=openapi_spec, scope="write")
    with_confirm = [t for t in tools if "confirm" in t["inputSchema"]["properties"]]
    assert {t["name"] for t in with_confirm} == {"update_dns_nameservers", "delete_dns_record"}
    for tool in with_confirm:
        assert "confirm=true" in tool["description"]
        assert "Must be true" in tool["inputSchema"]["properties"]["confirm"]["description"]
    for kind in ("network", "asn", "geo", "ja4", "pattern"):
        description = next(t["description"] for t in tools if t["name"] == f"update_{kind}_list")
        assert "replaces every entry" in description and "add_list_entries" in description


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "wanted"),
    [
        ("issue a certificate", "issue_cert"),
        ("renew ssl certificates", "renew_all"),
        ("apply the config", "apply_config"),
        ("add networks to a list", "add_list_entries"),
        ("add entries to a network list", "add_list_entries"),
        ("list the network lists", "list_network_lists"),
        ("block an ip address", "create_security_rule"),
        ("block an ip address", "list_network_lists"),
        ("change the name servers at the registrar", "update_dns_nameservers"),
        ("add a dns record", "create_dns_record"),
        ("remove a backend", "delete_backend"),
        ("clear the cache", "clear_all_caches"),
        ("page protect scripts", "list_page_protect_scripts"),
        ("firewall rules", "list_waf_rules"),
    ],
)
async def test_tool_search_finds_the_tool_for_everyday_words(openapi_spec, query, wanted):
    import tools as mcp_tools
    from app.services.ai.chat import _search

    catalog = await mcp_tools.discover_tools(spec=openapi_spec, scope="write")
    hits = [h["name"] for h in _search(catalog, query, 15)]
    assert wanted in hits, hits


@pytest.mark.asyncio
async def test_chat_accepts_a_plain_id_for_every_tool_with_one_id(openapi_spec):
    import tools as mcp_tools
    from app.services.ai.chat import _name_the_id

    catalog = await mcp_tools.discover_tools(spec=openapi_spec, scope="write")
    checked = 0
    for tool in catalog:
        ids = [k for k in tool["inputSchema"]["required"] if k.endswith("id")]
        if len(ids) == 1 and "id" not in tool["inputSchema"]["properties"]:
            assert ids[0] in tool["_path_params"], tool["name"]
            assert _name_the_id(tool, {"id": 1}) == {ids[0]: 1}, tool["name"]
            checked += 1
    assert checked > 100


def test_whole_guide_reaches_the_chat():
    import prompts as mcp_prompts
    from app.services.ai.chat import GUIDE_MAX_CHARS

    guide = mcp_prompts.get_prompt("corex-manager-guide", {})["messages"][0]["content"]["text"]
    assert len(guide) <= GUIDE_MAX_CHARS
