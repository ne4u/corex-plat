"""Tests for /system/health MCP section."""


def test_system_health_includes_mcp(client):
    resp = client.get("/api/v1/system/health")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "mcp" in data
    assert data["mcp"]["enabled"] is True
    assert "gateway" in data["mcp"]
    assert "available" in data["mcp"]["gateway"]
    assert data["mcp"]["servers"]["total"] == 0


def test_system_health_skips_gateway_probe_when_not_deployed(client, monkeypatch):
    import httpx
    from app.core.config import get_settings

    def _no_probe(*a, **kw):
        raise AssertionError("gateway must not be probed when MCP_GATEWAY_RS_INTERNAL_HOST is empty")

    monkeypatch.setattr(httpx, "get", _no_probe)
    monkeypatch.setattr(get_settings(), "MCP_GATEWAY_RS_INTERNAL_HOST", "")
    resp = client.get("/api/v1/system/health")
    assert resp.status_code == 200, resp.text
    mcp = resp.json()["mcp"]
    assert mcp["enabled"] is False
    assert mcp["gateway"] == {"available": False, "error": None}
    assert mcp["servers"]["total"] == 0


def test_system_health_mcp_counts(client, db):
    from app.models.mcp import McpServer, Team
    team = Team(name="t1", slug="t1")
    db.add(team)
    db.commit()
    db.add(McpServer(team_id=team.id, name="s1", namespace="s1", url="http://x", health_status="healthy", enabled=True))
    db.add(McpServer(team_id=team.id, name="s2", namespace="s2", url="http://y", health_status="unhealthy", enabled=True))
    db.commit()
    resp = client.get("/api/v1/system/health")
    assert resp.status_code == 200
    servers = resp.json()["mcp"]["servers"]
    assert servers["total"] == 2
    assert servers["healthy"] == 1
    assert servers["unhealthy"] == 1


def test_system_health_includes_valkey_and_vector(client):
    resp = client.get("/api/v1/system/health")
    assert resp.status_code == 200
    data = resp.json()
    # Valkey: live probe shape (available + error + mode)
    assert "valkey" in data
    assert "available" in data["valkey"]
    assert "mode" in data["valkey"]
    assert data["valkey"]["mode"] in ("standalone", "sentinel")
    # Vector: container/sidecar status shape
    assert "vector" in data
    assert "running" in data["vector"]
    assert "available" in data["vector"]


def test_restart_service_unknown_rejected(client):
    resp = client.post("/api/v1/system/services/not-a-service/restart")
    assert resp.status_code == 400


def test_restart_service_api_itself_rejected(client):
    # The backend container must never be restartable through the API —
    # restarting it would kill the process serving the request.
    resp = client.post("/api/v1/system/services/api/restart")
    assert resp.status_code == 400


def test_restart_service_success(client, monkeypatch):
    from app.services import runtime as runtime_mod

    class _FakeRuntime:
        def restart_service(self, service):
            assert service == "vector"
            return True, ""

    monkeypatch.setattr(runtime_mod, "get_runtime", lambda: _FakeRuntime())
    # get_runtime is imported into system.py's namespace lazily at call time
    # via `from ...services.runtime import get_runtime` — patch there too if needed.
    import app.api.v1.system as system_mod
    monkeypatch.setattr(system_mod, "get_runtime", lambda: _FakeRuntime(), raising=False)

    resp = client.post("/api/v1/system/services/vector/restart")
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "ok"


def test_restart_service_runtime_failure(client, monkeypatch):
    import app.api.v1.system as system_mod

    class _FailRuntime:
        def restart_service(self, service):
            return False, "container not found"

    monkeypatch.setattr(system_mod, "get_runtime", lambda: _FailRuntime(), raising=False)
    resp = client.post("/api/v1/system/services/vector/restart")
    assert resp.status_code == 503
    assert "container not found" in resp.json()["detail"]


def test_system_health_xdp_hidden_until_enabled(client, monkeypatch):
    data = client.get("/api/v1/system/health").json()
    assert data["xdp"]["enabled"] is False

    from app.services import xdp_guard

    monkeypatch.setattr(xdp_guard, "fetch_agent_status", lambda: None)
    assert client.put("/api/v1/xdp/settings", json={"enabled": True}).status_code == 200
    xdp = client.get("/api/v1/system/health").json()["xdp"]
    assert xdp["enabled"] is True and xdp["ok"] is False and xdp["error"]

    monkeypatch.setattr(
        xdp_guard,
        "fetch_agent_status",
        lambda: {
            "platform_supported": True,
            "available": True,
            "sidecar": {"kernel": "6.1.0", "ifaces": [{"name": "eth0", "mode": "native", "error": None}]},
        },
    )
    xdp = client.get("/api/v1/system/health").json()["xdp"]
    assert xdp["ok"] is True and xdp["error"] is None and xdp["mode"] == "monitor"


def test_system_health_includes_database(client):
    db = client.get("/api/v1/system/health").json()["database"]
    assert db["available"] is True
    assert db["error"] is None
    assert db["dialect"]
    assert db["latency_ms"] >= 0
