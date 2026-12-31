"""Tests for /system/health MCP section."""

import pytest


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


REASON = "DLP rule cards: invalid regex"
REFUSED = {"running_sha256": "a1", "pending_bad_sha256": "b2", "last_error": REASON, "last_error_at": 1797983772}


def _gateway(monkeypatch, body, status=200):
    """What the gateway's /status says; None: it does not run."""
    import httpx

    def get(url, **kw):
        if body is None:
            raise httpx.ConnectError("refused")
        return httpx.Response(status, json=body, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", get)


def _health(client):
    return client.get("/api/v1/system/health").json()["mcp"]["gateway"]


def _status(client):
    return client.get("/api/v1/mcp/gateway/status").json()


@pytest.mark.parametrize("reloads, rejected, error", [
    (REFUSED, True, REASON),
    # Not readable, so there is no hash.
    ({**REFUSED, "pending_bad_sha256": ""}, True, REASON),
    # Right again: the last error stays in the statistics.
    ({**REFUSED, "pending_bad_sha256": None}, False, None),
    ({"running_sha256": "a1", "pending_bad_sha256": None, "last_error": None, "last_error_at": None}, False, None),
    # An older gateway.
    (None, False, None),
])
def test_a_config_that_the_gateway_rejects_is_shown(client, monkeypatch, reloads, rejected, error):
    _gateway(monkeypatch, {"status": "ok", "configured": True} | ({"reloads": reloads} if reloads else {}))
    # It still answers, and a restart would leave it without a config, so it does not count as down.
    assert _health(client) == {"available": True, "error": None, "config_rejected": rejected, "config_error": error}
    status = _status(client)
    assert status["reachable"] is True and status["error"] is None
    assert (status["config_rejected"], status["config_error"]) == (rejected, error)


def test_only_admins_see_why(client, monkeypatch):
    """The reason can name the rules of another team."""
    from app.core.dependencies import get_current_user
    from app.main import app
    from app.models.auth import User

    _gateway(monkeypatch, {"status": "ok", "reloads": REFUSED})
    viewer = User(username="viewer", role="viewer", is_admin=False, hashed_password="x")
    monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: viewer)
    for answer in (_health(client), _status(client)):
        assert answer["config_rejected"] is True and answer["config_error"] is None


@pytest.mark.parametrize("seconds, up", [(0.1, True), (4, True), (6, False)])
def test_the_dashboard_and_the_gateway_page_agree(client, monkeypatch, seconds, up):
    """However long the gateway takes to answer."""
    import httpx

    def get(url, timeout, **kw):
        if seconds > timeout:
            raise httpx.ReadTimeout("timed out")
        return httpx.Response(200, json={"status": "ok"}, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", get)
    health, status = _health(client), _status(client)
    assert health["available"] is status["reachable"] is up
    assert health["error"] == status["error"] == (None if up else "Gateway did not answer in time")


@pytest.mark.parametrize("body, status", [(None, 200), ({"reloads": REFUSED}, 403)])
def test_a_gateway_that_does_not_tell(client, monkeypatch, body, status):
    _gateway(monkeypatch, body, status)
    health = _health(client)
    assert health["available"] is False and health["error"] == _status(client)["error"] is not None
    assert health["config_rejected"] is False and _status(client)["config_rejected"] is False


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


@pytest.mark.parametrize("stored, live, shown", [
    ("unhealthy", "healthy", "healthy"),
    ("healthy", "unhealthy", "unhealthy"),
    ("healthy", None, "healthy"),  # the gateway wrote nothing: the stored value counts
])
def test_the_live_health_of_a_server_wins(client, db, monkeypatch, stored, live, shown):
    """What the gateway's health checker wrote to Valkey, not the older value in the database."""
    import json

    from app.api.v1 import mcp as mcp_api
    from app.models.mcp import McpServer, Team

    team = Team(name="t1", slug="t1")
    db.add(team)
    db.commit()
    server = McpServer(team_id=team.id, name="s1", namespace="s1", url="http://x", health_status=stored, enabled=True)
    db.add(server)
    db.commit()
    written = {"server_id": server.id, "status": live, "error": None, "checked_at": 1798255513.1}

    class Valkey:
        def get(self, key):
            return json.dumps(written) if live and key == f"mcp:gw:health:{server.id}" else None

    monkeypatch.setattr(mcp_api, "get_valkey_client", Valkey)
    servers = client.get("/api/v1/system/health").json()["mcp"]["servers"]
    assert servers == {"total": 1, "healthy": 0, "unhealthy": 0, "unknown": 0} | {shown: 1}
    health = client.get(f"/api/v1/mcp/servers/{server.id}/health").json()
    assert health["status"] == (live or "unknown")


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
            "sidecar_age_secs": 3,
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


@pytest.mark.parametrize("output, version", [(None, None), ("", None), ("HAProxy 3.5.2\nmore", "HAProxy 3.5.2")])
def test_system_health_without_a_proxy_version(client, monkeypatch, output, version):
    """On Swarm the api cannot ask the proxy for it."""
    import app.api.v1.system as system_mod

    runtime = system_mod.get_runtime()
    monkeypatch.setattr(type(runtime), "dataplane_version", lambda self: output)
    monkeypatch.setattr(system_mod, "_angie_reachable", lambda: (True, None))
    resp = client.get("/api/v1/system/health")
    assert resp.status_code == 200, resp.text
    assert resp.json()["proxy_version"] == version
