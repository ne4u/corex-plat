"""TLS towards MCP servers that have replicas (generate_mcp_upstreams).

Angie refuses the whole config when `proxy_ssl_verify on` has no trusted
certificate, so one https MCP server with a replica used to block every apply.
"""

import re

import pytest
from app.core.config import get_settings
from app.models.mcp import McpServer, McpServerReplica, Team
from app.services import angie


def _pool(db, server, *replicas):
    """Add one MCP server; each endpoint is (url, verify_tls)."""
    team = Team(name="T", slug="t")
    db.add(team)
    db.flush()
    row = McpServer(team_id=team.id, name="srv", namespace="srv", url=server[0], verify_tls=server[1])
    db.add(row)
    db.flush()
    for url, verify in replicas:
        db.add(McpServerReplica(server_id=row.id, url=url, verify_tls=verify))
    db.commit()
    return row


def _locations(cfg):
    """Bodies of the two /mcp-up/srv locations, whitespace collapsed."""
    bodies = re.findall(r"location (?:= )?/mcp-up/srv/? \{(.*?)\n    \}", cfg, re.DOTALL)
    assert len(bodies) == 2
    return [re.sub(r"[ \t]+", " ", b) for b in bodies]


def _servers(cfg):
    return re.findall(r"^\s*server ([^\s{]+);", cfg, re.MULTILINE)


def test_verified_https_pool_has_ca_and_name(db):
    _pool(db, ("https://mcp.example.com/mcp", True), ("https://10.0.0.9:8443/mcp", True))
    cfg = angie.generate_mcp_upstreams(db)
    assert _servers(cfg) == ["mcp.example.com:443", "10.0.0.9:8443"]
    for body in _locations(cfg):
        assert "proxy_pass https://" in body
        assert "proxy_ssl_verify on;" in body
        assert "proxy_ssl_trusted_certificate \"/etc/ssl/certs/ca-certificates.crt\";" in body
        # default depth 1 rejects public chains with two intermediates
        assert "proxy_ssl_verify_depth 4;" in body
        # without these Angie checks the certificate against the upstream's
        # internal name and sends no SNI
        assert "proxy_ssl_server_name on;" in body
        assert "proxy_ssl_name mcp.example.com;" in body


def test_ca_file_is_configurable(db, monkeypatch):
    monkeypatch.setattr(get_settings(), "MCP_UPSTREAM_CA_FILE", "/app/certs/my ca;1.pem")
    _pool(db, ("https://mcp.example.com/mcp", True), ("https://10.0.0.9/mcp", True))
    for body in _locations(angie.generate_mcp_upstreams(db)):
        assert "proxy_ssl_trusted_certificate \"/app/certs/my ca;1.pem\";" in body


@pytest.mark.parametrize("server_verify, replica_verify", [(True, False), (False, True)])
def test_one_verifying_endpoint_verifies_the_pool(db, server_verify, replica_verify):
    _pool(db, ("https://a.example.com/mcp", server_verify), ("https://b.example.com/mcp", replica_verify))
    for body in _locations(angie.generate_mcp_upstreams(db)):
        assert "proxy_ssl_verify on;" in body
        assert "proxy_ssl_name a.example.com;" in body


def test_verification_off_everywhere_stays_off(db):
    _pool(db, ("https://a.example.com/mcp", False), ("https://b.example.com/mcp", False))
    for body in _locations(angie.generate_mcp_upstreams(db)):
        assert "proxy_pass https://" in body
        assert "proxy_ssl_" not in body


def test_http_pool_has_no_tls_directives(db):
    _pool(db, ("http://a.example.com/mcp", True), ("http://b.example.com:8080/mcp", True))
    cfg = angie.generate_mcp_upstreams(db)
    assert _servers(cfg) == ["a.example.com:80", "b.example.com:8080"]
    for body in _locations(cfg):
        assert "proxy_pass http://" in body
        assert "proxy_ssl_" not in body


def test_mixed_pool_leaves_http_endpoints_out(db):
    _pool(
        db,
        ("http://a.example.com/mcp", True),
        ("https://b.example.com/mcp", False),
        ("https://c.example.com/mcp", False),
    )
    cfg = angie.generate_mcp_upstreams(db)
    assert _servers(cfg) == ["b.example.com:443", "c.example.com:443"]
    assert "# left out, http URL in an https pool: server a.example.com:80;" in cfg
    for body in _locations(cfg):
        assert "proxy_pass https://" in body
        # the left-out endpoint's verify_tls does not count
        assert "proxy_ssl_verify" not in body


def test_mixed_pool_is_verified_against_the_first_https_url(db):
    _pool(db, ("http://a.example.com/mcp", True), ("https://b.example.com/mcp", True))
    for body in _locations(angie.generate_mcp_upstreams(db)):
        assert "proxy_ssl_name b.example.com;" in body


@pytest.fixture
def member_team(client):
    client.post("/api/v1/mcp/teams", json={"name": "T", "slug": "t"})
    return client.get("/api/v1/mcp/teams").json()[0]["id"]


def test_api_rejects_replica_with_another_scheme(client, member_team):
    sid = client.post(
        "/api/v1/mcp/servers",
        json={"team_id": member_team, "name": "srv", "url": "https://a.example.com/mcp"},
    ).json()["id"]
    replicas = f"/api/v1/mcp/servers/{sid}/replicas"

    resp = client.post(replicas, json={"url": "http://b.example.com/mcp"})
    assert resp.status_code == 400
    assert "scheme" in resp.json()["detail"]

    resp = client.post(replicas, json={"url": "https://b.example.com/mcp"})
    assert resp.status_code == 200
    resp = client.put(f"{replicas}/{resp.json()['id']}", json={"url": "http://b.example.com/mcp"})
    assert resp.status_code == 400
    assert client.get(replicas).json()[0]["url"] == "https://b.example.com/mcp"
