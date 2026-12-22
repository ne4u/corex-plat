"""URLs of MCP servers and replicas must not break or extend angie.conf.

The host of a server with replicas is written into an upstream block, so a
replica at `http://10.0.0.9;keepalive 7;server 10.0.0.7/mcp` used to add
directives, and an IPv6 replica made Angie refuse the whole config.
"""

import re

import pytest
from app.models.mcp import McpServer, McpServerReplica, Team
from app.services import angie
from app.services.mcp_config import build_config_bundle
from app.services.mcp_url import parse_mcp_url

BAD_URLS = [
    "http://10.0.0.9;keepalive 7;server 10.0.0.7/mcp",
    "http://10.0.0.9:80;keepalive 7/mcp",
    "http://a b/mcp",
    "http://a{b}/mcp",
    "http://$host/mcp",
    "http://a\uff1bb/mcp",  # full-width semicolon, `;` after IDN conversion
    "http://[fe80::1%;keepalive 7]/mcp",  # Python accepts any zone ID
    "http://[fe80::1%25eth0]/mcp",
    "http://[bad/mcp",
    "http://h:0/mcp",
    "http://h:99999/mcp",
    "http:///mcp",
    "ftp://h/mcp",
    "/mcp",
]


@pytest.mark.parametrize("url", [*BAD_URLS, "", None])
def test_parse_refuses(url):
    with pytest.raises(ValueError):
        parse_mcp_url(url)


@pytest.mark.parametrize(
    "url, endpoint",
    [
        ("https://mcp.example.com/mcp", ("https", "mcp.example.com", 443)),
        ("HTTP://User:pw@MCP.example.com:8080/x?y=;", ("http", "mcp.example.com", 8080)),
        ("http://my_mcp-1:8082/mcp", ("http", "my_mcp-1", 8082)),
        ("http://10.0.0.9/mcp", ("http", "10.0.0.9", 80)),
        ("http://[FD00:0::1]/mcp", ("http", "[fd00::1]", 80)),
        ("https://[fd00::1]:8443/mcp", ("https", "[fd00::1]", 8443)),
        ("https://m\u00fcnchen.example/mcp", ("https", "xn--mnchen-3ya.example", 443)),
    ],
)
def test_parse_accepts(url, endpoint):
    assert parse_mcp_url(url) == endpoint


def _pool(db, url, *replicas, namespace="srv", **server):
    """Store rows directly, as they may exist from before the API check."""
    team = Team(name="T", slug="t")
    db.add(team)
    db.flush()
    row = McpServer(team_id=team.id, name="srv", namespace=namespace, url=url, **server)
    db.add(row)
    db.flush()
    db.add_all([McpServerReplica(server_id=row.id, url=u) for u in replicas])
    db.commit()


def _servers(cfg):
    return re.findall(r"^\s*server ([^\s{]+);$", cfg, re.MULTILINE)


@pytest.mark.parametrize("bad", BAD_URLS)
def test_stored_bad_replica_is_left_out(db, bad):
    _pool(db, "http://10.0.0.8/mcp", bad, "http://10.0.0.6/mcp")
    cfg = angie.generate_mcp_upstreams(db)
    upstream = cfg.split("}", 1)[0]
    assert _servers(upstream) == ["10.0.0.8:80", "10.0.0.6:80"]
    # hash, two servers and the comment: nothing else got in
    assert upstream.count(";") == 3
    assert re.search(r"# left out, invalid URL: replica \d+\n", upstream)


def test_stored_bad_server_url_keeps_the_replicas(db):
    _pool(db, "http://x;return 1/mcp", "https://b.example.com/mcp")
    cfg = angie.generate_mcp_upstreams(db)
    assert _servers(cfg) == ["b.example.com:443"]
    assert "return 1" not in cfg
    assert re.search(r"proxy_ssl_name\s+b\.example\.com;", cfg)


def test_pool_without_a_valid_url_is_not_emitted(db):
    _pool(db, "http://a;b/mcp", "http://c;d/mcp")
    cfg = angie.generate_mcp_upstreams(db)
    # Angie refuses an upstream that has no servers
    assert "upstream " not in cfg
    assert "/mcp-up/" not in cfg


def test_ipv6_endpoints_keep_their_brackets(db):
    _pool(db, "http://[fd00::1]/mcp", "http://[fd00::2]:8080/mcp")
    assert _servers(angie.generate_mcp_upstreams(db)) == ["[fd00::1]:80", "[fd00::2]:8080"]


def test_stdio_server_gets_no_pool(db):
    _pool(db, None, "http://10.0.0.9/", transport_type="stdio", command="npx")
    assert "upstream " not in angie.generate_mcp_upstreams(db)


def test_stored_bad_namespace_gets_no_location(db):
    # marketplace installs store the namespace unchecked
    _pool(db, "http://10.0.0.8/mcp", "http://10.0.0.9/mcp", namespace="x { return 200; } location /y")
    assert "return 200" not in angie.generate_mcp_upstreams(db)


@pytest.mark.parametrize(
    "server, namespace, gateway_url",
    [
        # Angie runs a pool: the gateway goes there
        ("http://10.0.0.8/mcp", "srv", "http://angie:8090/mcp-up/srv/mcp"),
        ("http://a;b/mcp", "srv", "http://angie:8090/mcp-up/srv/mcp"),
        ("http://[bad/mcp", "srv", "http://angie:8090/mcp-up/srv/mcp"),
        # no pool: the gateway keeps the server's own URL
        ("http://10.0.0.8/mcp", "a+b", "http://10.0.0.8/mcp"),
        (None, "srv", None),
    ],
)
def test_gateway_is_sent_to_the_pool_only_if_angie_has_one(db, server, namespace, gateway_url):
    _pool(db, server, "http://10.0.0.9/mcp", namespace=namespace)
    assert build_config_bundle(db)["servers"][0]["url"] == gateway_url
    has_pool = f"location /mcp-up/{namespace}/" in angie.generate_mcp_upstreams(db)
    assert has_pool == (gateway_url or "").startswith("http://angie:")


@pytest.fixture
def servers(client):
    """URL of the servers endpoint, and a payload that creates a valid one."""
    client.post("/api/v1/mcp/teams", json={"name": "T", "slug": "t"})
    team_id = client.get("/api/v1/mcp/teams").json()[0]["id"]
    return "/api/v1/mcp/servers", {"team_id": team_id, "name": "srv", "url": "http://10.0.0.8/mcp"}


@pytest.mark.parametrize("bad", BAD_URLS)
def test_api_refuses_bad_urls(client, servers, bad):
    path, payload = servers
    assert client.post(path, json={**payload, "url": bad}).status_code == 400
    assert client.get(path).json() == []

    server = f"{path}/{client.post(path, json=payload).json()['id']}"
    assert client.put(server, json={"url": bad}).status_code == 400
    assert client.get(path).json()[0]["url"] == payload["url"]

    replicas = f"{server}/replicas"
    assert client.post(replicas, json={"url": bad}).status_code == 400
    rid = client.post(replicas, json={"url": "http://[fd00::1]/mcp"}).json()["id"]
    assert client.put(f"{replicas}/{rid}", json={"url": bad}).status_code == 400
    assert [r["url"] for r in client.get(replicas).json()] == ["http://[fd00::1]/mcp"]


def test_api_still_accepts_stdio_servers(client, servers):
    path, payload = servers
    stdio = {**payload, "url": None, "transport_type": "stdio", "command": "npx"}
    resp = client.post(path, json=stdio)
    assert resp.status_code == 200
    server = f"{path}/{resp.json()['id']}"
    assert client.put(server, json={"url": None, "description": "d"}).status_code == 200
    # a replica needs a server URL to match
    resp = client.post(f"{server}/replicas", json={"url": "http://10.0.0.9/"})
    assert resp.status_code == 400
    assert "Server URL" in resp.json()["detail"]


@pytest.mark.parametrize("new_url", ["https://10.0.0.8/mcp", "http://10.0.0.8/other"])
def test_api_server_url_must_keep_matching_its_replicas(client, servers, new_url):
    path, payload = servers
    server = f"{path}/{client.post(path, json=payload).json()['id']}"
    rid = client.post(f"{server}/replicas", json={"url": "http://10.0.0.9/mcp"}).json()["id"]
    replica = f"{server}/replicas/{rid}"

    resp = client.put(server, json={"url": new_url})
    assert resp.status_code == 400
    assert f"Disable or delete replica {rid}" in resp.json()["detail"]
    # another host, or the unchanged URL that the UI sends along, is fine
    assert client.put(server, json={"url": "http://10.0.0.7/mcp"}).status_code == 200
    assert client.put(server, json={"url": "http://10.0.0.7/mcp", "description": "d"}).status_code == 200

    # the way through: disable the replica, change the server, then the replica
    assert client.put(replica, json={"enabled": False}).status_code == 200
    assert client.put(server, json={"url": new_url}).status_code == 200
    assert client.put(replica, json={"enabled": True}).status_code == 400
    moved = new_url.replace("10.0.0.8", "10.0.0.9")
    assert client.put(replica, json={"enabled": True, "url": moved}).status_code == 200
