"""Built-in http upstreams vs. user backends with the same name.

Angie refuses the whole config when two upstreams share a name, compared
case-insensitively (`[emerg] duplicate upstream "mcp_gateway"`). The built-in
ones therefore use names `_safe_name` cannot return, and the user's upstream
keeps its own: stats, `upstream_control`, health checks and the agent bundle
look it up by `_safe_name(backend.name)`.
"""

import re

import pytest
from app.models.models import McpServer, McpServerReplica, Team
from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_security_rule, make_server

BUILTIN = [
    "0cx_mcp_up_multi",
    "0cx_mcp_gateway",
    "0cx_cap_api_proxy",
    "0cx_cap_service_proxy",
]


def _config(db, backend_name: str) -> str:
    """Config with every built-in upstream on, next to one user backend."""
    backend = make_backend(db, name=backend_name)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, options={"mcp_route_enabled": True})
    set_setting(db, "mcp_gateway_enabled", "true")
    make_security_rule(db, action="challenge", listener_ids=[listener.id])
    team = Team(name="t", slug="t")
    db.add(team)
    db.flush()
    server = McpServer(team_id=team.id, name="multi", namespace="multi", url="http://10.0.0.8/mcp")
    db.add(server)
    db.flush()
    db.add(McpServerReplica(server_id=server.id, url="http://10.0.0.9/mcp"))
    db.flush()
    return angie.generate_config(db)


def _upstreams(cfg: str) -> list[str]:
    return re.findall(r"^\s*upstream (\S+) \{", cfg, re.M)


@pytest.mark.parametrize("name", [
    "mcp_gateway",
    "MCP_Gateway",  # Angie ignores case
    "mcp gateway",  # `_safe_name` turns it into mcp_gateway
    "cap_api_proxy",
    "cap_service_proxy",
    "mcp_up_multi",
    # The internal names themselves.
    *BUILTIN,
])
def test_backend_named_like_builtin_upstream(db, name):
    cfg = _config(db, name)
    user = angie._safe_name(name)

    upstreams = _upstreams(cfg)
    assert {user, *BUILTIN} <= set(upstreams)
    assert len({u.lower() for u in upstreams}) == len(upstreams)
    # Fails when a new built-in upstream gets a name that backends can take.
    assert all(u.startswith("0cx_") for u in upstreams if u != user)
    # The user's upstream keeps its name everywhere it is referred to.
    assert f"zone {user} 1m;" in cfg
    assert f"proxy_pass  http://{user};" in cfg
    assert f"upstream_control  {user};" in cfg


def test_builtin_routes_target_builtin_upstreams(db):
    """Each built-in route must reach its own upstream, not the backend."""
    cfg = _config(db, "mcp_gateway")

    def location(title: str) -> str:
        return cfg.split(f"location {title} {{", 1)[1].split("}", 1)[0]

    assert "proxy_pass  http://0cx_mcp_gateway;" in location("^~ /mcp")
    assert "proxy_pass  https://0cx_cap_api_proxy;" in location("= /_cap/challenge")
    assert "proxy_pass  https://0cx_cap_api_proxy;" in location("= /_cap/verify")
    assert "proxy_pass  http://0cx_cap_service_proxy/;" in location("^~ /_cap/")
    for title in ("= /mcp-up/multi", "/mcp-up/multi/"):
        assert "proxy_pass  http://0cx_mcp_up_multi;" in location(title)
        # The internal name stays internal: replicas see the same Host as before.
        assert "proxy_set_header  Host  mcp_up_multi;" in location(title)


@pytest.mark.parametrize("name", BUILTIN)
def test_builtin_names_are_out_of_reach_of_backends(name):
    """`_safe_name` never returns a name that starts with a digit."""
    assert name[0].isdigit()
    assert angie._safe_name(name) != name
