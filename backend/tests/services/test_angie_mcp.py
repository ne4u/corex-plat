"""MCP Gateway routing → Angie upstream + /mcp location emission
(protocol=mcp listener + mcp_route_enabled opt-in parity), and the
api_armor per-listener opt-in xngin_var."""

import pytest
from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_fcgi_app, make_listener, make_server


def _web_listener(db, name="in", **kw):
    backend = make_backend(db, name=f"be-{name}")
    make_server(db, backend.id)
    return make_listener(db, backend=backend, name=name, **kw)


def test_mcp_route_enabled_emits_gateway_routing(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    _web_listener(db, options={"mcp_route_enabled": True})
    cfg = angie.generate_config(db)
    assert "upstream 0cx_mcp_gateway" in cfg
    assert "server  mcp-gateway-rs:8089 max_fails=0" in cfg
    assert "location ^~ /mcp" in cfg
    assert "location ^~ /.well-known/oauth-protected-resource" in cfg
    assert "proxy_pass  http://0cx_mcp_gateway;" in cfg


def test_the_gateway_gets_no_forwarded_header_of_the_client(db):
    """It believes them from Angie: the address for lockouts, and the host for signatures."""
    set_setting(db, "mcp_gateway_enabled", "true")
    _web_listener(db, options={"mcp_route_enabled": True})
    cfg = angie.generate_config(db)
    route = cfg[cfg.index("location ^~ /mcp") :]
    route = route[: route.index("}")]
    assert "proxy_set_header  X-Forwarded-Host  $host;" in route
    assert "proxy_set_header  X-Forwarded-For  $proxy_add_x_forwarded_for;" in route
    assert "proxy_set_header  X-Forwarded-Proto  $cx_scheme;" in route


@pytest.mark.parametrize("resolv_conf, address, follows", [
    ("nameserver 127.0.0.11\noptions ndots:0\n", "mcp-gateway-rs:8089", True),
    ("nameserver 127.0.0.11\n", "tasks.mcp-gateway-rs:8089", True),
    # Angie has no server at all while its resolver does not answer.
    ("nameserver 10.89.0.1\n", "mcp-gateway-rs:8089", False),
    ("", "mcp-gateway-rs:8089", False),
    ("nameserver 127.0.0.11\n", "127.0.0.1:8089", False),
    ("nameserver 127.0.0.11\n", "[::1]:8089", False),
    ("nameserver 127.0.0.11\n", "cap.example.com:443", False),
])
def test_angie_follows_a_recreated_container(monkeypatch, resolv_conf, address, follows):
    """An update gives it a new address, and nobody reloads Angie."""
    monkeypatch.setattr(angie, "_read_file", lambda path: resolv_conf if path == "/etc/resolv.conf" else "")
    lines = angie._own_service_lines(address)
    assert lines == ([f"server  {address} max_fails=0 resolve;", "resolver  127.0.0.11 valid=5s ipv6=off;"]
                     if follows else [f"server  {address} max_fails=0;"])


def test_mcp_route_opt_out_emits_no_route(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    _web_listener(db)
    cfg = angie.generate_config(db)
    assert "location ^~ /mcp" not in cfg
    # upstream still emitted (feature flag on — old emit did the same)
    assert "upstream 0cx_mcp_gateway" in cfg


def test_mcp_route_explicit_false(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    _web_listener(db, options={"mcp_route_enabled": False})
    cfg = angie.generate_config(db)
    assert "location ^~ /mcp" not in cfg


def test_mcp_route_requires_feature_flag(db):
    # flag off → no upstream → no locations (proxy_pass to a missing
    # upstream would fail `angie -t`).
    _web_listener(db, options={"mcp_route_enabled": True})
    cfg = angie.generate_config(db)
    assert "mcp_gateway" not in cfg


def test_mcp_route_opt_in_is_per_listener(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    _web_listener(db, name="in-no")
    _web_listener(db, name="in-yes", bind_port=8081, options={"mcp_route_enabled": True})
    cfg = angie.generate_config(db)
    assert cfg.count("location ^~ /mcp") == 1
    no_section = cfg.split("server_name  in-no;", 1)[1].split("server_name  in-yes;", 1)[0]
    assert "mcp_gateway" not in no_section


def test_mcp_protocol_listener_defaults_to_gateway(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    make_listener(db, name="mcp-in", bind_port=8080, protocol="mcp")
    cfg = angie.generate_config(db)
    section = cfg.split("server_name  mcp-in;", 1)[1].split("server {", 1)[0]
    assert "proxy_pass  http://0cx_mcp_gateway;" in section
    assert "return  503" not in section


def test_mcp_protocol_listener_flag_off_falls_back(db):
    make_listener(db, name="mcp-in", bind_port=8080, protocol="mcp")
    cfg = angie.generate_config(db)
    assert "mcp_gateway" not in cfg


def test_api_armor_opt_in_emits_xngin_var(db):
    _web_listener(db, options={"api_armor": True})
    cfg = angie.generate_config(db)
    assert 'xngin_var     api_armor    "1";' in cfg


def test_api_armor_opt_out_emits_no_var(db):
    _web_listener(db)
    cfg = angie.generate_config(db)
    assert "api_armor" not in cfg


def test_every_xngin_var_list_names_the_proxy_and_returns_the_unique_id(db):
    # A location's own xngin_var replaces the server's list, and without
    # these two the agent cannot tell apart the requests of two proxies.
    set_setting(db, "mcp_gateway_enabled", "true")
    _web_listener(db, options={"mcp_route_enabled": True})
    webp = make_backend(db, name="be-webp")
    webp.options = {"img_2_webp_enabled": True}
    make_server(db, webp.id)
    make_listener(db, backend=webp, name="in-webp", bind_port=8081)
    fcgi = make_backend(db, name="be-fcgi", fcgi_app_id=make_fcgi_app(db).id)
    make_server(db, fcgi.id)
    make_listener(db, backend=fcgi, name="in-fcgi", bind_port=8082)
    db.flush()

    blocks: list[list[str]] = [[]]
    checked = 0
    for line in angie.generate_config(db).splitlines():
        words = line.split()
        if line.rstrip().endswith("{"):
            blocks.append([])
        elif words[:1] == ["}"]:
            names = blocks.pop()
            if names:
                assert names.count('proxy "$hostname";') == 1
                assert names.count('unique_id "$xngin_unique_id";') == 1
                checked += 1
        elif words[:1] == ["xngin_var"]:
            blocks[-1].append(" ".join(words[1:]))
    # Three servers, and at least a location in each. The MCP route inherits
    # the list of its server.
    assert checked >= 6


def _vars(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip().startswith("xngin_var")]


@pytest.mark.parametrize("raw, repeated", [
    (None, False),
    ({"directive": "client_body_timeout", "value": "20s"}, False),
    # No location has had this one so far.
    ({"directive": "xngin_var", "value": "mine 1"}, True),
    ({"directive": "include", "value": "/etc/angie/mine.conf"}, True),
])
def test_the_mcp_route_has_the_variables_of_its_server(db, raw, repeated):
    set_setting(db, "mcp_gateway_enabled", "true")
    listener = _web_listener(db, options={"mcp_route_enabled": True, "api_armor": True})
    listener.haproxy_options = [raw] if raw else []
    db.flush()
    cfg = angie.generate_config(db)
    ours = [line for line in _vars(cfg.split("location ", 1)[0]) if "mine" not in line]
    assert 'xngin_var     api_armor    "1";' in ours
    for path in ("/mcp", "/.well-known/oauth-protected-resource"):
        route = cfg.split(f"location ^~ {path} {{", 1)[1].split("}", 1)[0]
        assert _vars(route) == (ours if repeated else [])
    # A location with a variable of its own inherits none of the others.
    assert _vars(cfg.split("location / {", 1)[1].split("}", 1)[0])[1:] == ours
