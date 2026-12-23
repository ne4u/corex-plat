"""MCP Gateway routing → Angie upstream + /mcp location emission
(protocol=mcp listener + mcp_route_enabled opt-in parity), and the
api_armor per-listener opt-in xngin_var."""

from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server


def _web_listener(db, name="in", **kw):
    backend = make_backend(db, name=f"be-{name}")
    make_server(db, backend.id)
    return make_listener(db, backend=backend, name=name, **kw)


def test_mcp_route_enabled_emits_gateway_routing(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    _web_listener(db, options={"mcp_route_enabled": True})
    cfg = angie.generate_config(db)
    assert "upstream 0cx_mcp_gateway" in cfg
    assert "server  mcp-gateway-rs:8089;" in cfg
    assert "location ^~ /mcp" in cfg
    assert "location ^~ /.well-known/oauth-protected-resource" in cfg
    assert "proxy_pass  http://0cx_mcp_gateway;" in cfg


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
