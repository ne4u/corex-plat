"""coreX behind a load balancer, and in front of servers that need a name."""

import json
import re

import pytest
from app.core.config import get_settings
from app.models.proxy import BackendRule, Certificate
from app.models.security import NetworkList
from app.services import angie
from app.services.policy_agent import generate_bundle
from app.services.settings import set_setting
from tests.factories import (
    make_backend,
    make_cache_config,
    make_fcgi_app,
    make_listener,
    make_server,
    make_waf_rule,
)

_PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"]


def _backend(db, name="app", **fields):
    backend = make_backend(db, name=name, **fields)
    make_server(db, backend.id)
    return backend


def _listener(db, backend, name="web", proxy_protocol=False, **fields):
    listener = make_listener(db, backend=backend, name=name, **fields)
    listener.proxy_protocol = proxy_protocol
    db.flush()
    return listener


def _route(db, listener, backend, condition_type, value):
    db.add(BackendRule(listener_id=listener.id, backend_id=backend.id, name="route", priority=1,
                       condition_type=condition_type, operator="eq", value=value, enabled=True))
    db.flush()


def _trust(db, tmp_path, monkeypatch, *networks):
    monkeypatch.setattr(get_settings(), "SECURITY_LISTS_DIR", str(tmp_path))
    db.add(NetworkList(name="lb"))
    (tmp_path / "network").mkdir()
    (tmp_path / "network" / "lb.lst").write_text("".join(f"{n}\n" for n in networks))
    set_setting(db, "restore_client_ip_trusted_network_list", "lb")


def _config(db) -> str:
    db.flush()
    return re.sub(r"(?m)^\s+", "", angie.generate_config(db))


def _server(cfg: str, name="web") -> tuple[str, dict[str, str]]:
    """The server block of a listener up to its first location, and its locations."""
    block = next(b for b in re.split(r"(?m)^server \{\n", cfg) if f"status_zone  {name};" in b)
    head, *locations = re.split(r"(?m)^location ", block)
    return head, dict(loc.split(" {\n", 1) for loc in locations)


@pytest.mark.parametrize("trusted", [None, ["198.51.100.0/24", "2001:db8::/32"]])
def test_the_proxy_protocol_tells_the_address_of_the_visitor(db, tmp_path, monkeypatch, trusted):
    """Rate limits, bans, rules and logs all saw the load balancer. Without
    lists only private networks are believed: anybody can send such a header."""
    if trusted:
        _trust(db, tmp_path, monkeypatch, *trusted)
    _listener(db, _backend(db), name="web", proxy_protocol=True)
    _listener(db, _backend(db, "other"), name="plain", bind_port=81)
    cfg = _config(db)

    head, locations = _server(cfg)
    assert "real_ip_header  proxy_protocol;" in head
    assert re.findall("set_real_ip_from  (.*);", head) == (trusted or _PRIVATE)
    assert "real_ip" not in locations["/"]
    assert "real_ip" not in str(_server(cfg, "plain"))


def test_rules_for_an_address_work_with_the_proxy_protocol(db):
    """Angie picks the backend after it knows the address."""
    listener = _listener(db, _backend(db), name="web", proxy_protocol=True)
    office = _backend(db, "office")
    _route(db, listener, office, "src", "192.0.2.0/24")

    head, _ = _server(_config(db))
    assert head.index("real_ip_header") < head.index("goto  @cx_br_")


def test_a_header_keeps_its_priority_over_the_proxy_protocol(db):
    """Angie looks for the address only once, and first in the server block."""
    cdn = _backend(db, "cdn", restore_client_ip=True, client_ip_header="CF-Connecting-IP")
    listener = _listener(db, _backend(db), name="web", proxy_protocol=True)
    _route(db, listener, cdn, "host", "cdn.test")
    make_waf_rule(db, name="ask", listener_id=listener.id, action="challenge")

    found = []
    for block in re.split(r"(?m)^server \{\n", _config(db)):
        if "status_zone  web;" in block:
            head, *locations = re.split(r"(?m)^location ", block)
            assert "real_ip" not in head
            by_name = {loc.split(" {")[0]: re.findall("real_ip_header  (.*);", loc) for loc in locations}
            found.append((by_name["/"], by_name["= /_cap/verify"]))
    # The default server block, and that of the host with a backend of its own.
    assert found == [(["proxy_protocol"], ["proxy_protocol"]), (["CF-Connecting-IP"], ["proxy_protocol"])]


def test_a_tcp_listener_passes_the_address_of_the_visitor_on(db):
    backend = _backend(db, "db", protocol="tcp", mode="tcp")
    backend.servers[0].send_proxy = True
    _listener(db, backend, name="tcp_in", mode="tcp", protocol="tcp", proxy_protocol=True, bind_port=5432)

    stream = _config(db).split("\nstream {\n")[1]
    assert re.findall("set_real_ip_from  (.*);", stream) == _PRIVATE
    assert "proxy_protocol  on;" in stream


def test_the_scheme_comes_from_a_load_balancer_that_is_trusted(db, tmp_path, monkeypatch):
    """Backends saw http, so they sent visitors to https again and again, or
    wrote links to http. A visitor must not be able to choose it."""
    _trust(db, tmp_path, monkeypatch, "198.51.100.7")
    _listener(db, _backend(db), name="web")
    cfg = _config(db)

    assert "geo $realip_remote_addr $cx_from_proxy {\ndefault  0;\n198.51.100.7  1;\n}" in cfg
    assert ('map "$cx_from_proxy $http_x_forwarded_proto" $cx_scheme {\ndefault    $scheme;\n'
            '"1 https"  https;\n"1 http"   http;\n}') in cfg
    assert "proxy_set_header  X-Forwarded-Proto  $cx_scheme;" in _server(cfg)[1]["/"]


def test_everything_that_depends_on_the_scheme_goes_by_the_same_one(db):
    cached = _backend(db)
    make_cache_config(db, cached.id, haproxy_enabled=True)
    listener = _listener(db, cached, name="web")
    make_waf_rule(db, name="ask", listener_id=listener.id, action="challenge")
    php = _backend(db, "php", protocol="fastcgi", fcgi_app_id=make_fcgi_app(db).id)
    _listener(db, php, name="php_in", bind_port=81)
    cfg = _config(db)

    assert "X-Forwarded-Proto  $scheme;" not in cfg
    # The pages that a backend sends for http and https differ.
    assert 'proxy_cache_key  "$cx_scheme://$host$request_uri' in cfg
    params = _server(cfg, "php_in")[1]["/"]
    # After those of Angie, because PHP goes by the last one.
    assert params.index("fastcgi_params;") < params.index("fastcgi_param  HTTPS  $cx_https if_not_empty;")
    assert "fastcgi_param  REQUEST_SCHEME  $cx_scheme;" in params
    # For the agent: signatures, and the way back from a captcha.
    assert cfg.count('xngin_var     visitor_scheme "$cx_scheme";') >= 2


@pytest.mark.parametrize("fields, name", [
    ({}, "$host"),
    ({"host_header": "origin.test:8443"}, '"origin.test:8443"'),
    ({"host_header": "origin.test", "upstream_tls_sni": "cert.test"}, "cert.test"),
])
@pytest.mark.parametrize("protocol, module", [("http", "proxy"), ("grpc", "grpc")])
def test_https_servers_are_told_which_site_is_meant(db, protocol, module, fields, name):
    """Many refuse a connection without a name, or show another certificate."""
    _listener(db, _backend(db, protocol=protocol, upstream_tls_enabled=True, **fields), name="web")
    body = _server(_config(db))[1]["/"]

    assert f"{module}_ssl_server_name  on;\n{module}_ssl_name  {name};" in body


def test_tcp_servers_get_a_name_only_if_there_is_one(db):
    """Angie would send the name of the pool."""
    _listener(db, _backend(db, "db", protocol="tcp", mode="tcp", upstream_tls_enabled=True),
                  name="tcp_in", mode="tcp", protocol="tcp", bind_port=5432)

    assert "proxy_ssl_name" not in _config(db)


@pytest.mark.parametrize("backend, server, expected", [
    ({}, {}, (False, None)),
    # A plain HTTP request to an HTTPS server is an error, so all were down.
    ({"upstream_tls_enabled": True}, {}, (True, None)),
    ({"upstream_tls_enabled": True, "host_header": "origin.test:8443"}, {}, (True, "origin.test")),
    ({"upstream_tls_enabled": True, "host_header": "origin.test", "upstream_tls_sni": "cert.test"}, {},
     (True, "cert.test")),
    ({"upstream_tls_enabled": True, "host_header": "$http_x_site"}, {}, (True, None)),
    # What somebody set up for the check stays.
    ({"upstream_tls_enabled": True, "host_header": "origin.test"}, {"check_ssl": True}, (True, None)),
    ({"upstream_tls_enabled": True}, {"check_sni": "check.test"}, (True, "check.test")),
    ({"upstream_tls_enabled": True}, {"check_port": 8080}, (False, None)),
])
def test_health_checks_of_https_servers_use_tls(db, backend, server, expected):
    pool = _backend(db, health_check_enabled=True, **backend)
    for field, value in server.items():
        setattr(pool.servers[0], field, value)
    db.flush()

    check, = json.loads(generate_bundle(db, version=1))["health_checks"]
    assert (check["ssl"], check["sni"]) == expected
    assert not check["connect_only"]


def test_servers_that_want_a_certificate_only_have_to_accept_a_connection(db):
    """The agent has none to show, so its check would always fail."""
    certificate = Certificate(name="client", domain="client.test", provider="custom",
                              cert_path="/certs/client.pem", key_path="/certs/client.key")
    db.add(certificate)
    db.flush()
    _backend(db, health_check_enabled=True, upstream_tls_enabled=True,
             upstream_tls_client_certificate_id=certificate.id)

    check, = json.loads(generate_bundle(db, version=1))["health_checks"]
    assert (check["connect_only"], check["ssl"]) == (True, False)
