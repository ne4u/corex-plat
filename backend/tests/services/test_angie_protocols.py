"""What backends get that speak WebSocket, FastCGI or gRPC, and which headers."""

import json
import re

import pytest
from app.models.routing import RequestHeader, ResponseHeader
from app.services import angie
from app.services.policy_agent import generate_bundle
from app.services.settings import set_setting
from tests.factories import make_backend, make_cache_config, make_fcgi_app, make_listener, make_server


def _backend(db, protocol="http", **fields):
    if protocol == "fastcgi":
        fields.setdefault("fcgi_app_id", make_fcgi_app(db, docroot="/srv/app").id)
    backend = make_backend(db, name="app", protocol=protocol, **fields)
    make_server(db, backend.id)
    return backend


def _location(db, protocol="http", listener=None, **fields) -> list[str]:
    """Lines of the location that passes requests to the backend."""
    listener = make_listener(db, backend=_backend(db, protocol, **fields), name="web", **(listener or {}))
    db.flush()
    return _site(db, listener)[1]


def _site(db, listener) -> tuple[list[str], list[str]]:
    """Lines of the server block, and of its `location /`."""
    block = angie.generate_server_block(listener, db, angie._GenCtx(db))
    before, _, body = block.partition("    location / {\n")
    return [line.strip() for line in before.splitlines()], [line.strip() for line in body.splitlines()]


def _rule(db, header, value="", action="set", condition=None, model=RequestHeader):
    db.add(model(name=f"{header}-{value}", header=header, value=value, action=action, condition=condition))
    db.flush()


def test_a_websocket_reaches_the_backend(db):
    """The backend never got the Upgrade header, so it sent a page."""
    make_cache_config(db, _backend(db).id, haproxy_enabled=True)
    make_listener(db, backend=db.query(angie.Backend).one(), name="web")
    db.flush()
    cfg = angie.generate_config(db)

    assert "proxy_set_header  Upgrade  $cx_upgrade;" in cfg
    assert "proxy_set_header  Connection  $cx_connection;" in cfg
    # empty for all others, which keeps their connections to the backend open
    maps = re.findall(r"map (.*) (\$cx_upgrade|\$cx_connection) \{\n\s*(.*)\n\s*\}", cfg)
    assert maps == [
        ('"$server_protocol $http_upgrade"', "$cx_upgrade", '"HTTP/1.1 websocket"  websocket;'),
        ("$cx_upgrade", "$cx_connection", "websocket  upgrade;"),
    ]
    # nor may it get the page that is cached for its URL
    assert all("$cx_upgrade" in line for line in re.findall(r"proxy_(?:cache_bypass|no_cache)  .*", cfg))


def test_php_gets_the_path_of_its_own_script(db):
    """It pointed into Angie's folder, and PHP answered "File not found"."""
    body = _location(db, "fastcgi")

    assert 'root  "/srv/app";' in body
    assert "fastcgi_param  SCRIPT_FILENAME  $document_root$fastcgi_script_name;" in body


def test_php_gets_the_headers_that_other_backends_get(db):
    _rule(db, "X-Team", "blue")
    _rule(db, "X-Powered-By", action="del", model=ResponseHeader)
    listener = make_listener(db, backend=_backend(db, "fastcgi", host_header="inner.test"), name="web")
    server, body = _site(db, listener)

    assert not [line for line in body if line.startswith("proxy_")]
    assert "more_clear_headers  X-Powered-By;" in server
    # Without if_not_empty, PHP would see a header that a condition leaves out.
    params = dict(re.findall(r"(?m)^fastcgi_param  HTTP_(\w+)  (.*) if_not_empty;$", "\n".join(body)))
    assert params == {
        "HOST": '"inner.test"',
        "X_REAL_IP": "$remote_addr",
        "X_FORWARDED_FOR": "$proxy_add_x_forwarded_for",
        "X_FORWARDED_PROTO": "$cx_scheme",
        "X_TEAM": '"blue"',
    }


def test_php_keeps_the_port_in_the_host(db):
    assert not [line for line in _location(db, "fastcgi") if "HTTP_HOST" in line]


def test_the_timeouts_and_buffers_of_the_settings_hold_for_php_too(db):
    """With Angie's 4k buffer, a PHP page that sets a few cookies is a 502."""
    set_setting(db, "angie_proxy_read_timeout", "90s")
    set_setting(db, "haproxy_global_options", json.dumps([{"directive": "proxy_connect_timeout", "value": "9s"}]))
    server, _ = _site(db, make_listener(db, backend=_backend(db, "fastcgi"), name="web"))

    assert [line for line in server if line.startswith("fastcgi_")] == [
        "fastcgi_connect_timeout  9s;",
        "fastcgi_read_timeout  90s;",
        "fastcgi_send_timeout  60s;",
        "fastcgi_buffer_size  16k;",
        "fastcgi_buffers  8 16k;",
        "fastcgi_busy_buffers_size  32k;",
    ]


def test_raw_options_for_php_win(db):
    """Angie refuses a directive that is there twice, and buffers that do not
    fit together."""
    listener = make_listener(db, backend=_backend(db, "fastcgi"), name="web")
    listener.haproxy_options = [
        {"directive": "fastcgi_buffers", "value": "4 4k"},
        {"directive": "fastcgi_read_timeout", "value": "5m"},
    ]
    server, _ = _site(db, listener)
    block = angie.generate_server_block(listener, db, angie._GenCtx(db))

    assert not [line for line in server if "buffer" in line]
    assert "fastcgi_connect_timeout  5s;" in server
    assert re.findall(r"fastcgi_(?:read_timeout|buffers) .*", block) == [
        "fastcgi_buffers 4 4k;", "fastcgi_read_timeout 5m;"]


@pytest.mark.parametrize("tls, scheme", [(False, "grpc"), (True, "grpcs")])
def test_grpc_goes_to_the_backend_over_http2(db, tls, scheme):
    _rule(db, "X-Team", "blue")
    body = _location(db, "grpc", upstream_tls_enabled=tls, upstream_tls_sni="rpc.test" if tls else None,
                     options={"compression_algorithm": "gzip", "img_2_webp_enabled": True})

    assert body[0] == f"grpc_pass  {scheme}://app;"
    assert ("grpc_ssl_name  rpc.test;" in body) == tls
    assert "grpc_set_header  Host  $host;" in body
    assert 'grpc_set_header  X-Team  "blue";' in body
    # A server may be silent for longer than with a page, a client may not:
    # anyone can be one.
    assert {"grpc_read_timeout  1h;", "grpc_send_timeout  1h;"} <= set(body)
    assert not [line for line in body if line.startswith("client_body_timeout")]
    assert not [line for line in body if re.match("proxy_|gzip|webp|if ", line)]


@pytest.mark.parametrize("protocol, own, module, expected", [
    ("http", None, "proxy", []),
    ("http", 3_600_000, "proxy", ["1h", "1h"]),
    ("http", 90_500, "proxy", ["90500ms", "90500ms"]),
    # The time for tunnels in HAProxy, never meant for pages
    ("http", 10_000, "proxy", []),
    ("fastcgi", 600_000, "fastcgi", ["10m", "10m"]),
    ("grpc", 600_000, "grpc", ["1h", "1h"]),
    ("grpc", 86_400_000, "grpc", ["24h", "24h"]),
])
def test_a_backend_may_be_silent_for_longer(db, protocol, own, module, expected):
    """WebSockets and streams of events were cut after 60 silent seconds."""
    body = _location(db, protocol, timeout_tunnel=own)

    assert [line.split()[1].rstrip(";") for line in body if re.match(rf"{module}_(read|send)_timeout", line)] == expected


@pytest.mark.parametrize("own, usual, expected", [
    (600_000, None, ["client_body_timeout  10m;"]),
    (10_000, None, []),
    (600_000, "20m", []),
])
def test_a_grpc_client_may_be_silent_for_longer_where_the_backend_says_so(db, own, usual, expected):
    if usual:
        set_setting(db, "angie_client_body_timeout", usual)
    body = _location(db, "grpc", timeout_tunnel=own)

    assert [line for line in body if line.startswith("client_body_timeout")] == expected


@pytest.mark.parametrize("key, value", [
    ("angie_proxy_read_timeout", "2h"),
    ("haproxy_global_options", json.dumps([{"directive": "proxy_read_timeout", "value": "2h"}])),
])
def test_only_a_longer_time_than_the_usual_one_counts(db, key, value):
    set_setting(db, key, value)
    body = _location(db, timeout_tunnel=3_600_000)

    assert [line for line in body if re.match("proxy_(read|send)_timeout", line)] == ["proxy_send_timeout  1h;"]


def test_a_tcp_connection_may_be_silent_for_as_long_as_its_backend_says(db):
    listener = make_listener(db, backend=_backend(db, "tcp", mode="tcp", timeout_tunnel=300_000), name="db", protocol="tcp", mode="tcp")
    db.flush()

    assert "proxy_timeout  5m;" in angie._stream_server_block(listener, db, angie._GenCtx(db))


def test_a_php_process_does_not_wait_for_slow_visitors(db):
    """Unlike with HTTP, where a connection costs the backend little."""
    listener = make_listener(db, backend=_backend(db, "fastcgi"), name="web")
    assert not [line for line in _site(db, listener)[0] if "max_temp_file_size" in line]

    set_setting(db, "angie_proxy_max_temp_file_size", "0")
    assert "fastcgi_max_temp_file_size  0;" in _site(db, listener)[0]

    listener.haproxy_options = [{"directive": "fastcgi_max_temp_file_size", "value": "8m"}]
    block = angie.generate_server_block(listener, db, angie._GenCtx(db))
    assert re.findall("fastcgi_max_temp_file_size .*", block) == ["fastcgi_max_temp_file_size 8m;"]


@pytest.mark.parametrize("protocol, http2", [("http", False), ("grpc", True)])
def test_a_grpc_listener_always_speaks_http2(db, protocol, http2):
    listener = make_listener(db, backend=_backend(db, "grpc"), name="web", protocol=protocol)
    server, _ = _site(db, listener)

    assert ("http2  on;" in server) == http2


def test_a_header_rule_replaces_the_header_we_send(db):
    """The backend got both, and most take the first one."""
    _rule(db, "X-Forwarded-Proto", "https")
    _rule(db, "X-Forwarded-For", "203.0.113.9", action="add")
    _rule(db, "x-real-ip", action="del")
    headers = [line for line in _location(db) if line.startswith("proxy_set_header")]

    assert headers == [
        "proxy_set_header  Host  $host;",
        "proxy_set_header  Upgrade  $cx_upgrade;",
        "proxy_set_header  Connection  $cx_connection;",
        'proxy_set_header  X-Forwarded-Proto  "https";',
        'proxy_set_header  X-Forwarded-For  "$proxy_add_x_forwarded_for, 203.0.113.9";',
        'proxy_set_header  x-real-ip  "";',
    ]


def test_a_header_rule_with_a_condition_leaves_our_header_to_the_others(db):
    """They got what the visitor had sent, such as an address of their choice."""
    _rule(db, "Host", "inner.test", condition="if { path_beg /inner }")
    _rule(db, "X-Team", "blue", condition="if { path_beg /inner }")
    first, second = _backend(db, host_header="origin.test"), make_backend(db, name="other")
    make_listener(db, backend=first, name="web")
    make_listener(db, backend=second, name="web2", bind_port=81)
    db.flush()
    cfg = angie.generate_config(db)

    host, team = db.query(RequestHeader).order_by(RequestHeader.id)
    others = [re.search(rf"\$cx_rqh_{host.id}_{b.id} \{{\n.*\n\s*default (.*);", cfg)[1] for b in (first, second)]
    assert others == ['"origin.test"', '"$host"']
    # the same for all backends, so one map is enough
    assert cfg.count(f"$cx_rqh_{team.id} {{") == 1
    assert cfg.count(f"proxy_set_header  X-Team  $cx_rqh_{team.id};") == 2


def test_two_rules_for_a_header_send_it_once(db):
    _rule(db, "X-Tag", "a")
    _rule(db, "X-Tag", "b", action="add")

    assert [line for line in _location(db) if "X-Tag" in line] == ['proxy_set_header  X-Tag  "a, b";']


@pytest.mark.parametrize("protocol, backend, server, only_connects", [
    ("http", {}, {}, False),
    ("tcp", {}, {}, True),
    ("grpc", {}, {}, True),
    ("fastcgi", {}, {}, True),
    # somebody set an HTTP check up
    ("tcp", {"health_check_uri": "/primary"}, {}, False),
    ("grpc", {"health_check_expect_status": "200"}, {}, False),
    ("tcp", {}, {"check_port": 8008}, False),
    ("fastcgi", {}, {"check_port": 8008}, False),
    # PHP cannot answer one, whatever the path
    ("fastcgi", {"health_check_uri": "/ping"}, {}, True),
])
def test_health_checks_send_http_only_to_servers_that_speak_it(db, protocol, backend, server, only_connects):
    """The default check took every PHP, gRPC and database server out."""
    pool = _backend(db, protocol, health_check_enabled=True, **backend)
    for name, value in server.items():
        setattr(pool.servers[0], name, value)
    db.flush()

    check, = json.loads(generate_bundle(db, version=1))["health_checks"]
    assert check["connect_only"] == only_connects
