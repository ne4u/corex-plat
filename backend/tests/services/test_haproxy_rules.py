"""An option means the same with HAProxy as with Angie: rules, pages, sticky
sessions, health checks, compression and coreX's own paths."""

import re

import pytest
from app.models.logging import CustomErrorPage
from app.models.proxy import BackendRule, FcgiApp
from app.models.routing import Redirect, RequestHeader, ResponseHeader, Rewrite
from app.services import haproxy
from app.services.haproxy_syntax import arg, group_numbers, payload
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_security_rule, make_server
from tests.services.test_haproxy_generator import _http_stack, _section


def _lines(db, title: str) -> list[str]:
    return [line.strip() for line in _section(haproxy.generate_config(db), title) if line.strip()]


def _web(db, **options) -> tuple:
    backend, listener = _http_stack(db)
    for key, value in options.items():
        setattr(backend, key, value)
    db.commit()
    return backend, listener


def _add(db, *rows) -> None:
    db.add_all(rows)
    db.commit()


def _acl(lines: list[str], test: str) -> str:
    """The name of the ACL with this test."""
    return next(line.split()[1] for line in lines if line.startswith("acl ") and line.split(" ", 2)[2] == test)


# ---------------------------------------------------------------------------
# Names and quotes
# ---------------------------------------------------------------------------

def test_names_of_the_user_do_not_meet_those_of_corex(db):
    for i, name in enumerate(("policy", "stats", "acme")):
        backend = make_backend(db, name=name)
        make_server(db, backend.id)
        make_listener(db, backend=backend, name=name, bind_port=8001 + i)
    titles = [line for line in haproxy.generate_config(db).splitlines() if re.match(r"(frontend|backend) ", line)]
    names = [title.split()[1] for title in titles]
    assert len(names) == len(set(names))
    assert {"policy", "stats", "acme", "cx:policy", "cx:stats", "cx:acme"} <= set(names)
    # A listener with the name of a backend gets another one.
    assert len([name for name in names if re.fullmatch(r"policy:\d+", name)]) == 1


def test_a_backend_for_both_kinds_of_listeners_has_two_sections(db):
    backend, _listener = _http_stack(db)
    make_listener(db, backend=backend, name="raw", protocol="tcp", mode="tcp", bind_port=9000)
    assert "mode http" in _lines(db, "backend web")
    assert "mode tcp" in _lines(db, "backend web:tcp")
    assert "default_backend web:tcp" in _lines(db, "frontend raw")


@pytest.mark.parametrize("value, word", [
    ("1", "1"), ("a b", "'a b'"), ("it's", "'it'\\''s'"), ("a\nb", "ab"), ("$HOME", "'$HOME'"), ("a#b", "'a#b'"), ("", "''"),
])
def test_a_value_is_always_one_word(value, word):
    assert arg(value) == word


def test_header_values_stay_as_they_are(db):
    backend, _listener = _web(db)
    _add(db, RequestHeader(name="a", header="X-A", value="it's 100% \"$HOME\"", action="override", backend_ids=[backend.id]))
    assert "http-request set-header X-A 'it'\\''s 100%% \"$HOME\"'" in _lines(db, "backend web")


def test_pages_are_one_word():
    assert payload('<a href="x">\n$1 \\ \t</a>\r\n') == '"<a href=\\"x\\">\\n\\$1 \\\\ \\t</a>\\n"'


def test_named_groups_have_their_numbers():
    assert group_numbers(r"^/(?<year>\d+)/(?:a|b)/([^)(]+)/(?P<name>\w+)\(x\)") == {"year": 1, "name": 3}


# ---------------------------------------------------------------------------
# Routing, redirects, rewrites
# ---------------------------------------------------------------------------

def test_conditions_of_a_backend_rule(db):
    _backend, listener = _web(db)
    other = make_backend(db, name="other")
    make_server(db, other.id)
    _add(db, BackendRule(
        listener_id=listener.id, backend_id=other.id, name="r", priority=1, condition_type="path", operator="beg", value="/a b",
        conditions=[{"join": "and", "condition_type": "host", "operator": "eq", "value": "Special.test"},
                    {"join": "or", "condition_type": "src", "operator": "eq", "value": "10.0.0.0/8"}]))
    lines = _lines(db, "frontend edge")
    path, host = _acl(lines, "'var(txn.cx_path)' -m beg -i '/a b'"), _acl(lines, "'var(txn.cx_host)' -m str -i Special.test")
    network = _acl(lines, "src 10.0.0.0/8")
    # Before the policy agent, which has to know the backend.
    assert f"tcp-request content set-var(txn.backend_id) str({other.id}) if {path} {host} or {network}" in lines
    chosen = _acl(lines, f"var(txn.backend_id) -m str {other.id}")
    assert f"use_backend other if {chosen}" in lines


def test_the_first_redirect_applies_and_the_agent_is_asked_first(db):
    _backend, listener = _web(db)
    first = Redirect(name="a", source="/old", target="https://new.test/x", type="permanent", code=301, priority=1,
                     listener_id=listener.id, preserve_query=False)
    regex = Redirect(name="b", source="^/p/(.*)$", target="https://new.test/$1?a=1#top", type="regex", code=308, priority=2,
                     listener_id=listener.id, preserve_query=True)
    _add(db, first, regex)
    lines = _lines(db, "frontend edge")
    test = _acl(lines, "var(txn.cx_path) -m beg /old")
    decided = (f"tcp-request content set-var(txn.cx_redirect) int({first.id}) if !{{ var(txn.cx_own) -m found }}"
               f" !{{ var(txn.cx_redirect) -m found }} {test}")
    acted = f"http-request redirect location https://new.test/x code 301 if {{ var(txn.cx_redirect) -m int {first.id} }}"
    agent = next(i for i, line in enumerate(lines) if line.startswith("filter xngin "))
    assert lines.index(decided) < agent < lines.index(acted)
    # The visitor's query string goes behind the one of the target, and before its #part.
    assert (f"http-request redirect location 'https://new.test/%[var(txn.cx_part_1)]?a=1%[var(txn.cx_more_query)]#top' code 308"
            f" if {{ var(txn.cx_redirect) -m int {regex.id} }}") in lines
    # What the group matched is encoded, so it cannot add a query string or a header.
    assert [line for line in lines if line.startswith("http-request set-var(txn.cx_part_1) ") and "url_enc" in line]


def test_a_rewrite_replaces_the_path_before_the_backend_is_chosen(db):
    _backend, listener = _web(db)
    rule = Rewrite(name="r", source_regex="^/v1/(.*)$", target="/v2/$1", type="path", host_match="API.test:8443",
                   listener_id=listener.id)
    _add(db, rule, Rewrite(name="site", source_regex="^/x", target="https://other.test/", listener_id=listener.id))
    lines = _lines(db, "frontend edge")
    path, host = _acl(lines, "var(txn.cx_path) -m reg '^/v1/(.*)$'"), _acl(lines, "var(txn.cx_host) -m str api.test")
    decided = lines.index(
        f"tcp-request content set-var(txn.cx_rewrite) int({rule.id}) if !{{ var(txn.cx_own) -m found }} {path} {host}")
    routed = next(i for i, line in enumerate(lines) if "set-var(txn.backend_id)" in line)
    assert decided < routed
    assert "tcp-request content set-var(txn.cx_path) var(txn.cx_sent),url_dec if " + \
        f"{{ var(txn.cx_rewrite) -m int {rule.id} }}" in lines
    assert "http-request set-pathq '%[var(txn.cx_sent)]' if { var(txn.cx_rewrite) -m found } !{ var(txn.cx_query) -m len gt 0 }" in lines
    # Another site takes a redirect.
    assert not [line for line in lines if "other.test" in line]


def test_a_variable_that_haproxy_lacks_is_named(db):
    _backend, listener = _web(db)
    _add(db, Redirect(name="r", source="/a", target="https://new.test/$geoip2_country", code=302, listener_id=listener.id))
    with pytest.raises(ValueError, match=r"redirect 'r': HAProxy has no variable \$geoip2_country"):
        haproxy.generate_config(db)


# ---------------------------------------------------------------------------
# Header rules
# ---------------------------------------------------------------------------

def test_a_condition_sees_the_request_of_the_visitor(db):
    backend, _listener = _web(db)
    rule = RequestHeader(name="h", header="X-Admin", value="1", action="override", backend_ids=[backend.id],
                         condition='http.request.uri.path = "/admin" or http.request.method = "POST"')
    _add(db, rule)
    edge = _lines(db, "frontend edge")
    path, method = _acl(edge, "var(txn.cx_path) -m reg '^/admin$'"), _acl(edge, "var(txn.cx_method) -m reg '^POST$'")
    for test in (path, method):
        assert f"tcp-request content set-var(txn.cx_header_{rule.id}) bool(1) if {test}" in edge
    assert f"http-request set-header X-Admin 1 if {{ var(txn.cx_header_{rule.id}) -m bool }}" in _lines(db, "backend web")


def test_a_rule_that_cannot_be_read_does_not_stop_the_apply(db):
    backend, listener = _web(db)
    _add(db, RequestHeader(name="bad", header="X-A", value="1", backend_ids=[backend.id], condition="nonsense ((("),
         ResponseHeader(name="bad too", header="X-B", value="1", listener_ids=[listener.id], condition="nonsense ((("))
    assert [line for line in _lines(db, "backend web") if line.startswith("# request-header 'bad'")]
    edge = _lines(db, "frontend edge")
    assert [line for line in edge if line.startswith("# response-header 'bad") and line.endswith("header skipped")]
    assert not [line for line in edge if "X-B 1" in line]


def test_response_headers_are_on_every_answer(db):
    _backend, listener = _web(db)
    _add(db, ResponseHeader(name="h", header="X-Frame-Options", value="DENY", action="override", listener_ids=[listener.id]))
    assert "http-after-response set-header X-Frame-Options DENY" in _lines(db, "frontend edge")


def test_page_protect_gets_the_policy_of_a_header_rule(db):
    set_setting(db, "page_protect_monitoring_enabled", "true")
    _backend, listener = _web(db)
    _add(db, ResponseHeader(name="h", header="Content-Security-Policy", value="default-src 'self'", action="override",
                            listener_ids=[listener.id]))
    lines = _lines(db, "frontend edge")
    assert "http-after-response set-var-fmt(txn.cx_csp) 'default-src '\\''self'\\'''" in lines
    assert 'var csp "%[var(txn.cx_csp)]"' in next(line for line in lines if line.startswith("filter xngin "))


# ---------------------------------------------------------------------------
# Paths that coreX answers itself
# ---------------------------------------------------------------------------

def test_certificates_are_issued_also_when_everything_is_redirected(db):
    _backend, listener = _web(db)
    _add(db, Redirect(name="all", source="/", target="https://new.test/", code=301, listener_id=listener.id))
    lines = _lines(db, "frontend edge")
    prefix = _acl(lines, "var(txn.cx_path) -m beg /.well-known/acme-challenge/")
    acme = f"tcp-request content set-var(txn.cx_own) str(acme) if {prefix}"
    assert lines.index(acme) < next(i for i, line in enumerate(lines) if "set-var(txn.cx_redirect) int(" in line)
    assert f"use_backend cx:acme if {_acl(lines, 'var(txn.cx_own) -m str acme')}" in lines


def test_the_captcha_can_be_solved(db):
    set_setting(db, "ja4_enabled", "true")
    _backend, listener = _web(db)
    make_security_rule(db, action="challenge", listener_ids=[listener.id])
    config = haproxy.generate_config(db)
    lines = _lines(db, "frontend edge")
    own = _acl(lines, "var(txn.cx_own) -m str captcha")
    assert [line for line in lines if line.startswith(f"use_backend cx:cap_api if {own} ")]
    # The agent lets these through, else a visitor could never get past the page.
    assert 'var own "%[var(txn.cx_own)]"' in next(line for line in lines if line.startswith("filter xngin "))
    api = [line.strip() for line in _section(config, "backend cx:cap_api")]
    removed = api.index("http-request del-header X-JA4-Fingerprint")
    assert api[removed + 1].startswith("http-request set-header X-JA4-Fingerprint %[var(txn.xngin.ja4)]")


def test_no_captcha_without_a_rule_that_asks_for_one(db):
    _web(db)
    assert "cx:cap_api" not in haproxy.generate_config(db)


def test_page_protect_answers_reports_and_serves_its_script(db):
    set_setting(db, "page_protect_monitoring_enabled", "true")
    set_setting(db, "page_protect_beacon_injection_enabled", "true")
    _web(db)
    lines = _lines(db, "frontend edge")
    report = _acl(lines, "var(txn.cx_own) -m str report")
    assert f"http-request deny status 403 if {report} !{{ method POST }}" in lines
    assert f"http-request return status 204 if {report}" in lines
    script = _acl(lines, "var(txn.cx_own) -m str script")
    assert [line for line in lines if line.startswith("http-request return status 200 content-type application/javascript string ")
            and line.endswith(f" if {script}")]
    # The agent gets the reports, also where nothing else looks at bodies.
    assert " request-body hold " in next(line for line in lines if line.startswith("filter xngin "))


def test_force_https_has_a_port_of_its_own(db, monkeypatch):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, name="edge", bind_port=8443, ssl_enabled=True)
    listener.force_https = True
    db.commit()
    monkeypatch.setattr(haproxy, "_listener_certs", lambda listener, db: ["/app/data/haproxy-certs/site.pem"])
    lines = _lines(db, "frontend edge:redirect")
    assert "bind 0.0.0.0:80" in lines
    assert "http-request redirect location https://%[var(txn.cx_host)]:8443%[var(txn.cx_uri)] code 301 unless cx_acme" in lines
    assert "use_backend cx:acme if cx_acme" in lines


def test_the_mcp_gateway_does_not_get_the_visitors_own_names(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    _http_stack(db, options={"mcp_route_enabled": True})
    lines = _lines(db, "backend cx:mcp_gateway")
    assert "http-request set-header X-Forwarded-Host %[var(txn.cx_host)]" in lines
    # An update gives the container a new address.
    assert lines[-1].endswith("resolvers cx:dns init-addr last,libc,none")


def test_error_pages(db):
    _backend, listener = _web(db)
    _add(db, CustomErrorPage(code=502, content="<p>{{ uri }} 100%</p>", listener_ids=[]),
         CustomErrorPage(code=418, content="tea", listener_ids=[]),
         CustomErrorPage(code=500, content="for all", listener_ids=[]),
         CustomErrorPage(code=500, content="for this one", listener_ids=[listener.id]),
         CustomErrorPage(code=504, content="x" * 100_000, listener_ids=[]))
    pages = {line.split()[2]: line for line in _lines(db, "frontend edge") if line.startswith("http-error ")}
    # Without a server that works, Angie answers 502 and HAProxy 503. Neither
    # 418 nor a page larger than its buffer may stop HAProxy from starting.
    assert set(pages) == {"500", "502", "503"}
    assert pages["500"].endswith('lf-string "for this one"')
    # The path is the visitor's, so it must not become a part of the page.
    assert "regsub(<,'&lt;',g)" in pages["502"] or "regsub('<','&lt;',g)" in pages["502"]
    assert "100%%" in pages["502"]


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------

def _pool(db, *servers, **options):
    backend = make_backend(db, name="web")
    for i, values in enumerate(servers):
        server = make_server(db, backend.id, name=f"s{i + 1}", address=f"10.0.0.{i + 1}")
        for key, value in values.items():
            setattr(server, key, value)
    for key, value in options.items():
        setattr(backend, key, value)
    make_listener(db, backend=backend, name="edge")
    db.commit()
    return backend


def _servers(db) -> list[str]:
    return [line for line in _lines(db, "backend web") if line.startswith("server ")]


def test_a_server_with_weight_0_gets_no_new_visitors(db):
    _pool(db, {"weight": 0}, {"weight": 100})
    assert " weight 0" in _servers(db)[0]


def test_a_site_whose_servers_all_have_weight_0_still_works(db):
    _pool(db, {"weight": 0}, {"weight": 0})
    assert not [line for line in _servers(db) if " weight 0" in line]


def test_all_backup_servers_are_used(db):
    _pool(db, {}, {"backup": True}, {"backup": True})
    assert "option allbackups" in _lines(db, "backend web")


def test_a_name_that_nobody_knows_does_not_stop_haproxy(db):
    _pool(db, {"address": "app.internal", "resolve": True, "init_addr": "libc"})
    assert " resolvers cx:dns init-addr libc,none" in _servers(db)[0]


@pytest.mark.parametrize("algorithm, args, expected", [
    ("source", "", ["balance source", "hash-type consistent"]),
    ("hdr", "X-User", ["balance hdr(X-User)", "hash-type consistent"]),
    ("hdr", "", ["balance roundrobin"]),
    ("least_time", "", ["balance leastconn"]),
    ("random", "2", ["balance random(2)"]),
])
def test_balancing(db, algorithm, args, expected):
    _pool(db, {}, {}, algorithm=algorithm, balance_args=args)
    lines = _lines(db, "backend web")
    assert [line for line in lines if line.startswith(("balance ", "hash-type "))] == expected


def test_health_checks_ask_what_the_agent_asks(db):
    _pool(db, {"inter": 3000, "rise": 2, "fall": 3}, health_check_enabled=True, health_check_method="HEAD",
          health_check_uri="/up?a=1 2", health_check_expect_status="200-299,304", health_check_expect_body="it's ok")
    lines = _lines(db, "backend web")
    assert "option httpchk" in lines
    sent = next(line for line in lines if line.startswith("http-check send "))
    assert " meth HEAD uri '/up?a=1 2' ver HTTP/1.1 hdr Host 10.0.0.1 " in sent
    assert "http-check expect status 200-299,304" in lines
    assert "http-check expect string 'it'\\''s ok'" in lines
    assert " check inter 3000ms rise 2 fall 3" in _servers(db)[0]


def test_sticky_cookies_have_their_attributes(db):
    _pool(db, {}, {}, sticky_sessions=True, cookie_name="SRV", options={
        "sticky_mode": "cookie", "sticky_cookie_httponly": True, "sticky_cookie_secure": True,
        "sticky_cookie_samesite": "lax", "sticky_cookie_max_age": 3600, "sticky_secret": "s3cret"})
    cookie = next(line for line in _lines(db, "backend web") if line.startswith("cookie "))
    assert cookie == "cookie SRV insert indirect nocache httponly secure attr Max-Age=3600 attr SameSite=Lax maxidle 3600s"
    values = [re.search(r" cookie (\S+)", line)[1] for line in _servers(db)]
    # Not the names or addresses of the servers.
    assert len(set(values)) == 2 and all(re.fullmatch(r"[0-9a-f]{32}", value) for value in values)


def test_strict_sticky_sessions_never_change_the_server(db):
    _pool(db, {}, {}, sticky_sessions=True, cookie_name="SRV", options={"sticky_mode": "cookie", "sticky_strict": True})
    lines = _lines(db, "backend web")
    assert "no option redispatch" in lines
    assert len([line for line in lines if line.startswith("http-request deny status 502 if { req.cook(SRV) ")]) == 2


def test_sticky_routes(db):
    _pool(db, {}, {}, sticky_sessions=True, options={
        "sticky_mode": "route", "sticky_route_sources": "$cookie_route $arg_route"})
    lines = _lines(db, "backend web")
    unset = "unless { var(txn.cx_route) -m len gt 0 }"
    assert f"http-request set-var(txn.cx_route) 'req.cook(route)' {unset}" in lines
    assert f"http-request set-var(txn.cx_route) 'url_param(route)' {unset}" in lines
    chosen = [line for line in lines if line.startswith("use-server ")]
    assert len(chosen) == 2
    # HAProxy warns if a rule for requests comes after them.
    last_rule = max(i for i, line in enumerate(lines) if line.startswith("http-request "))
    assert last_rule < lines.index(chosen[0])


def test_learned_sessions(db):
    _pool(db, {}, {}, sticky_sessions=True, options={
        "sticky_mode": "learn", "sticky_learn_create": "$upstream_cookie_session",
        "sticky_learn_lookup": "$cookie_session", "sticky_learn_timeout": "2h", "sticky_learn_zone_size": "1m"})
    lines = _lines(db, "backend web")
    assert "stick-table type string len 128 size 4096 expire 7200000ms" in lines
    assert "stick match 'req.cook(session)'" in lines
    assert "stick store-response 'res.cook(session)'" in lines


def test_compression_has_what_each_browser_takes(db):
    backend = _pool(db, {}, options={"compression_effort": "balanced", "compression_offload": True})
    lines = _lines(db, "backend web")
    recode = lines.index(f"filter recode recode_{backend.id}")
    assert recode < lines.index("filter compression")
    assert "compression offload" in lines and "compression algo gzip" in lines
    profile = _lines(db, f"recode-profile recode_{backend.id}")
    assert "zstd on" in profile and "brotli on" in profile


def test_long_lists_of_types_fit_the_words_of_a_line(db):
    types = ",".join(f"application/x-{i}" for i in range(130))
    _pool(db, {}, options={"compression_effort": "fast", "compression_content_types": types})
    lines = [line for line in _lines(db, "backend web") if line.startswith("compression type ")]
    assert len(lines) > 2 and all(len(line.split()) < 64 for line in lines)


def test_grpc_is_http2_and_may_be_silent(db):
    _pool(db, {}, protocol="grpc")
    lines = _lines(db, "backend web")
    assert "timeout server 3600000ms" in lines
    assert _servers(db)[0].endswith(" proto h2")


def test_fastcgi_parameters(db):
    app = FcgiApp(name="php", docroot="/srv/my site", index="index.php", path_info=r"^(.+\.php)(/.*)?$", params=[
        {"name": "APP_ENV", "value": "100% prod"},
        {"name": "ROOT", "value": "$document_root/x"},
        {"name": "WHERE", "value": "$geoip2_country"},
        {"name": "OFF", "value": "1", "enabled": False},
    ])
    _add(db, app)
    _pool(db, {}, protocol="fastcgi", fcgi_app_id=app.id)
    lines = _lines(db, "fcgi-app php")
    assert "docroot '/srv/my site'" in lines
    assert "set-param APP_ENV '100%% prod'" in lines
    assert "set-param ROOT '/srv/my site/x'" in lines
    assert "set-param HTTPS on if { var(txn.scheme) -m str https }" in lines
    # Without it, PHP cannot check a login.
    assert "pass-header Authorization" in lines
    assert "# WHERE left out: HAProxy lacks a variable that it needs" in lines
    assert not [line for line in lines if "OFF" in line]


def test_a_tcp_log_names_the_server(db):
    backend = make_backend(db, name="db", protocol="tcp", mode="tcp")
    make_server(db, backend.id, port=5432)
    make_listener(db, backend=backend, name="pg", protocol="tcp", mode="tcp", bind_port=5432)
    assert "%(upstream:str)[var(sess.cx_upstream)]" in next(
        line for line in _lines(db, "frontend pg") if line.startswith("log-format "))
    assert "tcp-response content set-var-fmt(sess.cx_upstream) '%[bc_dst]:%[bc_dst_port]'" in _lines(db, "backend db")
