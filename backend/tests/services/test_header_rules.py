"""Request and response header rules: conditions, their API and the generated config."""

import re

import pytest
from app.models.routing import RequestHeader, ResponseHeader
from app.services import angie
from app.services.header_rules import Check, Group, compile_condition, condition_error, current_syntax, rule_problem
from tests.factories import make_backend, make_listener, make_server

PATH = "http.request.uri.path"


# -- Conditions ---------------------------------------------------------------

@pytest.mark.parametrize("old, new, check", [
    ("{ path_beg /api }", f'{PATH} starts_with "/api"', Check("$uri", ("~^/api",))),
    ("if { path_reg ^/a/ }", f'{PATH} ~ "^/a/"', Check("$uri", ("~^/a/",))),
    ("!{ path /a }", f'not {PATH} = "/a"', Check("$uri", ("~^/a$",), negated=True)),
    ("{ method GET HEAD }", 'http.request.method in ["GET", "HEAD"]', Check("$request_method", ("~^GET$", "~^HEAD$"))),
    ("{ src 10.0.0.0/8 }", 'ip.src = "10.0.0.0/8"', Check("$remote_addr", ("10.0.0.0/8",), networks=True)),
    ("{ ssl_fc }", "http.request.tls", Check("$cx_scheme", ("https",))),
    ("{ req.hdr(X-A) -m found }", 'http.request.headers["x-a"] exists', Check("$http_x_a", ("",), negated=True)),
    ("{ url_param(a) b }", 'http.request.uri.query["a"] = "b"', Check("$arg_a", ("~^b$",))),
])
def test_an_old_condition_is_the_same_in_the_current_syntax(old, new, check):
    assert compile_condition(old, response=False) == check
    assert current_syntax(old) == new
    assert compile_condition(new, response=False) == check


def test_a_host_is_the_same_in_upper_and_lower_case():
    assert current_syntax("{ hdr(host) -i shop.example }") == 'http.host = "shop.example"'
    assert compile_condition('http.host = "Shop.example"', response=True) == Check("$host", (r"~*^Shop\.example$",))


def test_a_scheme_without_a_comparison_asks_for_https():
    """Every request has one, so "not empty" would always be true."""
    assert compile_condition("http.request.scheme", response=True) == Check("$cx_scheme", ("https",))
    assert compile_condition("not http.request.scheme", response=True) == Check("$cx_scheme", ("https",), negated=True)
    assert compile_condition('http.request.scheme = "http"', response=True) == Check("$cx_scheme", ("~^http$",))


@pytest.mark.parametrize("condition, keys", [
    ("{ status 500:599 }", ("~^5",)),
    ("http.response.status_code >= 400", ("~^4", "~^5")),
    ("http.response.status_code in [404, 503]", ("404", "503")),
    ("http.response.status_code > 597", ("598", "599")),
])
def test_status_codes(condition, keys):
    assert compile_condition(condition, response=True) == Check("$status", keys)


def test_and_or_and_not_can_be_nested():
    text = f'{PATH} starts_with "/a" and (http.request.method = "GET" or not http.request.headers["X-A"] exists)'
    path, method = Check("$uri", ("~^/a",)), Check("$request_method", ("~^GET$",))
    assert compile_condition(text, response=False) == Group((path, Group((method, Check("$http_x_a", ("",))), any=True)))
    assert compile_condition("{ path_beg /a } || { method GET }", response=False) == Group((path, method), any=True)
    assert compile_condition(f'{PATH} = "/a" or {PATH} starts_with "/b"', response=False) == Check("$uri", ("~^/a$", "~^/b"))


@pytest.mark.parametrize("condition, response, reason", [
    ("{ path_beg /a", True, "cannot be read"),
    ("{ rand(100) lt 5 }", True, "no equivalent in Angie"),
    (f"{PATH} = ", True, "cannot be read"),
    ('ip.geoip.country = "US"', True, "cannot use ip.geoip.country"),
    ("ip.src in $network:office", True, "security list"),
    ('ip.src = "office"', True, "not an IP address"),
    (f'{PATH} ~ "(a"', True, "regular expression"),
    (f'{PATH} contains ""', True, "Enter a value"),
    ("true", True, "same for every request"),
    ("http.response.status_code = 200", False, "before there is a response"),
    ("{ res.hdr(X-A) 1 }", False, "before there is a response"),
    ("http.response.status_code = 200", True, None),
    ("", True, None),
    (None, False, None),
])
def test_why_a_condition_does_not_work(condition, response, reason):
    error = condition_error(condition, response)
    assert reason in error if reason else error is None


# -- API ----------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["response", "request"])
@pytest.mark.parametrize("data, reason", [
    ({"header": ""}, "letters, digits"),
    ({"header": "X A"}, "letters, digits"),
    ({"header": "Content-Length"}, "sets Content-Length itself"),
    ({"value": " "}, "Enter a value"),
    ({"value": "a\nb"}, "line breaks"),
    ({"value": "%[src]"}, "HAProxy expression"),
    ({"action": "replace"}, "The action is one of"),
    ({"condition": 'ip.geoip.country = "US"'}, "ip.geoip.country"),
    ({"backend_ids": [999]}, "no backend with the ID 999"),
])
def test_a_rule_that_cannot_work_is_refused(client, db, kind, data, reason):
    r = client.post(f"/api/v1/{kind}-headers", json={"header": "X-A", "value": "1", **data})
    assert r.status_code == 400
    assert reason in r.json()["detail"]
    assert client.get(f"/api/v1/{kind}-headers").json() == []


def test_a_tcp_backend_has_no_headers(client, db):
    pool = make_backend(db, name="mail", protocol="tcp", mode="tcp")
    db.commit()
    r = client.post("/api/v1/response-headers", json={"header": "X-A", "value": "1", "backend_ids": [pool.id]})
    assert r.status_code == 400 and "'mail' is for TCP" in r.json()["detail"]


def test_a_saved_rule_that_does_not_work_says_why_and_can_be_changed(client, db):
    db.add(ResponseHeader(name="X-A", header="X-A", value="1", action="override", condition="{ rand(9) 1 }"))
    db.commit()
    [rule] = client.get("/api/v1/response-headers").json()
    assert "no equivalent" in rule["problem"] and rule["condition_text"] is None

    r = client.put(f"/api/v1/response-headers/{rule['id']}", json={**rule, "value": "2"})
    assert r.status_code == 200 and r.json()["value"] == "2"
    r = client.put(f"/api/v1/response-headers/{rule['id']}", json={"condition": "{ path_beg /a }"})
    assert r.json()["problem"] is None
    # Terraform wants the answer to be what it sent.
    assert r.json()["condition"] == "{ path_beg /a }"
    assert r.json()["condition_text"] == f'{PATH} starts_with "/a"'


def test_removing_a_header_needs_no_value(client):
    r = client.post("/api/v1/response-headers", json={"header": " X-A ", "action": "del"})
    assert r.status_code == 200
    assert (r.json()["header"], r.json()["value"]) == ("X-A", "")


def test_cookies_cannot_be_replaced_with_a_condition(client):
    rule = {"header": "Set-Cookie", "action": "del", "condition": f'{PATH} = "/"'}
    assert client.post("/api/v1/response-headers", json=rule).status_code == 400
    assert client.post("/api/v1/response-headers", json={**rule, "condition": None}).status_code == 200
    assert client.post("/api/v1/response-headers", json={**rule, "action": "add", "value": "a=1"}).status_code == 200


def test_rules_are_listed_in_the_order_of_the_gateway(client, db):
    pool = make_backend(db, name="web")
    for name, extra in (
        ("both", {"backend_ids": [pool.id], "condition": "{ ssl_fc }"}), ("backend", {"backend_ids": [pool.id]}),
        ("condition", {"condition": "{ ssl_fc }"}), ("all", {}), ("newer", {}),
    ):
        db.add(ResponseHeader(name=name, header=name, value="1", **extra))
        db.flush()
    db.commit()
    listed = [rule["header"] for rule in client.get("/api/v1/response-headers").json()]
    assert listed == ["all", "newer", "condition", "backend", "both"]


# -- HSTS of several backends -------------------------------------------------

def test_hsts_is_set_for_several_backends_at_once(client, db):
    shop, blog, docs = (make_backend(db, name=name) for name in ("shop", "blog", "docs"))
    db.commit()
    r = client.put("/api/v1/response-headers/hsts", json={
        "backend_ids": [shop.id, blog.id], "max_age": 86400, "include_subdomains": False, "off_backend_ids": [docs.id],
    })
    assert r.status_code == 200
    for backend in (shop, blog, docs):
        db.refresh(backend)
    assert [(b.hsts_enabled, b.hsts_max_age, b.hsts_include_subdomains) for b in (shop, blog)] == [(True, 86400, False)] * 2
    # What it had is still there for the day it is turned on again.
    assert (docs.hsts_enabled, docs.hsts_max_age) == (False, 31536000)


@pytest.mark.parametrize("policy, reason", [
    ({"off_backend_ids": [999]}, "no backend with the ID 999"),
    ({"preload": True, "max_age": 86400}, "at least one year"),
    ({"preload": True, "include_subdomains": False}, "all subdomains"),
])
def test_a_wrong_hsts_policy_changes_nothing(client, db, policy, reason):
    shop = make_backend(db, name="shop")
    db.commit()
    r = client.put("/api/v1/response-headers/hsts", json={"backend_ids": [shop.id], "max_age": 63072000, **policy})
    assert r.status_code == 400 and reason in r.json()["detail"]
    db.refresh(shop)
    assert (shop.hsts_max_age, shop.hsts_preload) == (31536000, False)


# -- Generated config ---------------------------------------------------------

@pytest.fixture
def sites(db):
    """A listener for two backends: /blog, and the shop for the rest."""
    from app.models.proxy import BackendRule

    shop, blog = make_backend(db, name="shop"), make_backend(db, name="blog")
    for backend in (shop, blog):
        make_server(db, backend.id)
    listener = make_listener(db, backend=shop, name="web", bind_port=8080)
    db.add(BackendRule(listener_id=listener.id, backend_id=blog.id, name="blog", condition_type="path",
                       operator="beg", value="/blog"))
    db.flush()
    return listener, shop, blog


def _rule(db, header, value="1", model=ResponseHeader, action="override", **extra):
    rule = model(name=header, header=header, value=value, action=action, **extra)
    db.add(rule)
    db.flush()
    return rule


def _map(cfg, var):
    [body] = re.findall(r"(?:map|geo) [^\n]*" + re.escape(var) + r" \{\n(.*?)\n\s*\}", cfg, re.S)
    return [line.strip() for line in body.splitlines()]


def _location(cfg, backend):
    return cfg.split(f"proxy_pass  http://{backend.name};")[0].rsplit("location ", 1)[1]


def test_a_rule_for_one_backend_looks_at_the_backend(db, sites):
    _, shop, blog = sites
    rule = _rule(db, "X-Blog", backend_ids=[blog.id])
    cfg = angie.generate_config(db)

    assert _map(cfg, f"$cx_rh_{rule.id}") == ['1 "1";', 'default "";']
    test = re.search(rf"map (\$cx_if_\d+) \$cx_rh_{rule.id} ", cfg)[1]
    assert _map(cfg, test) == ["default 0;", f'"{blog.id}" 1;']
    assert f'add_header  X-Blog "$cx_rh_{rule.id}" always;' in cfg
    for backend in (shop, blog):
        assert f'set  $cx_site  "{backend.id}";' in _location(cfg, backend)


def test_a_rule_for_all_backends_of_a_listener_does_not(db, sites):
    _, shop, blog = sites
    _rule(db, "X-All")
    _rule(db, "X-Both", backend_ids=[shop.id, blog.id])
    _rule(db, "X-Elsewhere", backend_ids=[make_backend(db, name="other").id])
    cfg = angie.generate_config(db)

    assert "$cx_site" not in cfg and "X-Elsewhere" not in cfg
    assert 'add_header  X-All "1" always;' in cfg and 'add_header  X-Both "1" always;' in cfg


def test_the_backend_is_only_looked_up_early_for_answers_without_it(db, sites):
    from app.models.routing import Redirect

    listener, _, blog = sites
    listener.ssl_enabled = True  # without the paths for certificates
    for backend in sites[1:]:
        backend.hsts_enabled = False
    _rule(db, "X-Blog", backend_ids=[blog.id])
    assert "# site of backend rule" not in angie.generate_config(db)

    db.add(Redirect(name="old", source="/blog/old", target="/blog/new", type="permanent"))
    db.flush()
    cfg = angie.generate_config(db)
    assert cfg.index("# site of backend rule") < cfg.index("goto @cx_redirect_301")


def test_of_two_rules_for_a_header_the_more_specific_one_is_sent(db, sites):
    _, _, blog = sites
    special = _rule(db, "X-Frame-Options", "SAMEORIGIN", backend_ids=[blog.id])
    general = _rule(db, "x-frame-options", "DENY")
    cfg = angie.generate_config(db)

    sent = re.findall(r"add_header  [xX]-[fF]\S+ (.*) always;", cfg)
    assert sent == [f'"$cx_rh_{special.id}_a0"', f'"$cx_rh_{special.id}"']
    assert _map(cfg, f"$cx_rh_{special.id}_a0") == ['1 "";', 'default "DENY";']
    assert f"$cx_rh_{general.id} " not in cfg


def test_the_header_of_the_backend_stays_if_the_condition_is_not_met(db, sites):
    """It was hidden in any case."""
    rule = _rule(db, "X-Powered-By", action="del", condition="{ path_beg /blog }")
    cfg = angie.generate_config(db)

    assert f'more_set_headers  "X-Powered-By: $cx_rh_{rule.id}_keep";' in cfg
    assert _map(cfg, f"$cx_rh_{rule.id}_keep") == ['1 "";', 'default "$sent_http_x_powered_by";']


def test_cookies_of_other_backends_are_not_touched(db, sites):
    """In a variable they would be a single one."""
    _, shop, blog = sites
    _rule(db, "Set-Cookie", action="del", backend_ids=[blog.id])
    cfg = angie.generate_config(db)

    assert cfg.count("Set-Cookie") == 1
    assert "more_clear_headers  Set-Cookie;" in _location(cfg, blog)


@pytest.mark.parametrize("model", [RequestHeader, ResponseHeader])
def test_a_value_can_have_any_character(db, sites, model):
    """A CSP lost its `;`, and what comes after a `$` was a variable."""
    _rule(db, "X-Any", "default-src 'self'; img-src * # $host \"x\"", model=model)
    cfg = angie.generate_config(db)

    assert '"default-src \'self\'; img-src * # ${cx_dollar}host \\"x\\""' in cfg
    assert _map(cfg, "$cx_dollar") == ['default  "$";']


def test_a_condition_that_does_not_work_is_a_comment(db, sites):
    _rule(db, "X-Bad", condition="{ rand(9) 1 }")
    _rule(db, "X-Late", condition="{ status 200 }", model=RequestHeader)
    cfg = angie.generate_config(db)
    assert re.search(r"# response-header 'X-Bad': .*no equivalent in Angie.* skipped", cfg)
    assert re.search(r"# request-header 'X-Late': .*before there is a response.* skipped", cfg)
    assert "header  X-Bad" not in cfg and "header  X-Late" not in cfg


def test_adding_to_a_header_that_the_visitor_did_not_send(db, sites):
    """The backend got ", 1"."""
    rule = _rule(db, "X-Tag", model=RequestHeader, action="add")
    cfg = angie.generate_config(db)
    assert _map(cfg, f"$cx_rqh_{rule.id}_add") == ['"" "1";', 'default "$http_x_tag, 1";']


def test_the_reason_in_the_api_is_the_one_in_the_config(db, sites):
    rule = _rule(db, "X-Bad", condition="ip.src in $network:office")
    assert rule_problem(rule, response=True) in angie.generate_config(db)
