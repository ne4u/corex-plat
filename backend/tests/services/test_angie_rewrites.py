"""Redirects, rewrites and header conditions with regexes. What Angie makes of
these lines was checked in the real image."""

import re

import pytest
from app.models.logging import CustomErrorPage
from app.models.routing import Redirect, RequestHeader, ResponseHeader
from app.services import angie
from app.services.haproxy_expr import target_error
from tests.factories import make_backend, make_listener, make_rewrite, make_server, make_waf_rule


def _listener(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    return make_listener(db, backend=backend)


def _rewrite(db, source, target, **kwargs):
    listener = _listener(db)
    make_rewrite(db, listener_ids=[listener.id], source_regex=source, target=target, **kwargs)
    return angie.generate_config(db)


def _redirect(db, source, target, **kwargs):
    listener = _listener(db)
    db.add(Redirect(**{"name": "r", "listener_ids": [listener.id], "source": source, "target": target,
                       "type": "regex", "code": 301, "preserve_query": False, **kwargs}))
    db.flush()
    return angie.generate_config(db)


# -- Rewrites -----------------------------------------------------------------

@pytest.mark.parametrize("target", [r"/product/$1?tab=$2", r"/product/\1?tab=\2"])
def test_a_rewrite_can_use_the_groups_of_its_pattern(db, target):
    """`rewrite ^ "/product/$1"` has no groups, so `$1` was empty. And `\\d{3}`
    lost its braces: it looked for "d3"."""
    cfg = _rewrite(db, r"^/p/(\d{3})/(.*)$", target)
    assert r'rewrite "^/p/(\\d{3})/(.*)$" "/product/$1?tab=$2";' in cfg


def test_a_rewrite_for_one_host_can_use_groups_too(db):
    cfg = _rewrite(db, r"^/p/(\d{3})$", "/product/$1", host_match="shop.test")
    assert r'if ($cx_rw_1) { rewrite "^/p/(\\d{3})$" "/product/$1"; }' in cfg


def test_a_query_string_can_be_rewritten(db):
    cfg = _rewrite(db, r"^/search|^q=(\w{2,}).*$", "find=$1", type="query")
    assert '"~^/search|^q=(\\\\w{2,}).*$" "find=$1";' in cfg
    assert 'if ($uri ~ "^/search|^q=(\\\\w{2,}).*$") { set $args $cx_rwq_1; }' in cfg
    assert " rewrite " not in cfg


def test_the_query_string_is_rewritten_before_the_path(db):
    """The other way round, the path does not match any more: "foo" is gone."""
    cfg = _rewrite(db, "^(.*)foo(.*)$", "$1bar$2", type="both")
    query, path = cfg.index("{ set $args $cx_rwq_1; }"), cfg.index('rewrite "^(.*)foo(.*)$" "$1bar$2";')
    assert query < path


# -- Redirects ----------------------------------------------------------------

def test_a_redirect_encodes_the_groups_of_its_pattern(db):
    """`$1` is decoded. `return 301 "/new/$1"` sent visitors of /old/a%3Fb to
    /new/a?b, and of /old/100%25 to the invalid /new/100%."""
    cfg = _redirect(db, r"^/old/(\d{4})/(.*)$", "https://new.test/$2?year=$1", code=308)
    pattern = r'"^/old/(\\d{4})/(.*)$"'
    # `set` encodes them, which `return` and `error_page` do not.
    assert (f"if ($uri ~ {pattern}) {{ "
            'set $cx_redirect_to "https://new.test/$2?year=$1"; goto @cx_redirect_308; }') in cfg


@pytest.mark.parametrize("kind, source, target, expected", [
    ("permanent", "/old", "https://new.test/it's/a;b#part", "https://new.test/it's/a;b#part"),
    ("permanent", "/old", "https://new.test/${host}/x", "https://new.test/${host}/x"),
    # Not a regex: there are no groups.
    ("temporary", "/old", "https://new.test/$1", "https://new.test/$1"),
    ("regex", "^/old", 'https://new.test/"q"', r'https://new.test/\"q\"'),
])
def test_a_redirect_keeps_its_target(db, kind, source, target, expected):
    """`#part` became "part", and `'`, `;` and braces were left out."""
    cfg = _redirect(db, source, target, type=kind)
    assert f'if ($uri ~ "^/old") {{ set $cx_redirect_to "{expected}"; goto @cx_redirect_301; }}' in cfg


@pytest.mark.parametrize("target, expected", [
    ("https://new.test/", "https://new.test/$is_args$args"),
    ("https://new.test/?a=1", "https://new.test/?a=1$cx_and$args"),
    ("https://new.test/#part", "https://new.test/$is_args$args#part"),
    ("https://new.test/?a=1#part?", "https://new.test/?a=1$cx_and$args#part?"),
])
def test_the_visitors_query_string_is_added_where_it_belongs(db, target, expected):
    cfg = _redirect(db, "^/old", target, preserve_query=True)
    assert f'set $cx_redirect_to "{expected}";' in cfg
    assert cfg.count("map $is_args $cx_and {") == expected.count("$cx_and")


# -- Line breaks in the path --------------------------------------------------

REFUSED = r'if ($uri ~ "[\\r\\n]") { return 400; }'


@pytest.mark.parametrize("source, target, refused", [
    ("^/old", "https://new.test$uri", True),
    ("^/old", "https://new.test${uri}", True),
    ("^/old/(?<rest>[^/]*)", "https://new.test/$rest", True),
    ("^/old/(?P<rest>[^/]*)", "https://new.test/$rest", True),
    # Never decoded, or encoded again.
    ("^/old", "https://new.test$request_uri", False),
    ("^/old/([^/]*)", "https://$host/$1", False),
    ("^/old/(?<rest>[^/]*)", "https://new.test/", False),
])
def test_a_redirect_cannot_get_line_breaks_from_the_path(db, source, target, refused):
    cfg = _redirect(db, source, target)
    assert cfg.count(REFUSED) == int(refused)
    if refused:
        assert cfg.index(REFUSED) < cfg.index("goto @cx_redirect_301")


@pytest.mark.parametrize("target, kind, refused", [
    ("/index.php?q=$uri", "path", True),
    ("q=$uri", "query", True),
    # Angie encodes the path, and `$1` after a `?`.
    ("/beta$uri", "path", False),
    ("/index.php?q=$1", "path", False),
])
def test_a_rewrite_cannot_get_line_breaks_from_the_path(db, target, kind, refused):
    cfg = _rewrite(db, "^/(.*)$", target, type=kind)
    assert cfg.count(REFUSED) == int(refused)


# -- Expressions of HAProxy ---------------------------------------------------

RAW_PATH = 'if ($request_uri ~ "^(?<cx_raw_path>[^?]*)") { }'


@pytest.mark.parametrize("target, expected, raw", [
    ("/cyber%[path]", "/cyber${uri}", False),
    # Without the braces, the variable would be `$uriindex`.
    ("/a%[ path ]index", "/a${uri}index", False),
    # With the port, like the header. `$host` has none.
    ("/sites/%[req.hdr(Host)]%[path]", "/sites/${host}${is_request_port}${request_port}${uri}", False),
    ("/x?from=%[path]&%[query]", "/x?from=${cx_raw_path}&${args}", True),
])
def test_a_rewrite_can_use_expressions_of_haproxy(db, target, expected, raw):
    """`%[path]` was text for Angie: every page became "/cyber%25[path]"."""
    cfg = _rewrite(db, "^/", target)
    assert f'rewrite "^/" "{expected}";' in cfg
    assert cfg.count(RAW_PATH) == int(raw)
    assert REFUSED not in cfg


def test_a_rewrite_for_one_host_can_use_expressions_of_haproxy(db):
    cfg = _rewrite(db, "^/", "/cyber%[path]", host_match="cyber.test")
    assert 'if ($cx_rw_1) { rewrite "^/" "/cyber${uri}"; }' in cfg


def test_a_query_rewrite_gets_the_path_as_it_was_sent(db):
    cfg = _rewrite(db, "^/", "p=%[path]", type="query")
    assert '"~^/" "p=${cx_raw_path}";' in cfg and REFUSED not in cfg
    assert cfg.count(RAW_PATH) == 1 and cfg.index(RAW_PATH) < cfg.index("set $args ")


def test_the_query_string_of_both_cannot_get_line_breaks_from_the_path(db):
    """Only the part after a `?` was looked at, but all of it is the query string."""
    assert _rewrite(db, "^/", "/beta$uri", type="both").count(REFUSED) == 1


@pytest.mark.parametrize("target, expected, raw", [
    ("https://new.test%[path]", "https://new.test${cx_raw_path}", 1),
    ("https://%[hdr(host)]%[capture.req.uri]", "https://${host}${is_request_port}${request_port}${request_uri}", 0),
])
def test_a_redirect_can_use_expressions_of_haproxy(db, target, expected, raw):
    cfg = _redirect(db, "^/", target)
    assert f'set $cx_redirect_to "{expected}";' in cfg
    assert cfg.count(RAW_PATH) == raw
    assert not raw or cfg.index(RAW_PATH) < cfg.index("goto @cx_redirect_301")
    assert REFUSED not in cfg


def test_the_path_as_it_was_sent_is_set_once_and_not_by_a_map(db):
    """The regex of a map would run while Angie fills in the target: `$1` was
    lost, and the answer a 500."""
    listener = _listener(db)
    for i in range(2):
        db.add(Redirect(name=f"r{i}", listener_ids=[listener.id], source=f"^/{i}/(.*)$", type="regex", code=301,
                        target="https://new.test/$1?from=%[path]", preserve_query=False, priority=i))
    db.flush()
    cfg = angie.generate_config(db)
    assert cfg.count(RAW_PATH) == 1 and "map $request_uri $cx_raw_path" not in cfg


@pytest.mark.parametrize("target, kind, unknown", [
    ("/x%[path]", None, None),
    ("/x%[url]", None, None),
    ("/x%[path,lower]", None, "%[path,lower]"),
    ("%[path,regsub(^/a,/b)]%[rand]", "path", "%[path,regsub(^/a,/b)], %[rand]"),
    # The query string cannot be a part of the path.
    ("/x%[url]", "path", "%[url]"),
    ("/x%[url]", "query", None),
    ("/x%[url]", "both", "%[url]"),
    ("/x?u=%[url]", "path", None),
    # The `?` of a pattern does not start the query string.
    ("/x%[path,regsub(^/a?,/b)]", "path", "%[path,regsub(^/a?,/b)]"),
    ("/x%[path,regsub(^/a?,/b)]?u=%[rand]", "both", "%[path,regsub(^/a?,/b)], %[rand]"),
    ("/x%[path?u=%[url]", "path", "%[path?u=%[url]"),
    ("/100%/$1", "path", None),
    (None, None, None),
])
def test_unknown_expressions_are_named(target, kind, unknown):
    error = target_error(target, kind)
    assert (error is None) if unknown is None else error.startswith(f"{unknown}: this HAProxy expression")


# -- Paths of coreX itself ----------------------------------------------------

ACME = 'if ($uri ~ "^/\\\\.well-known/acme-challenge/") { break; }'


@pytest.mark.parametrize("add, rule", [
    (lambda db: _rewrite(db, "^/", "/cyber$uri"), "rewrite "),
    (lambda db: _redirect(db, "^/", "https://new.test/"), "goto @cx_redirect_301"),
])
def test_lets_encrypt_is_answered_before_redirects_and_rewrites(db, add, rule):
    cfg = add(db)
    assert cfg.count(ACME) == 1
    assert cfg.index(ACME) < cfg.index(rule)


def test_no_guard_without_redirects_and_rewrites(db):
    _listener(db)
    assert "{ break; }" not in angie.generate_config(db)


def test_captcha_is_answered_before_redirects_and_rewrites(db):
    listener = _listener(db)
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    make_rewrite(db, listener_ids=[listener.id], source_regex="^/", target="/cyber$uri")
    cfg = angie.generate_config(db)
    guard = 'if ($uri ~ "^/_cap/") { break; }'
    assert cfg.count(guard) == 1 and cfg.index(guard) < cfg.index('rewrite "^/" "/cyber$uri";')


# -- Rules that show a response page -------------------------------------------

PAGES_GUARD = 'if ($uri ~ "^/_cx_ep/") { break; }'


def _page(db, content="<p>{{message}}</p>", code=503, **kwargs):
    page = CustomErrorPage(code=code, content=content, content_type="text/html", **kwargs)
    db.add(page)
    db.flush()
    return page


def _page_rule(db, listener, page, source, **kwargs):
    rule = Redirect(**{"name": source, "listener_ids": [listener.id], "source": source, "target": "",
                       "type": "permanent", "code": page.code, "error_page_id": page.id, **kwargs})
    db.add(rule)
    db.flush()
    return rule


def _file(listener, rule, page):
    return (angie._errorfiles_dir(listener) / "_cx_ep" / f"r{rule.id}_{page.code}-{page.id}.html").read_text()


def test_a_page_knows_the_request_of_the_visitor(db):
    """Angie goes to the page with a GET and without the query: a page said
    "GET /_cx_ep/web/503-1.html" to somebody who had sent a form."""
    listener = _listener(db)
    page = _page(db, "{{method}} {{path}} {{query}}")
    cfg = angie.generate_config(db)
    text = (angie._errorfiles_dir(listener) / "_cx_ep" / f"{page.code}-{page.id}.html").read_text()
    names = ["cx_page_method", "cx_page_path", "cx_page_query"]
    assert re.findall(r'var="(\w+)"', text) == names
    for name in names:
        assert len(re.findall(rf"map \$request\w* \${name} {{", cfg)) == 1


def test_a_listener_shows_its_own_page_and_then_the_newest(db):
    """Like the policy agent. Angie took the oldest one, so a blocked request
    and one without a working backend got different pages for the same status."""
    listener = _listener(db)
    _page(db, listener_ids=[listener.id])
    own = _page(db, listener_ids=[listener.id])
    _page(db)
    _page(db, code=502)
    newest = _page(db, code=502)
    lines = [line for line in angie._emit_error_pages(listener, db, angie._GenCtx(db)) if line.startswith("error_page")]
    assert lines == [
        f"error_page  {page.code}  {angie._ep_uri(listener, page)};" for page in (own, newest)
    ]


@pytest.mark.parametrize("code", [200, 499])
def test_a_page_with_a_status_that_is_no_error_is_only_shown_by_rules(db, code):
    """Angie rejects `error_page 200`, and with it everything else."""
    listener = _listener(db)
    page = _page(db, code=code)
    rule = _page_rule(db, listener, page, "/hello")
    cfg = angie.generate_config(db)
    assert f"error_page  {code}" not in cfg
    assert f"error_page  418  ={code}  {angie._ep_uri(listener, page, f'r{rule.id}_')};" in cfg


def test_each_rule_shows_its_own_page(db):
    """`error_page 503` was for the whole server: the second rule showed the
    page of the first, or the one of the listener, and so did all other 503s."""
    listener = _listener(db)
    usual = _page(db, "usual", listener_ids=[listener.id])
    page = _page(db, listener_ids=[999])
    first, second = (_page_rule(db, listener, page, source) for source in ("/a", "/b"))
    cfg = angie.generate_config(db)
    for rule, source in ((first, "/a"), (second, "/b")):
        assert f'if ($uri ~ "^{source}") {{ rewrite ^ /_cx_ep/http_in/r{rule.id} last; }}' in cfg
        assert re.search(rf"location = /_cx_ep/http_in/r{rule.id} {{\s+internal;\s+"
                         rf"error_page  503  /_cx_ep/http_in/r{rule.id}_503-{page.id}\.html;\s+return  503;", cfg)
    # One location has all of them.
    assert re.findall(r"location (.*/_cx_ep/\S+(?:\.html|/)) {", cfg) == ["^~ /_cx_ep/http_in/"]
    # The other 503s of the listener keep their page.
    assert re.findall(r"^ {8}error_page .*$", cfg, re.M) == [f"        error_page  503  /_cx_ep/http_in/503-{usual.id}.html;"]


@pytest.mark.parametrize("query, content, expected", [
    ("message=hello+world&foo=b%26r", "{{message}}, {{ foo }}", "hello world, b&amp;r"),
    ("message=Back at 6 pm", "{{message}} ({{query}})", "Back at 6 pm (message=Back at 6 pm)"),
    ("message=<!--# echo -->", "{{message}}", "&lt;!--# echo --&gt;"),
    # Without a value: as in every other page.
    ("message=", "[{{message}}] {{other}} {{client_ip}}", '[]  <!--# echo var="remote_addr" -->'),
    (None, "[{{message}}]", "[]"),
])
def test_a_rule_fills_in_its_page(db, query, content, expected):
    """The parameters never got there: Angie drops `$args` on the way to an error page."""
    listener = _listener(db)
    page = _page(db, content)
    rule = _page_rule(db, listener, page, "/a", error_page_query=query)
    angie.generate_config(db)
    assert _file(listener, rule, page) == expected


@pytest.mark.parametrize("add", [
    lambda db, listener: _page_rule(db, listener, _page(db, listener_ids=[999]), "/"),
    lambda db, listener: (_page(db), make_rewrite(db, listener_ids=[listener.id], source_regex="^/", target="/app$uri")),
])
def test_rules_for_all_paths_leave_response_pages_alone(db, add):
    """Angie goes through the rules again on the way to a page. It was looked
    for at the backend, or the rule for the page answered once more, without it."""
    add(db, _listener(db))
    cfg = angie.generate_config(db)
    assert cfg.count(PAGES_GUARD) == 1
    assert cfg.index(PAGES_GUARD) < cfg.index('"^/"')


def test_rules_with_the_same_priority_go_by_their_age(db):
    listener = _listener(db)
    for name in ("b", "a"):
        db.add(Redirect(name=name, listener_ids=[listener.id], source="/x", target=f"/{name}", type="permanent"))
        db.flush()
    cfg = angie.generate_config(db)
    assert cfg.index('"/b$is_args$args"') < cfg.index('"/a$is_args$args"')


# -- Conditions of header rules -----------------------------------------------

@pytest.mark.parametrize("model", [RequestHeader, ResponseHeader])
def test_header_conditions_can_have_any_character(db, model):
    """A `;` ended the pattern, and Angie refused the whole config."""
    listener = _listener(db)
    owner = {"backend_ids": [listener.default_backend_id]} if model is RequestHeader else {"listener_ids": [listener.id]}
    db.add(model(name="h", header="X-Page", value="yes", action="set", condition='{ path "/a;b c" }', **owner))
    db.flush()
    [entry] = re.findall(r'map \$uri \$cx_if_\d+ \{\s+default 0;\s+"~((?:[^"\\]|\\.)*)" 1;', angie.generate_config(db))
    pattern = re.compile(entry.replace("\\\\", "\\"))
    assert pattern.search("/a;b c") and not pattern.search("/a")
