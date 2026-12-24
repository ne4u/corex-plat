"""Redirects, rewrites and header conditions with regexes. What Angie makes of
these lines was checked in the real image."""

import re

import pytest
from app.models.routing import Redirect, RequestHeader, ResponseHeader
from app.services import angie
from tests.factories import make_backend, make_listener, make_rewrite, make_server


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
    assert (f"if ($uri ~ {pattern}) {{ rewrite {pattern} "
            '"/?https://new.test/$2?year=$1?"; return 308 $args; }') in cfg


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
    assert f'if ($uri ~ "^/old") {{ return 301 "{expected}"; }}' in cfg


@pytest.mark.parametrize("target, expected", [
    ("https://new.test/", "https://new.test/$is_args$args"),
    ("https://new.test/?a=1", "https://new.test/?a=1$cx_and$args"),
    ("https://new.test/#part", "https://new.test/$is_args$args#part"),
    ("https://new.test/?a=1#part?", "https://new.test/?a=1$cx_and$args#part?"),
])
def test_the_visitors_query_string_is_added_where_it_belongs(db, target, expected):
    cfg = _redirect(db, "^/old", target, preserve_query=True)
    assert f'return 301 "{expected}";' in cfg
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
        assert cfg.index(REFUSED) < cfg.index("return 301")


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


# -- Conditions of header rules -----------------------------------------------

@pytest.mark.parametrize("model", [RequestHeader, ResponseHeader])
def test_header_conditions_can_have_any_character(db, model):
    """A `;` ended the pattern, and Angie refused the whole config."""
    listener = _listener(db)
    owner = {"backend_ids": [listener.default_backend_id]} if model is RequestHeader else {"listener_ids": [listener.id]}
    db.add(model(name="h", header="X-Page", value="yes", action="set", condition='{ path "/a;b c" }', **owner))
    db.flush()
    [entry] = re.findall(r'\{\s+"~((?:[^"\\]|\\.)*)" "yes";', angie.generate_config(db))
    pattern = re.compile(entry.replace("\\\\", "\\"))
    assert pattern.search("/a;b c") and not pattern.search("/a")
