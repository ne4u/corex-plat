"""Redirects that the policy agent sees first. Angie answers a `return` before
it asks the agent: a scanner got its 301 each time, whatever the rate limits
said. That Angie does ask the agent now, and sends the same redirects as
before, was checked in the real image."""

import re

import pytest
from app.core.config import get_settings
from app.models.logging import CustomErrorPage
from app.models.proxy import BackendRule
from app.models.routing import Redirect
from app.models.security import NetworkList
from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_rate_limit, make_server


def _backend(db, name="web", **fields):
    backend = make_backend(db, name=name, **fields)
    make_server(db, backend.id)
    return backend


def _https_only(db, backend=None, **fields):
    listener = make_listener(db, backend=backend, name="redirect", **fields)
    listener.force_https = True
    db.flush()
    return listener


def _redirect(db, listener, target="https://new.test/", name="r", **fields):
    db.add(Redirect(**{"name": name, "listener_ids": [listener.id], "source": "/old", "target": target,
                       "type": "permanent", "code": 301, "preserve_query": False, **fields}))
    db.flush()


def _servers(db, name):
    """Of each server block of a listener: what comes before its first location, and its locations."""
    cfg = re.sub(r"(?m)^\s+", "", angie.generate_config(db))
    for block in re.split(r"(?m)^server \{\n", cfg):
        if f"status_zone  {name};" in block:
            head, *locations = re.split(r"(?m)^location ", block)
            yield head, dict(loc.split(" {\n", 1) for loc in locations)


def test_a_listener_that_only_redirects_asks_the_agent_first(db):
    listener = _https_only(db)
    make_rate_limit(db, listener_id=listener.id, limit_type="response_code", match_status_code=301, action="tarpit")
    [(head, locations)] = _servers(db, "redirect")

    assert "xngin_enable  on;" in head
    assert "xngin_response  on;" in head  # to count the answers
    assert "xngin_timeout  6s;" in head  # to delay who is over the limit
    body = locations["/"]
    assert "return" not in body
    assert "error_page  590  =301  https://$host$request_uri;\ntry_files  /.cx-redirect  =590;" in body
    assert f'xngin_var     listener_id  "{listener.id}";' in body
    assert 'xngin_var     redirect     "https";' in body


def test_redirect_rules_ask_the_agent_first(db):
    listener = make_listener(db, backend=_backend(db), name="web")
    _redirect(db, listener)
    [(head, locations)] = _servers(db, "web")

    assert not re.search(r"return\s+3", head)
    assert 'if ($uri ~ "^/old") { set $cx_redirect_to "https://new.test/"; goto @cx_redirect_301; }' in head + str(locations)
    body = locations["@cx_redirect_301"]
    assert "error_page  590  =301  $cx_redirect_to;\ntry_files  /.cx-redirect  =590;" in body
    assert f'xngin_var     listener_id  "{listener.id}";' in body
    assert 'xngin_var     redirect     "rule";' in body
    assert "redirect  " not in locations["/"]


@pytest.mark.parametrize("target, is_path", [
    ("https://new.test/", False),
    ("HTTP://new.test/", False),
    ("https://${host}/x", False),
    ("/new", True),
    # Could be either.
    ("$request_uri", True),
    ("$scheme://new.test/", True),
])
def test_only_an_address_goes_through_error_page(db, target, is_path):
    """`error_page` serves a path itself: the visitor would not be redirected."""
    listener = make_listener(db, backend=_backend(db), name="web")
    _redirect(db, listener, target, code=302)
    [(_, locations)] = _servers(db, "web")

    assert ("@cx_redirect_302" in locations) != is_path
    if is_path:
        assert "try_files  /.cx-redirect  @cx_redirect_302_path_send;" in locations["@cx_redirect_302_path"]
        assert "xngin_var     redirect" in locations["@cx_redirect_302_path"]
        assert locations["@cx_redirect_302_path_send"].startswith("return  302 $cx_redirect_to;")


def test_there_is_one_location_for_each_status(db):
    listener = make_listener(db, backend=_backend(db), name="web")
    for idx, (code, target) in enumerate([(301, "https://a.test"), (301, "https://b.test"), (308, "/c"), (999, "/d")]):
        _redirect(db, listener, target, name=f"r{idx}", code=code)
    [(_, locations)] = _servers(db, "web")
    assert [name for name in locations if name.startswith("@cx_redirect")] == [
        "@cx_redirect_301", "@cx_redirect_302_path_send", "@cx_redirect_302_path",
        "@cx_redirect_308_path_send", "@cx_redirect_308_path",
    ]


def test_redirects_work_without_the_agent(db):
    """As they did before. The rest of the listener still needs it."""
    listener = make_listener(db, backend=_backend(db), name="web")
    _redirect(db, listener)
    _https_only(db, bind_port=81)
    [(head, locations)] = _servers(db, "web")
    assert "xngin_fail  open;" in locations["@cx_redirect_301"]
    assert "xngin_fail" not in head + locations["/"]
    [(_, locations)] = _servers(db, "redirect")
    assert "xngin_fail  open;" in locations["/"]


def test_the_error_pages_of_the_server_stay(db):
    """An `error_page` in a location ends those of the server."""
    listener = make_listener(db, backend=_backend(db), name="web")
    _redirect(db, listener)
    _https_only(db, bind_port=81)
    db.add(CustomErrorPage(code=503, content="busy", listener_ids=[]))
    db.flush()
    [(_, locations)] = _servers(db, "web")
    assert "error_page  503  /_cx_ep/web/503" in locations["@cx_redirect_301"]
    [(_, locations)] = _servers(db, "redirect")
    assert "error_page  503  /_cx_ep/redirect/503" in locations["/"]


# -- The address of the visitor, which limits count by ------------------------

CDN = "real_ip_header  CF-Connecting-IP;"
PROXY = "real_ip_header  proxy_protocol;"


def _cdn(db, name="cdn"):
    return _backend(db, name, restore_client_ip=True, client_ip_header="CF-Connecting-IP")


def test_a_redirect_knows_the_visitors_of_a_cdn(db):
    """They would all share one limit otherwise."""
    listener = make_listener(db, backend=_backend(db), name="web")
    db.add(BackendRule(listener_id=listener.id, backend_id=_cdn(db).id, name="cdn", priority=1,
                       condition_type="host", operator="eq", value="cdn.test", enabled=True))
    _redirect(db, listener)
    found = [CDN in locations["@cx_redirect_301"] for _, locations in _servers(db, "web")]
    assert found == [False, True]  # the default server block, and that of cdn.test


def test_a_redirect_uses_the_proxy_protocol_where_no_header_is_used(db):
    listener = make_listener(db, backend=_backend(db), name="web")
    listener.proxy_protocol = True
    db.add(BackendRule(listener_id=listener.id, backend_id=_cdn(db).id, name="cdn", priority=1,
                       condition_type="host", operator="eq", value="cdn.test", enabled=True))
    _redirect(db, listener)
    found = [re.findall("real_ip_header  .*;", loc["@cx_redirect_301"]) for _, loc in _servers(db, "web")]
    assert found == [[PROXY], [CDN]]


def _site(db, *backends, name="site", port=443, **fields):
    """An HTTPS listener with the first backend, and a host for each other one."""
    listener = make_listener(db, backend=backends[0], name=name, bind_port=port, ssl_enabled=True, **fields)
    for backend in backends[1:]:
        db.add(BackendRule(listener_id=listener.id, backend_id=backend.id, name=backend.name, priority=1,
                           condition_type="host", operator="eq", value=f"{backend.name}.test", enabled=True))
    db.flush()
    return listener


def _believed(db):
    """The header with the visitor on the listener that only redirects, and who may send it."""
    [(head, locations)] = _servers(db, "redirect")
    assert "real_ip" not in str(locations)
    return re.findall("real_ip_header  .*;", head), re.findall("set_real_ip_from  (.*);", head)


EVERYBODY = ["0.0.0.0/0", "::/0"]


@pytest.fixture
def trusted(db, tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "SECURITY_LISTS_DIR", str(tmp_path))
    db.add(NetworkList(name="cdns"))
    (tmp_path / "network").mkdir()
    (tmp_path / "network" / "cdns.lst").write_text("192.0.2.0/24\n")
    set_setting(db, "restore_client_ip_trusted_network_list", "cdns")
    return ["192.0.2.0/24"]


@pytest.mark.parametrize("own, proxy_protocol, expected", [
    ("cdn", True, CDN),
    ("plain", True, PROXY),
    (None, True, PROXY),
    # Its own backend says nothing, but the site it leads to is behind a CDN.
    ("plain", False, CDN),
    (None, False, CDN),
])
def test_a_listener_that_only_redirects_knows_the_visitor(db, own, proxy_protocol, expected):
    backends = {"cdn": _cdn(db), "plain": _backend(db, "plain")}
    _site(db, backends["cdn"])
    listener = _https_only(db, backends.get(own))
    listener.proxy_protocol = proxy_protocol
    db.flush()
    assert _believed(db)[0] == [expected]


def test_a_redirect_does_not_believe_everybody_because_one_site_does(db):
    """A client could send another address each time, and get past all bans and limits."""
    _site(db, _backend(db), _cdn(db))
    _https_only(db)
    assert _believed(db) == ([], [])


def test_a_redirect_believes_the_trusted_networks_for_one_site(db, trusted):
    _site(db, _backend(db), _cdn(db))
    _https_only(db)
    assert _believed(db) == ([CDN], trusted)


@pytest.mark.parametrize("listed", [True, False])
def test_a_redirect_to_sites_of_several_cdns_uses_the_header_of_all(db, request, listed):
    """One CDN may pass on the header of the other as the visitor wrote it."""
    networks = request.getfixturevalue("trusted") if listed else EVERYBODY
    _site(db, _cdn(db), _backend(db, "other", restore_client_ip=True, client_ip_header="True-Client-IP"))
    _https_only(db)
    assert _believed(db) == (["real_ip_header  X-Forwarded-For;"], networks)


def test_a_redirect_only_asks_the_sites_it_leads_to(db, trusted):
    _site(db, _backend(db))
    _site(db, _cdn(db), name="elsewhere", port=8443)
    _cdn(db, "unused")
    _https_only(db)
    assert _believed(db) == ([], [])


@pytest.mark.parametrize("address, sites, expected", [
    ("192.0.2.1", {"192.0.2.1": "plain", "0.0.0.0": "cdn"}, []),
    ("192.0.2.1", {"192.0.2.1": "cdn", "0.0.0.0": "plain"}, [CDN]),
    ("192.0.2.1", {"0.0.0.0": "cdn"}, [CDN]),
    ("192.0.2.1", {"192.0.2.2": "cdn"}, []),
    # From all addresses, visitors get to each of them.
    ("0.0.0.0", {"192.0.2.1": "cdn", "0.0.0.0": "plain"}, [CDN]),
    ("0.0.0.0", {"::": "cdn"}, []),
])
def test_a_redirect_leads_to_the_sites_at_its_address(db, trusted, address, sites, expected):
    backends = {"cdn": _cdn(db), "plain": _backend(db, "plain")}
    for idx, (at, kind) in enumerate(sites.items()):
        _site(db, backends[kind], name=f"site{idx}", bind_address=at)
    _https_only(db, bind_address=address)
    assert _believed(db)[0] == expected


def test_no_header_is_believed_if_no_backend_uses_one(db):
    _site(db, _backend(db))
    _https_only(db, _backend(db, "own"))
    assert _believed(db) == ([], [])
