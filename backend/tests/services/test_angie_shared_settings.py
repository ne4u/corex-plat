"""What the server blocks of many sites have in common is in the config once.

Angie hands a directive of `http{}` down to each server and location without one.
So these tests work out what every server and location ends up with.
"""

import json
import re
from collections import Counter

import pytest
from app.models.logging import CustomErrorPage
from app.models.proxy import BackendRule, Certificate, CipherSuite
from app.models.routing import Redirect
from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server

TLS = ("ssl_protocols", "ssl_ciphers", "ssl_ecdh_curve", "ssl_session_tickets")
COMPRESSION = tuple(f"{name}_{what}" for name in ("zstd", "brotli", "gzip") for what in ("comp_level", "min_length", "types"))
DEFAULTS = {"ssl_ciphers": ["HIGH:!aNULL:!MD5"], "ssl_ecdh_curve": ["auto"]}
BALANCED = {"compression_effort": "balanced"}


def _backend(db, name, **options):
    backend = make_backend(db, name=name, options=options)
    make_server(db, backend.id)
    return backend


def _rule(db, listener, backend):
    db.add(BackendRule(listener_id=listener.id, backend_id=backend.id, name=backend.name, condition_type="host",
                       operator="eq", value=f"{backend.name}.test", enabled=True))
    db.flush()


def _suite(db, name, **fields):
    suite = CipherSuite(**{"name": name, "baseline": "custom", "ciphers": "ECDHE-RSA-AES128-GCM-SHA256",
                           "min_tls_version": "TLSv1.2", "quantum_safe": False, **fields})
    db.add(suite)
    db.flush()
    return suite


def _tls_listener(db, tmp_path, port, *hosts, suite=None, raw=None, **options):
    """A listener with a certificate, and so a server block, for each host."""
    listener = make_listener(db, backend=make_backend(db, name=f"be{port}"), name=f"in{port}", bind_port=port,
                             ssl_enabled=True, options=options)
    listener.cipher_suite_id = suite and suite.id
    listener.haproxy_options = raw or []
    ids = []
    for host in hosts or (f"only{port}.test",):
        file = tmp_path / f"{host}.pem"
        file.write_text("pem")
        cert = Certificate(name=host, cert_path=str(file), key_path=str(file), domain=host, sans=host)
        db.add(cert)
        db.flush()
        ids.append(cert.id)
    listener.certificate_ids = ids
    db.flush()
    return listener


def _blocks(cfg: str) -> list[tuple[str, dict[str, list[str]], dict[str, list[str]]]]:
    """(name, own directives, those with what it inherits) of http{} and all in it."""
    found, stack = [], []
    for line in cfg[cfg.index("\nhttp {"):].splitlines():
        line = line.strip()
        if line.endswith("{"):
            stack.append((line[:-2], {}, dict(stack[-1][2]) if stack else {}))
            found.append(stack[-1])
        elif line == "}":
            stack.pop()
            if not stack:
                break
        elif line.endswith(";") and not line.startswith("#"):
            name, _, value = line[:-1].partition(" ")
            _, own, all_of_it = stack[-1]
            own.setdefault(name, []).append(value.strip().strip('"'))
            all_of_it[name] = own[name]
    return found


def _effective(cfg: str) -> list[tuple[str, dict]]:
    """What counts in each server and location: TLS settings where there is a
    certificate, and those of an algorithm where that is on."""
    out = []
    for block, _, values in _blocks(cfg):
        names = [name for name in COMPRESSION if values.get(name.split("_")[0]) == ["on"]]
        if block == "server" and "ssl_certificate" in values:
            names += TLS
        out.append((block, {name: values.get(name, DEFAULTS.get(name)) for name in names}))
    return [entry for entry in out if entry[0] != "http"]


def _both(db, monkeypatch) -> tuple[str, str]:
    """The config, and the same one with everything where it is used."""
    cfg = angie.generate_config(db)
    with monkeypatch.context() as patch:
        patch.setattr(angie, "_share_settings", lambda blocks, raw: ([], blocks))
        return cfg, angie.generate_config(db)


def _in_http(cfg: str) -> dict[str, list[str]]:
    return {name: values for name, values in _blocks(cfg)[0][1].items() if name in TLS + COMPRESSION}


def _count(cfg: str, name: str) -> int:
    return len(re.findall(rf"^ *{name} ", cfg, re.M))


def _many_sites(db, tmp_path, raw=None, own=None):
    """Different backends and listeners. `raw` are options of the first one."""
    main = _tls_listener(db, tmp_path, 443, "shop.test", "blog.test", "docs.test", raw=raw)
    for name in ("shop", "blog", "docs"):
        _rule(db, main, _backend(db, name, **BALANCED))
    _rule(db, main, _backend(db, "json", compression_algorithm="gzip", compression_level=9,
                             compression_content_types="application/json"))
    _rule(db, main, _backend(db, "br", compression_algorithm="brotli", compression_quality=7))
    _rule(db, main, _backend(db, "plain"))
    _tls_listener(db, tmp_path, 444, suite=_suite(db, "other"))
    _tls_listener(db, tmp_path, 445, suite=_suite(db, "only 1.3", min_tls_version="TLSv1.3", quantum_safe=True))
    # Nothing that is for TLS 1.2, so Angie's own ciphers.
    _tls_listener(db, tmp_path, 446, suite=_suite(db, "names", ciphers="TLS_AES_128_GCM_SHA256"))
    _tls_listener(db, tmp_path, 447, allow_0rtt=True)
    plain = make_listener(db, backend=_backend(db, "http", **BALANCED), name="plain", bind_port=80)
    plain.haproxy_options = own or []
    db.flush()


def _raw(directive, value="", **fields):
    return {"directive": directive, "value": value, **fields}


@pytest.mark.parametrize("everywhere, main, plain", [
    ([], [], []),
    ([_raw("ssl_session_tickets", "on"), _raw("gzip_types", "text/css")], [], []),
    ([_raw("gzip", "on")], [], []),
    ([_raw("ssl_certificate", "/c.pem"), _raw("ssl_certificate_key", "/c.key")], [], []),
    ([], [_raw("gzip_vary", "on"), _raw("zstd_min_length", "9"), _raw("ssl_protocols", "TLSv1.1")], []),
    ([], [], [_raw("gzip", "on"), _raw("brotli", "on"), _raw("zstd", "on")]),
    ([], [], [_raw("ssl", target="bind"), _raw("ssl_certificate", "/c.pem"), _raw("ssl_certificate_key", "/c.key")]),
    ([_raw("include", "/etc/angie/mine.conf")], [], []),
    ([], [], [_raw("include", "/etc/angie/mine.conf")]),
])
def test_every_site_keeps_its_settings(db, tmp_path, monkeypatch, everywhere, main, plain):
    set_setting(db, "haproxy_global_options", json.dumps(everywhere))
    _many_sites(db, tmp_path, main, plain)
    cfg, before = _both(db, monkeypatch)
    assert _effective(cfg) == _effective(before)
    assert len(_effective(cfg)) > 20
    for name, values in _in_http(cfg).items():
        # Angie refuses a second one. That would be the raw one.
        assert len(values) == 1, name


def test_what_most_sites_have_is_there_once(db, tmp_path):
    _many_sites(db, tmp_path)
    cfg = angie.generate_config(db)
    assert set(_in_http(cfg)) == {*TLS, *COMPRESSION}
    # Only for what differs: a listener, or a backend.
    assert _count(cfg, "ssl_protocols") == _count(cfg, "ssl_session_tickets") == 2
    assert _count(cfg, "zstd_types") == _count(cfg, "zstd_comp_level") == _count(cfg, "brotli_types") == 1
    assert _count(cfg, "gzip_types") == _count(cfg, "brotli_comp_level") == 2
    # These say whether a location compresses, so they stay there.
    locations = [own for block, own, _ in _blocks(cfg) if block.startswith("location")]
    assert sum(own.get("zstd") == ["on"] for own in locations) == 4
    assert sum(own.get("gzip") == own.get("gzip_vary") == ["on"] for own in locations) == 6
    assert not {"zstd", "brotli", "gzip", "gzip_vary", "gzip_proxied"} & set(_blocks(cfg)[0][1])


def test_a_listener_without_a_setting_does_not_get_that_of_the_others(db, tmp_path):
    _tls_listener(db, tmp_path, 443, "a.test", "b.test", "c.test")
    _tls_listener(db, tmp_path, 444, suite=_suite(db, "names", ciphers="TLS_AES_128_GCM_SHA256"))
    cfg = angie.generate_config(db)
    [other] = [own for block, own, _ in _blocks(cfg) if block == "server" and ":444 " in own["listen"][0]]
    assert other["ssl_ciphers"] == ["HIGH:!aNULL:!MD5"] and other["ssl_ecdh_curve"] == ["auto"]
    assert "ssl_protocols" not in other


def test_types_stay_if_a_backend_has_none(db, tmp_path, monkeypatch):
    """It would get those of the others. Angie warns about its own, text/html."""
    listener = make_listener(db, backend=_backend(db, "a", **BALANCED))
    for name in ("b", "c"):
        _rule(db, listener, _backend(db, name, **BALANCED))
    _rule(db, listener, _backend(db, "odd", compression_algorithm="gzip", compression_content_types="video/"))
    cfg, before = _both(db, monkeypatch)
    assert {"zstd_types", "brotli_types", "gzip_min_length"} <= set(_in_http(cfg))
    assert "gzip_types" not in _in_http(cfg) and _count(cfg, "gzip_types") == 3
    assert _effective(cfg) == _effective(before)


@pytest.mark.parametrize("raw, stays", [
    (_raw("gzip_comp_level", "1"), {"gzip_comp_level"}),
    (_raw("gzip", "on"), {"gzip_comp_level", "gzip_min_length", "gzip_types"}),
    (_raw("ssl_ciphers", "HIGH"), {"ssl_ciphers"}),
    (_raw("ssl_certificate", "/c.pem"), set(TLS)),
    (_raw("include", "/etc/angie/mine.conf"), {*TLS, *COMPRESSION}),
    (_raw("gzip_vary", "on"), set()),
    (_raw("ssl_session_cache", "off"), set()),
    (_raw("gzip", "on", enabled=False), set()),
])
@pytest.mark.parametrize("level", ["global", "listener"])
def test_a_raw_option_leaves_ours_where_it_is(db, tmp_path, level, raw, stays):
    if level == "global":
        set_setting(db, "haproxy_global_options", json.dumps([raw]))
    _many_sites(db, tmp_path, own=[raw] if level == "listener" else None)
    shared = angie.generate_config(db).split("# For every server and location below", 1)[1:]
    names = {line.split()[0] for line in "".join(shared).split("\n    map ", 1)[0].splitlines()[1:] if line.strip()}
    assert names == {*TLS, *COMPRESSION} - stays


def test_a_single_site_stays_as_it_was(db):
    """Nothing to save there. And an older image does not know zstd."""
    make_listener(db, backend=_backend(db, "a", **BALANCED))
    cfg = angie.generate_config(db)
    assert not _in_http(cfg) and _count(cfg, "zstd_types") == 1


def test_nothing_is_shared_that_nobody_uses(db):
    listener = make_listener(db, backend=_backend(db, "a"))
    for name in ("b", "c"):
        _rule(db, listener, _backend(db, name))
    cfg = angie.generate_config(db)
    assert not _in_http(cfg) and "recode" not in cfg and "For every server" not in cfg


# -- Response pages -----------------------------------------------------------

def _page(db, code, content_type="text/html"):
    page = CustomErrorPage(code=code, content="x", content_type=content_type)
    db.add(page)
    db.flush()
    return page


def _page_locations(cfg):
    return {block.removeprefix("location "): own for block, own, _ in _blocks(cfg)
            if block.startswith("location") and "alias" in own}


def test_one_location_has_the_pages_of_a_listener(db):
    listener = make_listener(db, backend=_backend(db, "web"), name="web")
    pages = [_page(db, code) for code in (502, 503, 504)]
    # A rule shows one of them, in the same folder.
    db.add(Redirect(name="r", source="/off", target="", type="permanent", code=503, error_page_id=pages[1].id))
    db.flush()
    cfg = angie.generate_config(db)
    folder = angie._errorfiles_dir(listener) / "_cx_ep"
    assert _page_locations(cfg) == {"^~ /_cx_ep/web/": {
        "internal": [""], "ssi": ["on"], "alias": [f"{folder}/"], "default_type": ["text/html"]}}
    assert cfg.count('types  { }') == 1
    shown = re.findall(r"/_cx_ep/web/(\S+\.html);", cfg)
    assert len(shown) == 4 and all((folder / name).is_file() for name in shown)


def test_a_page_of_another_type_has_a_location_of_its_own(db):
    listener = make_listener(db, backend=_backend(db, "web"), name="web")
    _page(db, 502)
    _page(db, 504)
    other = _page(db, 503, "application/json")
    locations = _page_locations(angie.generate_config(db))
    uri = angie._ep_uri(listener, other)
    assert {match: own["default_type"] for match, own in locations.items()} == {
        "^~ /_cx_ep/web/": ["text/html"], f"= {uri}": ["application/json"]}
    assert locations[f"= {uri}"]["alias"] == [str(angie._errorfiles_dir(listener) / "_cx_ep" / uri.split("/")[-1])]


def test_each_listener_has_its_own_folder(db):
    for port, name in ((80, "a"), (81, "b")):
        make_listener(db, backend=_backend(db, name), name=name, bind_port=port)
    _page(db, 502)
    assert list(_page_locations(angie.generate_config(db))) == ["^~ /_cx_ep/a/", "^~ /_cx_ep/b/"]


def test_a_listener_that_only_redirects_has_its_pages_too(db):
    listener = make_listener(db, name="old", bind_port=80)
    listener.force_https = True
    _page(db, 502)
    db.flush()
    cfg = angie.generate_config(db)
    assert list(_page_locations(cfg)) == ["^~ /_cx_ep/old/"]
    assert "error_page  502  /_cx_ep/old/" in cfg


def test_pages_cost_a_server_block_one_location(db, monkeypatch):
    """`_listener_sites` counts the locations that each block repeats."""
    costs = []
    sites = angie._listener_sites
    monkeypatch.setattr(angie, "_listener_sites", lambda *args: costs.append(args[3]) or sites(*args))
    make_listener(db, backend=_backend(db, "web"))
    for codes in ((), (502, 503, 504)):
        for code in codes:
            _page(db, code)
        angie.generate_config(db)
    without, with_pages = costs
    assert with_pages == without + 1


def test_the_whole_file_gets_shorter(db, tmp_path, monkeypatch):
    _many_sites(db, tmp_path)
    cfg, before = _both(db, monkeypatch)
    assert Counter(block for block, *_ in _blocks(cfg)) == Counter(block for block, *_ in _blocks(before))
    assert len(cfg) < 0.8 * len(before)
