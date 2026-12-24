"""Cache purge locations and caching on TCP backends. Reproduced with `angie -t`."""

import base64
import hashlib
import re
from types import SimpleNamespace

import pytest
from app.models.cache import CacheConfig, CacheRule
from app.models.models import ConfigSnapshot
from app.services import angie
from app.services import cache as cache_service
from app.services import config as config_service
from tests.factories import (
    make_backend,
    make_cache_config,
    make_cache_rule,
    make_listener,
    make_rewrite,
    make_server,
)


def _cached(db, name, tcp=False, port=80):
    mode = {"protocol": "tcp", "mode": "tcp"} if tcp else {}
    backend = make_backend(db, name=name, **mode)
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    make_listener(db, backend=backend, name=f"l{port}", bind_port=port, **mode)
    return backend


def test_purge_location_only_accepts_purge(db):
    """`limit_except` does not know PURGE (`[emerg] invalid method "PURGE"`),
    and without a guard even a GET empties the cache."""
    _cached(db, "web")
    cfg = angie.generate_config(db)
    location = cfg.split("location = /_purge/cache_web {", 1)[1].split("location", 1)[0]
    guard = "if ($request_method != PURGE) { return 405; }"
    assert guard in location
    assert location.index(guard) < location.index("proxy_cache_purge")
    assert not re.search(r"limit_except\s+PURGE", cfg)


def test_purging_needs_the_key(db, monkeypatch):
    """The status port is often published, and its password is optional."""
    backend = _cached(db, "web")
    sent = []
    monkeypatch.setattr(cache_service.requests, "request", lambda method, url, headers, timeout: (
        sent.append((method, headers)) or SimpleNamespace(status_code=200)))

    assert cache_service._purge_zone(cache_service._zone_for_backend(backend))

    key = sent[0][1]["X-Corex-Purge-Key"]
    assert re.fullmatch("[0-9a-f]{64}", key)
    location = angie.generate_config(db).split("location = /_purge/cache_web {", 1)[1].split("location", 1)[0]
    # What `secure_link_md5` calculates from the header
    key_hash = base64.urlsafe_b64encode(hashlib.md5(key.encode()).digest()).decode().rstrip("=")
    assert re.search(rf'secure_link +"{key_hash}";\s*secure_link_md5 +\$http_x_corex_purge_key;', location)
    assert location.index("if ($secure_link != 1) { return 403; }") < location.index("proxy_cache_purge")

    monkeypatch.setattr(angie.settings, "SECRET_KEY", "x" * 32)
    assert angie.cache_purge_key() != key


def test_users_who_can_read_the_config_do_not_learn_the_key(db, tmp_path, monkeypatch):
    """A viewer could empty every cache with it, which needs an operator."""
    monkeypatch.setattr(angie.settings, "ANGIE_CONFIG_PATH", str(tmp_path / "angie.conf"))
    monkeypatch.setattr(angie.settings, "POLICY_AGENT_CONFIG_PATH", str(tmp_path / "agent.json"))
    monkeypatch.setattr(angie.settings, "SECURITY_LISTS_DIR", str(tmp_path / "lists"))
    monkeypatch.setattr(angie, "validate_config_text", lambda text: (True, ""))
    _cached(db, "web")
    db.commit()
    angie.write_config(db)

    texts = {
        "preview": config_service.preview_config(db),
        "preview-all": str(config_service.preview_all_configs(db)),
        "diff": str(config_service._config_status_data(db)),
        "history": db.query(ConfigSnapshot.diff).scalar(),
        "file": (tmp_path / "angie.conf").read_text(),
    }
    assert all("/_purge/cache_web" in text for text in texts.values())
    assert [name for name, text in texts.items() if angie.cache_purge_key() in text] == []


def test_purged_responses_are_not_kept_open(db):
    """Busy responses were still served for 30s after a purge."""
    _cached(db, "web")
    cfg = angie.generate_config(db)
    cached = cfg.split("proxy_cache  0cx_cache_web;", 1)[1].split("}", 1)[0]
    assert "open_file_cache  max=" in cfg
    assert "open_file_cache  off;" in cached


def test_tcp_backend_with_cache_config_has_no_cache(db):
    """The purge location used a zone that is never declared
    (`[emerg] zero size shared memory zone`)."""
    _cached(db, "pg", tcp=True)
    cfg = angie.generate_config(db)
    assert "cache_pg" not in cfg
    assert "/_purge/" not in cfg


@pytest.mark.parametrize("pattern, statuses, matches", [
    ("5xx", "502", True),
    ("5xx", "200", False),
    # Angie lists one status per try. The last one is that of the response.
    ("5xx", "502, 502", True),
    ("5xx", "415 : 502", True),
    ("5xx", "502, 200", False),
    ("404,5xx", "502, 404", True),
])
def test_status_cache_rule_looks_at_the_final_status(pattern, statuses, matches):
    rule = CacheRule(match_type="status_code", pattern=pattern)
    regex = angie._cache_resp_regex(rule)
    assert bool(re.search(regex, f"0|text/html|{statuses}")) is matches


def _map_entries(cfg: str, variable: str) -> list[tuple[str, str]]:
    """The patterns and values of a map, read like Angie reads them."""
    body = cfg.split(f"{variable} {{", 1)[1].split("\n    }", 1)[0]
    entries = []
    for line in body.replace("volatile;", "").strip().splitlines():
        # A token ends at the first blank unless it starts with a quote.
        m = re.fullmatch(r'\s*(?:"((?:[^"\\]|\\.)*)"|([^"\s]\S*))\s+(\S+);', line)
        assert m, f"not two values: {line}"
        entries.append((re.sub(r"\\(.)", r"\1", m[1]) if m[1] is not None else m[2], m[3]))
    return entries


@pytest.mark.parametrize("match_type, pattern, hits, misses", [
    ("path", "/shop/", ["GET /shop/a.html"], ["GET /a/shop/"]),
    ("filename", "linux.iso", ["GET /pub/linux.iso", "GET /linux.iso?x=1"], ["GET /not-linux.iso", "GET /linux-iso"]),
    ("extension", "png", ["GET /a.PNG", "GET /a.png?x"], ["GET /png"]),
    ("method", "POST", ["POST /"], ["GET /POST "]),
    ("query_string", "*", ["GET /a?b=c"], ["GET /a"]),
    ("query_string", "v=2", ["GET /a?v=2", "GET /a?b=1&v=2"], ["GET /a?v=21"]),
    ("query_string", "nocache", ["GET /a?nocache", "GET /a?nocache=1"], ["GET /a?nocached"]),
])
def test_every_kind_of_cache_rule_is_one_map_entry(db, match_type, pattern, hits, misses):
    """`[emerg] invalid number of the map parameters`: most patterns have a
    space, for the method, and were not quoted."""
    backend = _cached(db, "web")
    cache = db.query(CacheConfig).filter_by(backend_id=backend.id).one()
    make_cache_rule(db, cache.id, match_type=match_type, pattern=pattern)
    db.commit()

    [default, (entry, value)] = _map_entries(angie.generate_config(db), angie._cache_var(backend, "bypass"))

    assert (default, value) == (("default", "1"), "0")
    flags = re.I if entry.startswith("~*") else 0
    regex = re.compile(entry.removeprefix("~").removeprefix("*"), flags)
    assert [r for r in hits if not regex.search(r)] == []
    assert [r for r in misses if regex.search(r)] == []


def _look_up(cfg: str, variable: str, value: str) -> str:
    """The map's result for a value: like in Angie, the first match counts."""
    entries = _map_entries(cfg, variable)
    for entry, result in entries:
        if entry.startswith("~") and re.search(
                entry.removeprefix("~").removeprefix("*"), value, re.I if entry.startswith("~*") else 0):
            return result.strip('"')
    return dict(entries)["default"].strip('"')


def _is_stored(cfg: str, backend, request: str, content_type: str, status: str) -> bool:
    request_rule = _look_up(cfg, angie._cache_var(backend, "bypass"), request)
    response_rule = _look_up(cfg, angie._cache_var(backend, "nostore"), f"{request_rule}|{content_type}|{status}")
    # What `proxy_no_cache` does with the two values
    return all(value in ("", "0") for value in (request_rule, response_rule))


@pytest.mark.parametrize("rules, stored, not_stored", [
    # They never stored anything: without a rule on the request, nothing was.
    ([("content_type", "image/*", "cache")],
     [("GET /a", "image/png", "200")], [("GET /a", "text/html", "200"), ("GET /a", "", "200")]),
    ([("status_code", "404,3xx", "cache")],
     [("GET /a", "text/html", "404"), ("GET /a", "", "502, 301")], [("GET /a", "text/html", "200")]),
    # The first match counts.
    ([("content_type", "text/html", "bypass"), ("status_code", "200", "cache")],
     [("GET /a", "text/css", "200")], [("GET /a", "text/html; charset=utf-8", "200"), ("GET /a", "text/css", "500")]),
    # A rule on the request can rule it out, and one on the response cannot bring it back.
    ([("path", "/account/", "bypass"), ("content_type", "text/html", "cache")],
     [("GET /", "text/html", "200")], [("GET /account/me", "text/html", "200"), ("GET /", "text/css", "200")]),
    # Both kinds together
    ([("path", "/static/", "cache"), ("content_type", "image/*", "cache"), ("status_code", "5xx", "bypass")],
     [("GET /static/a.css", "text/css", "200"), ("GET /logo", "image/png", "200")],
     [("GET /static/a.css", "text/css", "503"), ("GET /a.css", "text/css", "200")]),
])
def test_rules_on_the_response(db, rules, stored, not_stored):
    backend = _cached(db, "web")
    cache = db.query(CacheConfig).filter_by(backend_id=backend.id).one()
    for i, (match_type, pattern, action) in enumerate(rules):
        make_cache_rule(db, cache.id, match_type=match_type, pattern=pattern, action=action, priority=i)
    db.expire_all()
    cfg = angie.generate_config(db)

    assert [r for r in stored if not _is_stored(cfg, backend, *r)] == []
    assert [r for r in not_stored if _is_stored(cfg, backend, *r)] == []
    # Every page is looked up here, and most may not be stored: 20 visitors at
    # once waited almost 5 seconds for one of those, one after the other.
    assert "proxy_cache_lock  off;" in cfg


@pytest.mark.parametrize("rules", [
    [("path", "/", "cache")],
    [("path", "/static/", "cache"), ("status_code", "5xx", "bypass")],
])
def test_visitors_wait_for_a_page_that_may_be_stored(db, rules):
    backend = _cached(db, "web")
    cache = db.query(CacheConfig).filter_by(backend_id=backend.id).one()
    for i, (match_type, pattern, action) in enumerate(rules):
        make_cache_rule(db, cache.id, match_type=match_type, pattern=pattern, action=action, priority=i)
    db.expire_all()

    assert "proxy_cache_lock  on;" in angie.generate_config(db)


@pytest.mark.parametrize("purge_ok, message", [(True, "Cleared 1 cache zone(s)"), (False, "Cache clear failed for: web")])
def test_clearing_caches_skips_tcp_backends(db, monkeypatch, purge_ok, message):
    _cached(db, "web")
    pg = _cached(db, "pg", tcp=True, port=81)
    db.commit()
    purged = []
    monkeypatch.setattr(cache_service, "_purge_zone", lambda cache_id: purged.append(cache_id) or purge_ok)

    assert cache_service.clear_all_caches(db)["message"] == message
    assert cache_service.clear_backend_cache(db, pg.id)["message"] == "No cache enabled for this backend"
    assert purged == ["cache_web"]


def _location(cfg: str, listener: str, name: str = "location /") -> str:
    """Body of one location in the listener's server block."""
    server = cfg.split(f"status_zone  {listener};", 1)[1].split("\n    server {", 1)[0]
    return server.split(f"{name} {{", 1)[1].split("\n        }", 1)[0]


def _valid(location: str) -> dict[int, int]:
    """Status code -> seconds. Like in Angie, the first line with a code counts."""
    out: dict[int, int] = {}
    for codes, seconds in re.findall(r"proxy_cache_valid  ([\d ]+) (\d+)s;", location):
        for code in codes.split():
            out.setdefault(int(code), int(seconds))
    return out


def test_cache_key_is_the_url_that_the_backend_gets(db):
    """With the decoded $uri, a 404 for /data.json%3Fv=2 was served for /data.json?v=2."""
    _cached(db, "web")
    location = _location(angie.generate_config(db), "l80")
    assert 'proxy_cache_key  "$cx_scheme://$host$request_uri $http_accept";' in location


def test_cache_key_has_the_rewritten_url_too(db):
    """Two listeners can rewrite the same URL to different pages of one backend."""
    backend = _cached(db, "web")
    other = make_listener(db, backend=backend, name="l81", bind_port=81)
    make_rewrite(db, name="beta", listener_ids=[other.id], source_regex="^/", target="/beta$uri")
    cfg = angie.generate_config(db)
    assert 'proxy_cache_key  "$cx_scheme://$host$request_uri $http_accept";' in _location(cfg, "l80")
    assert 'proxy_cache_key  "$cx_scheme://$host$request_uri $uri$is_args$args $http_accept";' in _location(cfg, "l81")


def test_responses_to_a_login_or_token_are_not_shared(db):
    """A page fetched with a Bearer token was served to an anonymous visitor."""
    backend = _cached(db, "web")
    backend.options = {"img_2_webp_enabled": True}
    config = db.query(CacheConfig).filter_by(backend_id=backend.id).one()
    config.haproxy_rfc7234_compliance = True
    make_cache_rule(db, config.id, match_type="status_code", pattern="5xx", action="bypass")
    db.flush()
    db.expire_all()

    cfg = angie.generate_config(db)
    read = re.findall(r"proxy_cache_bypass  (.*);", cfg)
    stored = re.findall(r"proxy_no_cache  (.*);", cfg)
    assert len(read) == len(stored) == cfg.count("proxy_cache  0cx_") == 3  # with both WebP locations
    assert all({"$http_authorization", "$cx_upgrade"} <= set(line.split()) for line in read + stored)


@pytest.mark.parametrize("ttl, missing", [(300, 10), (5, 5)])
def test_only_good_responses_are_kept_for_the_full_time(db, ttl, missing):
    """`any` kept a 500 or 403 as long as the page itself, for every visitor."""
    backend = _cached(db, "web")
    db.query(CacheConfig).filter_by(backend_id=backend.id).one().haproxy_max_age = ttl
    db.flush()
    location = _location(angie.generate_config(db), "l80")
    assert "proxy_cache_valid  any" not in location
    assert _valid(location) == {
        **dict.fromkeys((200, 203, 204, 300, 301, 302, 307, 308), ttl),
        **dict.fromkeys((404, 410), missing),
    }


def test_cache_rules_can_keep_errors(db):
    backend = _cached(db, "web")
    config = db.query(CacheConfig).filter_by(backend_id=backend.id).one()
    make_cache_rule(db, config.id, match_type="status_code", pattern="404,5xx", action="cache")
    make_cache_rule(db, config.id, match_type="status_code", pattern="403", action="cache", enabled=False)
    make_cache_rule(db, config.id, match_type="status_code", pattern="401", action="bypass")
    db.expire_all()
    valid = _valid(_location(angie.generate_config(db), "l80"))
    assert (valid[200], valid[404], valid[500], valid[599], valid[410]) == (300, 300, 300, 300, 10)
    assert not {401, 403} & set(valid)
