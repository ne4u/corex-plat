"""Angie image-to-WebP conversion: the routed location, the loopback server
that converts, and the @webp_raw_* fallback. Checked against a live Angie."""

import re

import pytest
from app.core.config import get_settings
from app.models.cache import CacheConfig, CacheRule
from app.models.proxy import BackendRule
from app.services import angie
from tests.factories import make_backend, make_cache_config, make_fcgi_app, make_listener, make_server

settings = get_settings()


def _fallback_block(cfg: str, backend_name: str) -> str:
    return _named_block(cfg, f"location @webp_raw_{backend_name} {{")


def _named_block(cfg: str, marker: str) -> str:
    start = cfg.index(marker)
    depth = 0
    for i, ch in enumerate(cfg[start:], start=start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return cfg[start : i + 1]
    raise AssertionError(f"unclosed block: {marker}")


def test_webp_emits_filter_and_fallback_location(db):
    backend = make_backend(db, name="webp_backend")
    backend.options = {"img_2_webp_enabled": True, "img_2_webp_quality": 70}
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="webp_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "image_filter_webp_quality  70;" in cfg
    assert "error_page  415 502 504  = @webp_raw_webp_backend;" in cfg
    assert "location @webp_raw_webp_backend" in cfg
    fallback = _fallback_block(cfg, "webp_backend")
    assert "proxy_pass  http://webp_backend;" in fallback
    assert "proxy_set_header  Connection  $cx_connection;" in fallback
    assert 'proxy_set_header  Host  $host;' in fallback
    assert 'xngin_var  backend_id  "' in fallback


def test_webp_fallback_uses_upstream_tls_and_host_header(db):
    backend = make_backend(db, name="webp_tls")
    backend.options = {"img_2_webp_enabled": True, "img_2_webp_quality": 80}
    backend.upstream_tls_enabled = True
    backend.host_header = "origin.example.com"
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="webp_tls_in")
    db.flush()

    cfg = angie.generate_config(db)
    fallback = _fallback_block(cfg, "webp_tls")

    assert "proxy_pass  https://webp_tls;" in fallback
    assert 'proxy_set_header  Host  "origin.example.com";' in fallback
    assert "proxy_set_header  Connection  $cx_connection;" in fallback


def test_webp_fallback_includes_listener_vars(db):
    backend = make_backend(db, name="webp_vars")
    backend.options = {"img_2_webp_enabled": True}
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="webp_vars_in")
    db.flush()

    cfg = angie.generate_config(db)
    fallback = _fallback_block(cfg, "webp_vars")

    assert 'xngin_var  backend_id  "' in fallback
    assert "listener_id" in fallback
    assert "listener_name" in fallback


def test_webp_quality_and_max_size_clamping(db):
    backend = make_backend(db, name="webp_clamp")
    backend.options = {
        "img_2_webp_enabled": True,
        "img_2_webp_quality": 150,
        "img_2_webp_max_size": 2048,
    }
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="webp_clamp_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "image_filter_webp_quality  100;" in cfg
    assert "image_filter_buffer  2048;" in cfg  # no `b` suffix: "invalid value"


def test_webp_default_quality_when_unset(db):
    backend = make_backend(db, name="webp_defaults")
    backend.options = {"img_2_webp_enabled": True}
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="webp_defaults_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "image_filter_webp_quality  80;" in cfg
    assert "image_filter_buffer  10000000;" in cfg


def test_webp_not_emitted_when_disabled(db):
    backend = make_backend(db, name="no_webp")
    backend.options = {"img_2_webp_enabled": False}
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="no_webp_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "image_filter  " not in cfg
    assert "$webp_ok" not in cfg
    assert "cx-webp" not in cfg
    assert "image_filter_webp_quality" not in cfg
    assert "@webp_raw_" not in cfg


def _webp_config(db, cached=False, **fields):
    backend = make_backend(db, name="img", **fields)
    backend.options = {"img_2_webp_enabled": True}
    make_server(db, backend.id)
    if cached:
        make_cache_config(db, backend.id, haproxy_enabled=True)
    make_listener(db, backend=backend, name="web_in", bind_port=80)
    db.flush()
    return backend, angie.generate_config(db)


def test_images_are_converted_in_the_loopback_server_only(db):
    """`image_filter` is not allowed in `if`. In the routed location itself, a
    failed conversion ends in an empty reply, even with an error_page."""
    backend, cfg = _webp_config(db)

    site = _named_block(cfg, "location / {")
    convert = _named_block(cfg, "location @webp_convert_img {")
    server = cfg[cfg.index("server_name  cx-webp;"):]

    assert cfg.count("image_filter  ") == 1
    assert "image_filter  convert webp;" in server
    assert f"listen  {settings.IMG_2_WEBP_SOCKET};" in cfg
    assert "proxy_pass  http://img;" in server

    assert "proxy_pass  http://img;" in site
    assert "goto  @webp_convert_img;" in _named_block(site, "if ($webp_ok) {")
    assert f"proxy_pass  http://{settings.IMG_2_WEBP_SOCKET};" in convert
    assert f'proxy_set_header  X-Corex-Webp-Backend  "{backend.id}";' in convert
    assert f'if ($http_x_corex_webp_backend = "{backend.id}")' in server
    assert "proxy_intercept_errors  on;" in convert
    assert "$webp_ok" not in convert + _fallback_block(cfg, "img")


@pytest.mark.parametrize("method, accept, uri, converted", [
    ("GET", "image/avif,image/webp,image/*,*/*;q=0.8", "/a.jpg", True),
    ("GET", "image/webp", "/media/1", True),
    ("GET", "image/*,*/*;q=0.8", "/a.jpg", False),
    # Would be fetched twice, because the page is not an image.
    ("GET", "text/html,application/xhtml+xml,image/avif,image/webp,*/*;q=0.8", "/page", False),
    # Would be sent to the backend twice.
    ("POST", "image/webp,*/*", "/form", False),
    ("HEAD", "image/webp,*/*", "/a.jpg", False),
    # Always refused by the image filter, or already small.
    ("GET", "image/webp,*/*", "/a.gif", False),
    ("GET", "image/webp,*/*", "/a.SVG", False),
    ("GET", "image/webp,*/*", "/a.webp", False),
    ("GET", "*/*", "/image/webp", False),
])
def test_which_requests_are_converted(db, method, accept, uri, converted):
    _, cfg = _webp_config(db)
    source, pattern = re.search(r'map "([^"]+)" \$webp_ok \{\s+default  0;\s+"~\*([^"]+)"  1;', cfg).groups()
    value = source.replace("$request_method", method).replace("$http_range", "")
    value = value.replace("$http_accept", accept).replace("$uri", uri)
    assert bool(re.search(pattern, value, re.I)) is converted


def test_range_requests_are_not_converted(db):
    _, cfg = _webp_config(db)
    source, pattern = re.search(r'map "([^"]+)" \$webp_ok \{\s+default  0;\s+"~\*([^"]+)"  1;', cfg).groups()
    assert source.startswith("$request_method$http_range|")
    assert not re.search(pattern, "GETbytes=0-9|image/webp|/a.jpg", re.I)


def test_converted_images_have_their_own_cache_key(db):
    _, cfg = _webp_config(db, cached=True)

    def key(marker):
        return re.search(r'proxy_cache_key  "([^"]+)";', _named_block(cfg, marker)).group(1)

    site = key("location / {")
    assert key("location @webp_raw_img {") == site
    assert key("location @webp_convert_img {") == site + " webp"


def test_backend_failures_are_not_cached_by_the_conversion(db):
    """An outage left a cached 502 behind in the raw location, which reused the
    verdict of the convert location and saw a list of two statuses."""
    backend, _ = _webp_config(db, cached=True)
    config = db.query(CacheConfig).filter_by(backend_id=backend.id).one()
    db.add(CacheRule(cache_config_id=config.id, match_type="status_code", pattern="5xx", action="bypass", tier="memory"))
    db.flush()
    db.expire_all()

    cfg = angie.generate_config(db)
    convert = _named_block(cfg, "location @webp_convert_img {")
    nostore = f"$cache_{backend.id}_nostore"

    assert f"{nostore} $http_authorization $cx_upgrade;" in convert
    assert f"{nostore} $http_authorization $cx_upgrade;" in _fallback_block(cfg, "img")
    rules = _named_block(cfg, f'map "$upstream_http_content_type|$upstream_status" {nostore} {{')
    assert "volatile;" in rules
    # "Cannot be converted" is remembered, a failed backend is not.
    stored = " ".join(re.findall(r"proxy_cache_valid  (.*) \d+s;", convert)).split()
    assert "415" in stored
    assert not {"any", "502", "504"} & set(stored)
    server = cfg[cfg.index("server_name  cx-webp;"):]
    assert "error_page  500 502 503 504  = @failed;" in server
    assert "image_filter" not in _named_block(server, "location @failed {")


def test_webp_without_cache_and_with_routing_rules(db):
    """`$webp_ok` was only defined when a cached backend used WebP."""
    backend, _ = _webp_config(db)
    plain = make_backend(db, name="plain")
    make_server(db, plain.id)
    listener = make_listener(db, backend=plain, name="second", bind_port=81)
    for i in (1, 2):
        db.add(BackendRule(listener_id=listener.id, backend_id=backend.id, name=f"r{i}", value=f"/{i}"))
    db.flush()

    cfg = angie.generate_config(db)

    assert cfg.count("$webp_ok {") == 1
    assert cfg.count("server_name  cx-webp;") == 1
    second = cfg[cfg.index("listen  0.0.0.0:81"):cfg.index("server_name  cx-webp;")]
    # Two routes share one pair of extra locations.
    assert second.count("goto  @webp_convert_img;") == 2
    assert second.count("location @webp_convert_img {") == 1
    assert second.count("location @webp_raw_img {") == 1


def test_webp_loopback_server_uses_upstream_tls_and_client_address(db):
    _, cfg = _webp_config(db, upstream_tls_enabled=True, host_header="origin.example.com")
    convert = _named_block(cfg, "location @webp_convert_img {")
    server = cfg[cfg.index("server_name  cx-webp;"):]

    assert 'proxy_set_header  Host  "origin.example.com";' in convert
    assert "proxy_pass  https://img;" in server
    assert "proxy_set_header  Host  $http_host;" in server
    assert "real_ip_header  X-Real-IP;" in server


@pytest.mark.parametrize("quality, expected", [(0, 1), (None, 80), (100, 100)])
def test_webp_quality_stays_in_the_range_angie_accepts(db, quality, expected):
    backend, _ = _webp_config(db)
    backend.options = {"img_2_webp_enabled": True, "img_2_webp_quality": quality}
    db.flush()
    assert f"image_filter_webp_quality  {expected};" in angie.generate_config(db)


def test_fastcgi_backend_has_no_webp_locations(db):
    app = make_fcgi_app(db)
    _, cfg = _webp_config(db, fcgi_app_id=app.id)
    assert "webp" not in cfg
