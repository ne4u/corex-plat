"""Angie image-to-WebP conversion with ngx_http_recode_module. What the module
does with a response is tested in its own repository."""

import json
import re

import pytest
from app.models.proxy import BackendRule
from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_cache_config, make_fcgi_app, make_listener, make_server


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


def _webp_config(db, cached=False, options=None, **fields):
    backend = make_backend(db, name="img", **fields)
    backend.options = {"img_2_webp_enabled": True, **(options or {})}
    make_server(db, backend.id)
    if cached:
        make_cache_config(db, backend.id, haproxy_enabled=True)
    make_listener(db, backend=backend, name="web_in", bind_port=80)
    db.flush()
    return backend, angie.generate_config(db)


def _webp_lines(block: str) -> list[str]:
    return [line.strip() for line in block.splitlines() if line.strip().startswith("webp")]


@pytest.mark.parametrize("options, quality, largest", [
    ({}, 80, 10_000_000),
    ({"img_2_webp_quality": None, "img_2_webp_max_size": None}, 80, 10_000_000),
    ({"img_2_webp_quality": "", "img_2_webp_max_size": ""}, 80, 10_000_000),
    ({"img_2_webp_quality": 70, "img_2_webp_max_size": 2048}, 70, 2048),
    # The form offers 0 to 100, and the module takes all of them.
    ({"img_2_webp_quality": 0}, 0, 10_000_000),
    ({"img_2_webp_quality": 150}, 100, 10_000_000),
    ({"img_2_webp_quality": -1, "img_2_webp_max_size": -1}, 0, 1),
    # The module refuses more than 1 GB, and Angie the whole config with it.
    ({"img_2_webp_max_size": 5_000_000_000}, 80, 1 << 30),
])
def test_settings_of_the_backend(db, options, quality, largest):
    _, cfg = _webp_config(db, options=options)
    assert _webp_lines(_named_block(cfg, "location / {")) == [
        "webp  on;", f"webp_quality  {quality};", f"webp_max_length  {largest};"]


def test_images_are_converted_on_the_way_out(db):
    """They took a second request to an internal server of Angie, and a third
    one to the backend if that server could not convert them."""
    _, cfg = _webp_config(db, upstream_tls_enabled=True, host_header="origin.example.com")
    location = _named_block(cfg, "location / {")

    assert cfg.count("proxy_pass  https://img;") == location.count("proxy_pass  https://img;") == 1
    assert 'proxy_set_header  Host  "origin.example.com";' in location
    assert not re.search(r"image_filter|cx-webp|@webp|Corex-Webp|\$webp_ok", cfg)
    # The module does that, and for images only.
    assert "Vary" not in cfg


def _modules(cfg: str) -> list[str]:
    return re.findall(r"load_module\s+\S+/(\S+);", cfg)


def test_module_is_loaded_instead_of_those_before(db):
    _, cfg = _webp_config(db)
    modules = _modules(cfg)
    assert modules[0] == "ngx_http_xngin_module.so"
    assert modules.count("ngx_http_recode_module.so") == 1
    assert not re.search("brotli|zstd|image_filter", " ".join(modules))


@pytest.mark.parametrize("directive, value, loaded", [
    # Angie refuses the whole config if it does not know a directive.
    ("webp_cache", "256m", True),
    ("zstd", "on", True),
    ("brotli_static", "on", True),
    ("compress_threads", "4", True),
    ("log_format", "sizes '$compress_ratio ${webp_status}'", True),
    ("add_header", "X-Tip 'brotli on; zstd on'", False),
    ("gzip", "on", False),
])
def test_module_is_loaded_for_raw_options(db, directive, value, loaded):
    set_setting(db, "haproxy_global_options", json.dumps([{"directive": directive, "value": value}]))
    _, cfg = _webp_config(db, options={"img_2_webp_enabled": False})
    assert ("ngx_http_recode_module.so" in _modules(cfg)) == loaded


def test_options_of_the_modules_before_are_left_out(db):
    set_setting(db, "haproxy_global_options", json.dumps([
        {"directive": "zstd_dict_file", "value": "/etc/dict"}, {"directive": "image_filter_buffer", "value": "20m"}]))
    _, cfg = _webp_config(db, options={"img_2_webp_enabled": False})
    assert not re.search(r"^\s*(zstd_dict_file|image_filter)", cfg, re.M)
    assert "# left out, Angie has no such directive: zstd_dict_file /etc/dict" in cfg
    assert "ngx_http_recode_module.so" not in _modules(cfg)


def test_backend_that_nothing_uses(db):
    """It is not in the config, and needs neither the module nor its memory."""
    make_server(db, make_backend(db, name="unused", options={"img_2_webp_enabled": True}).id)
    _, cfg = _webp_config(db, options={"img_2_webp_enabled": False})
    assert "webp" not in cfg and "ngx_http_recode_module.so" not in _modules(cfg)


def test_without_webp_an_older_node_still_takes_the_config(db):
    """Its image does not have the module."""
    _, cfg = _webp_config(db, options={"img_2_webp_enabled": False})
    assert _webp_lines(cfg) == []
    assert "ngx_http_recode_module.so" not in _modules(cfg)


def test_fastcgi_backend_has_no_webp(db):
    _, cfg = _webp_config(db, fcgi_app_id=make_fcgi_app(db).id)
    assert _webp_lines(cfg) == []
    assert "ngx_http_recode_module.so" not in _modules(cfg)


def test_only_originals_are_in_the_proxy_cache(db):
    """The module keeps the converted images itself, by their content."""
    _, cfg = _webp_config(db, cached=True)
    assert re.findall(r'proxy_cache_key  "([^"]+)";', cfg) == ["$cx_scheme://$host$request_uri $http_accept"]
    assert " 415 " not in cfg


def test_every_route_to_the_backend_converts(db):
    backend, _ = _webp_config(db)
    plain = make_backend(db, name="plain")
    make_server(db, plain.id)
    listener = make_listener(db, backend=plain, name="second", bind_port=81)
    rules = [
        BackendRule(listener_id=listener.id, backend_id=backend.id, name=f"r{i}", value=f"/{i}")
        for i in (1, 2)
    ]
    db.add_all(rules)
    db.flush()

    second = angie.generate_config(db)
    second = second[second.index("listen  0.0.0.0:81"):]

    for rule in rules:
        assert "webp  on;" in _named_block(second, f"location @cx_br_{rule.id} {{")
    assert _webp_lines(_named_block(second, "location / {")) == []


def test_memory_for_converted_images_is_set_once(db):
    _webp_config(db)
    other = make_backend(db, name="other", options={"img_2_webp_enabled": True})
    make_server(db, other.id)
    make_listener(db, backend=other, name="other_in", bind_port=81)
    db.flush()
    assert re.findall(r"^    webp_cache  (.*);", angie.generate_config(db), re.M) == ["64m"]


def test_global_option_replaces_the_memory_for_converted_images(db):
    """Angie refuses a directive that is there twice."""
    set_setting(db, "haproxy_global_options", json.dumps([{"directive": "webp_cache", "value": "256m"}]))
    _, cfg = _webp_config(db)
    assert re.findall(r"webp_cache\s+(.*);", cfg) == ["256m"]


def test_what_webp_saves_is_counted(db):
    backend, cfg = _webp_config(db)
    assert f"metric  0cx_saved  {backend.id}.webp=$webp_saved;" in _named_block(cfg, "location / {")
    assert cfg.count("metric_zone  0cx_saved:1m  gauge;") == 1
