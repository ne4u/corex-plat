"""Angie response-compression emission for each exposed algorithm."""

import json
import re

import pytest
from app.models.proxy import Backend
from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_fcgi_app, make_listener, make_server


def _cfg_for(db, *, name: str, options: dict) -> str:
    backend = make_backend(db, name=name)
    backend.options = options
    make_server(db, backend.id)
    make_listener(db, backend=backend, name=f"{name}_in")
    db.flush()
    return angie.generate_config(db)


def _location(cfg: str) -> str:
    return cfg.split("location / {", 1)[1].split("\n        }", 1)[0]


def _types(cfg: str) -> dict[str, list[str]]:
    return {name: types.split() for name, types in re.findall(r"(\w+)_types  (.*);", _location(cfg))}


def test_no_compression_by_default(db):
    cfg = _cfg_for(db, name="comp_none_default", options={})
    assert "gzip  on;" not in cfg
    assert "brotli  on;" not in cfg
    assert "zstd  on;" not in cfg


def test_none_algorithm_emits_nothing(db):
    cfg = _cfg_for(db, name="comp_none", options={"compression_algorithm": "none"})
    assert "gzip  on;" not in cfg
    assert "brotli  on;" not in cfg
    assert "zstd  on;" not in cfg


def test_gzip_emits_gzip_directives(db):
    cfg = _cfg_for(
        db,
        name="comp_gzip",
        options={
            "compression_algorithm": "gzip",
            "compression_level": 6,
            "compression_content_types": "text/,application/json",
        },
    )
    assert "gzip  on;" in cfg
    assert "gzip_comp_level  6;" in cfg
    assert "gzip_min_length  256;" in cfg
    assert "gzip_proxied  any;" in cfg
    assert "gzip_vary  on;" in cfg
    assert "brotli  on;" not in cfg
    assert "zstd  on;" not in cfg


def test_gzip_offload(db):
    cfg = _cfg_for(
        db,
        name="comp_gzip_offload",
        options={"compression_algorithm": "gzip", "compression_offload": True},
    )
    assert "gzip  on;" in cfg
    assert 'proxy_set_header  Accept-Encoding  "";' in cfg


def test_deflate_collapses_to_gzip(db):
    cfg = _cfg_for(
        db,
        name="comp_deflate",
        options={"compression_algorithm": "deflate", "compression_level": 4},
    )
    assert "gzip  on;" in cfg
    assert "gzip_comp_level  4;" in cfg
    assert "brotli  on;" not in cfg
    assert "zstd  on;" not in cfg


def test_raw_deflate_collapses_to_gzip(db):
    cfg = _cfg_for(
        db,
        name="comp_raw_deflate",
        options={"compression_algorithm": "raw-deflate", "compression_level": 2},
    )
    assert "gzip  on;" in cfg
    assert "gzip_comp_level  2;" in cfg
    assert "brotli  on;" not in cfg
    assert "zstd  on;" not in cfg


def test_brotli_emits_brotli_directives(db):
    cfg = _cfg_for(
        db,
        name="comp_brotli",
        options={
            "compression_algorithm": "brotli",
            "compression_quality": 7,
            "compression_window": 18,
            "compression_content_types": "text/html",
        },
    )
    assert "brotli  on;" in cfg
    assert "brotli_comp_level  7;" in cfg
    # window 18 → 1 << (18-10) = 256k
    assert "brotli_window  256k;" in cfg
    # Always compressed, and Angie warns about a type that it knows twice.
    assert "_types" not in _location(cfg)


def test_zstd_emits_zstd_directives(db):
    cfg = _cfg_for(
        db,
        name="comp_zstd",
        options={
            "compression_algorithm": "zstd",
            "compression_level": 9,
            "compression_content_types": "application/json",
        },
    )
    assert "zstd  on;" in cfg
    assert "zstd_comp_level  9;" in cfg
    assert "zstd_types  application/json;" in cfg


def test_zstd_level_clamped_to_19(db):
    cfg = _cfg_for(
        db,
        name="comp_zstd_clamp",
        options={"compression_algorithm": "zstd", "compression_level": 22},
    )
    assert "zstd_comp_level  19;" in cfg


@pytest.mark.parametrize("options, levels", [
    ({"compression_effort": "fast"}, [1, 1, 1]),
    ({"compression_effort": "balanced"}, [3, 4, 5]),
    ({"compression_effort": "smallest"}, [9, 6, 6]),
    # The effort is what the form shows.
    ({"compression_effort": "fast", "compression_level": 19}, [1, 1, 1]),
    # From before there was one. The default was what is "balanced" now.
    ({}, [3, 4, 5]),
    ({"compression_level": 12}, [12, 4, 5]),
    ({"compression_effort": "none of them", "compression_level": 2}, [2, 4, 5]),
])
def test_the_effort_is_for_all_algorithms(db, options, levels):
    location = _location(_cfg_for(db, name="comp", options={"compression_algorithm": "zstd", **options}))
    assert re.findall(r"(\w+)_comp_level  (\d+);", location) == [
        (name, str(level)) for name, level in zip(("zstd", "brotli", "gzip"), levels)]


@pytest.mark.parametrize("options, algorithms", [
    ({"compression_effort": "fast"}, ["zstd", "brotli", "gzip"]),
    ({"compression_effort": "fast", "compression_algorithm": None}, ["zstd", "brotli", "gzip"]),
    ({"compression_effort": "fast", "compression_algorithm": "gzip", "compression_level": 9}, ["zstd", "brotli", "gzip"]),
    ({"compression_effort": "fast", "compression_algorithm": "none"}, []),
    ({"compression_effort": "none of them"}, []),
    ({"compression_effort": "none of them", "compression_algorithm": "gzip"}, ["gzip"]),
    ({"compression_algorithm": None}, []),
])
def test_an_effort_is_enough(db, options, algorithms):
    location = _location(_cfg_for(db, name="comp", options=options))
    assert re.findall(r"(\w+)_comp_level  ", location) == algorithms
    if options.get("compression_effort") == "fast":
        assert set(re.findall(r"_comp_level  (\d+);", location)) <= {"1"}


def test_gzip_level_clamped_to_9(db):
    cfg = _cfg_for(
        db,
        name="comp_gzip_clamp",
        options={"compression_algorithm": "gzip", "compression_level": 15},
    )
    assert "gzip_comp_level  9;" in cfg


@pytest.mark.parametrize("algorithm, order", [
    ("zstd", ["zstd", "brotli", "gzip"]),
    ("brotli", ["brotli", "gzip"]),
    ("gzip", ["gzip"]),
])
def test_browsers_without_the_algorithm_get_the_next_best_one(db, algorithm, order):
    """With zstd alone, Safari got everything uncompressed."""
    location = _location(_cfg_for(db, name="comp", options={"compression_algorithm": algorithm}))
    assert re.findall(r"(\w+)  on;", location) == [*order, "gzip_vary"]
    assert re.findall(r"(\w+)_min_length  256;", location) == order


@pytest.mark.parametrize("prefixes, compressed, other", [
    # Empty stands for all: it used to mean HTML only.
    ("", {"text/css", "application/json", "image/svg+xml", "font/ttf"}, {"image/png", "text/event-stream"}),
    ("*/*", {"text/css", "application/json"}, {"image/png"}),
    # The form's example. Angie took `text/` for a content type of that name.
    ("text/,application/json", {"text/css", "text/plain", "application/json"}, {"text/", "application/xml", "font/ttf"}),
    (" Text/* , image/svg+xml", {"text/css", "image/svg+xml"}, {"image/bmp", "application/json"}),
    # What is named in full is compressed, also if we do not know it.
    ("application/vnd.acme.v2+json; charset=utf-8,text/event-stream",
     {"application/vnd.acme.v2+json", "text/event-stream"}, {"text/css", "application/json"}),
    ("nonsense,{}", set(), {"nonsense", "{}", "text/css"}),
])
def test_content_type_prefixes(db, prefixes, compressed, other):
    options = {"compression_algorithm": "zstd", "compression_content_types": prefixes}
    types = _types(_cfg_for(db, name="comp", options=options))
    assert set(types) == ({"zstd", "brotli", "gzip"} if compressed else set())
    for listed in types.values():
        assert len(listed) == len(set(listed))
        assert compressed <= set(listed)
        assert not (other | {"text/html"}) & set(listed)


@pytest.mark.parametrize("algorithm, module", [
    ("zstd", True), ("brotli", True),
    # Only to count what it saves.
    ("gzip", True),
    # An HA node with an older image does not have the module.
    ("none", False),
])
def test_module_of_our_own_is_loaded_when_it_is_needed(db, algorithm, module):
    cfg = _cfg_for(db, name="comp", options={"compression_algorithm": algorithm})
    modules = re.findall(r"load_module\s+\S+/ngx_http_(\w+)_module\.so;", cfg)
    assert modules.count("recode") == module
    assert not {"brotli_filter", "brotli_static", "zstd_filter", "image_filter"} & set(modules)


@pytest.mark.parametrize("algorithm, counted", [
    ("zstd", ["compress", "gzip"]), ("brotli", ["compress", "gzip"]), ("gzip", ["gzip"]), ("none", []),
])
def test_what_compression_saves_is_counted(db, algorithm, counted):
    cfg = _cfg_for(db, name="comp", options={"compression_algorithm": algorithm})
    [backend] = db.query(Backend)
    lines = re.findall(r"metric  (.*);", _location(cfg))
    assert lines == [f"0cx_saved  {backend.id}.{how}=${how}_saved" for how in counted]
    assert cfg.count("metric_zone  0cx_saved:1m  gauge;") == bool(counted)


def test_fastcgi_is_compressed_and_counted_too(db):
    backend = make_backend(db, name="php", options={"compression_algorithm": "zstd"}, fcgi_app_id=make_fcgi_app(db).id)
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="php_in")
    db.flush()
    cfg = angie.generate_config(db)
    assert "zstd  on;" in cfg and f"metric  0cx_saved  {backend.id}.compress=$compress_saved;" in cfg


def test_metrics_of_raw_options_go_on(db):
    """A location with a `metric` does not inherit those from above."""
    of = {level: {"directive": "metric", "value": f"mine {level}=1"} for level in ("global", "listener")}
    set_setting(db, "haproxy_global_options", json.dumps([
        {"directive": "metric_zone", "value": "mine:1m count"}, of["global"]]))
    cfg = _cfg_for(db, name="comp", options={"compression_algorithm": "gzip"})
    assert "metric mine global=1;" in _location(cfg)

    make_listener(db, backend=db.query(Backend).one(), name="own", bind_port=81).haproxy_options = [of["listener"]]
    db.flush()
    own = angie.generate_config(db)
    location = _location(own[own.index("listen  0.0.0.0:81"):])
    assert "metric mine listener=1;" in location and "global=1" not in location
