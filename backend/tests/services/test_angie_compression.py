"""Angie response-compression emission for each exposed algorithm."""

from app.services import angie
from tests.factories import make_backend, make_listener, make_server


def _cfg_for(db, *, name: str, options: dict) -> str:
    backend = make_backend(db, name=name)
    backend.options = options
    make_server(db, backend.id)
    make_listener(db, backend=backend, name=f"{name}_in")
    db.flush()
    return angie.generate_config(db)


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
    assert "gzip_types  text/ application/json;" in cfg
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
    assert "brotli_types  text/html;" in cfg
    assert "gzip  on;" not in cfg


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
    assert "gzip  on;" not in cfg
    assert "brotli  on;" not in cfg


def test_zstd_level_clamped_to_19(db):
    cfg = _cfg_for(
        db,
        name="comp_zstd_clamp",
        options={"compression_algorithm": "zstd", "compression_level": 22},
    )
    assert "zstd_comp_level  19;" in cfg


def test_gzip_level_clamped_to_9(db):
    cfg = _cfg_for(
        db,
        name="comp_gzip_clamp",
        options={"compression_algorithm": "gzip", "compression_level": 15},
    )
    assert "gzip_comp_level  9;" in cfg
