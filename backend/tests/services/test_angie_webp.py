"""Angie image-to-WebP emission and @webp_raw_* fallback location tests."""

from app.services import angie
from tests.factories import make_backend, make_listener, make_server


def _fallback_block(cfg: str, backend_name: str) -> str:
    marker = f"location @webp_raw_{backend_name} {{"
    start = cfg.index(marker)
    depth = 0
    for i, ch in enumerate(cfg[start:], start=start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return cfg[start : i + 1]
    raise AssertionError(f"unclosed fallback location for {backend_name}")


def test_webp_emits_filter_and_fallback_location(db):
    backend = make_backend(db, name="webp_backend")
    backend.options = {"img_2_webp_enabled": True, "img_2_webp_quality": 70}
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="webp_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "image_filter_webp_quality  70;" in cfg
    assert "error_page  415  = @webp_raw_webp_backend;" in cfg
    assert "location @webp_raw_webp_backend" in cfg
    fallback = _fallback_block(cfg, "webp_backend")
    assert "proxy_pass  http://webp_backend;" in fallback
    assert 'proxy_set_header  Connection  "";' in fallback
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
    assert 'proxy_set_header  Connection  "";' in fallback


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
    assert "image_filter_buffer  2048b;" in cfg


def test_webp_default_quality_when_unset(db):
    backend = make_backend(db, name="webp_defaults")
    backend.options = {"img_2_webp_enabled": True}
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="webp_defaults_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "image_filter_webp_quality  80;" in cfg
    assert "image_filter_buffer  10000000b;" in cfg


def test_webp_not_emitted_when_disabled(db):
    backend = make_backend(db, name="no_webp")
    backend.options = {"img_2_webp_enabled": False}
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="no_webp_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "image_filter  webp;" not in cfg
    assert "image_filter_webp_quality" not in cfg
    assert "@webp_raw_" not in cfg
