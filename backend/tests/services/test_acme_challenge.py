"""Tests for ACME HTTP-01 challenge Angie config generation."""

from app.services import angie
from tests.factories import make_backend, make_listener, make_server


def _http_server_block(cfg: str) -> str:
    """Return the http-level server block (not the stream section)."""
    return cfg


def test_acme_location_uses_exact_token_regex(db):
    """The ACME location should only match exact token paths, not a prefix."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_server(db, backend.id)
    cfg = angie.generate_config(db)
    assert "location ~ ^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$" in cfg


def test_acme_prefix_denied(db):
    """Non-token paths under the challenge prefix get 403 (deny-unless parity)."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_server(db, backend.id)
    cfg = angie.generate_config(db)
    assert "location ~ ^/\\.well-known/acme-challenge/" in cfg
    assert "return  403;" in cfg


def test_acme_webroot_try_files_and_fallback(db):
    """Valid token paths try the shared webroot, then proxy to the API fallback."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_server(db, backend.id)
    cfg = angie.generate_config(db)
    assert "try_files  $uri @acme_fallback;" in cfg
    assert "location @acme_fallback" in cfg
    assert "proxy_pass  http://" in cfg


def test_acme_not_emitted_for_ssl_listener(db):
    """Plain-HTTP listeners only — SSL listeners never served the challenge
    (the :80 force-https companion covers them)."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend, ssl_enabled=True)
    make_server(db, backend.id)
    cfg = angie.generate_config(db)
    assert "acme-challenge" not in cfg


def test_acme_not_emitted_for_tcp_listener(db):
    """TCP listeners live in stream{} — no ACME locations."""
    backend = make_backend(db, mode="tcp")
    listener = make_listener(db, backend=backend, protocol="tcp", mode="tcp")
    make_server(db, backend.id)
    cfg = angie.generate_config(db)
    assert "acme-challenge" not in cfg


def test_acme_emitted_on_force_https_companion(db):
    """force-https listeners get a :80 companion that still serves the
    challenge (the 301 skips it)."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.force_https = True
    make_server(db, backend.id)
    cfg = angie.generate_config(db)
    assert "location ~ ^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$" in cfg
    assert "return  301 https://$host$request_uri;" in cfg
