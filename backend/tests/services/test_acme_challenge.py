"""Tests for ACME HTTP-01 challenge Angie config generation."""

import re

import pytest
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


def _upstreams(cfg: str) -> list[str]:
    return re.findall(r"^\s*upstream (\S+) \{", cfg, re.M)


@pytest.mark.parametrize("name", ["api", "API"])
def test_backend_named_like_acme_host(db, name):
    """Angie rejects `proxy_pass http://api:80` next to `upstream api`
    (names compare case-insensitively), so the fallback must not name the
    host. The user's upstream keeps its name."""
    backend = make_backend(db, name=name)
    make_listener(db, backend=backend)
    make_server(db, backend.id)
    cfg = angie.generate_config(db)

    assert f"proxy_pass  http://{name};" in cfg
    assert f"upstream_control  {name};" in cfg
    assert _upstreams(cfg) == [name, angie._ACME_UPSTREAM]
    # A literal host:port target is what clashes with an upstream.
    assert not re.search(r"proxy_pass\s+https?://[^/;\s]+:\d+", cfg)
    fallback = cfg.split("location @acme_fallback {", 1)[1].split("}", 1)[0]
    assert f"proxy_pass  http://{angie._ACME_UPSTREAM};" in fallback
    assert "proxy_set_header  Host  api:80;" in fallback
    assert re.search(rf"upstream {angie._ACME_UPSTREAM} \{{\s+server  api:80;\s+\}}", cfg)


def test_acme_upstream_name_is_not_a_backend_name():
    """No backend name can turn into the internal upstream's name."""
    assert angie._safe_name(angie._ACME_UPSTREAM) != angie._ACME_UPSTREAM


def test_acme_upstream_emitted_once_and_only_when_used(db):
    """Angie resolves the host at load time, so a config without the
    fallback must not require it."""
    backend = make_backend(db)
    make_server(db, backend.id)
    tls = make_listener(db, backend=backend, name="tls", ssl_enabled=True, bind_port=443)
    assert angie._ACME_UPSTREAM not in _upstreams(angie.generate_config(db))

    # Through the force-https companion only, then through a plain listener too.
    tls.force_https = True
    db.flush()
    assert _upstreams(angie.generate_config(db)).count(angie._ACME_UPSTREAM) == 1
    make_listener(db, backend=backend, name="plain", bind_port=8080)
    assert _upstreams(angie.generate_config(db)).count(angie._ACME_UPSTREAM) == 1
