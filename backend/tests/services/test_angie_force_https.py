"""Force-HTTPS ownership and plaintext companion rendering."""

import pytest
from app.services import angie
from tests.factories import make_backend, make_listener, make_server


def _backend_with_server(db, name="be"):
    backend = make_backend(db, name=name)
    make_server(db, backend.id)
    return backend


def test_tls_force_https_emits_default_port80_companion(db):
    backend = _backend_with_server(db)
    listener = make_listener(db, backend=backend, bind_port=443, ssl_enabled=True)
    listener.force_https = True
    db.flush()

    cfg = angie.generate_config(db)

    assert "listen  0.0.0.0:80 backlog=4096;" in cfg
    assert "return  301 https://$host$request_uri;" in cfg
    assert "location ~ ^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$" in cfg
    assert "proxy_pass  http://be;" in cfg  # TLS listener still proxies normally


def test_tls_force_https_custom_source_port(db):
    backend = _backend_with_server(db)
    listener = make_listener(
        db, backend=backend, bind_port=443, ssl_enabled=True,
        options={"force_https_source_port": 8080},
    )
    listener.force_https = True
    db.flush()

    cfg = angie.generate_config(db)

    assert "listen  0.0.0.0:8080 backlog=4096;" in cfg
    assert "listen  0.0.0.0:80;" not in cfg


def test_tls_force_https_nonstandard_target_port(db):
    backend = _backend_with_server(db)
    listener = make_listener(
        db, backend=backend, bind_port=8443, ssl_enabled=True,
        options={"force_https_source_port": 8080},
    )
    listener.force_https = True
    db.flush()

    cfg = angie.generate_config(db)

    assert "return  301 https://$host:8443$request_uri;" in cfg


def test_plaintext_force_https_listener_is_redirect_only(db):
    backend = _backend_with_server(db, "plain_force_backend")
    listener = make_listener(db, backend=backend, bind_port=80)
    listener.force_https = True
    db.flush()

    cfg = angie.generate_config(db)

    assert "proxy_pass  http://plain_force_backend;" not in cfg
    assert "error_page  590  =301  https://$host$request_uri;" in cfg
    assert "location ~ ^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$" in cfg


def test_plaintext_force_https_infers_single_tls_target_port(db):
    backend = _backend_with_server(db)
    plain = make_listener(db, backend=backend, name="plain", bind_port=80)
    plain.force_https = True
    make_listener(db, backend=backend, name="tls", bind_port=8443, ssl_enabled=True)
    db.flush()

    cfg = angie.generate_config(db)

    assert "error_page  590  =301  https://$host:8443$request_uri;" in cfg


def test_canonical_companion_dedupes_legacy_plaintext_redirect(db):
    backend = _backend_with_server(db)
    plain = make_listener(db, backend=backend, name="plain", bind_port=80)
    plain.force_https = True
    tls = make_listener(db, backend=backend, name="tls", bind_port=443, ssl_enabled=True)
    tls.force_https = True
    db.flush()

    cfg = angie.generate_config(db)

    # The legacy row itself is the :80 redirect server; no second competing
    # plaintext companion is generated for the TLS listener.
    assert cfg.count("listen  0.0.0.0:80") == 1
    assert cfg.count("=301  https://$host$request_uri;") == 1
    assert "return  301" not in cfg


def test_duplicate_enabled_listener_binds_fail_generation(db):
    make_listener(db, name="one", bind_port=80)
    make_listener(db, name="two", bind_port=80)
    db.flush()

    with pytest.raises(ValueError, match="both bind"):
        angie.generate_config(db)


def test_companion_claim_conflicts_with_plaintext_listener(db):
    make_listener(db, name="plain", bind_port=80)
    tls = make_listener(db, name="tls", bind_port=443, ssl_enabled=True)
    tls.force_https = True
    db.flush()

    with pytest.raises(ValueError, match="force-HTTPS companion"):
        angie.generate_config(db)


def test_multiple_companion_claims_fail_generation(db):
    first = make_listener(db, name="tls-a", bind_port=443, ssl_enabled=True)
    first.force_https = True
    second = make_listener(db, name="tls-b", bind_port=8443, ssl_enabled=True)
    second.force_https = True
    db.flush()

    with pytest.raises(ValueError, match="all claim"):
        angie.generate_config(db)


@pytest.mark.parametrize("raw", [0, 65536, "abc", True, 80.5])
def test_invalid_force_https_source_port_fails_generation(db, raw):
    listener = make_listener(
        db, bind_port=443, ssl_enabled=True,
        options={"force_https_source_port": raw},
    )
    listener.force_https = True
    db.flush()

    with pytest.raises(ValueError, match="force_https_source_port"):
        angie.generate_config(db)


def test_disabled_duplicate_listeners_do_not_conflict(db):
    make_listener(db, name="enabled", bind_port=80)
    make_listener(db, name="disabled", bind_port=80, enabled=False)
    db.flush()

    cfg = angie.generate_config(db)
    assert "server_name  enabled;" in cfg
