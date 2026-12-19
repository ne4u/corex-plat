"""CipherSuite → Angie ssl_* / Strict-Transport-Security emission."""

from app.models.proxy import CipherSuite
from app.models.routing import ResponseHeader
from app.services import angie
from tests.factories import make_backend, make_listener, make_server


def _suite(db, name="modern", **kw):
    s = CipherSuite(
        name=name,
        baseline="custom",
        ciphers="ECDHE-RSA-AES128-GCM-SHA256",
        **kw,
    )
    db.add(s)
    db.flush()
    return s


def _tls_listener(db, cipher_name):
    backend = make_backend(db)
    make_server(db, backend.id)
    return make_listener(
        db, backend=backend, ssl_enabled=True,
        options={"cipher_suite": cipher_name})


def test_hsts_emitted_for_attached_suite(db):
    _suite(db)
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert ('more_set_headers  "Strict-Transport-Security: '
            'max-age=31536000; includeSubDomains";') in cfg


def test_hsts_preload_flag(db):
    _suite(db, hsts_preload=True)
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload" in cfg


def test_hsts_max_age_override(db):
    _suite(db, hsts_max_age=3600, hsts_include_subdomains=False)
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert '"Strict-Transport-Security: max-age=3600"' in cfg


def test_hsts_disabled_emits_nothing(db):
    _suite(db, hsts_enabled=False)
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert "Strict-Transport-Security" not in cfg


def test_explicit_response_header_wins(db):
    _suite(db)
    listener = _tls_listener(db, "modern")
    db.add(ResponseHeader(
        name="sts", listener_id=listener.id,
        header="Strict-Transport-Security", value="max-age=999"))
    db.flush()
    cfg = angie.generate_config(db)
    assert "more_set_headers" not in cfg
    # the explicit rule still emits its own add_header
    assert 'add_header  Strict-Transport-Security "max-age=999" always;' in cfg


def test_no_suite_no_hsts(db):
    backend = make_backend(db)
    make_server(db, backend.id)
    make_listener(db, backend=backend, ssl_enabled=True)
    cfg = angie.generate_config(db)
    assert "Strict-Transport-Security" not in cfg


def test_no_hsts_without_tls(db):
    _suite(db)
    backend = make_backend(db)
    make_server(db, backend.id)
    make_listener(db, backend=backend, ssl_enabled=False,
                  options={"cipher_suite": "modern"})
    cfg = angie.generate_config(db)
    assert "Strict-Transport-Security" not in cfg


def test_ciphers_and_min_tls_still_emit(db):
    _suite(db, min_tls_version="TLSv1.3")
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert 'ssl_ciphers  "ECDHE-RSA-AES128-GCM-SHA256";' in cfg
    assert "ssl_protocols  TLSv1.3;" in cfg


def test_quantum_safe_curves(db):
    _suite(db, quantum_safe=True)
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert "ssl_ecdh_curve" in cfg
    assert "X25519MLKEM768" in cfg


def test_invalid_stored_cipher_list_is_not_emitted(db):
    # Legacy rows predate API validation; rendering must still be fail-closed.
    suite = _suite(db)
    suite.ciphers = 'ECDHE-RSA-AES128-GCM-SHA256";\nreset_timedout_connection on;#'
    db.flush()
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert "reset_timedout_connection on" not in cfg
    assert "invalid or unsupported cipher list" in cfg


def test_openssl_cipher_list_operators_are_preserved(db):
    suite = _suite(db)
    suite.ciphers = "DEFAULT:!aNULL:ECDHE-RSA-AES128-GCM-SHA256:@STRENGTH"
    db.flush()
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert 'ssl_ciphers  "DEFAULT:!aNULL:ECDHE-RSA-AES128-GCM-SHA256:@STRENGTH";' in cfg


def _fake_listener_cert(db, tmp_path, name="listener-cert", **kw):
    from app.models.proxy import Certificate

    cert_path = tmp_path / f"{name}-fullchain.pem"
    key_path = tmp_path / f"{name}-key.pem"
    cert_path.write_text("cert")
    key_path.write_text("key")
    cert = Certificate(name=name, cert_path=str(cert_path), key_path=str(key_path), **kw)
    db.add(cert)
    db.flush()
    return cert


def test_cipher_suite_id_survives_suite_rename(db):
    suite = _suite(db)
    listener = _tls_listener(db, "")
    listener.cipher_suite_id = suite.id
    suite.name = "renamed-modern"
    db.flush()

    cfg = angie.generate_config(db)

    assert 'ssl_ciphers  "ECDHE-RSA-AES128-GCM-SHA256";' in cfg
    assert "not found" not in cfg


def test_legacy_cipher_suite_name_remains_transitional_fallback(db):
    _suite(db)
    _tls_listener(db, "modern")

    cfg = angie.generate_config(db)

    assert 'ssl_ciphers  "ECDHE-RSA-AES128-GCM-SHA256";' in cfg


def test_quic_alt_svc_is_advertised_only_to_non_h3_clients(db, tmp_path):
    cert = _fake_listener_cert(db, tmp_path)
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.quic = True
    listener.certificate_ids = [cert.id]
    db.flush()

    cfg = angie.generate_config(db)

    assert f"map $http3 $cx_alt_svc_{listener.id}" in cfg
    assert 'default "h3=\\":443\\"; ma=86400";' in cfg
    assert 'h3 "";' in cfg
    assert f'more_set_headers  "Alt-Svc: $cx_alt_svc_{listener.id}";' in cfg


def test_custom_alt_svc_value_and_response_header_override(db, tmp_path):
    cert = _fake_listener_cert(db, tmp_path)
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(
        db,
        backend=backend,
        ssl_enabled=True,
        bind_port=8443,
        options={"alt_svc": 'h3=":8443"; ma=60'},
    )
    listener.quic = True
    listener.certificate_ids = [cert.id]
    db.flush()

    cfg = angie.generate_config(db)
    assert 'default "h3=\\":8443\\"; ma=60";' in cfg

    db.add(ResponseHeader(name="alt", listener_id=listener.id, header="Alt-Svc", value="custom"))
    db.flush()
    cfg = angie.generate_config(db)
    assert "automatic QUIC advertisement skipped" in cfg


def test_http_zero_rtt_enables_tickets_and_replay_guard(db, tmp_path):
    cert = _fake_listener_cert(db, tmp_path)
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(
        db,
        backend=backend,
        ssl_enabled=True,
        options={"allow_0rtt": True},
    )
    listener.certificate_ids = [cert.id]
    db.flush()

    cfg = angie.generate_config(db)

    assert "ssl_early_data  on;" in cfg
    assert "ssl_session_tickets  on;" in cfg
    assert 'if ($ssl_early_data = "1") { set  $cx_early_unsafe  1; }' in cfg
    assert "if ($cx_early_unsafe = 1) { return  425; }" in cfg


def _server_blocks(cfg: str) -> list[str]:
    import re
    return [m.group(0) for m in re.finditer(r"^( *)server \{\n.*?\n\1\}$", cfg, re.S | re.M)]


def test_multi_domain_certs_emit_sni_server_blocks(db, tmp_path):
    shop = _fake_listener_cert(db, tmp_path, "shop", domain="shop.example.com", sans="shop.example.com")
    blog = _fake_listener_cert(db, tmp_path, "blog", domain="blog.example.com", sans="blog.example.com, www.blog.example.com")
    wild = _fake_listener_cert(db, tmp_path, "wild", domain="other.org", sans="*.other.org")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [shop.id, blog.id, wild.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]

    assert "$cx_ssl_cert_" not in cfg
    assert "ssl_certificate_cache" not in cfg
    assert len(blocks) == 3
    primary, blog_block, wild_block = blocks
    assert f"server_name  {listener.name};" in primary
    assert f"ssl_certificate      {shop.cert_path};" in primary
    assert blog.cert_path not in primary
    assert "server_name  blog.example.com www.blog.example.com;" in blog_block
    assert f"ssl_certificate      {blog.cert_path};" in blog_block
    assert shop.cert_path not in blog_block
    assert "server_name  *.other.org;" in wild_block
    assert f"ssl_certificate      {wild.cert_path};" in wild_block
    for extra in (blog_block, wild_block):
        assert "listen  0.0.0.0:443 ssl;" in extra
        assert "location / {" in extra


def test_dual_stack_pair_kept_alongside_other_domain(db, tmp_path):
    ecdsa = _fake_listener_cert(db, tmp_path, "ecdsa", domain="shop.example.com", sans="shop.example.com", key_type="ecdsa-p384")
    rsa = _fake_listener_cert(db, tmp_path, "rsa", domain="shop.example.com", sans="shop.example.com", key_type="rsa-2048")
    blog = _fake_listener_cert(db, tmp_path, "blog", domain="blog.example.com", sans="blog.example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.quic = True
    listener.certificate_ids = [ecdsa.id, rsa.id, blog.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]

    assert len(blocks) == 2
    primary, blog_block = blocks
    assert f"ssl_certificate      {ecdsa.cert_path};" in primary
    assert f"ssl_certificate      {rsa.cert_path};" in primary
    assert f"ssl_certificate      {blog.cert_path};" in blog_block
    assert "listen  0.0.0.0:443 quic reuseport;" in primary
    assert "listen  0.0.0.0:443 quic;" in blog_block
    assert cfg.count("reuseport") == 1


def test_cert_names_come_from_sans_only(db, tmp_path):
    shop = _fake_listener_cert(db, tmp_path, "shop", domain="shop.example.com", sans="shop.example.com")
    # Configured domain / wildcard flag claim blog.example.com, but the
    # signed certificate only covers shop.example.com.
    mislabeled = _fake_listener_cert(
        db, tmp_path, "mislabeled", domain="blog.example.com", is_wildcard=True, sans="shop.example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [shop.id, mislabeled.id]
    db.flush()

    cfg = angie.generate_config(db)

    assert "blog.example.com" not in cfg
    assert len([b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]) == 1
