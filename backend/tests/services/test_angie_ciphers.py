"""CipherSuite → Angie ssl_* emission, plus per-site HSTS."""

import re
from datetime import UTC, datetime, timedelta

import pytest
from app.models.proxy import Certificate, CipherSuite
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


def _tls_listener(db, cipher_name, backend=None):
    backend = backend or make_backend(db)
    make_server(db, backend.id)
    return make_listener(
        db, backend=backend, ssl_enabled=True,
        options={"cipher_suite": cipher_name})


def test_ssl_listen_requires_certificate_files(db):
    backend = make_backend(db)
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="default", bind_port=433, ssl_enabled=True)
    cfg = angie.generate_config(db)
    assert "listen  0.0.0.0:433 ssl" not in cfg
    assert "listen  0.0.0.0:433" in cfg
    assert "# ssl_enabled but no certificate files — plaintext HTTP" in cfg
    assert "ssl_certificate" not in cfg


def test_write_config_refuses_tls_listener_without_certificate_files(db, monkeypatch, tmp_path):
    backend = make_backend(db)
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="default", bind_port=433, ssl_enabled=True)
    monkeypatch.setattr(angie.settings, "ANGIE_CONFIG_PATH", str(tmp_path / "angie.conf"))
    import app.services.security_lists as security_lists

    monkeypatch.setattr(security_lists, "write_security_list_files", lambda db: None)

    with pytest.raises(ValueError, match="listener 'default'"):
        angie.write_config(db)
    assert not (tmp_path / "angie.conf").exists()


def test_ssl_listen_emitted_when_certificate_files_exist(db, tmp_path):
    cert = _fake_listener_cert(db, tmp_path)
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, name="default", bind_port=433, ssl_enabled=True)
    listener.certificate_ids = [cert.id]
    db.flush()

    cfg = angie.generate_config(db)

    assert "listen  0.0.0.0:433 ssl" in cfg
    assert f"ssl_certificate      {cert.cert_path};" in cfg


def test_hsts_emitted_for_site(db):
    _suite(db)
    _tls_listener(db, "modern")
    cfg = angie.generate_config(db)
    assert ('more_set_headers  "Strict-Transport-Security: '
            'max-age=31536000; includeSubDomains";') in cfg


def test_hsts_preload_flag(db):
    backend = make_backend(db, hsts_preload=True)
    _tls_listener(db, "modern", backend=backend)
    cfg = angie.generate_config(db)
    assert "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload" in cfg


def test_hsts_max_age_override(db):
    backend = make_backend(db, hsts_max_age=3600, hsts_include_subdomains=False)
    _tls_listener(db, "modern", backend=backend)
    cfg = angie.generate_config(db)
    assert '"Strict-Transport-Security: max-age=3600"' in cfg


def test_hsts_disabled_emits_nothing(db):
    backend = make_backend(db, hsts_enabled=False)
    _tls_listener(db, "modern", backend=backend)
    cfg = angie.generate_config(db)
    assert "Strict-Transport-Security" not in cfg


def test_explicit_response_header_wins(db):
    listener = _tls_listener(db, "modern")
    db.add(ResponseHeader(
        name="sts", listener_id=listener.id,
        header="Strict-Transport-Security", value="max-age=999"))
    db.flush()
    cfg = angie.generate_config(db)
    # headers_more goes through its lines in order, and add_header comes last.
    policy, cleared, rule = (cfg.index(line) for line in (
        'more_set_headers  "Strict-Transport-Security: ',
        "more_clear_headers  Strict-Transport-Security;",
        'add_header  Strict-Transport-Security "max-age=999" always;',
    ))
    assert policy < cleared < rule


def test_hsts_does_not_require_cipher_suite(db):
    backend = make_backend(db)
    make_server(db, backend.id)
    make_listener(db, backend=backend, ssl_enabled=True)
    cfg = angie.generate_config(db)
    assert ('more_set_headers  "Strict-Transport-Security: '
            'max-age=31536000; includeSubDomains";') in cfg


def test_no_hsts_without_tls(db):
    _suite(db)
    backend = make_backend(db)
    make_server(db, backend.id)
    make_listener(db, backend=backend, ssl_enabled=False,
                  options={"cipher_suite": "modern"})
    cfg = angie.generate_config(db)
    assert "Strict-Transport-Security" not in cfg


def test_hsts_mixed_sites_on_shared_tls_listener(db):
    from app.models.proxy import BackendRule
    from app.models.routing import Redirect

    secure = make_backend(db, name="secure")
    plain = make_backend(db, name="plain", hsts_enabled=False)
    make_server(db, secure.id)
    make_server(db, plain.id)
    listener = make_listener(db, backend=secure, ssl_enabled=True, bind_port=443)
    db.add(BackendRule(
        listener_id=listener.id, backend_id=plain.id, name="plain-path",
        condition_type="path", operator="beg", value="/plain",
    ))
    db.add(Redirect(
        name="plain-old", listener_id=listener.id, source="/old",
        target="https://plain.example/", type="permanent",
    ))
    db.flush()
    cfg = angie.generate_config(db)
    assert 'more_set_headers  "Strict-Transport-Security: $cx_hsts";' in cfg
    assert re.search(
        r"map \$cx_site \$cx_hsts \{\n"
        rf'\s+{secure.id} "max-age=31536000; includeSubDomains";\n'
        r"\s+default \$sent_http_strict_transport_security;\n", cfg)
    # The redirect answers before the location of the backend could say which one it is.
    site_route = cfg.index("# site of backend rule")
    assert cfg.index(f'set  $cx_site  "{secure.id}";') < site_route < cfg.index("goto @cx_redirect_301")
    assert f'set  $cx_site  "{plain.id}";' in cfg[site_route:cfg.index("goto @cx_redirect_301")]


def test_hsts_of_a_host_is_set_once_in_its_server_block(db):
    from app.models.proxy import BackendRule

    secure = make_backend(db, name="secure")
    plain = make_backend(db, name="plain", hsts_enabled=False)
    make_server(db, secure.id)
    make_server(db, plain.id)
    listener = make_listener(db, backend=secure, ssl_enabled=True, bind_port=443)
    db.add(BackendRule(
        listener_id=listener.id, backend_id=plain.id, name="plain-host",
        condition_type="host", operator="eq", value="plain.example",
    ))
    db.flush()

    default, own = _server_blocks(angie.generate_config(db))[:2]

    assert "server_name  plain.example;" in own
    assert "Strict-Transport-Security" not in own
    assert 'more_set_headers  "Strict-Transport-Security: max-age=31536000; includeSubDomains";' in default
    assert "$cx_hsts" not in default and "$cx_site" not in default


def test_default_cipher_suite_is_ssl_labs_a_and_quantum_safe(db):
    backend = make_backend(db)
    make_server(db, backend.id)
    make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)

    cfg = angie.generate_config(db)

    assert f'ssl_ciphers  "{angie.CIPHER_BASELINES["modern"]}";' in cfg
    assert "ssl_protocols  TLSv1.2 TLSv1.3;" in cfg
    assert f'ssl_ecdh_curve  "{angie._quantum_safe_curves()}";' in cfg
    assert "X25519MLKEM768" in cfg
    assert "TLSv1 " not in cfg
    assert "TLSv1.1" not in cfg
    for weak in ("RC4", "3DES", "DES-CBC", "NULL", "MD5", "AES128-SHA", "AES256-SHA"):
        assert weak not in cfg.split("ssl_ciphers", 1)[1].split(";", 1)[0]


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
    automatic, cleared = cfg.index('more_set_headers  "Alt-Svc: $cx_alt_svc'), cfg.index("more_clear_headers  Alt-Svc;")
    assert automatic < cleared < cfg.index('add_header  Alt-Svc "custom" always;')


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
    assert "server_name  shop.example.com " + listener.name + ";" in primary
    assert f"ssl_certificate      {shop.cert_path};" in primary
    assert blog.cert_path not in primary
    assert "server_name  blog.example.com www.blog.example.com;" in blog_block
    assert f"ssl_certificate      {blog.cert_path};" in blog_block
    assert shop.cert_path not in blog_block
    assert "server_name  _.other.org ~^[^.]+\\.other\\.org$;" in wild_block
    assert "server_name  *.other.org;" not in wild_block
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


def _real_listener_cert(db, tmp_path, name, sans, *, key="rsa", not_before=None, not_after=None, key_type=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    if key == "ecdsa":
        private_key = ec.generate_private_key(ec.SECP256R1())
        key_type = key_type or "ecdsa-p256"
    else:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_type = key_type or "rsa-2048"

    now = datetime.now(UTC)
    start = not_before or (now - timedelta(days=1))
    end = not_after or (now + timedelta(days=30))
    san_names = [x509.DNSName(part.strip()) for part in sans.split(",") if part.strip()]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, san_names[0].value.lstrip("*."))])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{name}-fullchain.pem"
    key_path = tmp_path / f"{name}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    row = Certificate(
        name=name,
        domain=sans.split(",")[0].strip(),
        sans=sans,
        cert_path=str(cert_path),
        key_path=str(key_path),
        key_type=key_type,
        not_before=start.replace(tzinfo=None),
        not_after=end.replace(tzinfo=None),
    )
    db.add(row)
    db.flush()
    return row


def test_listener_name_does_not_mask_exact_san_certificate(db, tmp_path):
    wild = _fake_listener_cert(db, tmp_path, "wild", domain="example.com", sans="*.example.com")
    apex = _fake_listener_cert(db, tmp_path, "apex", domain="example.com", sans="example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, name="example.com", ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [wild.id, apex.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]
    assert len(blocks) == 2
    primary, apex_block = blocks
    assert f"server_name  {listener.name};" not in primary
    assert "server_name  _.example.com ~^[^.]+\\.example\\.com$;" in primary
    assert f"ssl_certificate      {wild.cert_path};" in primary
    assert "server_name  example.com;" in apex_block
    assert f"ssl_certificate      {apex.cert_path};" in apex_block
    assert f"status_zone  {listener.name};" in primary
    assert f'xngin_var     listener_name "{listener.name}";' in primary


@pytest.mark.parametrize("sans, more, first", [
    ("*.example.com,example.com", "*.other.org", ["example.com", "_.other.org"]),
    ("*.example.com", "*.other.org,other.org", ["https-443", "other.org"]),
])
def test_the_first_name_of_a_block_is_no_pattern(db, tmp_path, sans, more, first):
    """Angie takes it as `$host` for a request without one: it is in the logs and in redirects."""
    certs = [
        _fake_listener_cert(db, tmp_path, "one", domain="example.com", sans=sans),
        _fake_listener_cert(db, tmp_path, "two", domain="other.org", sans=more),
    ]
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, name="https-443", ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [cert.id for cert in certs]
    db.flush()

    blocks = [b for b in _server_blocks(angie.generate_config(db)) if f"status_zone  {listener.name};" in b]
    names = [re.search(r"server_name  (.*);", block)[1].split() for block in blocks]
    assert [block[0] for block in names] == first
    assert all(any(name.startswith("~") for name in block) for block in names)


def test_wildcard_server_name_does_not_match_deeper_labels(db, tmp_path):
    deep = _fake_listener_cert(
        db, tmp_path, "deep", domain="app.team.example.com", sans="app.team.example.com")
    wild = _fake_listener_cert(db, tmp_path, "wild", domain="example.com", sans="*.example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, name="https-443", ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [deep.id, wild.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]
    assert len(blocks) == 2
    primary, wild_block = blocks
    assert "server_name  app.team.example.com https-443;" in primary
    assert f"ssl_certificate      {deep.cert_path};" in primary
    assert "server_name  _.example.com ~^[^.]+\\.example\\.com$;" in wild_block
    assert "server_name  *.example.com;" not in cfg


def test_duplicate_algorithm_keeps_valid_certificate(db, tmp_path):
    now = datetime.now(UTC)
    valid = _real_listener_cert(db, tmp_path, "valid-shop", "shop.example.com")
    expired = _real_listener_cert(
        db, tmp_path, "expired-shop", "shop.example.com",
        not_before=now - timedelta(days=40),
        not_after=now - timedelta(days=1),
    )
    combo = _real_listener_cert(
        db, tmp_path, "combo", "shop.example.com, blog.example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [valid.id, expired.id, combo.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]
    assert len(blocks) == 2
    primary, blog_block = blocks
    assert f"ssl_certificate      {valid.cert_path};" in primary
    assert expired.cert_path not in cfg
    assert combo.cert_path not in primary
    assert "server_name  blog.example.com;" in blog_block
    assert f"ssl_certificate      {combo.cert_path};" in blog_block
    assert "shop.example.com" in primary


def _nginx_sni_subject(conf_path, port, servername):
    import socket
    import ssl
    import subprocess
    import time

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    deadline = time.time() + 3
    last_error = None
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
                with ctx.wrap_socket(sock, server_hostname=servername) as tls:
                    der = tls.getpeercert(binary_form=True)
            pem = ssl.DER_cert_to_PEM_cert(der)
            parsed = subprocess.check_output(["openssl", "x509", "-noout", "-subject", "-ext", "subjectAltName"], input=pem, text=True)
            return parsed
        except OSError as exc:
            last_error = exc
            time.sleep(0.05)
    raise AssertionError(f"nginx did not accept TLS on {port}: {last_error}")


def test_nginx_sni_prefers_exact_san_and_single_label_wildcard(db, tmp_path):
    import shutil
    import subprocess
    import textwrap

    nginx = shutil.which("nginx")
    if not nginx:
        import pytest
        pytest.skip("nginx is required for the SNI handshake check")

    deep = _real_listener_cert(db, tmp_path, "deep", "app.team.example.com")
    wild = _real_listener_cert(db, tmp_path, "wild", "*.example.com")
    apex = _real_listener_cert(db, tmp_path, "apex", "example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, name="example.com", ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [deep.id, wild.id, apex.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]
    names = []
    for block in blocks:
        for line in block.splitlines():
            stripped = line.strip()
            if stripped.startswith("server_name  "):
                names.append(stripped[len("server_name  "):-1])
                break
    assert names[0].startswith("app.team.example.com")
    assert "~^[^.]+\\.example\\.com$" in names[1]
    assert names[2] == "example.com"

    port = 18443
    work = tmp_path / "nginx"
    work.mkdir()
    servers = []
    certs = [deep, wild, apex]
    for server_name, cert in zip(names, certs):
        servers.append(textwrap.dedent(f"""
            server {{
                listen  127.0.0.1:{port} ssl;
                server_name  {server_name};
                ssl_certificate      {cert.cert_path};
                ssl_certificate_key  {cert.key_path};
                return  200;
            }}
        """))
    conf = work / "nginx.conf"
    conf.write_text(textwrap.dedent(f"""
        worker_processes  1;
        pid  {work}/nginx.pid;
        error_log  {work}/error.log;
        events {{ worker_connections  32; }}
        http {{
            access_log  off;
            client_body_temp_path  {work}/body;
            proxy_temp_path  {work}/proxy;
            fastcgi_temp_path  {work}/fastcgi;
            uwsgi_temp_path  {work}/uwsgi;
            scgi_temp_path  {work}/scgi;
            {''.join(servers)}
        }}
    """))
    for dirname in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (work / dirname).mkdir()
    subprocess.check_call([nginx, "-c", str(conf), "-p", str(work)])
    try:
        deep_peer = _nginx_sni_subject(conf, port, "app.team.example.com")
        wild_peer = _nginx_sni_subject(conf, port, "www.example.com")
        apex_peer = _nginx_sni_subject(conf, port, "example.com")
    finally:
        subprocess.call([nginx, "-c", str(conf), "-p", str(work), "-s", "stop"])

    assert "app.team.example.com" in deep_peer
    assert "*.example.com" not in deep_peer
    assert "*.example.com" in wild_peer
    assert "DNS:example.com" in apex_peer
    assert "*.example.com" not in apex_peer


def test_expired_multi_san_cert_does_not_hide_later_valid_cert(db, tmp_path):
    now = datetime.now(UTC)
    expired_combo = _real_listener_cert(
        db, tmp_path, "expired-combo", "shop.example.com, blog.example.com",
        not_before=now - timedelta(days=40),
        not_after=now - timedelta(days=1),
    )
    valid_blog = _real_listener_cert(db, tmp_path, "valid-blog", "blog.example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [expired_combo.id, valid_blog.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]
    assert len(blocks) == 2
    primary, shop_block = blocks
    assert f"server_name  blog.example.com {listener.name};" in primary
    assert f"ssl_certificate      {valid_blog.cert_path};" in primary
    assert expired_combo.cert_path not in primary
    assert "server_name  shop.example.com;" in shop_block
    assert "blog.example.com" not in shop_block
    assert f"ssl_certificate      {expired_combo.cert_path};" in shop_block


def test_expired_exact_cert_does_not_override_valid_wildcard(db, tmp_path):
    now = datetime.now(UTC)
    valid_wild = _real_listener_cert(db, tmp_path, "valid-wild", "*.example.com")
    expired_blog = _real_listener_cert(
        db, tmp_path, "expired-blog", "blog.example.com",
        not_before=now - timedelta(days=40),
        not_after=now - timedelta(days=1),
    )
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [valid_wild.id, expired_blog.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]
    assert len(blocks) == 1
    assert f"ssl_certificate      {valid_wild.cert_path};" in blocks[0]
    assert expired_blog.cert_path not in cfg


def test_expired_narrow_cert_dropped_when_valid_superset_attached(db, tmp_path):
    now = datetime.now(UTC)
    expired_blog = _real_listener_cert(
        db, tmp_path, "expired-blog", "blog.example.com",
        not_before=now - timedelta(days=40),
        not_after=now - timedelta(days=1),
    )
    valid_combo = _real_listener_cert(
        db, tmp_path, "valid-combo", "shop.example.com, blog.example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [expired_blog.id, valid_combo.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]
    assert len(blocks) == 1
    assert f"ssl_certificate      {valid_combo.cert_path};" in blocks[0]
    assert expired_blog.cert_path not in cfg


def test_secondary_expired_multi_san_cert_does_not_claim_later_valid_san(db, tmp_path):
    now = datetime.now(UTC)
    valid_shop = _real_listener_cert(db, tmp_path, "valid-shop", "shop.example.com")
    expired_combo = _real_listener_cert(
        db, tmp_path, "expired-combo", "blog.example.com, docs.example.com",
        not_before=now - timedelta(days=40),
        not_after=now - timedelta(days=1),
    )
    valid_docs = _real_listener_cert(db, tmp_path, "valid-docs", "docs.example.com")
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, ssl_enabled=True, bind_port=443)
    listener.certificate_ids = [valid_shop.id, expired_combo.id, valid_docs.id]
    db.flush()

    cfg = angie.generate_config(db)
    blocks = [b for b in _server_blocks(cfg) if f"status_zone  {listener.name};" in b]
    assert len(blocks) == 3
    primary, docs_block, blog_block = blocks
    assert f"ssl_certificate      {valid_shop.cert_path};" in primary
    assert "server_name  docs.example.com;" in docs_block
    assert f"ssl_certificate      {valid_docs.cert_path};" in docs_block
    assert "server_name  blog.example.com;" in blog_block
    assert "docs.example.com" not in blog_block
    assert f"ssl_certificate      {expired_combo.cert_path};" in blog_block


@pytest.mark.parametrize("tcp_is_default", [True, False])
def test_tcp_backend_does_not_inherit_hsts_from_a_site(db, tcp_is_default):
    """The HSTS settings do not list TCP backends, so nobody could turn it off."""
    from app.models.proxy import BackendRule

    site = make_backend(db, name="site")
    pool = make_backend(db, name="pool", protocol="tcp", mode="tcp")
    make_server(db, site.id)
    make_server(db, pool.id)
    default, routed = (pool, site) if tcp_is_default else (site, pool)
    listener = make_listener(db, backend=default, ssl_enabled=True, bind_port=443)
    db.add(BackendRule(
        listener_id=listener.id, backend_id=routed.id, name="other-path",
        condition_type="path", operator="beg", value="/other",
    ))
    db.flush()

    cfg = angie.generate_config(db)

    assert 'more_set_headers  "Strict-Transport-Security: $cx_hsts";' in cfg
    assert "Strict-Transport-Security: max-age" not in cfg
    [policies] = re.findall(r"map \$cx_site \$cx_hsts \{\n(.*?)\n\s*\}", cfg, re.S)
    assert [line.split()[0] for line in policies.splitlines()] == [str(site.id), "default"]
    for backend in (site, pool):
        location = cfg.split(f"proxy_pass  http://{backend.name};")[0].rsplit("location ", 1)[1]
        assert f'set  $cx_site  "{backend.id}";' in location
