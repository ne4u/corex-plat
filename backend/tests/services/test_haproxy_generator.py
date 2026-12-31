"""HAProxy generator emits xngin, recode, native cache, ACME, and stats."""

from pathlib import Path

from app.models.cache import CacheConfig
from app.models.proxy import FcgiApp
from app.models.routing import Redirect, RequestHeader
from app.services import haproxy
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server


def _http_stack(db, **listener_kw):
    backend = make_backend(db, name="web")
    make_server(db, backend.id, address="10.0.0.8", port=8080)
    listener = make_listener(db, backend=backend, name="edge", **listener_kw)
    return backend, listener


def test_http_listener_emits_xngin_filter_and_policy_backend(db):
    set_setting(db, "ja4h_enabled", "true")
    _http_stack(db)
    cfg = haproxy.generate_config(db)
    assert "backend policy" in cfg
    assert "server a1 unix@/run/xngin/policy.sock" in cfg
    assert "filter xngin agent policy,peers=web timeout 6s" in cfg
    assert "ja4h-h3-host" in cfg
    assert "request-body hold" in cfg
    assert "fail open" in cfg
    assert "frontend edge" in cfg
    assert "bind 0.0.0.0:80" in cfg
    assert "default_backend web" in cfg
    assert "server srv1 10.0.0.8:8080" in cfg
    assert "frontend stats" in cfg
    assert "bind *:8404" in cfg
    assert "backend acme_webroot" in cfg
    assert "use_backend acme_webroot if is_acme" in cfg
    assert "Coraza" not in cfg
    assert "varnish" not in cfg.lower()
    assert "lua-load" not in cfg


def test_native_cache_and_recode(db):
    backend, _listener = _http_stack(db)
    backend.options = {
        "compression_enabled": True,
        "compression_algorithm": "zstd",
        "img_2_webp_enabled": True,
    }
    db.add(CacheConfig(backend_id=backend.id, haproxy_enabled=True, haproxy_max_age=120, haproxy_total_max_size=50))
    db.commit()
    cfg = haproxy.generate_config(db)
    assert "cache cache_web" in cfg
    assert "http-request cache-use cache_web" in cfg
    assert "http-response cache-store cache_web" in cfg
    assert "recode-profile recode_web" in cfg
    assert "filter recode recode_web" in cfg
    assert "zstd on" in cfg
    assert "webp on" in cfg


def test_mcp_route_when_the_gateway_is_on(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    _http_stack(db, options={"mcp_route_enabled": True})
    cfg = haproxy.generate_config(db)
    assert "backend mcp_gateway" in cfg
    assert "use_backend mcp_gateway if is_mcp or is_mcp_oauth" in cfg


def test_tcp_listener_skips_the_http_filter(db):
    backend = make_backend(db, name="tcp_pool", protocol="tcp", mode="tcp")
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=9000)
    cfg = haproxy.generate_config(db)
    assert "frontend tcp_in" in cfg
    assert "mode tcp" in cfg
    assert "filter xngin" not in cfg.split("frontend tcp_in", 1)[1].split("backend", 1)[0]


def test_tls_quic_redirect_headers_and_fastcgi(db, monkeypatch):
    backend, listener = _http_stack(db, ssl_enabled=True, bind_port=443)
    listener.quic = True
    listener.force_https = False
    db.add(Redirect(name="old", source="/old", target="https://example.test/new", code=302, listener_id=listener.id))
    db.add(RequestHeader(name="trace", header="X-Trace", value="1", action="add", backend_id=backend.id))
    app = FcgiApp(name="php", docroot="/srv/php", index="index.php")
    db.add(app)
    db.flush()
    backend.fcgi_app_id = app.id
    backend.protocol = "fastcgi"
    db.commit()
    monkeypatch.setattr(haproxy, "_listener_certs", lambda listener, db: ["/app/data/haproxy-certs/site.pem"])
    cfg = haproxy.generate_config(db)
    assert "bind 0.0.0.0:443 ssl crt /app/data/haproxy-certs/site.pem" in cfg
    assert "bind quic4@0.0.0.0:443 ssl crt /app/data/haproxy-certs/site.pem alpn h3" in cfg
    assert "http-request redirect location https://example.test/new code 302 if redir_" in cfg
    assert "http-request add-header X-Trace 1" in cfg
    assert "fcgi-app php" in cfg
    assert "option keep-conn" in cfg
    assert "use-fcgi-app php" in cfg
    assert "proto fcgi" in cfg
    assert "tune.bufsize 65536" in cfg


def test_non_ip_stick_table_does_not_stick_on_the_table_type(db):
    backend, _listener = _http_stack(db)
    backend.stick_table = True
    backend.stick_table_type = "string"
    db.commit()
    cfg = haproxy.generate_config(db)
    assert "stick-table type string" in cfg
    assert "stick on string" not in cfg
    assert "stick on src" not in cfg


def test_tls_listener_without_a_certificate_fails(db):
    _http_stack(db, ssl_enabled=True, bind_port=443)
    try:
        haproxy.generate_config(db)
    except ValueError as exc:
        assert "no certificate" in str(exc)
    else:
        raise AssertionError("TLS listener without a certificate was generated")


def test_policy_backend_uses_the_swarm_tcp_socket(monkeypatch):
    monkeypatch.setattr(haproxy.settings, "POLICY_AGENT_SOCKET", "tcp:policy-agent:9000")
    cfg = haproxy.generate_policy_backend()
    assert "server a1 policy-agent:9000" in cfg
    assert "unix@" not in cfg


def _combined_dest(cert_root, cert):
    return cert_root / "haproxy" / f"{cert.id}-{cert.name}.pem"


def _record_applied_config(db, config_dir, monkeypatch):
    cfg_path = config_dir / "haproxy.cfg"
    monkeypatch.setattr(haproxy.settings, "HAPROXY_CONFIG_PATH", str(cfg_path))
    text = haproxy.generate_config(db)
    cfg_path.write_text(text)
    Path(f"{cfg_path}.applied").write_text(text)
    return text


def test_reload_rewrites_combined_certificates(db, tmp_path, monkeypatch):
    from app.models.models import Certificate

    cert_dir = tmp_path / "certs" / "site"
    cert_dir.mkdir(parents=True)
    bundle = cert_dir / "haproxy.pem"
    key = cert_dir / "privkey.pem"
    bundle.write_text("OLD CERT\nOLD PRIVATE KEY\n")
    key.write_text("OLD PRIVATE KEY\n")
    cert = Certificate(name="site", domain="site.test", cert_path=str(bundle), key_path=str(key))
    db.add(cert)
    db.flush()
    _backend, listener = _http_stack(db, ssl_enabled=True, bind_port=443)
    listener.certificate_id = cert.id
    db.commit()

    class Runtime:
        def reload_agent(self):
            return None

        def dataplane_exec(self, command, timeout=15):
            return 0, "Success=1\n"

    monkeypatch.setattr(haproxy.settings, "CERT_DIR", str(tmp_path / "certs"))
    monkeypatch.setattr(haproxy.settings, "SWARM_MODE", False)
    monkeypatch.setattr("app.services.runtime.get_runtime", lambda: Runtime())
    _record_applied_config(db, tmp_path, monkeypatch)
    dest = _combined_dest(tmp_path / "certs", cert)
    assert "OLD CERT" in dest.read_text()

    bundle.write_text("NEW CERT\nNEW PRIVATE KEY\n")
    key.write_text("NEW PRIVATE KEY\n")
    result = haproxy.reload_haproxy(reload_agent=False)
    assert result["status"] == "ok"
    assert "NEW CERT" in dest.read_text()
    assert "OLD CERT" not in dest.read_text()


def test_reload_refreshes_the_certificate_the_running_config_binds(db, tmp_path, monkeypatch):
    from app.models.models import Certificate

    cert_root = tmp_path / "certs"
    for name, text in (("site", "OLD CERT"), ("other", "OTHER CERT")):
        folder = cert_root / name
        folder.mkdir(parents=True)
        (folder / "haproxy.pem").write_text(f"{text}\nPRIVATE KEY\n")
        (folder / "privkey.pem").write_text("PRIVATE KEY\n")
    site = Certificate(
        name="site",
        domain="site.test",
        cert_path=str(cert_root / "site" / "haproxy.pem"),
        key_path=str(cert_root / "site" / "privkey.pem"),
    )
    other = Certificate(
        name="other",
        domain="other.test",
        cert_path=str(cert_root / "other" / "haproxy.pem"),
        key_path=str(cert_root / "other" / "privkey.pem"),
    )
    db.add_all([site, other])
    db.flush()
    _backend, listener = _http_stack(db, ssl_enabled=True, bind_port=443)
    listener.certificate_id = site.id
    db.commit()

    class Runtime:
        def reload_agent(self):
            return None

        def dataplane_exec(self, command, timeout=15):
            return 0, "Success=1\n"

    monkeypatch.setattr(haproxy.settings, "CERT_DIR", str(cert_root))
    monkeypatch.setattr(haproxy.settings, "SWARM_MODE", False)
    monkeypatch.setattr("app.services.runtime.get_runtime", lambda: Runtime())
    _record_applied_config(db, tmp_path, monkeypatch)
    dest = _combined_dest(cert_root, site)
    assert "OLD CERT" in dest.read_text()

    # The listener now points at another certificate, but that change is not applied.
    listener.certificate_id = other.id
    db.commit()
    Path(site.cert_path).write_text("NEW CERT\nPRIVATE KEY\n")
    result = haproxy.reload_haproxy(reload_agent=False)
    assert result["status"] == "ok"
    assert "NEW CERT" in dest.read_text()
    assert not _combined_dest(cert_root, other).exists()


def test_pending_unreadable_certificate_does_not_block_reload(db, tmp_path, monkeypatch):
    from app.models.models import Certificate

    cert_root = tmp_path / "certs"
    folder = cert_root / "site"
    folder.mkdir(parents=True)
    (folder / "haproxy.pem").write_text("OLD CERT\nPRIVATE KEY\n")
    (folder / "privkey.pem").write_text("PRIVATE KEY\n")
    site = Certificate(
        name="site",
        domain="site.test",
        cert_path=str(folder / "haproxy.pem"),
        key_path=str(folder / "privkey.pem"),
    )
    bad_dir = cert_root / "pending"
    bad_dir.mkdir()
    pending = Certificate(name="pending", domain="pending.test", cert_path=str(bad_dir), key_path=str(bad_dir))
    db.add_all([site, pending])
    db.flush()
    backend, listener = _http_stack(db, ssl_enabled=True, bind_port=443)
    listener.certificate_id = site.id
    db.commit()

    monkeypatch.setattr(haproxy.settings, "CERT_DIR", str(cert_root))
    _record_applied_config(db, tmp_path, monkeypatch)

    extra = make_listener(db, backend=backend, name="pending", bind_port=8443, ssl_enabled=True)
    extra.certificate_id = pending.id
    db.commit()
    haproxy.refresh_combined_certs(db)
    assert "OLD CERT" in _combined_dest(cert_root, site).read_text()


def test_stale_unbound_certificate_does_not_block_refresh(db, tmp_path, monkeypatch):
    from app.models.models import Certificate

    cert_root = tmp_path / "certs"
    folder = cert_root / "site"
    folder.mkdir(parents=True)
    (folder / "haproxy.pem").write_text("OLD CERT\nPRIVATE KEY\n")
    (folder / "privkey.pem").write_text("PRIVATE KEY\n")
    site = Certificate(
        name="site",
        domain="site.test",
        cert_path=str(folder / "haproxy.pem"),
        key_path=str(folder / "privkey.pem"),
    )
    stale = Certificate(
        name="stale",
        domain="stale.test",
        cert_path=str(cert_root / "missing" / "haproxy.pem"),
        key_path=str(cert_root / "missing" / "privkey.pem"),
    )
    db.add_all([site, stale])
    db.flush()
    _backend, listener = _http_stack(db, ssl_enabled=True, bind_port=443)
    listener.certificate_id = site.id
    db.commit()

    monkeypatch.setattr(haproxy.settings, "CERT_DIR", str(cert_root))
    _record_applied_config(db, tmp_path, monkeypatch)
    leftover = cert_root / "haproxy" / f"{stale.id}-stale.pem"
    leftover.write_text("STALE CERT\nPRIVATE KEY\n")

    haproxy.refresh_combined_certs(db)
    assert leftover.exists()
    assert "OLD CERT" in _combined_dest(cert_root, site).read_text()

    class Runtime:
        def reload_agent(self):
            return None

        def dataplane_exec(self, command, timeout=15):
            return 0, "Success=1\n"

    monkeypatch.setattr(haproxy.settings, "SWARM_MODE", False)
    monkeypatch.setattr("app.services.runtime.get_runtime", lambda: Runtime())
    result = haproxy.reload_haproxy(reload_agent=False)
    assert result["status"] == "ok"
    assert not leftover.exists()
    assert _combined_dest(cert_root, site).exists()


def test_colliding_certificate_names_write_separate_files(db, tmp_path, monkeypatch):
    from app.models.models import Certificate

    cert_root = tmp_path / "certs"
    certs = []
    for index, (name, text) in enumerate((("a b", "CERT AB"), ("a_b", "CERT A_B"))):
        folder = cert_root / f"src{index}"
        folder.mkdir(parents=True)
        (folder / "haproxy.pem").write_text(f"{text}\nPRIVATE KEY\n")
        (folder / "privkey.pem").write_text("PRIVATE KEY\n")
        cert = Certificate(
            name=name,
            domain=f"{name.replace(' ', '')}.test",
            cert_path=str(folder / "haproxy.pem"),
            key_path=str(folder / "privkey.pem"),
        )
        db.add(cert)
        certs.append(cert)
    db.flush()
    backend = make_backend(db, name="web")
    make_server(db, backend.id, address="10.0.0.8", port=8080)
    first = make_listener(db, backend=backend, name="one", ssl_enabled=True, bind_port=443)
    second = make_listener(db, backend=backend, name="two", ssl_enabled=True, bind_port=8443)
    first.certificate_id = certs[0].id
    second.certificate_id = certs[1].id
    db.commit()

    monkeypatch.setattr(haproxy.settings, "CERT_DIR", str(cert_root))
    cfg = haproxy.generate_config(db)
    first_pem = cert_root / "haproxy" / f"{certs[0].id}-a_b.pem"
    second_pem = cert_root / "haproxy" / f"{certs[1].id}-a_b.pem"
    assert first_pem != second_pem
    assert "CERT AB" in first_pem.read_text()
    assert "CERT A_B" in second_pem.read_text()
    assert f"crt {first_pem}" in cfg
    assert f"crt {second_pem}" in cfg


def test_restore_client_ip_honors_trusted_networks(db):
    from app.models.security import NetworkList, NetworkListEntry

    backend, _listener = _http_stack(db)
    backend.restore_client_ip = True
    backend.client_ip_header = "X-Forwarded-For"
    edges = NetworkList(name="cdn_edges")
    db.add(edges)
    db.flush()
    db.add(NetworkListEntry(list_id=edges.id, value="173.245.48.0/20"))
    db.commit()
    set_setting(db, "restore_client_ip_trusted_network_list", "cdn_edges")

    cfg = haproxy.generate_config(db)
    assert "http-request set-src hdr_ip(X-Forwarded-For) if { hdr(X-Forwarded-For) -m found } { src 173.245.48.0/20 }" in cfg


def test_restore_client_ip_stays_ungated_without_a_trusted_list(db):
    backend, _listener = _http_stack(db)
    backend.restore_client_ip = True
    db.commit()

    cfg = haproxy.generate_config(db)
    assert "http-request set-src hdr_ip(X-Forwarded-For) if { hdr(X-Forwarded-For) -m found }" in cfg
    assert "{ src " not in cfg.split("frontend edge", 1)[1]


def test_stats_frontend_honors_listen_and_credentials(monkeypatch):
    monkeypatch.setattr(haproxy.settings, "ANGIE_STATS_LISTEN", "127.0.0.1:8404")
    monkeypatch.setattr(haproxy.settings, "ANGIE_STATS_USER", "monitor")
    monkeypatch.setattr(haproxy.settings, "ANGIE_STATS_PASS", "s3cret")
    cfg = haproxy.generate_stats_frontend()
    assert "bind 127.0.0.1:8404" in cfg
    assert "stats auth monitor:s3cret" in cfg
    assert "path /healthz" in cfg
    assert "bind *:8404" not in cfg


def test_disabled_listener_does_not_block_certificate_refresh(db, tmp_path, monkeypatch):
    from app.models.models import Certificate

    bad = tmp_path / "certs" / "disabled"
    bad.mkdir(parents=True)
    # A directory is readable as a path and fails when the PEM is read.
    cert = Certificate(name="disabled", domain="off.test", cert_path=str(bad), key_path=str(bad))
    db.add(cert)
    db.flush()
    _backend, listener = _http_stack(db, ssl_enabled=True, bind_port=443, enabled=False)
    listener.certificate_id = cert.id
    db.commit()

    monkeypatch.setattr(haproxy.settings, "CERT_DIR", str(tmp_path / "certs"))
    haproxy.refresh_combined_certs(db)


def test_combined_certificate_is_private(tmp_path, monkeypatch):
    cert = tmp_path / "fullchain.pem"
    key = tmp_path / "privkey.pem"
    cert.write_text("CERT\n")
    key.write_text("PRIVATE KEY\n")
    dest = tmp_path / "site.pem"
    haproxy._combined_pem(str(cert), str(key), dest)
    assert dest.stat().st_mode & 0o777 == 0o600
    assert "PRIVATE KEY" in dest.read_text()


def test_runtime_rejection_is_not_treated_as_success(monkeypatch):
    monkeypatch.setattr(
        haproxy,
        "_check_runtime",
        lambda path: (False, "[ALERT] certificate file '/missing.pem' not found"),
    )
    ok, out = haproxy.validate_config_text("global\n")
    assert ok is False
    assert "not found" in out


def test_haproxy_tuning_overrides_defaults(db):
    from app.services.settings import set_setting as store

    store(db, "haproxy_nbthread", "4")
    store(db, "haproxy_timeout_client", "30s")
    _http_stack(db)
    cfg = haproxy.generate_config(db)
    assert "nbthread 4" in cfg
    assert "timeout client 30s" in cfg


def test_validate_accepts_generated_text_without_a_binary(db):
    _http_stack(db)
    ok, _out = haproxy.validate_config_text(haproxy.generate_config(db))
    assert ok is True
