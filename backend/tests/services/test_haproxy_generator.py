"""HAProxy generator emits xngin, recode, native cache, ACME, and stats."""

import json
import re
from pathlib import Path

import pytest
from app.models.cache import CacheConfig
from app.models.proxy import BackendRule, Certificate, CipherSuite, FcgiApp
from app.models.routing import Redirect, RequestHeader
from app.services import haproxy, haproxy_frontends
from app.services.settings import set_setting
from tests.factories import make_backend, make_cache_rule, make_listener, make_server, make_waf_rule


def _section(cfg: str, title: str) -> list[str]:
    """The lines of one section, such as `backend web`."""
    lines = cfg.splitlines()
    start = lines.index(title)
    end = next((i for i, line in enumerate(lines[start + 1:], start + 1) if line and line[0] not in " #"), len(lines))
    return lines[start:end]


def _http_stack(db, **listener_kw):
    backend = make_backend(db, name="web")
    make_server(db, backend.id, address="10.0.0.8", port=8080)
    listener = make_listener(db, backend=backend, name="edge", **listener_kw)
    return backend, listener


def test_http_listener_emits_xngin_filter_and_policy_backend(db):
    set_setting(db, "ja4h_enabled", "true")
    _http_stack(db)
    cfg = haproxy.generate_config(db)
    assert "backend cx:policy" in cfg
    assert "server a1 unix@/run/xngin/policy.sock" in cfg
    assert "filter xngin agent cx:policy,peers=web timeout 6s" in cfg
    assert "ja4h-h3-host" in cfg
    # Nothing looks at the bodies, so uploads and downloads go straight through.
    assert "request-body" not in cfg and "response hold" not in cfg
    assert "fail close" in cfg
    assert "fail open" not in cfg
    assert "frontend edge" in cfg
    assert "bind 0.0.0.0:80" in cfg
    assert "default_backend web" in cfg
    assert "server srv1 10.0.0.8:8080" in cfg
    assert "frontend cx:stats" in cfg
    assert "bind *:8404" in cfg
    assert "backend cx:acme" in cfg
    assert "use_backend cx:acme if " in cfg
    assert "Coraza" not in cfg
    assert "varnish" not in cfg.lower()
    assert "lua-load" not in cfg


def test_native_cache_and_recode(db):
    backend, _listener = _http_stack(db)
    backend.options = {
        "compression_algorithm": "zstd",
        "img_2_webp_enabled": True,
    }
    cache = CacheConfig(backend_id=backend.id, haproxy_enabled=True, haproxy_max_age=120, haproxy_total_max_size=50)
    db.add(cache)
    db.commit()
    make_cache_rule(db, cache.id, match_type="extension", pattern="css", action="cache", tier="memory")
    cfg = haproxy.generate_config(db)
    # By id: names of caches must have 32 characters at most, and two backends
    # may have names that only differ after that.
    cached, recoded = f"cache_{backend.id}", f"recode_{backend.id}"
    assert f"cache {cached}" in cfg
    assert f"http-request cache-use {cached}" in cfg
    assert f"http-response cache-store {cached}" in cfg
    assert f"recode-profile {recoded}" in cfg
    # The cache keeps the original, and each visitor gets the encoding they can read.
    web = [line.strip() for line in _section(cfg, "backend web")]
    assert web.index(f"filter cache {cached}") < web.index(f"filter recode {recoded}")
    assert "zstd on" in cfg
    assert "webp on" in cfg


def test_mcp_route_when_the_gateway_is_on(db):
    set_setting(db, "mcp_gateway_enabled", "true")
    _http_stack(db, options={"mcp_route_enabled": True})
    cfg = haproxy.generate_config(db)
    assert "backend cx:mcp_gateway" in cfg
    edge = _section(cfg, "frontend edge")
    assert [line for line in edge if line.startswith("    acl ") and line.endswith("/mcp /.well-known/oauth-protected-resource")]
    assert [line for line in edge if line.startswith("    use_backend cx:mcp_gateway if ")]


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
    assert "    http-request redirect location 'https://example.test/new%[var(txn.cx_with_query)]' code 302 if " in cfg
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
    cfg = haproxy_frontends.generate_agent_backend()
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

    edge = _section(haproxy.generate_config(db), "frontend edge")
    assert "    acl cx_src_trusted src 173.245.48.0/20" in edge
    first = "    tcp-request content set-src hdr_ip(x-forwarded-for,-1) if cx_src_trusted { hdr_ip(x-forwarded-for,-1) -m found }"
    assert first in edge
    # Further back only while the address before is a trusted proxy too.
    assert edge[edge.index(first) + 1].startswith(
        "    tcp-request content set-src hdr_ip(x-forwarded-for,-2) if cx_src_trusted "
    )
    # The policy agent is asked before any http-request rule.
    assert not [line for line in edge if "http-request set-src" in line]


def test_restore_client_ip_stays_ungated_without_a_trusted_list(db):
    backend, _listener = _http_stack(db)
    backend.restore_client_ip = True
    db.commit()

    edge = _section(haproxy.generate_config(db), "frontend edge")
    assert "    tcp-request content set-src hdr_ip(x-forwarded-for,1) if { hdr_ip(x-forwarded-for,1) -m found }" in edge
    assert not [line for line in edge if "cx_src_trusted" in line]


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


def test_nothing_is_valid_that_no_haproxy_has_checked(db, monkeypatch):
    """The container was down, and an Apply replaced its config with one that
    does not start."""
    _http_stack(db)
    monkeypatch.setattr(haproxy, "_check_runtime", lambda path: (False, "angie container check failed: not running"))
    monkeypatch.setattr(haproxy.shutil, "which", lambda name: None)
    ok, out = haproxy.validate_config_text(haproxy.generate_config(db))
    assert (ok, out) == (False, "HAProxy cannot be asked, is its container running? not running")
    # On a host with the binary, that one says so.
    monkeypatch.setattr(haproxy.shutil, "which", lambda name: name)
    monkeypatch.setattr(haproxy, "_check_local", lambda path: (True, "valid"))
    assert haproxy.validate_config_text("global\n") == (True, "valid")


def test_the_metrics_for_prometheus_need_the_login_too(monkeypatch):
    monkeypatch.setattr(haproxy.settings, "ANGIE_STATS_USER", "")
    assert "auth" not in haproxy.generate_stats_frontend()
    monkeypatch.setattr(haproxy.settings, "ANGIE_STATS_USER", "ad min")
    monkeypatch.setattr(haproxy.settings, "ANGIE_STATS_PASS", "it's")
    lines = haproxy.generate_stats_frontend().splitlines()
    assert "    user 'ad min' insecure-password 'it'\\''s'" in lines
    # An older image has no exporter, and would refuse the whole configuration.
    start = lines.index("    .if feature(PROMEX)")
    assert lines[start + 1:start + 4] == [
        "    http-request auth realm status if { path /prometheus } !{ http_auth(cx:stats_users) }",
        "    http-request use-service prometheus-exporter if { path /prometheus }",
        "    .endif",
    ]


@pytest.mark.parametrize("user, password, line", [
    ("ad min", "pa#ss \\w'x", "    stats auth 'ad min:pa#ss \\w'\\''x'"),
    # HAProxy splits at the first colon, so this one could never log in.
    ("a:b", "secret", "    http-request deny unless { path /healthz }"),
    ("admin", "two\nlines", "    http-request deny unless { path /healthz }"),
])
def test_a_stats_login_never_leaves_the_page_open(monkeypatch, user, password, line):
    monkeypatch.setattr(haproxy.settings, "ANGIE_STATS_USER", user)
    monkeypatch.setattr(haproxy.settings, "ANGIE_STATS_PASS", password)
    assert line in haproxy.generate_stats_frontend().splitlines()


def test_the_agent_gets_the_waf_profile_and_the_scheme_of_the_listener(db):
    _backend, listener = _http_stack(db, options={"api_armor": True})
    make_waf_rule(db, listener_id=listener.id)
    cfg = haproxy.generate_config(db)
    assert f'var waf_profile "listener_{listener.id}"' in cfg
    assert 'var visitor_scheme "%[var(txn.scheme)]"' in cfg
    assert 'var api_armor "1"' in cfg


def test_fails_open_only_where_the_waf_rule_says_so(db):
    backend, listener = _http_stack(db)
    make_listener(db, backend=backend, name="other", bind_port=81)
    rule = make_waf_rule(db, listener_id=listener.id)
    rule.fail_open = True
    db.commit()
    cfg = haproxy.generate_config(db)
    assert " fail open " in "\n".join(_section(cfg, "frontend edge"))
    assert " fail close " in "\n".join(_section(cfg, "frontend other"))


def test_never_fails_open_where_only_the_agent_checks_users(db, monkeypatch):
    from app.services import angie

    _backend, listener = _http_stack(db)
    make_waf_rule(db, listener_id=listener.id).fail_open = True
    db.commit()
    monkeypatch.setattr(angie, "_agent_checks_users", lambda *_: True)
    assert "fail open" not in haproxy.generate_config(db)


def test_the_address_is_restored_only_for_the_backends_that_want_it(db):
    _backend, listener = _http_stack(db)
    shop = make_backend(db, name="shop", restore_client_ip=True, client_ip_header="CF-Connecting-IP")
    db.add(BackendRule(listener_id=listener.id, backend_id=shop.id, name="r", priority=1, condition_type="path", value="/shop"))
    db.commit()
    edge = _section(haproxy.generate_config(db), "frontend edge")
    chosen = next(i for i, line in enumerate(edge) if f"set-var(txn.backend_id) str({shop.id})" in line)
    restored = [i for i, line in enumerate(edge) if "set-src" in line]
    assert restored and min(restored) > chosen
    assert all(f"{{ var(txn.backend_id) -m str {shop.id} }}" in edge[i] for i in restored)


def test_the_first_matching_rule_decides_which_backend_the_agent_sees(db):
    _backend, listener = _http_stack(db)
    first, second = make_backend(db, name="first"), make_backend(db, name="second")
    for priority, backend, path in ((1, first, "/api/v1"), (2, second, "/api")):
        db.add(BackendRule(listener_id=listener.id, backend_id=backend.id, name=path, priority=priority,
                           condition_type="path", value=path))
    db.commit()
    choice = [line for line in _section(haproxy.generate_config(db), "frontend edge") if "set-var(txn.backend_id)" in line]
    # The last one that applies wins.
    assert [f"str({b.id})" in line for b, line in zip((_backend, second, first), choice, strict=True)] == [True] * 3


def test_src_rules_need_one_way_to_find_the_address(db):
    _backend, listener = _http_stack(db)
    shop = make_backend(db, name="shop", restore_client_ip=True)
    db.add(BackendRule(listener_id=listener.id, backend_id=shop.id, name="r", priority=1, condition_type="src", value="10.0.0.0/8"))
    db.commit()
    with pytest.raises(ValueError, match="src routing rules"):
        haproxy.generate_config(db)

    _backend.restore_client_ip = True
    db.commit()
    edge = _section(haproxy.generate_config(db), "frontend edge")
    restored = max(i for i, line in enumerate(edge) if "set-src" in line)
    assert restored < min(i for i, line in enumerate(edge) if "set-var(txn.backend_id)" in line)


def test_only_load_balancers_may_send_the_proxy_protocol(db):
    _backend, web = _http_stack(db)
    pool = make_backend(db, name="tcp_pool", protocol="tcp", mode="tcp")
    make_server(db, pool.id)
    tcp = make_listener(db, backend=pool, name="tcp_in", protocol="tcp", mode="tcp", bind_port=9000)
    web.proxy_protocol = tcp.proxy_protocol = True
    db.commit()
    cfg = haproxy.generate_config(db)
    for name in ("edge", "tcp_in"):
        lines = _section(cfg, f"frontend {name}")
        assert "    tcp-request connection set-var(sess.cx_peer) src" in lines
        assert "    tcp-request session set-src var(sess.cx_peer) unless cx_from_lb" in lines
        assert [line for line in lines if line.startswith("    acl cx_from_lb var(sess.cx_peer) -m ip 10.0.0.0/8 ")]


def test_long_network_lists_fit_the_words_of_a_line():
    networks = [f"10.0.{i}.0/24" for i in range(120)]
    lines = haproxy_frontends._network_acl("x", "src", networks)
    assert len(lines) == 3 and all(len(line.split()) <= 64 for line in lines)
    assert [word for line in lines for word in line.split()[3:]] == networks


def test_the_backend_gets_the_address_that_haproxy_saw(db):
    _http_stack(db)
    edge = _section(haproxy.generate_config(db), "frontend edge")
    assert "    http-request set-header X-Real-IP %[src]" in edge
    assert "    http-request set-header X-Forwarded-For %[var(txn.xff)]" in edge
    assert "    http-request set-header X-Forwarded-Proto %[var(txn.scheme)]" in edge
    # Only a load balancer may say that the visitor came with HTTPS.
    said = [line for line in edge if "req.hdr(X-Forwarded-Proto)" in line]
    assert len(said) == 2 and all(" if cx_from_lb " in line for line in said)


def _tls_edge(db, tmp_path, suite=None):
    pem, key = tmp_path / "site.pem", tmp_path / "site.key"
    pem.write_text("CERT\n")
    key.write_text("KEY\n")
    cert = Certificate(name="site", domain="site.test", cert_path=str(pem), key_path=str(key))
    db.add(cert)
    db.commit()
    _backend, listener = _http_stack(db)
    listener.ssl_enabled = listener.quic = True
    listener.certificate_id = cert.id
    listener.cipher_suite_id = suite.id if suite else None
    db.commit()
    tcp, quic = [line for line in _section(haproxy.generate_config(db), "frontend edge") if line.startswith("    bind ")]
    return tcp, quic


def test_the_cipher_suite_of_a_listener_counts(db, tmp_path):
    suite = CipherSuite(name="strict", baseline="custom", ciphers="ECDHE-ECDSA-AES128-GCM-SHA256", min_tls_version="TLSv1.3",
                        quantum_safe=False)
    db.add(suite)
    db.commit()
    tcp, quic = _tls_edge(db, tmp_path, suite)
    assert tcp.endswith(" ciphers ECDHE-ECDSA-AES128-GCM-SHA256 ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3")
    assert "ssl-min-ver" not in quic and "curves" not in quic


def test_the_default_cipher_suite_is_the_one_of_angie(db, tmp_path):
    from app.services import angie

    tcp, quic = _tls_edge(db, tmp_path)
    assert f" ciphers {angie.CIPHER_BASELINES['modern']} curves {angie._quantum_safe_curves()} " in tcp
    assert tcp.endswith(" ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.3")
    assert quic.endswith(f" curves {angie._quantum_safe_curves()}")


def test_upstream_certificates_are_checked(db, tmp_path):
    backend, _listener = _http_stack(db)
    backend.upstream_tls_enabled = True
    backend.upstream_tls_verify = "required"
    backend.upstream_tls_sni = "api.test"
    db.commit()
    with pytest.raises(ValueError, match="requires a CA certificate"):
        haproxy.generate_config(db)

    pem = tmp_path / "my ca.pem"
    pem.write_text("CERT\n")
    ca = Certificate(name="ca", domain="ca", kind="ca", cert_path=str(pem), key_path="")
    db.add(ca)
    db.commit()
    backend.upstream_tls_ca_certificate_id = ca.id
    db.commit()
    server = next(line for line in _section(haproxy.generate_config(db), "backend web") if line.startswith("    server "))
    assert f" ssl verify required ca-file '{pem}' verifyhost api.test sni str(api.test)" in server
    assert "verify none" not in server


def _cache_lines(db, *rules):
    backend, _listener = _http_stack(db)
    cache = CacheConfig(backend_id=backend.id, haproxy_enabled=True)
    db.add(cache)
    db.commit()
    for priority, (match_type, pattern, action, tier) in enumerate(rules):
        make_cache_rule(db, cache.id, match_type=match_type, pattern=pattern, action=action, tier=tier, priority=priority)
    lines = [line.strip() for line in _section(haproxy.generate_config(db), "backend web")]
    return [line for line in lines if "cache" in line or "cx_cache" in line or "cx_store" in line]


def test_nothing_is_cached_without_a_rule_that_says_so(db):
    lines = _cache_lines(db, ("path", "/account", "bypass", "memory"))
    assert lines == ["# No cache rule: nothing is cached"]


def test_cache_rules_apply_in_their_order(db):
    lines = _cache_lines(
        db, ("path", "/account", "bypass", "memory"), ("path", "/private", "bypass", "disk"), ("extension", "css", "cache", "disk"),
    )
    undecided = "!{ var(txn.cx_cache) -m found }"
    name = lines[0].removeprefix("filter cache ")
    assert lines[1:] == [
        # `//account` and `/x/../account` may be `/account` for the backend.
        "http-request set-var(txn.cx_cache) str(bypass) if { path,url_dec -m reg '//|/\\.\\.?(/|$)' }",
        f"http-request set-var(txn.cx_cache) str(bypass) if {undecided} {{ path,url_dec -m beg /account }}",
        f"http-request set-var(txn.cx_cache) str(bypass) if {undecided} {{ path,url_dec -m beg /private }}",
        f"http-request set-var(txn.cx_cache) str(cache) if {undecided} {{ path,url_dec -m end -i .css }}",
        f"http-request cache-use {name} if {{ var(txn.cx_cache) -m str cache }}",
        # The session of one visitor is not for the next one.
        "http-response set-var(txn.cx_store) str(bypass) if { res.hdr(Set-Cookie) -m found }",
        f"http-response cache-store {name} if {{ var(txn.cx_cache) -m str cache }} !{{ var(txn.cx_store) -m str bypass }}",
    ]


def test_cache_rules_on_the_response_decide_what_is_stored(db):
    lines = _cache_lines(db, ("status_code", "5xx", "bypass", "memory"), ("content_type", "image/*", "cache", "memory"))
    unset = "!{ var(txn.cx_store) -m found }"
    assert f"http-response set-var(txn.cx_store) str(bypass) if {unset} {{ status 500:599 }}" in lines
    assert f"http-response set-var(txn.cx_store) str(cache) if {unset} {{ res.hdr(Content-Type) -m beg -i image/ }}" in lines
    assert lines[-1].endswith(" or !{ var(txn.cx_cache) -m found } { var(txn.cx_store) -m str cache }")


def test_the_workers_are_not_root_and_slow_requests_end(db):
    lines = [line.strip() for line in haproxy.generate_config(db).splitlines()]
    assert {"user haproxy", "group haproxy", "setcap cap_net_bind_service", "timeout http-request 10s"} <= set(lines)
    bootstrap = (Path(__file__).resolve().parents[3] / "haproxy/haproxy.cfg").read_text()
    assert "    user haproxy\n" in bootstrap and "    timeout http-request 10s\n" in bootstrap

    set_setting(db, "haproxy_global_options", json.dumps([{"directive": d, "value": "root"} for d in ("user", "group")]))
    lines = [line.strip() for line in haproxy.generate_config(db).splitlines()]
    assert "user root" in lines and "user haproxy" not in lines


def test_the_access_log_is_json_with_the_fields_of_angie(db):
    from app.services.angie import _json_log_fields

    _http_stack(db)
    edge = _section(haproxy.generate_config(db), "frontend edge")
    line = next(line for line in edge if line.startswith("    log-format "))
    # HAProxy itself escapes quotes and the like in the values.
    assert line.startswith("    log-format '%{+json}o %(ts:str)")
    assert re.findall(r"%\((\w+):str\)", line) == list(_json_log_fields(db))
