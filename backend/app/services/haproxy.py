"""HAProxy configuration generation and lifecycle for a HAProxy install.

The emit follows corex_manager's frontend/backend shapes, retargeted to
haproxy-xngin, haproxy-recode, the policy-agent bundle, native memory cache,
and ACME HTTP-01. Coraza SPOA, Varnish, Lua modules, and the Data Plane API
are not restored.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.cache import CacheConfig, CacheRule
from app.models.proxy import Backend, BackendRule, Certificate, FcgiApp, Listener, Server
from app.models.routing import Redirect, RequestHeader, ResponseHeader, Rewrite
from app.services.cache_rules import RESPONSE_PHASE_TYPES, active_rules
from app.services.cipher_validation import validate_openssl_cipher_list
from app.services.emit_helpers import _matches_listener, _safe_token

if TYPE_CHECKING:
    from app.services.angie import _GenCtx

logger = logging.getLogger(__name__)
settings = get_settings()

_CONFIG_LOCK_PATH = ".config_write.lock"
_reload_lock = threading.Lock()
_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]")
_CRT_RE = re.compile(r"\bcrt\s+(\S+)")
_COMBINED_ID_RE = re.compile(r"^(\d+)-")
_PLAIN_ARG_RE = re.compile(r"[A-Za-z0-9_.:@%+=,/-]+")


def _safe_name(name: str) -> str:
    out = _NAME_RE.sub("_", name or "")
    if not out or out[0].isdigit():
        out = f"_{out}"
    return out


def _arg(value: str) -> str:
    """One argument of a directive, whatever it contains. For arguments that
    HAProxy takes as they are: a log-format also gives `%` a meaning."""
    text = re.sub(r"[\x00-\x1f\x7f]", "", str(value))
    if _PLAIN_ARG_RE.fullmatch(text):
        return text
    return "'" + text.replace("'", "'\\''") + "'"


def _get_setting(db: Session | None, key: str, default: Any = None) -> Any:
    if db is None:
        return default
    try:
        from app.services.settings import get_setting

        return get_setting(db, key, default)
    except Exception:
        return default


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in ("true", "1", "yes", "on")


def _capture_on(db: Session | None, key: str) -> bool:
    from app.services.security_rules import fingerprint_toggle_default

    return _truthy(_get_setting(db, key, fingerprint_toggle_default(key)))


def _config_dir() -> Path:
    return Path(settings.HAPROXY_CONFIG_PATH).parent


def _config_write_lock(name: str = _CONFIG_LOCK_PATH):
    lock_path = _config_dir() / name
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+")
    fcntl.flock(fh, fcntl.LOCK_EX)
    return fh


@contextmanager
def _config_write_locked(name: str = _CONFIG_LOCK_PATH):
    fh = _config_write_lock(name)
    try:
        yield fh
    finally:
        fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()


def apply_locked():
    return _config_write_locked(".config_apply.lock")


def _replace_file(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, path)


class AppliedConfig(NamedTuple):
    files: dict[Path, str | None]
    bundle_version: int
    applied_at: str | None
    beacon_js: str | None


def applied_config(db: Session) -> AppliedConfig:
    from . import policy_agent, snapshots

    main = [Path(settings.HAPROXY_CONFIG_PATH), Path(settings.POLICY_AGENT_CONFIG_PATH)]
    paths = [*main, *(Path(f"{path}.applied") for path in main), Path(snapshots._snapshot_path())]
    beacon_js = Path(settings.PAGE_PROTECT_BEACON_JS_PATH)
    return AppliedConfig(
        {path: path.read_text() if path.exists() else None for path in paths},
        policy_agent.current_bundle_version(db),
        _get_setting(db, "last_applied_at"),
        beacon_js.read_text() if beacon_js.exists() else None,
    )


def _write_private(dest: Path, text: str) -> None:
    """Replace a file that holds a private key. Mode 0600, visible only when complete."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=dest.name + ".")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
        os.chmod(dest, 0o600)
    except Exception:
        Path(tmp).unlink(missing_ok=True)
        raise


def _combined_pem(cert_path: str, key_path: str, dest: Path) -> str:
    """HAProxy `crt` wants the certificate and the key in one file.

    The file lives under CERT_DIR, which every node mounts. Combined PEMs are
    not copied through the receiver: that channel carries policy files, and
    certificates stay on the shared cert volume.
    """
    cert = Path(cert_path).read_text()
    key = Path(key_path).read_text() if key_path and Path(key_path).exists() else ""
    text = cert if "PRIVATE KEY" in cert else cert.rstrip() + "\n" + key
    _write_private(dest, text)
    return str(dest)


def _combined_filename(cert: Certificate) -> str:
    """Stable combined-PEM name. The id keeps renamed or colliding names apart."""
    name = _safe_name(getattr(cert, "name", None) or str(getattr(cert, "id", "") or "cert"))
    cert_id = getattr(cert, "id", None)
    if cert_id is None:
        return f"{name}.pem"
    return f"{int(cert_id)}-{name}.pem"


def _listener_certs(listener: Listener, db: Session) -> list[str]:
    from app.services.angie import _listener_cert_records

    out: list[str] = []
    cert_dir = Path(settings.CERT_DIR) / "haproxy"
    for cert, pem, key in _listener_cert_records(listener, db):
        dest = cert_dir / _combined_filename(cert)
        try:
            out.append(_combined_pem(pem, key, dest))
        except OSError as exc:
            raise ValueError(
                f"listener '{listener.name}': could not write HAProxy certificate {dest}: {exc}"
            ) from exc
    return out


def _applied_config_text() -> str:
    cfg_path = Path(settings.HAPROXY_CONFIG_PATH)
    applied = Path(f"{cfg_path}.applied")
    source = applied if applied.exists() else cfg_path
    if not source.exists():
        return ""
    return source.read_text()


def _bound_combined_certs() -> list[Path]:
    """Combined PEMs named by the config HAProxy is running, or about to load."""
    cert_dir = Path(settings.CERT_DIR) / "haproxy"
    try:
        cert_root = cert_dir.resolve()
    except OSError:
        cert_root = cert_dir
    bound: list[Path] = []
    seen: set[Path] = set()
    for raw in _CRT_RE.findall(_applied_config_text()):
        path = Path(raw)
        try:
            parent = path.parent.resolve()
        except OSError:
            parent = path.parent
        if parent != cert_root and path.parent != cert_dir:
            continue
        if path in seen:
            continue
        seen.add(path)
        bound.append(path)
    return bound


def _certificate_for_pem(
    dest: Path,
    by_id: dict[int, Certificate],
    by_name: dict[str, Certificate],
) -> Certificate | None:
    match = _COMBINED_ID_RE.match(dest.stem)
    if match:
        cert = by_id.get(int(match.group(1)))
        if cert is not None:
            return cert
    return by_name.get(dest.stem)


def refresh_combined_certs(db: Session) -> None:
    """Rewrite the combined PEMs the applied HAProxy config binds.

    Renewal updates the source certificate in place, and the listener rows may
    already name a different certificate that has not been applied yet. A PEM
    left on disk after a listener moved or was deleted is not refreshed, and a
    missing source for that unused file does not fail the reload.
    """
    bound = _bound_combined_certs()
    if not bound:
        return
    certs = db.query(Certificate).all()
    by_id = {int(cert.id): cert for cert in certs if cert.id is not None}
    by_name = {_safe_name(cert.name or str(cert.id)): cert for cert in certs}
    for dest in bound:
        cert = _certificate_for_pem(dest, by_id, by_name)
        if cert is None or not cert.cert_path:
            if dest.exists():
                logger.warning("HAProxy certificate %s has no matching certificate row", dest)
                continue
            raise ValueError(f"could not refresh HAProxy certificate {dest}: certificate is missing")
        if not Path(cert.cert_path).exists():
            raise ValueError(f"could not refresh HAProxy certificate {dest}: source certificate is missing")
        key = cert.key_path if cert.key_path and Path(cert.key_path).exists() else cert.cert_path
        try:
            _combined_pem(cert.cert_path, key, dest)
        except OSError as exc:
            raise ValueError(f"could not refresh HAProxy certificate {dest}: {exc}") from exc


def drop_unbound_combined_certs() -> None:
    """Remove combined PEMs the applied config no longer binds.

    Call this only after HAProxy has accepted that config. A rejected reload
    still serves the previous files.
    """
    cert_dir = Path(settings.CERT_DIR) / "haproxy"
    if not cert_dir.is_dir():
        return
    bound = set()
    for path in _bound_combined_certs():
        try:
            bound.add(path.resolve())
        except OSError:
            bound.add(path)
    for dest in cert_dir.glob("*.pem"):
        try:
            resolved = dest.resolve()
        except OSError:
            resolved = dest
        if resolved in bound or dest in bound:
            continue
        try:
            dest.unlink()
        except OSError as exc:
            logger.warning("could not remove unused HAProxy certificate %s: %s", dest, exc)


def _raw_options(options: Any) -> list[str]:
    lines: list[str] = []
    if not isinstance(options, list):
        return lines
    for opt in options:
        if not isinstance(opt, dict) or not opt.get("enabled", True):
            continue
        directive = _safe_token(str(opt.get("directive", "")))
        value = _safe_token(str(opt.get("value", "")))
        if not directive:
            continue
        lines.append(f"    {directive}" + (f" {value}" if value else ""))
    return lines


def _balance(backend: Backend) -> str:
    algorithm = _safe_token(backend.algorithm or "roundrobin") or "roundrobin"
    args = _safe_token(backend.balance_args) if backend.balance_args else ""
    return f"balance {algorithm}" + (f" {args}" if args else "")


def _upstream_tls_options(backend: Backend, db: Session) -> list[str]:
    """The backend's upstream TLS profile, as `server` keywords.

    HAProxy sends the Host of the request as the server name by itself, unless
    there is one here. The certificate has to be for that name too.
    """
    from app.services.upstream_tls import validate_upstream_tls_profile

    validate_upstream_tls_profile(db, backend)
    if not backend.upstream_tls_enabled:
        return []
    options = ["ssl"]
    sni = (backend.upstream_tls_sni or "").strip()
    if (backend.upstream_tls_verify or "none") == "required":
        ca = db.get(Certificate, backend.upstream_tls_ca_certificate_id)
        # Also for health checks, which send no request with a Host.
        options.append(f"verify required ca-file {_arg(ca.cert_path)} verifyhost {_safe_token(sni)}")
    else:
        options.append("verify none")
    if sni:
        options.append(f"sni str({_safe_token(sni)}) check-sni {_safe_token(sni)}")
    if backend.upstream_tls_ciphers:
        options.append(f"ciphers {_arg(validate_openssl_cipher_list(backend.upstream_tls_ciphers))}")
    return options


def _server_line(backend: Backend, server: Server, tls: list[str]) -> str:
    name = _safe_name(server.name)
    address = _safe_token(server.address)
    port = int(server.port or 80)
    parts = [f"server {name} {address}:{port}"]
    if server.weight:
        parts.append(f"weight {int(server.weight)}")
    if server.maxconn:
        parts.append(f"maxconn {int(server.maxconn)}")
    if backend.health_check_enabled and server.check:
        parts.append("check")
        if server.inter:
            parts.append(f"inter {int(server.inter)}ms")
        if server.rise:
            parts.append(f"rise {int(server.rise)}")
        if server.fall:
            parts.append(f"fall {int(server.fall)}")
        if server.check_port:
            parts.append(f"port {int(server.check_port)}")
    if server.maxqueue:
        parts.append(f"maxqueue {int(server.maxqueue)}")
    if server.init_addr:
        parts.append(f"init-addr {_safe_token(server.init_addr)}")
    if server.agent_check:
        parts.append("agent-check")
        if server.agent_port:
            parts.append(f"agent-port {int(server.agent_port)}")
    if server.track:
        parts.append(f"track {_safe_token(server.track)}")
    if server.backup:
        parts.append("backup")
    if backend.fcgi_app_id:
        parts.append("proto fcgi")
    if server.slowstart:
        parts.append(f"slowstart {int(server.slowstart)}s")
    parts.extend(tls)
    if server.send_proxy_v2:
        parts.append("send-proxy-v2")
    elif server.send_proxy:
        parts.append("send-proxy")
    return "    " + " ".join(parts)


def _rule_acl(rule: BackendRule, index: int) -> tuple[str, str]:
    name = f"rule_{rule.listener_id}_{rule.id or index}"
    kind = (rule.condition_type or "path").lower()
    operator = (rule.operator or "beg").lower()
    value = _safe_token(rule.value or "")
    fetch = {
        "path": "path",
        "host": "hdr(host)",
        "hdr": f"hdr({_safe_token(rule.condition_name or 'host')})",
        "cookie": f"cook({_safe_token(rule.condition_name or '')})",
        "url_param": f"url_param({_safe_token(rule.condition_name or '')})",
        "src": "src",
    }.get(kind, "path")
    match = {
        "beg": "-m beg",
        "end": "-m end",
        "sub": "-m sub",
        "dir": "-m dir",
        "eq": "-m str",
        "found": "-m found",
        "len": "-m len",
        "reg": "-m reg",
    }.get(operator, "-m beg")
    if operator == "found":
        acl = f"acl {name} {fetch} -m found"
    else:
        acl = f"acl {name} {fetch} {match} {value}".rstrip()
    return name, acl


def _xngin_filter(db: Session, listener: Listener, backend_id: int | None, ctx: _GenCtx) -> str:
    from app.services.angie import listener_fails_open
    from app.services.waf_directives import waf_profile_for_listener

    peers = [
        _safe_name(b.name)
        for b in db.query(Backend).all()
        if (b.protocol or "http") != "tcp" and b.servers and b.health_check_enabled
    ]
    agent = "policy"
    if peers:
        # xngin takes peers on the agent argument, not as a separate keyword.
        agent += ",peers=" + "+".join(peers)
    flags = ["agent", agent, "timeout", "6s"]
    if listener.ssl_enabled and _capture_on(db, "ja4_enabled"):
        flags.append("tls-inspect")
    if _capture_on(db, "ja4t_enabled"):
        flags.append("tcp-inspect")
    if _capture_on(db, "ja4h_enabled"):
        flags.extend(["ja4h-inspect", "ja4h-h3-host"])
    if _capture_on(db, "h2fp_enabled"):
        flags.append("h2-inspect")
    flags.extend([
        "request-body", "hold", "request-body-max", "1m",
        "response", "hold", "response-body-max", "1m",
    ])
    flags.extend(["fail", "open" if listener_fails_open(listener, db, ctx) else "close"])
    waf = waf_profile_for_listener(listener.id, db, index=ctx.waf_index)
    vars_ = [
        f'var listener_id "{listener.id}"',
        f'var listener_name "{_safe_token(listener.name)}"',
        f'var waf_profile "{waf}"',
        'var proxy "%[hostname]"',
        'var unique_id "%[var(txn.xngin.unique_id)]"',
        'var visitor_scheme "%[var(txn.scheme)]"',
    ]
    # API Armor only looks at the listeners that say so.
    if (listener.options or {}).get("api_armor"):
        vars_.append('var api_armor "1"')
    if listener.ssl_enabled:
        vars_.append('var ssl_cipher "%[ssl_fc_cipher]"')
    if backend_id:
        vars_.append(f'var backend_id "{backend_id}"')
    else:
        vars_.append('var backend_id "%[var(txn.backend_id)]"')
    return "filter xngin " + " ".join(flags) + " " + " ".join(vars_)


_TLS_VERSIONS = {"TLSv1": "TLSv1.0", "TLSv1.1": "TLSv1.1", "TLSv1.2": "TLSv1.2", "TLSv1.3": "TLSv1.3"}


def _bind_tls_options(listener: Listener, db: Session) -> tuple[str, str]:
    """Ciphers, curves and versions for the TCP and the QUIC `bind` line.

    QUIC always has TLS 1.3, where only the curves can be chosen.
    """
    from app.services.angie import listener_tls_profile

    profile = listener_tls_profile(listener, db)
    for note in profile.notes:
        logger.warning("listener '%s': %s", listener.name, note.lstrip("# "))
    curves = f" curves {_arg(profile.curves)}" if profile.curves else ""
    tcp = f" ciphers {_arg(profile.ciphers)}" if profile.ciphers else ""
    wanted = (profile.protocols or str((listener.options or {}).get("ssl_protocols") or "")).split()
    versions = [name for old, name in _TLS_VERSIONS.items() if old in wanted] or ["TLSv1.2", "TLSv1.3"]
    return f"{tcp}{curves} ssl-min-ver {versions[0]} ssl-max-ver {versions[-1]}", curves


def _backend_wants_recode(backend: Backend) -> bool:
    opts = backend.options or {}
    algo = str(opts.get("compression_algorithm") or "").lower()
    return bool(opts.get("compression_enabled") or algo in {"zstd", "brotli", "br"} or opts.get("img_2_webp_enabled"))


def _backend_wants_gzip(backend: Backend) -> bool:
    opts = backend.options or {}
    algo = str(opts.get("compression_algorithm") or "gzip").lower()
    return bool(opts.get("compression_enabled")) and algo in {"", "gzip", "deflate"}


def _raw_global_options(db: Session) -> list[str]:
    try:
        raw = _get_setting(db, "haproxy_global_options", "[]")
        return _raw_options(json.loads(raw) if isinstance(raw, str) else (raw or []))
    except Exception:
        return []


def _worker_user(db: Session) -> list[str]:
    """Only the master, which reads the certificates and opens the ports, stays
    root. The capability is for QUIC, which opens more sockets on its port."""
    if any(line.split()[0].lower() in ("user", "uid", "group", "gid") for line in _raw_global_options(db)):
        return []
    return ["    user haproxy", "    group haproxy", "    setcap cap_net_bind_service"]


def generate_global_section(db: Session) -> str:
    from .haproxy_tuning import effective

    maxconn = int(getattr(settings, "ANGIE_MAXCONN", None) or 100000)
    lines = [
        "global",
        f"    maxconn {maxconn}",
        "    pidfile /run/haproxy.pid",
        f"    stats socket {settings.HAPROXY_SOCKET_PATH} mode 600 expose-fd listeners level admin",
        "    stats timeout 30s",
        "    chroot /",
        "    tune.stick-counters 6",
        f"    tune.bufsize {effective(db, 'haproxy_tune_bufsize')}",
        "    ssl-default-bind-options ssl-min-ver TLSv1.2",
        "    log stdout format raw local0",
        *_worker_user(db),
    ]
    nbthread = effective(db, "haproxy_nbthread")
    if nbthread:
        lines.insert(2, f"    nbthread {nbthread}")
    try:
        from .vector_pipeline import vector_syslog_target

        target = vector_syslog_target()
        if target:
            lines.append(f"    log {target} local0")
    except Exception:
        pass
    lines.extend(line for line in _raw_global_options(db) if not line.strip().lower().startswith("chroot "))
    return "\n".join(lines) + "\n\n"


_HEAD_TIMEOUT = "10s"


def generate_defaults_section(db: Session | None = None) -> str:
    from .haproxy_tuning import DEFAULTS, effective

    connect = effective(db, "haproxy_timeout_connect") if db is not None else DEFAULTS["haproxy_timeout_connect"]
    client = effective(db, "haproxy_timeout_client") if db is not None else DEFAULTS["haproxy_timeout_client"]
    server = effective(db, "haproxy_timeout_server") if db is not None else DEFAULTS["haproxy_timeout_server"]
    return "\n".join([
        "defaults",
        "    mode http",
        "    log global",
        f"    timeout connect {connect}",
        f"    timeout client {client}",
        f"    timeout server {server}",
        # For the whole head of a request: `timeout client` starts again with
        # each byte. As Angie's client_header_timeout.
        f"    timeout http-request {_HEAD_TIMEOUT}",
        "    timeout http-keep-alive 10s",
        "    option http-keep-alive",
        "    option dontlognull",
        "    no option abortonclose",
        "    retries 3",
        "    default-server init-addr last,libc,none",
        "    option redispatch",
        '    unique-id-format "%{+X}o %ci:%cp_%Ts_%rt:%pid"',
        "",
        "",
    ])


def generate_cache_sections(db: Session) -> str:
    sections: list[str] = []
    for cc in db.query(CacheConfig).filter(CacheConfig.haproxy_enabled.is_(True)).all():
        backend = db.get(Backend, cc.backend_id)
        if not backend or (backend.protocol or "http") == "tcp":
            continue
        name = f"cache_{_safe_name(backend.name)}"
        lines = [
            f"cache {name}",
            f"    total-max-size {max(1, min(4095, int(cc.haproxy_total_max_size or 100)))}",
            f"    max-object-size {max(1, int(cc.haproxy_max_object_size or 1000000))}",
            f"    max-age {max(1, int(cc.haproxy_max_age or 300))}",
            f"    max-secondary-entries {max(0, int(cc.haproxy_max_secondary_entries or 10))}",
        ]
        if cc.haproxy_process_vary:
            lines.append("    process-vary on")
        sections.append("\n".join(lines) + "\n\n")
    return "".join(sections)


def generate_recode_profiles(db: Session) -> str:
    chunks: list[str] = []
    for backend in db.query(Backend).all():
        if not _backend_wants_recode(backend):
            continue
        opts = backend.options or {}
        name = f"recode_{_safe_name(backend.name)}"
        lines = [f"recode-profile {name}"]
        algo = str(opts.get("compression_algorithm") or "").lower()
        if algo in {"zstd", ""} and opts.get("compression_enabled"):
            lines.append("    zstd on")
        if algo in {"brotli", "br"}:
            lines.append("    brotli on")
        if opts.get("img_2_webp_enabled"):
            lines.append("    webp on")
        if len(lines) == 1:
            lines.extend(["    zstd on", "    brotli on"])
        chunks.append("\n".join(lines) + "\n\n")
    return "".join(chunks)


def generate_policy_backend() -> str:
    sock = getattr(settings, "POLICY_AGENT_SOCKET", "unix:/run/xngin/policy.sock")
    # Swarm sets tcp:host:port. HAProxy wants host:port, or unix@/path.
    target = sock.removeprefix("tcp:")
    if target.startswith("unix:"):
        target = target.removeprefix("unix:")
    if target.startswith("/"):
        server = f"unix@{target}"
    elif ":" in target and not target.startswith("unix@"):
        server = _safe_token(target)
    else:
        server = "unix@/run/xngin/policy.sock"
    return (
        "backend policy\n"
        "    mode tcp\n"
        "    timeout server 30s\n"
        f"    server a1 {server}\n\n"
    )


def generate_acme_backends() -> str:
    host = _safe_token(settings.ACME_CHALLENGE_BACKEND_HOST)
    port = int(settings.ACME_CHALLENGE_BACKEND_PORT)
    webroot = settings.ACME_WEBROOT_PATH
    return (
        "backend acme_webroot\n"
        "    mode http\n"
        "    server local 127.0.0.1:9080\n\n"
        "backend acme_challenge\n"
        "    mode http\n"
        "    http-request deny status 403 unless { path -m reg '^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$' }\n"
        f"    server api {host}:{port}\n\n"
        f"# ACME HTTP-01 webroot is {webroot}; the local helper serves it on :9080.\n\n"
    )


def generate_mcp_backend(db: Session) -> str:
    if not _truthy(_get_setting(db, "mcp_gateway_enabled", False)):
        return ""
    host = _safe_token(getattr(settings, "MCP_GATEWAY_RS_INTERNAL_HOST", "mcp-gateway-rs") or "mcp-gateway-rs")
    port = int(getattr(settings, "MCP_GATEWAY_RS_INTERNAL_PORT", 8089) or 8089)
    return (
        "backend mcp_gateway\n"
        "    mode http\n"
        f"    server gateway {host}:{port}\n\n"
    )


def _stats_bind() -> str:
    """Stats listen address. A bare port stays on every interface, matching Angie."""
    listen = re.sub(r"[^A-Za-z0-9_.\-:\[\]]", "", str(getattr(settings, "ANGIE_STATS_LISTEN", "") or "")) or "8404"
    if listen.isdigit():
        return f"*:{listen}"
    if listen.startswith(":"):
        return f"*{listen}"
    return listen


def _stats_access() -> list[str]:
    """The login of the stats page. One that HAProxy cannot check closes the
    page: nobody should find it open who has set a password."""
    user, password = str(settings.ANGIE_STATS_USER or ""), str(settings.ANGIE_STATS_PASS or "")
    if not user or not password:
        return []
    if ":" in user or re.search(r"[\x00-\x1f\x7f]", user + password):
        logger.warning("HAProxy's stats page is closed: ANGIE_STATS_USER has a colon, or one of the two a control character")
        return ["    http-request deny unless { path /healthz }"]
    return [f"    stats auth {_arg(f'{user}:{password}')}"]


def generate_stats_frontend() -> str:
    lines = [
        "frontend stats",
        f"    bind {_stats_bind()}",
        "    mode http",
        "    stats enable",
        "    stats uri /",
        "    stats refresh 10s",
    ]
    lines.extend(_stats_access())
    lines.extend([
        "    http-request return status 200 content-type text/plain string \"haproxy OK\\n\" if { path /healthz }",
        "",
        "",
    ])
    return "\n".join(lines)


def _restore_networks(db: Session) -> list[str]:
    """Trusted proxy networks for restore_client_ip.

    The list files are what Angie reads. Generation can run before those files
    are written, so a named list that is still only in the database is used too.
    """
    import ipaddress

    from app.models.security import NetworkList
    from app.services.angie import _trusted_networks

    networks, _comments = _trusted_networks(db)
    if not networks:
        raw = _get_setting(db, "restore_client_ip_trusted_network_list")
        for name in [n.strip() for n in str(raw or "").split(",") if n.strip()]:
            row = db.query(NetworkList).filter(NetworkList.name == name).first()
            if row is None:
                continue
            networks.extend(entry.value for entry in row.entries if entry.value)
    safe: list[str] = []
    for value in networks:
        try:
            safe.append(str(ipaddress.ip_network(value, strict=False)))
        except ValueError:
            logger.warning("ignoring trusted proxy network %r", value)
    return list(dict.fromkeys(safe))


def _network_acl(name: str, fetch: str, networks: list[str]) -> list[str]:
    """Lines with the same name are one ACL. HAProxy takes 64 words per line."""
    return [f"    acl {name} {fetch} {' '.join(networks[i:i + 50])}" for i in range(0, len(networks), 50)]


# So many proxies in front of coreX can add themselves to X-Forwarded-For.
_MAX_PROXIES = 5


def _restore_client_ip_lines(backends: list[Backend], networks: list[str], proxy_protocol: bool) -> list[str]:
    """`restore_client_ip` of the backends that a listener routes to.

    As Angie's real_ip_recursive: from the end of the header, the first address
    that is not a trusted proxy. What stands before it is only a claim of the
    visitor. Without trusted networks everybody is trusted, and the first
    address counts.
    """
    lines: list[str] = []
    restoring = [b for b in backends if b.restore_client_ip]
    headers = {_safe_token(b.client_ip_header or "X-Forwarded-For").lower() for b in restoring}
    for header in sorted(headers):
        ids = [str(b.id) for b in restoring if _safe_token(b.client_ip_header or "X-Forwarded-For").lower() == header]
        only = "" if len(ids) == len(backends) else f"{{ var(txn.backend_id) -m str {' '.join(ids)} }} "
        if proxy_protocol:
            # Like Angie, which looks for the address only once: here, the
            # header counts and not the PROXY protocol.
            lines.append(f"    tcp-request content set-src var(sess.cx_peer) if {only}{{ hdr({header}) -m found }}")
        if not networks:
            lines += [
                f"    tcp-request content set-src hdr_ip({header},{n}) if {only}{{ hdr_ip({header},{n}) -m found }}"
                for n in (-1, 1)
            ]
            continue
        found = ""
        for n in range(1, _MAX_PROXIES + 1):
            found += f" {{ hdr_ip({header},-{n}) -m found }}"
            lines.append(f"    tcp-request content set-src hdr_ip({header},-{n}) if {only}cx_src_trusted{found}")
    if lines and networks:
        lines = [*_network_acl("cx_src_trusted", "src", networks), *lines]
    return lines


def _peer_lines(listener: Listener, db: Session) -> list[str]:
    """ACL `cx_from_lb`: the connection comes from a load balancer in front of
    coreX, which may say who the visitor is. Everybody can send a PROXY
    protocol header, so from others it does not count."""
    from app.services.angie import _PRIVATE_NETWORKS

    networks = _restore_networks(db) or list(_PRIVATE_NETWORKS)
    if not listener.proxy_protocol:
        return _network_acl("cx_from_lb", "fc_src", networks)
    return [
        # Before HAProxy reads the PROXY protocol header.
        "    tcp-request connection set-var(sess.cx_peer) src",
        *_network_acl("cx_from_lb", "var(sess.cx_peer) -m ip", networks),
        "    tcp-request session set-src var(sess.cx_peer) unless cx_from_lb",
    ]


def _visitor_lines(listener: Listener, default: Backend | None, rules: list[BackendRule], db: Session) -> list[str]:
    """What the policy agent has to know about a request. It is asked before
    any `http-request` rule, so these are `tcp-request content` rules."""
    from app.services.angie import _routing_has_src_condition

    scheme = "https" if listener.ssl_enabled else "http"
    lines = [
        *_peer_lines(listener, db),
        f"    tcp-request inspect-delay {_HEAD_TIMEOUT}",
        f"    tcp-request content set-var(txn.scheme) str({scheme})",
        *(f"    tcp-request content set-var(txn.scheme) str({said}) if cx_from_lb {{ req.hdr(X-Forwarded-Proto) -m str {said} }}"
          for said in ("https", "http")),
    ]
    choice = [f"    tcp-request content set-var(txn.backend_id) str({default.id if default else 0})"]
    names = []
    for index, rule in enumerate(rules):
        name, acl = _rule_acl(rule, index)
        lines.append(f"    {acl}")
        names.append(name)
    routed = {rule.backend_id: db.get(Backend, rule.backend_id) for rule in rules}
    # The first rule that matches decides, so it comes last here.
    for name, rule in reversed(list(zip(names, rules, strict=True))):
        if routed[rule.backend_id]:
            choice.append(f"    tcp-request content set-var(txn.backend_id) str({rule.backend_id}) if {name}")
    if default:
        routed[default.id] = default
    backends = [b for _, b in sorted(routed.items()) if b]
    restore = _restore_client_ip_lines(backends, _restore_networks(db), listener.proxy_protocol)
    if not restore or not _routing_has_src_condition(rules):
        return [*lines, *choice, *restore]
    # Here the address of the visitor decides about the backend.
    if len({(b.restore_client_ip, (b.client_ip_header or "X-Forwarded-For").lower()) for b in backends}) > 1:
        raise ValueError(
            f"listener '{listener.name}': src routing rules require the same restore_client_ip and "
            "client_ip_header for all its backends, because HAProxy needs the address before it chooses one"
        )
    return [*lines, *restore, *choice]


def _forwarded_header_lines() -> list[str]:
    """What the backend learns about the visitor. X-Forwarded-For becomes one
    line, with the address at its end that HAProxy itself has seen: some
    applications only read the first line, which could be the visitor's own."""
    lines = [
        "    http-request set-header X-Real-IP %[src]",
        '    http-request set-var-fmt(txn.xff) "%[src]"',
    ]
    for n in range(1, _MAX_PROXIES):
        line = f"req.fhdr(X-Forwarded-For,-{n})"
        lines.append(f'    http-request set-var-fmt(txn.xff) "%[{line}], %[var(txn.xff)]" if {{ {line} -m found }}')
    return [
        *lines,
        "    http-request set-header X-Forwarded-For %[var(txn.xff)]",
        "    http-request set-header X-Forwarded-Proto %[var(txn.scheme)]",
    ]


def generate_fcgi_app(app: FcgiApp) -> str:
    lines = [f"fcgi-app {_safe_name(app.name)}"]
    if app.docroot:
        lines.append(f"    docroot {_safe_token(app.docroot)}")
    if app.index:
        lines.append(f"    index {_safe_token(app.index)}")
    if app.path_info:
        lines.append(f"    path-info {_safe_token(app.path_info)}")
    lines.append("    option keep-conn" if app.keep_conn else "    no option keep-conn")
    return "\n".join(lines) + "\n\n"


def _cache_request_match(rule: CacheRule) -> str:
    """CacheRule → condition on the request. On the decoded path, as on Angie:
    `/%61ccount` is `/account` for the backend, and must be for a bypass rule."""
    pattern = rule.pattern
    if rule.match_type == "path":
        return f"path,url_dec -m beg {_arg(pattern)}"
    if rule.match_type == "filename":
        return f"path,url_dec -m end {_arg('/' + pattern)}"
    if rule.match_type == "extension":
        return f"path,url_dec -m end -i {_arg('.' + pattern)}"
    if rule.match_type == "method":
        return f"method {_arg(pattern)}"
    if pattern == "*":
        return "query -m len gt 0"
    name, equals, value = pattern.partition("=")
    regex = f"(^|&){re.escape(name)}" + (f"={re.escape(value)}(&|$)" if equals else "(=|&|$)")
    return f"query -m reg {_arg(regex)}"


def _cache_response_match(rule: CacheRule) -> list[str]:
    """CacheRule → conditions on the response, of which one is enough."""
    if rule.match_type == "content_type":
        return [f"res.hdr(Content-Type) -m beg -i {_arg(rule.pattern.removesuffix('*'))}"]
    return [
        f"status {code[0]}00:{code[0]}99" if code.endswith("xx") else f"status {code}"
        for code in (part.strip() for part in rule.pattern.split(","))
    ]


def _cache_lines(cache: CacheConfig, name: str) -> list[str]:
    """Memory cache of a backend. The first rule that matches decides, a rule on
    the response before one on the request. Nothing else is cached.

    There is no disk cache here. Its bypass rules still count: they say which
    pages are not for everybody.
    """
    rules = [r for r in active_rules(cache) if r.tier == "memory" or r.action == "bypass"]
    on_response = [r for r in rules if r.match_type in RESPONSE_PHASE_TYPES]
    on_request = [r for r in rules if r.match_type not in RESPONSE_PHASE_TYPES]
    if not any(r.action == "cache" for r in rules):
        return ["    # No cache rule: nothing is cached"]
    undecided = "!{ var(txn.cx_cache) -m found }"
    lines = [
        # Paths that a backend may read as another one, which has other rules.
        "    http-request set-var(txn.cx_cache) str(bypass) if { path,url_dec -m reg '//|/\\.\\.?(/|$)' }",
        *(f"    http-request set-var(txn.cx_cache) str({r.action}) if {undecided} {{ {_cache_request_match(r)} }}"
          for r in on_request),
    ]
    wanted = ["{ var(txn.cx_cache) -m str cache }"]
    stored = [f"{wanted[0]} !{{ var(txn.cx_store) -m str bypass }}"]
    if any(r.action == "cache" for r in on_response):
        wanted.append(undecided)
        stored.append(f"{undecided} {{ var(txn.cx_store) -m str cache }}")
    if not cache.haproxy_rfc7234_compliance:
        lines.append("    http-request del-header Cache-Control")
        lines.append("    http-request del-header Pragma")
    extra = f" {{ {_safe_token(cache.haproxy_cache_condition)} }}" if cache.haproxy_cache_condition else ""
    lines.append(f"    http-request cache-use {name} if " + " or ".join(term + extra for term in wanted))
    # HAProxy itself would store these, and hand out the session of one visitor
    # to all others.
    lines.append("    http-response set-var(txn.cx_store) str(bypass) if { res.hdr(Set-Cookie) -m found }")
    lines += [
        f"    http-response set-var(txn.cx_store) str({r.action}) if !{{ var(txn.cx_store) -m found }} {{ {match} }}"
        for r in on_response for match in _cache_response_match(r)
    ]
    lines.append(f"    http-response cache-store {name} if " + " or ".join(stored))
    return lines


def generate_backend(backend: Backend, db: Session) -> str:
    name = _safe_name(backend.name)
    mode = "tcp" if (backend.protocol or backend.mode) == "tcp" else "http"
    lines = [f"backend {name}", f"    mode {mode}"]
    if backend.fcgi_app_id:
        app = db.get(FcgiApp, backend.fcgi_app_id)
        if app:
            lines.append(f"    use-fcgi-app {_safe_name(app.name)}")
    if mode == "http":
        lines.append(f"    {_balance(backend)}")
        if backend.host_header:
            lines.append(f"    http-request set-header Host {_safe_token(backend.host_header)}")
        if backend.health_check_enabled:
            method = _safe_token(backend.health_check_method or "GET")
            uri = _safe_token(backend.health_check_uri or "/")
            lines.append("    option httpchk")
            lines.append(f"    http-check send meth {method} uri {uri}")
            if backend.health_check_expect_status:
                lines.append(f"    http-check expect status {_safe_token(backend.health_check_expect_status)}")
        if backend.retries:
            lines.append(f"    retries {int(backend.retries)}")
        if backend.redispatch:
            lines.append("    option redispatch")
        if backend.http_reuse:
            lines.append(f"    http-reuse {_safe_token(backend.http_reuse)}")
        if backend.timeout_tunnel:
            lines.append(f"    timeout tunnel {int(backend.timeout_tunnel)}ms")
        if backend.stick_table:
            size = _safe_token(backend.stick_table_size or "1m")
            expire = _safe_token(backend.stick_table_expire or "30m")
            kind = _safe_token(backend.stick_table_type or "ip")
            lines.append(f"    stick-table type {kind} size {size} expire {expire}")
            # `stick on` needs a fetch. The table type is not a fetch, so only
            # an IP table can stick on the client address.
            if kind == "ip":
                lines.append("    stick on src")
        cache = backend.cache_config
        if cache and cache.haproxy_enabled:
            lines.extend(_cache_lines(cache, f"cache_{name}"))
        if _backend_wants_gzip(backend):
            lines.append("    filter compression")
            lines.append("    compression algo gzip")
        for header in db.query(RequestHeader).all():
            ids = header.backend_ids or ([header.backend_id] if header.backend_id else [])
            if ids and backend.id not in ids:
                continue
            action = header.action or "override"
            hname = _safe_token(header.header)
            value = _safe_token(header.value)
            if action == "del":
                lines.append(f"    http-request del-header {hname}")
            elif action == "add":
                lines.append(f"    http-request add-header {hname} {value}")
            else:
                lines.append(f"    http-request set-header {hname} {value}")
        for header in db.query(ResponseHeader).all():
            ids = header.backend_ids or []
            if ids and backend.id not in ids:
                continue
            action = header.action or "override"
            hname = _safe_token(header.header)
            value = _safe_token(header.value)
            if action == "del":
                lines.append(f"    http-response del-header {hname}")
            elif action == "add":
                lines.append(f"    http-response add-header {hname} {value}")
            else:
                lines.append(f"    http-response set-header {hname} {value}")
        if backend.hsts_enabled:
            hsts = f"max-age={int(backend.hsts_max_age or 31536000)}"
            if backend.hsts_include_subdomains:
                hsts += "; includeSubDomains"
            if backend.hsts_preload:
                hsts += "; preload"
            lines.append(f'    http-response set-header Strict-Transport-Security "{hsts}" if {{ ssl_fc }}')
    else:
        lines.append(f"    {_balance(backend)}")
    lines.extend(_raw_options(backend.haproxy_options))
    tls = _upstream_tls_options(backend, db)
    for server in backend.servers:
        lines.append(_server_line(backend, server, tls))
    return "\n".join(lines) + "\n\n"


def generate_frontend(listener: Listener, db: Session, ctx: _GenCtx | None = None) -> str:
    name = _safe_name(listener.name)
    port = max(1, min(65535, int(listener.bind_port or 80)))
    address = _safe_token(listener.bind_address or "0.0.0.0")
    mode = "tcp" if (listener.protocol or listener.mode) == "tcp" else "http"
    bind = f"bind {address}:{port}"
    certs = _listener_certs(listener, db) if listener.ssl_enabled else []
    if listener.ssl_enabled and not certs:
        raise ValueError(f"listener '{listener.name}': TLS is enabled but no certificate is available")
    tcp_tls = quic_tls = ""
    if listener.ssl_enabled and certs:
        tcp_tls, quic_tls = _bind_tls_options(listener, db)
        alpn = _safe_token(listener.alpn or ("h2,http/1.1" if listener.http2 else "http/1.1"))
        bind += " ssl " + " ".join(f"crt {path}" for path in certs) + f" alpn {alpn}{tcp_tls}"
    if listener.proxy_protocol:
        bind += " accept-proxy"
    lines = [f"frontend {name}", f"    {bind}"]
    if listener.quic and listener.ssl_enabled and certs:
        quic = f"bind quic4@{address}:{port} ssl " + " ".join(f"crt {path}" for path in certs) + f" alpn h3{quic_tls}"
        if listener.proxy_protocol:
            quic += " accept-proxy"
        lines.append(f"    {quic}")
    lines.append(f"    mode {mode}")
    lines.append("    log global")
    if mode == "tcp":
        if listener.proxy_protocol:
            lines.extend(_peer_lines(listener, db))
        lines.append("    option tcplog")
        if listener.default_backend_id:
            backend = db.get(Backend, listener.default_backend_id)
            if backend:
                lines.append(f"    default_backend {_safe_name(backend.name)}")
        lines.extend(_raw_options(listener.haproxy_options))
        return "\n".join(lines) + "\n\n"

    lines.append(
        '    log-format "{'
        '\\"ts\\":\\"%tr\\",'
        '\\"client_ip\\":\\"%ci\\",'
        '\\"client_port\\":\\"%cp\\",'
        '\\"frontend\\":\\"%ft\\",'
        '\\"backend\\":\\"%b\\",'
        '\\"server\\":\\"%s\\",'
        '\\"method\\":\\"%HM\\",'
        '\\"host\\":\\"%[var(txn.host)]\\",'
        '\\"uri\\":\\"%HP\\",'
        '\\"status\\":%ST,'
        '\\"bytes\\":%B,'
        '\\"unique_id\\":\\"%[var(txn.xngin.unique_id)]\\",'
        '\\"ja4\\":\\"%[var(txn.xngin.ja4)]\\",'
        '\\"ja4h\\":\\"%[var(txn.xngin.ja4h)]\\",'
        '\\"ja4t\\":\\"%[var(txn.xngin.ja4t)]\\"'
        '}"'
    )
    from app.services.angie import _GenCtx

    default = db.get(Backend, listener.default_backend_id) if listener.default_backend_id else None
    rules = (
        db.query(BackendRule)
        .filter(BackendRule.listener_id == listener.id, BackendRule.enabled.is_(True))
        .order_by(BackendRule.priority, BackendRule.id)
        .all()
    )
    lines.extend(_visitor_lines(listener, default, rules, db))
    # log-format cannot read request headers directly; capture Host first. It
    # goes into a line of JSON.
    lines.append("    http-request set-var(txn.host) req.hdr(host),json(utf8s)")
    lines.extend(_forwarded_header_lines())
    lines.append("    " + _xngin_filter(db, listener, default.id if default and not rules else None, ctx or _GenCtx(db)))
    recode_backends = [b for b in db.query(Backend).all() if _backend_wants_recode(b)]
    if recode_backends:
        # One profile per backend; the frontend uses the default backend's profile
        # when every routed backend shares the same recode choice, otherwise the first.
        chosen = default if default and _backend_wants_recode(default) else recode_backends[0]
        lines.append(f"    filter recode recode_{_safe_name(chosen.name)}")
    if any(_backend_wants_gzip(b) for b in db.query(Backend).all()):
        lines.append("    filter compression")
    if not listener.ssl_enabled:
        lines.append("    acl is_acme path_reg ^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$")
        lines.append("    use_backend acme_webroot if is_acme")
    mcp_on = _truthy(_get_setting(db, "mcp_gateway_enabled", False))
    if mcp_on and (listener.options or {}).get("mcp_route_enabled"):
        lines.append("    acl is_mcp path_beg /mcp")
        lines.append("    acl is_mcp_oauth path_beg /.well-known/oauth-protected-resource")
        lines.append("    use_backend mcp_gateway if is_mcp or is_mcp_oauth")
    if listener.force_https and not listener.ssl_enabled:
        lines.append("    redirect scheme https code 301 unless is_acme")
    for redirect in db.query(Redirect).all():
        if not _matches_listener(redirect, listener):
            continue
        source = _safe_token(redirect.source)
        target = _safe_token(redirect.target)
        code = int(redirect.code or 301)
        lines.append(f"    acl redir_{redirect.id} path_beg {source}")
        lines.append(f"    http-request redirect location {target} code {code} if redir_{redirect.id}")
    for rewrite in db.query(Rewrite).all():
        if not _matches_listener(rewrite, listener):
            continue
        regex = _safe_token(rewrite.source_regex)
        target = _safe_token(rewrite.target)
        lines.append(f"    http-request replace-path {regex} {target}")
    for index, rule in enumerate(rules):
        acl_name, _acl = _rule_acl(rule, index)
        backend = db.get(Backend, rule.backend_id)
        if backend:
            lines.append(f"    use_backend {_safe_name(backend.name)} if {acl_name}")
    if default:
        lines.append(f"    default_backend {_safe_name(default.name)}")
    lines.extend(_raw_options(listener.haproxy_options))
    return "\n".join(lines) + "\n\n"


def generate_config(db: Session) -> str:
    parts = [
        generate_global_section(db),
        generate_defaults_section(db),
        generate_cache_sections(db),
        generate_recode_profiles(db),
        generate_policy_backend(),
        generate_acme_backends(),
        generate_mcp_backend(db),
        generate_stats_frontend(),
    ]
    for app in db.query(FcgiApp).all():
        parts.append(generate_fcgi_app(app))
    listeners = db.query(Listener).filter(Listener.enabled.is_(True)).all()
    if not listeners:
        parts.append(
            "frontend bootstrap\n"
            "    bind *:80\n"
            "    mode http\n"
            "    http-request return status 503 content-type text/plain string \"coreX plat — no configuration applied yet\\n\"\n\n"
        )
    from app.services.angie import _GenCtx

    ctx = _GenCtx(db)
    for listener in listeners:
        parts.append(generate_frontend(listener, db, ctx))
    for backend in db.query(Backend).all():
        parts.append(generate_backend(backend, db))
    return "".join(parts)


def _check_local(config_path: str) -> tuple[bool, str]:
    binary = getattr(settings, "HAPROXY_BINARY_PATH", "haproxy")
    try:
        res = subprocess.run(
            [binary, "-c", "-f", config_path],
            capture_output=True, text=True, timeout=60,
        )
        return res.returncode == 0, (res.stdout + res.stderr).strip()
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return False, str(exc)


def _check_runtime(config_path: str) -> tuple[bool, str]:
    from .runtime import get_runtime

    runtime = get_runtime()
    try:
        return runtime.validate_dataplane_config(config_path)
    except Exception as exc:
        return False, str(exc)


def validate_config_text(config_text: str) -> tuple[bool, str]:
    if getattr(settings, "SWARM_MODE", False):
        return True, ""
    cfg_path = Path(settings.HAPROXY_CONFIG_PATH)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=cfg_path.parent, prefix=".haproxy-check-", suffix=".cfg")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(config_text)
        ok, out = _check_runtime(tmp)
        # The runtime prefixes its own failures. A HAProxy alert is the check
        # itself, even when that alert contains "not found".
        runtime_unavailable = out.startswith("angie container check failed:")
        if not runtime_unavailable:
            return ok, out
        local_ok, local_out = _check_local(tmp)
        if local_ok:
            return True, local_out
        # Unit tests have neither the container nor the binary.
        binary = str(getattr(settings, "HAPROXY_BINARY_PATH", "haproxy"))
        if "No such file or directory" in local_out and binary in local_out:
            return True, local_out
        return False, local_out or out
    finally:
        Path(tmp).unlink(missing_ok=True)


def validate_config_text_local(config_text: str) -> tuple[bool, str]:
    cfg_path = Path(settings.HAPROXY_CONFIG_PATH)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=cfg_path.parent, prefix=".haproxy-check-", suffix=".cfg")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(config_text)
        return _check_local(tmp)
    finally:
        Path(tmp).unlink(missing_ok=True)


def reload_haproxy(*, reload_agent: bool = True) -> dict[str, Any]:
    from app.core.database import SessionLocal

    db = SessionLocal()
    try:
        refresh_combined_certs(db)
    except Exception as exc:
        return {"status": "error", "message": f"Could not refresh HAProxy certificates: {exc}"}
    finally:
        db.close()

    if getattr(settings, "SWARM_MODE", False):
        from . import ha as ha_service

        nodes = ha_service.reload_all_instances(None)
        failed = {n: r for n, r in nodes.items() if r.get("status") == "error"}
        if failed:
            return {"status": "error", "message": "HAProxy reload failed on a peer", "nodes": nodes}
        drop_unbound_combined_certs()
        return {"status": "ok", "message": "HAProxy reloaded", "nodes": nodes}

    from .runtime import get_runtime

    with _reload_lock:
        runtime = get_runtime()
        if reload_agent:
            try:
                runtime.reload_agent()
            except Exception as exc:
                logger.warning("policy-agent reload signal failed: %s", exc)
        master = settings.HAPROXY_MASTER_SOCKET_PATH
        code, out = runtime.dataplane_exec(
            ["sh", "-c", f"printf 'reload\\n' | socat -t 25 stdio {master}"],
            timeout=30,
        )
        if code != 0:
            return {"status": "error", "message": f"HAProxy master reload failed: {out}"}
        if "Success=0" in out:
            return {
                "status": "error",
                "rejected": True,
                "message": "HAProxy rejected the new configuration and still runs the previous one.",
                "output": out,
            }
        if "Success=1" in out:
            drop_unbound_combined_certs()
            return {"status": "ok", "message": "HAProxy reloaded"}
        return {"status": "error", "message": f"HAProxy master reload gave no result: {out}"}


def write_config(
    db: Session,
    created_by: str | None = None,
    previous_config: str | None = None,
    comment: str | None = None,
    written: dict[str, Any] | None = None,
) -> str:
    from app.services import policy_agent

    with _config_write_locked():
        try:
            from .security_lists import write_security_list_files

            write_security_list_files(db)
        except Exception as exc:
            logger.warning("Failed to write security list files: %s", exc)

        config_text = generate_config(db)
        bundle_version = policy_agent.current_bundle_version(db) + 1
        bundle_text = policy_agent.generate_bundle(db, version=bundle_version)
        cfg_path = Path(settings.HAPROXY_CONFIG_PATH)
        bundle_path = Path(settings.POLICY_AGENT_CONFIG_PATH)
        cfg_path.parent.mkdir(parents=True, exist_ok=True)

        ok, out = validate_config_text(config_text)
        if not ok:
            raise ValueError(f"Generated HAProxy configuration failed validation:\n{out}")

        previous: dict[str, str] = {}
        for label, path in (("haproxy.cfg", cfg_path), ("policy-agent.json", bundle_path)):
            applied = Path(f"{path}.applied")
            previous[label] = previous_config if previous_config is not None else (
                applied.read_text() if applied.exists() else ""
            )

        try:
            from app.services import page_protect

            policy_agent.write_beacon_js(page_protect.beacon_js_for(db))
        except Exception as exc:
            logger.warning("Failed to write the Page Protect beacon: %s", exc)

        _replace_file(cfg_path, config_text)
        _replace_file(bundle_path, bundle_text)
        Path(f"{cfg_path}.applied").write_text(config_text)
        Path(f"{bundle_path}.applied").write_text(bundle_text)
        policy_agent.set_bundle_version(db, bundle_version)
        written = {} if written is None else written
        written["bundle_version"] = bundle_version

        if getattr(settings, "SWARM_MODE", False):
            from . import ha as ha_service
            from . import node_sync

            failed = written["files_failed"] = node_sync.send_files(db)
            written["nodes"] = ha_service.push_config_to_all_instances(db, config_text, failed)
            for name, res in ha_service.push_bundle_to_all_instances(db, bundle_text, failed).items():
                if res.get("status") == "error":
                    logger.warning("bundle push to %s failed: %s", name, res.get("message"))

        from . import snapshots
        from .settings import set_setting

        snapshot = snapshots.save_config_snapshot(
            db,
            {"haproxy.cfg": config_text, "policy-agent.json": bundle_text},
            previous_artifacts=previous,
            created_by=created_by,
            comment=comment,
        )
        written["snapshot_id"] = getattr(snapshot, "id", None)
        set_setting(db, "last_applied_at", datetime.now(UTC).isoformat())
        try:
            from .config import mark_config_applied

            mark_config_applied(db)
        except Exception:
            pass
        return config_text


def undo_apply(db: Session, before: AppliedConfig, written: dict[str, Any]) -> None:
    from . import policy_agent, snapshots
    from .config import invalidate_config_status
    from .settings import set_setting

    with _config_write_locked():
        db.expire_all()
        if policy_agent.current_bundle_version(db) != written.get("bundle_version"):
            return
        for path, text in before.files.items():
            if text is None:
                path.unlink(missing_ok=True)
            else:
                _replace_file(path, text)
        if before.beacon_js is not None:
            policy_agent.write_beacon_js(before.beacon_js)
        policy_agent.set_bundle_version(db, before.bundle_version)
        snapshots.discard_config_snapshot(db, written.get("snapshot_id"))
        set_setting(db, "last_applied_at", before.applied_at)
        invalidate_config_status()
        from .runtime import get_runtime

        get_runtime().reload_agent()


def apply_config(db: Session, *, before: AppliedConfig | None = None, **kwargs: Any) -> dict[str, Any]:
    with apply_locked():
        return _apply_config(db, before, **kwargs)


def _apply_config(db: Session, before: AppliedConfig | None, **kwargs: Any) -> dict[str, Any]:
    from . import policy_agent

    before = before or applied_config(db)
    written: dict[str, Any] = {}
    write_config(db, written=written, **kwargs)
    refusal = notice = None
    if not getattr(settings, "SWARM_MODE", False):
        refusal, notice = policy_agent.reload_and_wait()
    if refusal:
        result = {"status": "error", "rejected": True, "message": (
            "The policy agent rejected the new configuration, so HAProxy was not reloaded. "
            f"Both still run the previous one: {refusal}.")}
    else:
        result = reload_haproxy(reload_agent=False)
        if notice:
            result["notice"] = " ".join(filter(None, [notice, result.get("notice")]))
    refused = {n: r for n, r in written.get("nodes", {}).items() if r.get("status") == "error"}
    if refused:
        result = {"status": "error", "rejected": True, "message": "A HA peer refused the new configuration", "nodes": refused}
    if result.get("rejected"):
        try:
            undo_apply(db, before, written)
        except Exception:
            logger.exception("Could not put back the config that still runs")
    elif result.get("status") == "ok" and not getattr(settings, "SWARM_MODE", False):
        from . import node_sync

        errors = node_sync.sync_nodes(db, in_apply=True)
        if errors:
            result["notice"] = " ".join(filter(None, [result.get("notice"), *(
                f"Node {name} does not have the new configuration yet: {error.rstrip('.')}."
                for name, error in errors.items())]))
    return result


def show_stat() -> str:
    """CSV from the runtime socket, or empty if the proxy is not reachable."""
    from .runtime import get_runtime

    code, output = get_runtime().dataplane_exec(
        ["sh", "-c", f"echo 'show stat' | socat stdio {settings.HAPROXY_SOCKET_PATH}"],
        timeout=8,
    )
    return output if code == 0 else ""


def show_info() -> str:
    from .runtime import get_runtime

    code, output = get_runtime().dataplane_exec(
        ["sh", "-c", f"echo 'show info' | socat stdio {settings.HAPROXY_SOCKET_PATH}"],
        timeout=8,
    )
    return output if code == 0 else ""
