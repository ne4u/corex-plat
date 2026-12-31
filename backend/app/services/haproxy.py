"""HAProxy configuration generation and lifecycle for a HAProxy install.

The emit follows corex_manager's frontend/backend shapes, retargeted to
haproxy-xngin, haproxy-recode, the policy-agent bundle, native memory cache,
and ACME HTTP-01. Coraza SPOA, Varnish, Lua modules, and the Data Plane API
are not restored.
"""

from __future__ import annotations

import fcntl
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.proxy import Backend, BackendRule, Certificate, FcgiApp, Listener
from app.services.angie import _nodes_result
from app.services.emit_helpers import _safe_token
from app.services.haproxy_backends import (
    DNS,
    _safe_name,
    generate_backend,
    generate_cache_sections,
    generate_fcgi_app,
    generate_recode_profiles,
    gzip_level,
    mode_of,
    raw_global_options,
)
from app.services.haproxy_frontends import (
    HEAD_TIMEOUT,
    frontend_names,
    generate_acme_backend,
    generate_agent_backend,
    generate_captcha_backends,
    generate_companions,
    generate_frontend,
    generate_mcp_gateway,
    generate_mcp_pools,
    own_server,
)
from app.services.haproxy_syntax import arg

logger = logging.getLogger(__name__)
settings = get_settings()

_CONFIG_LOCK_PATH = ".config_write.lock"
_reload_lock = threading.Lock()
_CRT_RE = re.compile(r"\bcrt\s+'?([^\s']+)")
_COMBINED_ID_RE = re.compile(r"^(\d+)-")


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


def combined_cert_dir() -> Path:
    return Path(settings.CERT_DIR) / "haproxy"


def _listener_certs(listener: Listener, db: Session) -> list[str]:
    from app.services.angie import _listener_cert_records

    out: list[str] = []
    cert_dir = combined_cert_dir()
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


# ---------------------------------------------------------------------------
# The configuration
# ---------------------------------------------------------------------------

STATS = "cx:stats"
STATS_USERS = "cx:stats_users"
LOG = "cx:log"


def _worker_user(db: Session) -> list[str]:
    """Only the master, which reads the certificates and opens the ports, stays
    root. The capability is for QUIC, which opens more sockets on its port."""
    if any(line.split()[0].lower() in ("user", "uid", "group", "gid") for line in raw_global_options(db)):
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
        # A line has the fingerprints and what the WAF found, and may have a
        # report of a browser: 1024 bytes, as usual, are not enough.
        "    log stdout len 65000 format raw local0",
        *([f"    log backend@{LOG} len 65000 local0"] if _log_target() else []),
        *_worker_user(db),
    ]
    if nbthread := effective(db, "haproxy_nbthread"):
        lines.insert(2, f"    nbthread {nbthread}")
    if level := gzip_level(db):
        lines.append(f"    tune.comp.maxlevel {level}")
    lines.extend(f"    {line}" for line in raw_global_options(db) if not line.lower().startswith("chroot "))
    return "\n".join(lines) + "\n\n"


def generate_defaults_section(db: Session | None = None) -> str:
    from .haproxy_tuning import DEFAULTS, effective

    connect, client, server = (
        effective(db, f"haproxy_timeout_{name}") if db is not None else DEFAULTS[f"haproxy_timeout_{name}"]
        for name in ("connect", "client", "server"))
    return "\n".join([
        "defaults",
        "    mode http",
        "    log global",
        f"    timeout connect {connect}",
        f"    timeout client {client}",
        f"    timeout server {server}",
        # For the whole head of a request: `timeout client` starts again with
        # each byte. As Angie's client_header_timeout.
        f"    timeout http-request {HEAD_TIMEOUT}",
        "    timeout http-keep-alive 10s",
        "    option http-keep-alive",
        "    option dontlognull",
        "    no option abortonclose",
        "    retries 3",
        "    default-server init-addr last,libc,none",
        "    option redispatch 1",
        '    unique-id-format "%{+X}o %ci:%cp_%Ts_%rt:%pid"',
        "",
        "",
    ])


def generate_resolvers() -> str:
    return "\n".join([
        f"resolvers {DNS}", "    parse-resolv-conf", "    accepted_payload_size 1232",
        "    hold valid 5s", "    hold obsolete 30s", "",
    ]) + "\n"


def _log_target() -> str:
    from .vector_pipeline import vector_syslog_target

    return _safe_token(str(vector_syslog_target() or ""))


def generate_log_backend() -> str:
    """Where Vector gets the access log. As a `log` target of its own, a name
    that is not known yet would keep HAProxy from starting."""
    target = _log_target()
    if not target:
        return ""
    return "\n".join([f"backend {LOG}", "    mode log", "    balance roundrobin", own_server("vector", f"udp@{target}")]) + "\n\n"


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
    return [f"    stats auth {arg(f'{user}:{password}')}"]


def _exporter_lines(has_login: bool) -> list[str]:
    """`/prometheus`, as on Angie's status port. Images from before it was built
    in would refuse the whole configuration, so they skip these lines."""
    wanted = "{ path /prometheus }"
    return [
        "    .if feature(PROMEX)",
        # `stats auth` is only for the page of HAProxy itself.
        *([f"    http-request auth realm status if {wanted} !{{ http_auth({STATS_USERS}) }}"] if has_login else []),
        f"    http-request use-service prometheus-exporter if {wanted}",
        "    .endif",
    ]


def generate_stats_frontend() -> str:
    access = _stats_access()
    has_login = any(line.startswith("    stats auth ") for line in access)
    users = [
        f"userlist {STATS_USERS}",
        f"    user {arg(settings.ANGIE_STATS_USER)} insecure-password {arg(settings.ANGIE_STATS_PASS)}",
        "",
    ] if has_login else []
    return "\n".join([
        *users,
        f"frontend {STATS}",
        f"    bind {_stats_bind()}",
        "    mode http",
        "    no log",
        "    stats enable",
        "    stats uri /",
        "    stats refresh 10s",
        *access,
        "    http-request return status 200 content-type text/plain string \"haproxy OK\\n\" if { path /healthz }",
        *_exporter_lines(has_login),
        "",
        "",
    ])


def _backend_modes(listeners: list[Listener], db: Session) -> dict[int, set[str]]:
    """Backend → the modes in which listeners use it."""
    from .listener_validation import is_tcp_listener

    modes: dict[int, set[str]] = {}
    by_id = {listener.id: listener for listener in listeners}
    for listener in listeners:
        if listener.default_backend_id:
            modes.setdefault(listener.default_backend_id, set()).add("tcp" if is_tcp_listener(listener) else "http")
    for rule in db.query(BackendRule).filter(BackendRule.enabled.is_(True)).all():
        if rule.listener_id in by_id and not is_tcp_listener(by_id[rule.listener_id]):
            modes.setdefault(rule.backend_id, set()).add("http")
    return modes


def served_listeners(db: Session) -> list[Listener]:
    """The enabled ones, without those whose port another one already has."""
    from .listener_validation import unbindable

    left_out = unbindable(db)
    rows = db.query(Listener).filter(Listener.enabled.is_(True)).order_by(Listener.id).all()
    return [listener for listener in rows if (listener.id, False) not in left_out]


def generate_config(db: Session) -> str:
    from .angie import _GenCtx

    listeners = served_listeners(db)
    backends = db.query(Backend).order_by(Backend.id).all()
    names = frontend_names(listeners, backends)
    modes = _backend_modes(listeners, db)
    ctx = _GenCtx(db)
    parts = [
        generate_global_section(db),
        generate_defaults_section(db),
        generate_resolvers(),
        generate_cache_sections(db),
        generate_recode_profiles(db),
        generate_agent_backend(),
        generate_acme_backend(),
        generate_captcha_backends(db),
        generate_mcp_gateway(db),
        generate_mcp_pools(db),
        generate_log_backend(),
        generate_stats_frontend(),
        *(generate_fcgi_app(app) for app in db.query(FcgiApp).order_by(FcgiApp.id).all()),
    ]
    if not listeners:
        parts.append(
            "frontend cx:bootstrap\n"
            "    bind *:80\n"
            "    mode http\n"
            "    http-request return status 503 content-type text/plain string \"coreX plat — no configuration applied yet\\n\"\n\n"
        )
    parts += [generate_frontend(listener, db, ctx, names[listener.id]) for listener in listeners]
    parts.append(generate_companions(db, names))
    for backend in backends:
        parts += [generate_backend(backend, db, mode) for mode in sorted({mode_of(backend), *modes.get(backend.id, ())})]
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


_NO_RUNTIME = "angie container check failed:"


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
        if not out.startswith(_NO_RUNTIME):
            return ok, out
        # Without a HAProxy that can say so, the configuration does not count as
        # valid: one that does not start would replace the one that runs.
        if shutil.which(str(settings.HAPROXY_BINARY_PATH)):
            return _check_local(tmp)
        return False, f"HAProxy cannot be asked, is its container running? {out.removeprefix(_NO_RUNTIME).strip()}"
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
    result = _reload_haproxy(reload_agent)
    # Without `reload_agent` the config changed, which node_sync sees.
    if reload_agent and result["status"] == "ok" and not getattr(settings, "SWARM_MODE", False):
        from . import node_sync

        try:
            node_sync.request_reload()
        except Exception:
            logger.exception("Could not ask the other nodes to reload")
    return result


def _reload_haproxy(reload_agent: bool) -> dict[str, Any]:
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
        # A node that is down must not keep the others from their new config.
        # It still needs the certificates of the one that it runs.
        if all(r.get("status") != "error" for r in nodes.values()):
            drop_unbound_combined_certs()
        return _nodes_result(nodes)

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


def _write_side_files(db: Session) -> None:
    """What else an Apply has to write. The status of the configuration compares
    these files too, and would else show changes that no Apply can end."""
    def transforms() -> None:
        from .resp_transform import write_resp_transform_files

        write_resp_transform_files(db)

    def mcp() -> None:
        from .angie import _mcp_gateway_enabled
        from .mcp_config import write_applied_mcp_bundle, write_config_bundle

        if _mcp_gateway_enabled(db):
            write_config_bundle(db)
            write_applied_mcp_bundle(db)

    def logs() -> None:
        from .vector_pipeline import write_vector_config

        write_vector_config(db)

    for what, write in (("response transforms", transforms), ("the MCP gateway", mcp), ("the log pipeline", logs)):
        try:
            write()
        except Exception as exc:
            logger.warning("Failed to write the files of %s: %s", what, exc)


def write_config(
    db: Session,
    created_by: str | None = None,
    previous_config: str | None = None,
    comment: str | None = None,
    written: dict[str, Any] | None = None,
) -> str:
    from app.services import page_protect, policy_agent
    from app.services.angie import _tls_listeners_missing_certificates, left_out_listeners

    with _config_write_locked():
        try:
            from .security_lists import write_security_list_files

            write_security_list_files(db)
        except Exception as exc:
            logger.warning("Failed to write security list files: %s", exc)

        if missing := _tls_listeners_missing_certificates(db):
            names = ", ".join(f"'{name}'" for name in missing)
            raise ValueError(
                f"TLS is enabled on listener {names} but no certificate files are available. "
                "Attach an issued certificate before applying."
            )
        config_text = generate_config(db)
        for notice in left_out_listeners(db):
            logger.warning("Left out of the HAProxy config: %s", notice)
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

        _write_side_files(db)
        # Before the bundle, which has its hash in the URL.
        policy_agent.write_beacon_js(page_protect.beacon_js_for(db))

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
            for name, res in written["nodes"].items():
                if res.get("status") == "error":
                    logger.warning("config push to %s failed: %s", name, res.get("message"))
                    # Its bundle stays too: the two belong together.
                    failed = failed | {name: res.get("message") or "refused the config"}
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
        # The policy agent has loaded or refused the new bundle already.
        if getattr(settings, "SWARM_MODE", False):
            from . import ha as ha_service

            if bundle := before.files[Path(settings.POLICY_AGENT_CONFIG_PATH)]:
                ha_service.push_bundle_to_all_instances(db, bundle)
        else:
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
    # A node that refused the new config reloads its old one without an error.
    refused = {n: r for n, r in written.get("nodes", {}).items() if r.get("status") == "error"}
    if refused:
        result = _nodes_result({**result.get("nodes", {}), **refused})
    if result.get("rejected"):
        try:
            undo_apply(db, before, written)
        except Exception:
            logger.exception("Could not put back the config that still runs")
            result["message"] += (" The files of the previous configuration could not be put back, so do not "
                                  "restart HAProxy or the policy agent before the next successful Apply.")
    elif result.get("status") == "ok" and not getattr(settings, "SWARM_MODE", False):
        from . import node_sync

        errors = node_sync.sync_nodes(db, in_apply=True)
        if errors:
            result["notice"] = " ".join(filter(None, [result.get("notice"), *(
                f"Node {name} does not have the new configuration yet: {error.rstrip('.')}. coreX keeps trying."
                for name, error in errors.items())]))
    return result
