import json
import os
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session
from starlette.background import BackgroundTask

from ...core.config import get_settings
from ...core.valkey_client import cache_delete, cache_get, cache_set
from ...models.auth import User
from ...models.models import MetricSnapshot, Setting
from ...schemas.haproxy_options import HaproxyOption
from ...schemas.settings import (
    AsnLookupResponse,
    GeoIpDownloadResponse,
    GeoIpStatusResponse,
    SettingCreate,
    SettingResponse,
)
from ...schemas.stats import (
    LiveStatusResponse,
    MetricsResponse,
    StatsResponse,
    StickTableClearResponse,
    StickTableDetail,
    StickTableSummary,
    ValkeyDeleteResponse,
    ValkeyNamespaceDetail,
    ValkeyNamespaceSummary,
    ValkeyServerInfo,
    WafMetricsResponse,
    WafSummaryResponse,
)
from ...services import stick_tables, valkey_inspect
from ...services.geoip import download_maxmind_dbs, locate
from ...services.metrics import get_metrics
from ...services.runtime import get_runtime
from ...services.settings import get_maxmind_license_key, get_setting, set_setting
from ...services.stats import get_live_status, get_stats
from ...services.waf_metrics import get_waf_metrics, get_waf_summary
from ..deps import get_current_user, get_db, rate_limit, require_admin

router = APIRouter()
settings = get_settings()


def _angie_reachable() -> tuple[bool, str | None]:
    """GET the Angie status API — replaces the old haproxy.sock existence check."""
    import urllib.error
    import urllib.request

    url = getattr(settings, "ANGIE_API_URL", "").rstrip("/")
    if not url:
        return False, "ANGIE_API_URL not set"
    try:
        req = urllib.request.Request(url + "/", headers={"Accept": "application/json"})
        user = getattr(settings, "ANGIE_STATS_USER", "")
        if user:
            import base64

            cred = base64.b64encode(f"{user}:{getattr(settings, 'ANGIE_STATS_PASS', '')}".encode()).decode()
            req.add_header("Authorization", f"Basic {cred}")
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status < 500, None
    except urllib.error.HTTPError as exc:
        # HTTPError is also a response object and holds the socket until closed.
        exc.close()
        return False, str(exc)
    except Exception as exc:
        return False, str(exc)


def _database_health(db: Session) -> dict[str, Any]:
    """Live round-trip to the app database."""
    import time

    from sqlalchemy import text

    dialect = db.get_bind().dialect.name
    start = time.perf_counter()
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        db.rollback()
        return {"available": False, "dialect": dialect, "latency_ms": None, "error": str(exc)}
    latency_ms = round((time.perf_counter() - start) * 1000, 1)
    return {"available": True, "dialect": dialect, "latency_ms": latency_ms, "error": None}


@router.get("/health")
def health():
    return {"status": "ok"}


@router.get("/system/health")
def system_health(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Return health status for key system components."""
    from ...core.valkey_client import health as valkey_health

    # Dataplane reachability: Angie status API, or HAProxy stats socket.
    from ...services.proxy_engine import engine_label, installed_engine, is_haproxy

    if is_haproxy():
        from ...services import haproxy_stats

        info = haproxy_stats.info()
        angie_ok, _angie_err = (bool(info), None if info else "HAProxy stats socket did not answer")
    else:
        angie_ok, _angie_err = _angie_reachable()

    # Valkey/Redis — live PING (the cached-client check would never reflect
    # an outage that starts after the first successful connection).
    valkey = valkey_health()

    # Runtime backend reachability (Docker SDK or Kubernetes API)
    runtime = get_runtime()
    rt_desc = runtime.describe()

    # Vector log-pipeline container/sidecar status
    try:
        vector_desc = runtime.describe_vector()
    except Exception as exc:
        vector_desc = {"available": False, "running": False, "error": str(exc)}

    # GeoIP DB status
    geoip = {
        "country_db_exists": os.path.exists(settings.GEOIP_DB_PATH),
        "city_db_exists": os.path.exists(settings.GEOIP_CITY_DB_PATH)
        if hasattr(settings, "GEOIP_CITY_DB_PATH")
        else False,
        "asn_db_exists": os.path.exists(settings.ASN_DB_PATH) if hasattr(settings, "ASN_DB_PATH") else False,
    }

    # xngin policy agent — real health probe via the debug API (the WAF
    # profile runs inside it; /debug/stats also reports the loaded bundle).
    agent_enabled = bool(getattr(settings, "WAF_ENABLED", True))
    agent_stats: Any = None
    try:
        from ...services.stick_tables import _agent_get

        agent_stats = _agent_get("/debug/stats")
    except Exception:
        agent_stats = None

    try:
        from ...services.xdp_guard import health_summary as xdp_health

        xdp = xdp_health(db)
    except Exception as exc:
        xdp = {"enabled": False, "ok": False, "mode": None, "error": str(exc)}

    return {
        "angie_api": {"available": angie_ok, "url": settings.ANGIE_API_URL},
        "proxy_engine": installed_engine(db),
        "proxy_engine_label": engine_label(installed_engine(db)),
        # Unknown on Swarm, where the api cannot run commands in the proxy.
        "proxy_version": next(iter((get_runtime().dataplane_version() or "").splitlines()), None) if angie_ok else None,
        "database": _database_health(db),
        "valkey": valkey,
        "docker": {"available": rt_desc.get("available", False), "error": rt_desc.get("error")},
        "vector": {
            "available": vector_desc.get("available", False),
            "running": vector_desc.get("running", False),
            "error": vector_desc.get("error"),
        },
        "geoip": geoip,
        "policy_agent": {
            "enabled": agent_enabled,
            "available": isinstance(agent_stats, dict),
            "bundle_version": (agent_stats or {}).get("bundle_version") if isinstance(agent_stats, dict) else None,
            "boot_id": (agent_stats or {}).get("boot_id") if isinstance(agent_stats, dict) else None,
            "uptime_secs": (agent_stats or {}).get("uptime_secs") if isinstance(agent_stats, dict) else None,
        },
        "mcp": _mcp_health(db, user),
        "xdp": xdp,
    }


def _mcp_health(db: Session, user: User) -> dict[str, Any]:
    """Health of the MCP gateway plus aggregate upstream MCP server status.

    Gateway availability is a live probe of the Rust gateway's /status
    endpoint; per-server health uses the live Valkey value written by the
    gateway health checker when present, falling back to the DB column.

    A gateway that rejected its config still counts as available: it runs the
    previous one, and would have none after a restart.
    """
    from ...core.config import get_settings as _get_settings
    from ...models.mcp import McpServer
    from .mcp import GatewayUnavailable, _read_server_health_from_valkey, fetch_gateway_status, rejected_config

    st = _get_settings()
    host = (st.MCP_GATEWAY_RS_INTERNAL_HOST or "").strip()
    # When no internal gateway host is configured (e.g. Helm chart with
    # mcpGateway.enabled=false where the sidecar is not deployed), report the
    # subsystem as disabled instead of probing a bogus URL.
    if not host:
        return {
            "enabled": False,
            "gateway": {"available": False, "error": None},
            "servers": {"total": 0, "healthy": 0, "unhealthy": 0, "unknown": 0},
        }

    gateway_error: str | None = None
    answer: dict[str, Any] = {}
    try:
        answer = fetch_gateway_status()
    except GatewayUnavailable as exc:
        gateway_error = str(exc)

    total = healthy = unhealthy = unknown = 0
    try:
        servers = db.query(McpServer).all()
        total = len(servers)
        for srv in servers:
            status = _read_server_health_from_valkey(srv.id) or srv.health_status or "unknown"
            if status == "healthy":
                healthy += 1
            elif status in ("unhealthy", "stopped"):
                unhealthy += 1
            else:
                unknown += 1
    except Exception:
        pass

    return {
        "enabled": True,
        "gateway": {"available": gateway_error is None, "error": gateway_error, **rejected_config(answer, user)},
        "servers": {"total": total, "healthy": healthy, "unhealthy": unhealthy, "unknown": unknown},
    }


# Platform services an admin may restart from the dashboard. The backend api
# container itself is deliberately excluded — restarting it mid-request would
# kill the process serving the request. Keys match the compose/k8s service names.
RESTARTABLE_SERVICES = frozenset({"dataplane", "angie", "vector", "policy-agent", "valkey", "mcp-gateway-rs", "mcp-server", "cap", "xdp-guard"})


@router.post("/system/services/{service}/restart")
def restart_service(
    service: str,
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Restart a platform service container/sidecar via the runtime backend.

    Used from the dashboard System Health panel to recover unhealthy services.
    """
    if service not in RESTARTABLE_SERVICES:
        raise HTTPException(
            status_code=400,
            detail=f"unknown or non-restartable service {service!r}; allowed: {sorted(RESTARTABLE_SERVICES)}",
        )
    runtime = get_runtime()
    ok, message = runtime.restart_service(service)
    if not ok:
        raise HTTPException(status_code=503, detail=message or f"could not restart {service}")
    return {"status": "ok", "service": service}


@router.get("/stats", response_model=StatsResponse)
def stats(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return StatsResponse(**get_stats())


@router.get("/stats/live", response_model=LiveStatusResponse)
def stats_live(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Un-flattened live Angie status: peers, zones, shared memory, caches, alerts."""
    return LiveStatusResponse(**get_live_status())


@router.get("/haproxy-stats/debug")
def metrics_debug(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    api_ok, api_err = _angie_reachable()

    total = db.query(func.count(MetricSnapshot.id)).scalar() or 0
    latest = db.query(func.max(MetricSnapshot.captured_at)).scalar()
    oldest = db.query(func.min(MetricSnapshot.captured_at)).scalar()
    server_now = datetime.now(UTC).replace(tzinfo=None)

    return {
        "angie_api_url": settings.ANGIE_API_URL,
        "angie_api_available": api_ok,
        "angie_api_error": api_err,
        "snapshot_count": total,
        "latest_snapshot": str(latest) if latest else None,
        "oldest_snapshot": str(oldest) if oldest else None,
        "server_utc_now": str(server_now),
        "sample_interval_seconds": settings.METRICS_SAMPLE_INTERVAL_SECONDS,
    }


@router.get("/haproxy-stats", response_model=MetricsResponse)
def metrics(
    from_: datetime | None = Query(None, alias="from"),
    to: datetime | None = Query(None),
    step: int | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    end = to or datetime.now(UTC)
    start = from_ or (end - timedelta(minutes=5))
    return MetricsResponse(data=get_metrics(db, start, end, step))


@router.get("/waf/haproxy-stats", response_model=WafMetricsResponse)
def waf_metrics(
    from_: datetime | None = Query(None, alias="from"),
    to: datetime | None = Query(None),
    step: int | None = Query(None),
    breakdown: str = Query("action"),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    end = to or datetime.now(UTC)
    start = from_ or (end - timedelta(minutes=5))
    return WafMetricsResponse(**get_waf_metrics(db, start, end, step, breakdown))


@router.get("/waf/summary", response_model=WafSummaryResponse)
def waf_summary(
    from_: datetime | None = Query(None, alias="from"),
    to: datetime | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    end = to or datetime.now(UTC)
    start = from_ or (end - timedelta(minutes=5))
    return WafSummaryResponse(**get_waf_summary(db, start, end))


# Log Viewer
@router.get("/logs/recent")
def get_recent_logs(limit: int = Query(100, le=1000), user=Depends(get_current_user), _=Depends(rate_limit)):
    """Fetch recent HAProxy logs from the haproxy container via Docker SDK.

    Returns a list of request log lines. Only lines that parse as JSON are
    included — this filters out HAProxy system messages (startup notices,
    reload warnings, SPOE agent output, SSL handshake errors, etc.) that
    are not request logs and would clutter the live log view.
    """
    if not getattr(settings, "HAPROXY_LOG_VIEWER_ENABLED", True):
        return {"lines": [], "error": "log viewer disabled"}

    runtime = get_runtime()
    if not runtime.is_available():
        return {"lines": [], "error": runtime.describe().get("error") or "runtime backend not available"}

    try:
        # Fetch more lines than requested so we still have `limit` after filtering
        # out non-JSON system messages.
        raw = runtime.dataplane_logs(tail=limit * 5, timestamps=True)
    except Exception as exc:
        return {"lines": [], "error": f"could not fetch logs: {exc}"}

    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")

    lines_out = []
    skipped_non_json = 0
    skipped_control = 0
    # Iterate newest→oldest so the `break at limit` below keeps the MOST RECENT
    # parsed lines. Docker's `tail=N` returns oldest→newest; iterating in that
    # order and breaking at `limit` used to return the OLDEST `limit` lines of
    # the fetched window, discarding the newest ones entirely. During a request
    # flood (e.g. a burst of WAF 403s) this made fresh logs invisible — the
    # viewer only ever showed stale entries.
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if not line:
            continue
        # Docker timestamps=True prepends an ISO timestamp followed by a space.
        # Split it off so we have the actual log line.
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[0].endswith("Z") or (len(parts) == 2 and "T" in parts[0]):
            docker_ts, log_line = parts[0], parts[1]
        else:
            docker_ts, log_line = None, line

        # HAProxy (and some SPOE/rate-limit paths) can emit non-printable
        # control characters (e.g. NUL bytes) before the JSON payload, which
        # str.strip() does not remove. Find the first '{' and drop anything
        # before it so json.loads() can parse the line.
        brace_idx = log_line.find("{")
        if brace_idx > 0:
            prefix = log_line[:brace_idx]
            # Only strip if the prefix is entirely control/non-printable chars
            # (avoid mangling lines where '{' appears mid-text after a real
            # non-JSON prefix like a syslog header).
            if all(ord(c) < 0x20 or ord(c) == 0x7F for c in prefix):
                log_line = log_line[brace_idx:]
                skipped_control += 1
        elif brace_idx == -1:
            # No JSON object on this line — skip it (system message, SPOE
            # output, SSL handshake error, etc.).
            skipped_non_json += 1
            continue

        # Only include lines that parse as JSON. The default log-format produces
        # JSON objects; HAProxy system messages (NOTICE/WARNING/ALERT), SPOE
        # agent output, and pre-handshake errors (SSL failures) are non-JSON
        # and are filtered out.
        try:
            parsed = json.loads(log_line)
        except (json.JSONDecodeError, ValueError):
            skipped_non_json += 1
            continue

        entry = {"raw": log_line}
        if docker_ts:
            entry["docker_ts"] = docker_ts
        entry["parsed"] = parsed
        lines_out.append(entry)

        # Stop once we have enough filtered lines
        if len(lines_out) >= limit:
            break

    # lines_out was collected newest→oldest; reverse to oldest→newest so the
    # frontend's `.reverse()` yields a newest-first display.
    lines_out.reverse()

    # Angie's log line has the address of the client, not where it is.
    def client_ip(entry: dict[str, Any]) -> str:
        parsed = entry["parsed"]
        return str(parsed.get("client_ip") or "") if isinstance(parsed, dict) else ""

    geo = locate(client_ip(entry) for entry in lines_out)
    for entry in lines_out:
        if where := geo.get(client_ip(entry)):
            entry["geo"] = where

    return {
        "lines": lines_out,
        "skipped_non_json": skipped_non_json,
        "skipped_control": skipped_control,
    }


@router.get("/logs/health")
def get_logs_health(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    """Return logging health/status: vector pipeline summary + runtime reachability."""
    from ...models.logging import VectorSink
    from ...services.vector_pipeline import get_vector_sources

    sources = get_vector_sources(db)
    sinks = db.query(VectorSink).all()
    enabled_sinks = [s for s in sinks if s.enabled]

    # Check runtime backend reachability
    runtime = get_runtime()
    rt_desc = runtime.describe()
    docker_reachable = rt_desc.get("available", False)
    docker_error = rt_desc.get("error")

    return {
        "sources": sources,
        "enabled_sources": sum(1 for v in sources.values() if v),
        "enabled_sinks": len(enabled_sinks),
        "sinks": [{"name": s.name, "type": s.type, "enabled": bool(s.enabled)} for s in sinks],
        # stdout is always emitted (managed) so the live log viewer keeps working
        "has_stdout_target": getattr(settings, "HAPROXY_LOG_DEFAULT_STDOUT", True),
        "log_format_mode": "json_default",
        "docker_reachable": docker_reachable,
        "docker_error": docker_error,
    }


@router.get("/settings/maxmind/license-key", response_model=SettingResponse)
def get_maxmind_license_key_route(db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    value = get_maxmind_license_key(db)
    row = db.query(Setting).filter(Setting.key == "maxmind_license_key").first()
    if not row:
        row = Setting(key="maxmind_license_key", value=value)
    return row


@router.put("/settings/maxmind/license-key", response_model=SettingResponse)
def update_maxmind_license_key(
    s_in: SettingCreate, db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)
):
    return set_setting(db, "maxmind_license_key", s_in.value)


@router.post("/settings/geoip/download", response_model=GeoIpDownloadResponse)
def trigger_geoip_download(db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    return download_maxmind_dbs(db)


@router.get("/settings/geoip/status", response_model=GeoIpStatusResponse)
def get_geoip_status(db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    """Return the last successful MaxMind download timestamp and per-DB file info."""
    last_download = get_setting(db, "geoip_download_last_run_at")
    from datetime import datetime

    dbs = []
    for name, path in [
        ("Country", settings.GEOIP_DB_PATH),
        ("City", settings.GEOIP_CITY_DB_PATH),
        ("ASN", settings.ASN_DB_PATH),
    ]:
        info: dict[str, Any] = {"name": name, "path": path, "exists": os.path.exists(path)}
        if info["exists"]:
            try:
                mtime = os.path.getmtime(path)
                info["modified"] = datetime.fromtimestamp(mtime, tz=UTC).isoformat()
                info["size_bytes"] = os.path.getsize(path)
            except OSError:
                pass
        dbs.append(info)
    return GeoIpStatusResponse(last_download=last_download, databases=dbs)


@router.get("/geoip/asn", response_model=AsnLookupResponse)
def lookup_asn(
    ip: str = Query(..., pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$|^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$"),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Look up ASN organization/network and city/country for a given IP using GeoLite2 databases."""
    import geoip2

    asn_path = settings.ASN_DB_PATH
    city_path = settings.GEOIP_CITY_DB_PATH
    result = AsnLookupResponse(ip=ip)

    # ASN lookup
    if asn_path and os.path.exists(asn_path):
        try:
            with geoip2.database.Reader(asn_path) as reader:
                r = reader.asn(ip)
                result.asn = r.autonomous_system_number
                result.organization = r.autonomous_system_organization
                result.network = str(r.network) if r.network else None
        except (geoip2.errors.AddressNotFoundError, ValueError):
            pass
        except Exception:
            pass

    # City + Country lookup
    if city_path and os.path.exists(city_path):
        try:
            with geoip2.database.Reader(city_path) as reader:
                r = reader.city(ip)
                result.city = r.city.name
                result.country = r.country.name
                result.country_code = r.country.iso_code
        except (geoip2.errors.AddressNotFoundError, ValueError):
            pass
        except Exception:
            pass
    elif os.path.exists(settings.GEOIP_DB_PATH):
        # Fall back to Country-only database if City DB is not available
        try:
            with geoip2.database.Reader(settings.GEOIP_DB_PATH) as reader:
                r = reader.country(ip)
                result.country = r.country.name
                result.country_code = r.country.iso_code
        except (geoip2.errors.AddressNotFoundError, ValueError):
            pass
        except Exception:
            pass

    return result


# Global options are read on page loads and change only via the PUT below.
# Cache the parsed list for 10s and invalidate on write.
_GLOBAL_OPTS_CACHE_KEY = "haproxy:global_options"
_GLOBAL_OPTS_CACHE_TTL = 10


@router.get("/haproxy/global-options", response_model=list[HaproxyOption])
def get_haproxy_global_options(db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    cached = cache_get(_GLOBAL_OPTS_CACHE_KEY)
    if cached is not None:
        return cached
    raw = get_setting(db, "haproxy_global_options", "[]")
    try:
        opts = json.loads(raw) if isinstance(raw, str) and raw else []
    except (json.JSONDecodeError, TypeError):
        opts = []
    payload = [o.model_dump(mode="json") for o in [HaproxyOption(**o) for o in opts if isinstance(o, dict)]]
    cache_set(_GLOBAL_OPTS_CACHE_KEY, payload, ttl=_GLOBAL_OPTS_CACHE_TTL)
    return payload


@router.put("/haproxy/global-options", response_model=list[HaproxyOption])
def update_haproxy_global_options(
    opts: list[HaproxyOption], db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)
):
    set_setting(db, "haproxy_global_options", json.dumps([o.model_dump() for o in opts]))
    cache_delete(_GLOBAL_OPTS_CACHE_KEY)
    return opts


# System Export / Restore
def _send_export(db: Session, include_secrets: bool, include_metrics: bool, password: str | None) -> FileResponse:
    """Streams the archive so that data starts flowing immediately instead of
    building the entire ZIP in memory first (which caused proxy timeouts
    with large GeoIP databases)."""
    import os as _os

    from ...services.backup import create_export

    tmp_path, encrypted = create_export(
        db, include_secrets=include_secrets, include_metrics=include_metrics, password=password
    )
    timestamp = datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    filename = f"haproxy-manager-export-{timestamp}.zip"
    media_type = "application/octet-stream" if encrypted else "application/zip"

    def _cleanup(path: str) -> None:
        try:
            _os.unlink(path)
        except OSError:
            pass

    return FileResponse(
        tmp_path,
        media_type=media_type,
        filename=filename,
        background=BackgroundTask(_cleanup, tmp_path),
    )


@router.get("/system/export")
def system_export(
    include_secrets: bool = Query(True),
    include_metrics: bool = Query(False),
    password: str | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Export the full system configuration as a downloadable archive.

    A password in a URL ends up in access logs: use POST for an encrypted archive.
    """
    return _send_export(db, include_secrets, include_metrics, password)


class SystemExportRequest(BaseModel):
    include_secrets: bool = True
    include_metrics: bool = False
    password: str | None = None


@router.post("/system/export")
def system_export_encrypted(
    body: SystemExportRequest,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """The same archive as with GET, with the options and the password in the body."""
    return _send_export(db, body.include_secrets, body.include_metrics, body.password)


@router.get("/system/export-terraform")
def export_terraform(
    include_secrets: bool = Query(False),
    include_certs: bool = Query(False),
    include_users_identities: bool = Query(False),
    include_system_secrets: bool = Query(False),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Export all coreX configuration as a structured Terraform project ZIP.

    Generates a module-based Terraform configuration compatible with the
    terraform-provider-corex provider. Resources are always exported; secret
    values become variable placeholders unless the corresponding flag is set.

    Granular options control which secret categories are included inline:
    - include_secrets: master override — include all secrets inline
    - include_certs: include cert PEM files and dns credentials inline
    - include_users_identities: include user passwords and MCP identity secrets inline
    - include_system_secrets: include MaxMind key, captcha secrets, MCP server secrets, HA passwords inline
    """
    from ...services.terraform_export import generate_terraform_export

    zip_bytes = generate_terraform_export(
        db,
        include_secrets=include_secrets,
        include_certs=include_certs,
        include_users_identities=include_users_identities,
        include_system_secrets=include_system_secrets,
    )
    timestamp = datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="corex-terraform-{timestamp}.zip"',
        },
    )


@router.post("/system/restore")
async def system_restore(
    file: UploadFile = File(...),
    password: str | None = Form(None),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Restore the full system configuration from an uploaded archive.

    Replaces all DB tables, cert files, config files, and data directories present
    in the archive, then applies the config and reloads HAProxy.
    """
    from ...services.backup import restore_export

    archive_bytes = await file.read()
    try:
        result = restore_export(db, archive_bytes, password=password, apply_config=True)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Restore failed: {exc}")


# ---------------------------------------------------------------------------
# Policy-agent debug / XNAP stats (System → Diagnostics)
# ---------------------------------------------------------------------------


@router.get("/system/policy-agent")
def get_policy_agent_debug(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Aggregated policy-agent debug stats for the System UI."""
    from ...services.policy_agent_debug import get_policy_agent_overview

    return get_policy_agent_overview()


# ---------------------------------------------------------------------------
# HAProxy stick-table viewer (System → Diagnostics)
# ---------------------------------------------------------------------------


@router.get("/haproxy/tables", response_model=list[StickTableSummary])
def list_stick_tables(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List all HAProxy stick-tables with their type, size, and used count."""
    return stick_tables.list_tables()


@router.get("/haproxy/tables/{name}", response_model=StickTableDetail)
def get_stick_table(
    name: str,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: str | None = Query(None),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Fetch a paginated, optionally key-substring-filtered slice of a stick-table."""
    return stick_tables.get_table(name, limit=limit, offset=offset, search=search)


@router.delete("/haproxy/tables/{name}", response_model=StickTableClearResponse)
def clear_stick_table(
    name: str,
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Remove all entries from a stick-table (admin only)."""
    return stick_tables.clear_table(name)


@router.delete(
    "/haproxy/tables/{name}/entries/{key}",
    response_model=StickTableClearResponse,
)
def clear_stick_table_entry(
    name: str,
    key: str,
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Remove a single entry from a stick-table by key (admin only)."""
    return stick_tables.clear_entry(name, key)


# ---------------------------------------------------------------------------
# Valkey inspector (System → Diagnostics)
#
# Keys are grouped by namespace prefix (the substring before the first `:`).
# Keys without a `:` are grouped under the sentinel `__none__` (exposed as
# `valkey_inspect.NO_NAMESPACE`). The DELETE route uses `{key:path}` so keys
# containing `/` are accepted; the frontend encodes `/` as `%2F` which FastAPI
# decodes back to a literal `/`.
# ---------------------------------------------------------------------------


@router.get("/valkey/info", response_model=ValkeyServerInfo)
def valkey_info(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Return a summary of the Valkey server state (version, memory, key count)."""
    return valkey_inspect.server_info()


@router.get("/valkey/namespaces", response_model=list[ValkeyNamespaceSummary])
def valkey_namespaces(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List all Valkey key namespaces (grouped by prefix before the first `:`)."""
    return valkey_inspect.list_namespaces()


@router.get("/valkey/namespaces/{prefix}", response_model=ValkeyNamespaceDetail)
def valkey_namespace(
    prefix: str,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: str | None = Query(None),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Fetch a paginated, optionally key-substring-filtered slice of a namespace.

    Use the sentinel `__none__` to browse keys without a `:` namespace separator.
    """
    return valkey_inspect.get_namespace(prefix, limit=limit, offset=offset, search=search)


@router.delete("/valkey/keys/{key:path}", response_model=ValkeyDeleteResponse)
def valkey_delete_key(
    key: str,
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Delete a single Valkey key (admin only).

    Refuses to delete keys under the `valkey_inspect:` prefix (the inspector's
    own cache) to avoid self-interference mid-scan.
    """
    return valkey_inspect.delete_key(key)


# ---------------------------------------------------------------------------
