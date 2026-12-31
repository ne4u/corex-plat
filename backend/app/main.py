import logging
import os
import sys
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .core import leader
from .core.config import get_settings
from .core.database import init_db
from .core.leader import acquire_leader_lock, release_leader_lock, renew_leader_lock
from .core.orjson_response import OrjsonResponse

_settings = get_settings()
logging.basicConfig(
    stream=sys.stdout,
    level=getattr(logging, _settings.LOG_LEVEL.upper(), logging.INFO),
    format="%(levelname)s [%(name)s] %(message)s",
)
# Both log the full URL of every request, and some DNS providers take their credentials in the URL.
for _name in ("httpx", "urllib3"):
    logging.getLogger(_name).setLevel(logging.WARNING)
from .api.routers import router as api_router
from .api.v1 import build_v1_router
from .core.middleware import AuditEventMiddleware, ProxyHeadersMiddleware
from .core.password_expiry_middleware import PasswordExpiryMiddleware
from .services import policy_agent
from .services.audit import start_audit_queue_drain
from .services.beacon_trust_persist import seed_beacon_trust_table, start_beacon_trust_persist
from .services.cache_metrics import start_sampler as start_cache_metrics_sampler
from .services.geoip import GeoIpDownloader
from .services.health_sync import start_health_sync, stop_health_sync
from .services.mcp_catalog_sync import start_mcp_catalog_sync
from .services.mcp_metrics import start_mcp_sampler
from .services.metrics import start_sampler as start_metrics_sampler
from .services.node_sync import start_node_sync, stop_node_sync
from .services.page_protect_alerts import start_page_protect_alerts
from .services.page_protect_analysis import start_page_protect_analyzer
from .services.page_protect_hasher import start_page_protect_hasher
from .services.page_protect_ingest import start_page_protect_ingest
from .services.page_protect_sampler import start_page_protect_sampler
from .services.rule_set_downloader import RuleSetUpdater
from .services.security_list_feeds import DynamicFeedUpdater
from .services.tasks import AutoRenewScheduler, start_task_worker
from .services.threat_feed_catalog import run_catalog_sync
from .services.verified_bots import run_core_pack_seed
from .services.waf_metrics import start_waf_sampler

_geoip_downloader = GeoIpDownloader(interval_hours=_settings.GEOIP_DOWNLOAD_INTERVAL_HOURS)
_security_list_feed_updater = DynamicFeedUpdater()
_rule_set_updater = RuleSetUpdater()
_auto_renew_scheduler = AutoRenewScheduler()


def _start_leader_services() -> None:
    """Start the singleton background services for the current leader."""
    start_metrics_sampler()
    start_health_sync()
    start_cache_metrics_sampler()
    start_mcp_sampler()
    start_mcp_catalog_sync()
    from .services.agent_approvals import start_approval_sync

    start_approval_sync()
    from .services.revocations import start_revocation_sync

    start_revocation_sync()
    if getattr(_settings, "WAF_ENABLED", True):
        start_waf_sampler()
    start_task_worker()
    start_audit_queue_drain()
    _auto_renew_scheduler.start()
    _geoip_downloader.start()
    start_node_sync()
    run_catalog_sync()
    run_core_pack_seed()
    _security_list_feed_updater.start()
    if getattr(_settings, "WAF_ENABLED", True):
        _rule_set_updater.start()

    # Each round of these checks its setting, so that turning Page Protect on
    # needs no restart.
    start_page_protect_sampler()
    start_page_protect_hasher()
    start_page_protect_analyzer()
    start_page_protect_ingest()
    start_page_protect_alerts()

    # Beacon Trust — re-seed stick table from Valkey (survives HAProxy reload)
    # and start the periodic export thread.
    try:
        seed_beacon_trust_table()
    except Exception as exc:
        logging.getLogger(__name__).warning("beacon_trust re-seed on startup failed: %s", exc)
    start_beacon_trust_persist()

    # API Armor — start profiler and schema learner when learning is on.
    # Later settings saves re-enter sync from the leader renewal loop.
    from .services.api_armor_profiler import sync_api_armor_learners

    try:
        sync_api_armor_learners()
    except Exception as exc:
        logging.getLogger(__name__).warning("API Armor learner sync failed: %s", exc)


def _stop_api_armor_learners() -> None:
    from .services.api_armor_profiler import stop_profiler as stop_api_armor_profiler
    from .services.api_armor_schema_learner import stop_schema_learner

    stop_api_armor_profiler()
    try:
        from .services.api_discovery_posture import stop_ingest as _stop_discovery_ingest

        _stop_discovery_ingest()
    except Exception:
        pass
    stop_schema_learner()


def _stop_leader_services() -> None:
    """Stop leader services that expose a stop operation (best-effort)."""
    _stop_api_armor_learners()
    stop_health_sync()
    _rule_set_updater.stop()
    _security_list_feed_updater.stop()
    _geoip_downloader.stop()
    stop_node_sync()
    _auto_renew_scheduler.stop()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Multi-worker safety: acquire the leader lock FIRST so only one worker
    # runs init_db (Alembic migrations). Without this, N workers on a first
    # boot all see "not at head" and all attempt alembic upgrade head
    # concurrently → deadlocks/errors on PostgreSQL. Non-leader workers skip
    # migrations and proceed to serve HTTP (on steady-state restarts the DB
    # is already at head, so skipping is a no-op).
    initial_leader = acquire_leader_lock()
    leader_state = {"active": initial_leader, "services_started": False}
    leader_state_lock = threading.Lock()
    leader_manager_stop = threading.Event()
    startup_complete = threading.Event()

    if initial_leader:
        logging.getLogger(__name__).info("Acquired leader lock; running migrations and background services")
    else:
        logging.getLogger(__name__).info("Another worker holds the leader lock; leadership will be retried in the background")

    def start_leader_services_once() -> None:
        with leader_state_lock:
            if leader_state["services_started"]:
                return
            leader_state["services_started"] = True
        _start_leader_services()

    def manage_leadership() -> None:
        """Check the leader lock, or keep trying to get it.

        A worker that loses the lock pauses its jobs (``leader.pause_while_lost``)
        and competes for it again like the others.
        """
        log = logging.getLogger(__name__)
        if leader_manager_stop.wait(leader.CHECK_SECONDS):
            return
        while not leader_manager_stop.is_set():
            with leader_state_lock:
                active = leader_state["active"]

            if not active:
                if not acquire_leader_lock():
                    if leader_manager_stop.wait(leader.CHECK_SECONDS):
                        break
                    continue
                # The previous leader may not have noticed yet.
                if leader_manager_stop.wait(leader.HANDOVER_SECONDS):
                    break
                if not renew_leader_lock():
                    continue
                log.info("Acquired the leader lock; starting background services")
                try:
                    # The previous leader may have been an older version.
                    init_db()
                except Exception as exc:
                    log.exception("Migrations failed after a change of leader: %s", exc)
                with leader_state_lock:
                    leader_state["active"] = True
                leader.allow_work()
                if startup_complete.is_set():
                    try:
                        start_leader_services_once()
                    except Exception as exc:
                        log.warning("Failed to start leader services after a change of leader: %s", exc)

            if not renew_leader_lock():
                with leader_state_lock:
                    leader_state["active"] = False
                log.warning("Lost the leader lock; background services are paused")
                try:
                    _stop_api_armor_learners()
                except Exception as exc:
                    log.warning("Failed to stop API Armor learners: %s", exc)
                continue

            # A settings save that landed on a non-leader is picked up here.
            try:
                from .services.api_armor_profiler import sync_api_armor_learners

                sync_api_armor_learners()
            except Exception as exc:
                logging.getLogger(__name__).warning("API Armor learner sync failed: %s", exc)
            if leader_manager_stop.wait(leader.CHECK_SECONDS):
                break

    threading.Thread(target=manage_leadership, daemon=True, name="leader-manager").start()

    if initial_leader:
        init_db()
    from .core.database import SessionLocal
    from .services.certificates import migrate_cert_bundles

    db = SessionLocal()
    try:
        # Resolve the Page Protect hasher bypass token early — before any
        # config generation or hasher startup. This ensures the token is
        # stable across restarts (persisted to DB) so the HAProxy config
        # doesn't differ from the .applied snapshot on every restart.
        from .services.page_protect import resolve_pp_hasher_token

        resolve_pp_hasher_token(db)
        from .services.proxy_engine import record_install_engine

        record_install_engine(db)
        policy_agent.write_startup_bundle(db)
        # Workers cannot read a 0600 beacon or error page. Repair the mode
        # even when pending changes keep the bundle from being rewritten.
        try:
            from .services.angie import repair_angie_readable_files

            repair_angie_readable_files()
        except Exception as _r_exc:
            logging.getLogger(__name__).warning("Could not repair Angie file modes: %s", _r_exc)
        # Seed vector.toml on first boot so the vector container has a valid
        # config; don't overwrite an existing file — pending DB changes stay
        # unapplied until the user applies them (config diff banner).
        try:
            from .services.vector_pipeline import write_vector_config

            write_vector_config(db, restart=False, only_if_missing=True)
        except Exception as _v_exc:
            logging.getLogger(__name__).warning("vector.toml startup write failed: %s", _v_exc)
        try:
            from .services.config import flag_outdated_config

            flag_outdated_config(db)
        except Exception as _c_exc:
            db.rollback()
            logging.getLogger(__name__).warning("Could not compare the live Angie config: %s", _c_exc)
        migrate_cert_bundles(db)
        # proxy_cache zones live inside angie.conf — no separate disk-cache
        # artifact to seed (the Varnish VCL path this replaces required a
        # startup regen; angie.conf regenerates via the normal apply flow).
    finally:
        db.close()
    # Prune old CAPTCHA challenge events beyond the retention window
    try:
        from .api.v1.captcha import prune_challenge_events
        from .core.database import SessionLocal as _CapSL

        _cap_db = _CapSL()
        try:
            _deleted = prune_challenge_events(_cap_db)
            if _deleted:
                logging.getLogger(__name__).info("Pruned %d old challenge events", _deleted)
        finally:
            _cap_db.close()
    except Exception as _exc:
        logging.getLogger(__name__).warning("Challenge event pruning failed: %s", _exc)
    # MCP gateway self-registration — idempotently registers the coreX Manager
    # MCP server and skill into the gateway's DB tables, then regenerates the
    # config bundle. Guarded by MCP_GATEWAY_ENABLED + MCP_SELF_REGISTER.
    try:
        from .core.database import SessionLocal as _SL
        from .services.mcp_self_register import ensure_self_registration

        _reg_db = _SL()
        try:
            ensure_self_registration(_reg_db)
        finally:
            _reg_db.close()
    except Exception as _exc:
        logging.getLogger(__name__).warning("MCP self-registration failed: %s", _exc)
    # Trigger an initial catalog refresh for all enabled MCP servers.
    # The mcp-gateway worker also refreshes on startup; this is a best-effort
    # fallback to populate builder metadata when the worker is delayed or down.
    try:
        from .core.database import SessionLocal as _McpSL
        from .models.mcp import McpServer
        from .services.mcp_policies import trigger_background_catalog_refresh

        _mcp_db = _McpSL()
        try:
            enabled_ids = [s.id for s in _mcp_db.query(McpServer).filter(McpServer.enabled == True).all()]  # noqa: E712
            trigger_background_catalog_refresh(enabled_ids)
        finally:
            _mcp_db.close()
    except Exception as _exc:
        logging.getLogger(__name__).warning("MCP startup catalog refresh failed: %s", _exc)
    startup_complete.set()
    with leader_state_lock:
        leader_active = leader_state["active"]
    if leader_active:
        start_leader_services_once()

    yield

    leader_manager_stop.set()
    with leader_state_lock:
        services_started = leader_state["services_started"]
    if services_started:
        _stop_leader_services()
    release_leader_lock()
    from .services.ai.corex_mcp import close_client as _close_mcp_client

    await _close_mcp_client()


app = FastAPI(
    title="coreX Manager",
    description="Control plane API and data plane orchestration for nginx/Angie load balancing and security.",
    version="1.0.0",
    lifespan=lifespan,
    default_response_class=OrjsonResponse,
)

cors_origins = os.environ.get("CORS_ALLOWED_ORIGINS", "http://localhost:3000")
allowed_origins = [origin.strip() for origin in cors_origins.split(",") if origin.strip()]

app.add_middleware(AuditEventMiddleware)
# PasswordExpiryMiddleware is added after AuditEventMiddleware so it runs
# first (outermost) — blocked requests short-circuit before audit logging.
app.add_middleware(PasswordExpiryMiddleware)
app.add_middleware(ProxyHeadersMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Requested-With"],
)

app.include_router(api_router, prefix="/api/v1")
app.include_router(build_v1_router(), prefix="/api/v1")


from .api.v1.agents import issuer_jwks  # noqa: E402

app.add_api_route("/.well-known/jwks.json", issuer_jwks, methods=["GET"], include_in_schema=False)

# Serve static frontend build if available
_project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_static_candidates = [
    "/app/static",
    os.path.join(_project_dir, "..", "frontend", "dist"),
    os.path.join(_project_dir, "static"),
]
_static_dir = next((p for p in _static_candidates if os.path.isdir(p)), None)
if _static_dir:
    app.mount("/", StaticFiles(directory=_static_dir, html=True), name="static")


@app.get("/openapi.json", include_in_schema=False)
def openapi():
    return app.openapi()
