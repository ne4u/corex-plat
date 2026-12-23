import atexit
import os
import shutil
import tempfile

# Use an in-memory SQLite database with shared cache so the same DB is
# visible across the main test thread and the TestClient/ASGI worker threads.
# Shared-cache in-memory DBs persist as long as at least one connection is
# open; the engine's connection pool keeps them alive for the test session.
os.environ["DATABASE_URL"] = "sqlite:///file::memory:?cache=shared&uri=true"
os.environ["SECRET_KEY"] = "test-secret-key-do-not-use-in-production"
os.environ.setdefault("CAPTCHA_SITE_KEY", "test-site-key")
os.environ.setdefault("CAPTCHA_SECRET", "test-secret")
# Do not look for a Docker socket: on a developer machine it leads to the
# running coreX, and tests would restart and reload its containers.
os.environ["COREX_RUNTIME"] = "none"

from app.core.config import Settings

# Send every file under data/ to a temp directory, so tests do not write into
# the checkout. This also overrides container paths from .env (e.g.
# HAPROXY_CONFIG_PATH=/app/data/haproxy.cfg, CERT_DIR=/app/certs), which fail
# with "Read-only file system: '/app'" on macOS host runs.
test_data_dir = tempfile.mkdtemp(prefix="hpm_test_")
for _name, _field in Settings.model_fields.items():
    if isinstance(_field.default, str) and _field.default.startswith("data/"):
        os.environ[_name] = os.path.join(test_data_dir, _field.default.removeprefix("data/"))
os.environ["CERT_DIR"] = os.path.join(test_data_dir, "certs")
# GeoIP MMDB paths — expression validation (translate → _resolve_field)
# requires the files to exist when the dataplane reports geoip2 support,
# which is environment-dependent (a running angie container makes it true).
# Point them at empty files in the temp dir so validation is deterministic;
# tests that parse real MMDBs monkeypatch these paths themselves.
for _geo_env in ("GEOIP_DB_PATH", "ASN_DB_PATH", "GEOIP_CITY_DB_PATH"):
    open(os.environ[_geo_env], "ab").close()
atexit.register(shutil.rmtree, test_data_dir, ignore_errors=True)

import pytest
from app.core.database import Base, engine, get_db
from app.core.dependencies import get_current_user, rate_limit, rate_limit_by_ip
from app.main import app
from app.models.models import User
from docker.api.client import APIClient
from fastapi.testclient import TestClient
from kubernetes.client import ApiClient
from kubernetes.stream import ws_client

# Disable the /config/status cache for the test session. Tests mutate the DB
# directly (bypassing the audit middleware / write_config invalidation hooks),
# so a live TTL would serve stale "unapplied" results between a mutation and
# the next get_config_status call. tests/services/test_config_status_cache.py
# covers the cache mechanics explicitly.
# Generation-based status: tests bump/invalidate via config service APIs.


_real_container_calls: list[str] = []


def _refuse(target: str):
    def refuse(*args, **kwargs):
        _real_container_calls.append(target)
        raise RuntimeError(f"A test tried to reach {target}. Use a fake client or patch get_runtime().")

    return refuse


# Every request of the two clients goes through these. The Kubernetes client
# opens a WebSocket for exec, since version 37 without `call_api`.
APIClient.send = _refuse("a real Docker daemon")
ApiClient.call_api = _refuse("a real Kubernetes API")
ws_client.create_websocket = _refuse("a real Kubernetes API")


@pytest.fixture(autouse=True)
def real_container_calls():
    """Fail a test that tried to reach real containers, also when the app
    caught the error."""
    _real_container_calls.clear()
    yield _real_container_calls
    if _real_container_calls:
        pytest.fail(f"This test tried to reach {', '.join(sorted(set(_real_container_calls)))}.")


@pytest.fixture(autouse=True)
def _reset_leader_held():
    """The leader flag is process-global. Keep one test's acquire from
    making a later test look like the leader and start background threads."""
    from app.core import leader

    leader._held = False
    leader.allow_work()
    yield
    leader._held = False
    leader.allow_work()


@pytest.fixture(autouse=True)
def _policy_agent_accepts(monkeypatch):
    """No agent runs here, and each apply would wait for its answer.
    `test_agent_reload.py` tests the real function."""
    from app.services import policy_agent

    def reload_and_wait():
        policy_agent.trigger_reload()
        return None, None

    monkeypatch.setattr(policy_agent, "reload_and_wait", reload_and_wait)


class LifespanOff:
    """ASGI wrapper that suppresses startup/shutdown lifespan events.

    Background samplers, the GeoIP downloader, and config writes are not
    triggered for each test, while all HTTP handling still goes to the app.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            message = await receive()
            assert message["type"] == "lifespan.startup"
            await send({"type": "lifespan.startup.complete"})
            message = await receive()
            assert message["type"] == "lifespan.shutdown"
            await send({"type": "lifespan.shutdown.complete"})
            return
        await self.app(scope, receive, send)


# ---------------------------------------------------------------------------
# Session-scoped schema: create all 68 tables once, drop them at session end.
# This eliminates ~114,000 DDL operations (create+drop per test) that were the
# primary bottleneck in the test suite.
# ---------------------------------------------------------------------------

# Keep a persistent connection open for the entire session so the shared-cache
# in-memory database isn't destroyed when all pool connections are recycled.
_session_keepalive_conn = None


@pytest.fixture(scope="session", autouse=True)
def _session_schema():
    """Create the schema once per session and tear it down at the end."""
    global _session_keepalive_conn
    _session_keepalive_conn = engine.connect()
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    _session_keepalive_conn.close()


def _truncate_all_tables(session):
    """Delete all rows from all tables, respecting FK ordering.

    Uses SQLAlchemy's sorted_tables (topological order) reversed so that
    child tables are cleared before parent tables. SQLite FK enforcement
    is disabled during the truncate for speed (it's off by default in the
    test engine anyway — the app's connect pragmas don't enable it).
    """
    from sqlalchemy import text

    # Disable FK enforcement for bulk delete speed
    session.execute(text("PRAGMA foreign_keys=OFF"))
    for table in reversed(Base.metadata.sorted_tables):
        session.execute(table.delete())
    session.commit()
    # Don't re-enable FKs — the test engine has never had them on, and some
    # tests (e.g. test_backup.py) delete parent rows while children exist.


@pytest.fixture(scope="function")
def db():
    # Use the app's shared engine/SessionLocal so background services
    # (e.g. waf_metrics.sample_waf_metrics) write to the same DB the test sees.
    # Tables are created once at session scope; we just clean rows between tests.
    from app.core.database import SessionLocal

    session = SessionLocal()
    _truncate_all_tables(session)

    # Ensure the "default" risk ruleset exists (id=1) so RiskRule.ruleset_id
    # FK constraints are satisfied. The migration seeds this in production;
    # tests using Base.metadata.create_all skip the migration.
    from app.models.models import RiskRuleset

    rs = RiskRuleset(id=1, name="Default", slug="default", description="Default", enabled=True, priority=0)
    session.add(rs)
    session.commit()
    yield session
    session.close()


# ---------------------------------------------------------------------------
# Session-scoped TestClient: instantiated once, dependency overrides swapped
# per-test via the `client` fixture.
# ---------------------------------------------------------------------------

_test_client = None
_test_client_cm = None


@pytest.fixture
def client(db, monkeypatch):
    """FastAPI TestClient with auth/DB/rate-limit dependencies overridden."""

    def _get_db():
        return db

    def _get_current_user():
        return User(
            username="test-admin",
            role="admin",
            is_admin=True,
            hashed_password="x",
        )

    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[get_current_user] = _get_current_user
    app.dependency_overrides[rate_limit] = lambda: None
    app.dependency_overrides[rate_limit_by_ip] = lambda: None

    global _test_client, _test_client_cm
    if _test_client is None:
        _test_client_cm = TestClient(LifespanOff(app))
        _test_client = _test_client_cm.__enter__()

    yield _test_client

    app.dependency_overrides.clear()


@pytest.fixture
def tmp_map_files(tmp_path):
    """Create temporary HAProxy map files for geo/ASN tests."""
    country = tmp_path / "geo_country.map"
    asn = tmp_path / "geo_asn.map"
    country.write_text("")
    asn.write_text("")
    return {"country": str(country), "asn": str(asn)}


@pytest.fixture
def temp_agent_paths(tmp_path, monkeypatch):
    """Redirect policy-agent config/log paths to a temp directory for the test."""
    from app.core.config import get_settings

    settings = get_settings()
    log = tmp_path / "policy-agent.log"
    cfg = tmp_path / "policy-agent.json"
    offset = tmp_path / ".waf_metrics_offset"

    monkeypatch.setattr(settings, "POLICY_AGENT_LOG_PATH", str(log))
    monkeypatch.setattr(settings, "POLICY_AGENT_CONFIG_PATH", str(cfg))
    # sample_waf_metrics hard-codes the offset path next to the log file;
    # by setting the log path in a temp dir the offset is also temp.
    return {"log": str(log), "cfg": str(cfg), "offset": str(offset)}
