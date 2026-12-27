"""API Armor behavioral profiling sampler.

Tails the API Armor profiling log (written by the Rust body_parser module)
and upserts per-endpoint behavioral profiles. Each profile stores the set of
observed normal values across multiple dimensions:

1. Body structure (top-level JSON keys, body depth)
2. GraphQL metrics (operation, depth, complexity, field count, query hash)
3. Content type
4. Auth type
5. Response status codes
6. req_fp fingerprint
7. Client signals (param keys, param types, header count, path depth)

Once a profile is learned, its values no longer change. A request that differs
from them is recorded as an anomaly, whether the policy agent let it through
(``log_only``) or denied it (``enforce``).
"""

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.api_armor import ApiAnomaly, ApiProfile
from .settings import get_setting

logger = logging.getLogger(__name__)
settings = get_settings()


def prune_profiles(db: Session, retention_days: int) -> int:
    """Delete profiles and their anomalies older than the configured retention."""
    if retention_days <= 0:
        return 0
    from ..models.api_armor import ApiAnomaly

    cutoff = datetime.now(UTC) - timedelta(days=retention_days)

    # Delete related anomalies first.
    deleted_anomalies = db.query(ApiAnomaly).filter(ApiAnomaly.created_at < cutoff).delete(synchronize_session=False)

    deleted_profiles = db.query(ApiProfile).filter(ApiProfile.last_seen < cutoff).delete(synchronize_session=False)

    logger.info(
        "Pruned %d profiles and %d anomalies older than %s days",
        deleted_profiles,
        deleted_anomalies,
        retention_days,
    )
    return deleted_profiles


# Dimensions tracked per endpoint
DIMENSIONS = [
    "body_structure",  # top-level JSON keys
    "graphql",  # operation, depth, complexity, query_hash
    "content_type",  # request content type
    "auth_type",  # auth type (jwt, api_key, n)
    "req_fp",  # full request fingerprint
    "req_fp_param_keys",  # parameter key names
    "req_fp_param_types",  # parameter type signature
]

# Anyone who can send requests can cause anomalies, so their number and size are limited.
ANOMALIES_KEPT = 10_000
ANOMALY_EXPECTED_VALUES = 20
ANOMALY_VALUE_CHARS = 2_000


def profiling_log_path() -> str:
    """Absolute path HAProxy is told to append profiling lines to.

    Matches ``setenv API_ARMOR_PROFILING_LOG_PATH`` in the generated config,
    which uses ``os.path.abspath(API_ARMOR_PROFILE_LOG_PATH)``.
    """
    return os.path.abspath(settings.API_ARMOR_PROFILE_LOG_PATH)


def _thread_alive(worker: Any) -> bool:
    thread = getattr(worker, "_thread", None) if worker is not None else None
    return thread is not None and thread.is_alive()


def _setting_on(db: Session, key: str, default: str = "false") -> bool:
    return str(get_setting(db, key, default) or "").lower() in ("true", "1", "yes")


def api_armor_learning_on(db: Session, flag: str) -> bool:
    """True when the master toggle and one learning flag are both on."""
    return _setting_on(db, "api_armor_enabled", str(settings.API_ARMOR_ENABLED)) and _setting_on(db, flag)


class ApiArmorProfiler:
    """Background thread that tails the API Armor profiling log and upserts profiles."""

    def __init__(self, log_path: str | None = None, sample_interval: float = 5.0):
        self.log_path = log_path or profiling_log_path()
        self.sample_interval = sample_interval
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._offset = 0  # byte offset in the log file
        self._inode = 0
        self._last_prune_at = 0.0  # throttle DB prune to once per hour
        self._load_offset()

    def start(self) -> None:
        """Start the profiler background thread."""
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="api-armor-profiler")
        self._thread.start()
        logger.info("API Armor profiler started (log: %s)", self.log_path)

    def stop(self) -> None:
        """Stop the profiler background thread."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=10)
        logger.info("API Armor profiler stopped")

    def _run(self) -> None:
        """Main loop: tail the log file and process new lines."""
        # Stagger: offset 2.5s within the 5s window so this doesn't fire
        # simultaneously with the WAF metrics sampler (10s) or its own
        # first iteration.
        self._stop_event.wait(2.5)
        while not self._stop_event.is_set():
            try:
                self._process_new_lines()
                self._prune_old_profiles()
            except Exception as e:
                logger.error("API Armor profiler error: %s", e)
            self._stop_event.wait(self.sample_interval)

    def _prune_old_profiles(self) -> None:
        now = time.monotonic()
        if now - self._last_prune_at < 3600:
            return
        self._last_prune_at = now
        db = SessionLocal()
        try:
            retention_days = int(
                get_setting(db, "api_armor_profile_retention_days", str(settings.API_ARMOR_PROFILE_RETENTION_DAYS))
            )
            prune_profiles(db, retention_days)
            db.commit()
        except Exception as e:
            logger.error("Error pruning profiles: %s", e)
            db.rollback()
        finally:
            db.close()

    def _state_path(self) -> str:
        return self.log_path + ".profiler.offset"

    def _load_offset(self) -> None:
        try:
            with open(self._state_path()) as handle:
                data = json.load(handle)
            self._offset = int(data.get("offset", 0))
            self._inode = int(data.get("inode", 0))
        except OSError, ValueError, TypeError, json.JSONDecodeError:
            self._offset = 0
            self._inode = 0

    def _save_offset(self, inode: int) -> None:
        payload = json.dumps({"offset": self._offset, "inode": inode})
        tmp = self._state_path() + ".tmp"
        with open(tmp, "w") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._state_path())

    def _process_new_lines(self) -> int:
        """Read new lines from the log file and process them in one transaction.

        Returns the number of lines processed.
        """
        if not os.path.exists(self.log_path):
            return 0

        try:
            stat = os.stat(self.log_path)
        except OSError:
            return 0

        rotated_entries: list[dict] = []
        switched = False
        if self._inode and stat.st_ino != self._inode:
            rotated_entries = read_rotated_tail(self.log_path, self._inode, self._offset)
            self._offset = 0
            switched = True
        if stat.st_size < self._offset:
            self._offset = 0
        if stat.st_size == self._offset and not rotated_entries:
            if switched:
                self._inode = stat.st_ino
                try:
                    self._save_offset(stat.st_ino)
                except OSError as exc:
                    logger.error("Error persisting profiling offset: %s", exc)
            return 0

        entries: list[dict] = list(rotated_entries)
        try:
            with open(self.log_path) as handle:
                handle.seek(self._offset)
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entries.append(json.loads(line))
                    except (json.JSONDecodeError, KeyError) as exc:
                        logger.debug("Skipping malformed profiling log line: %s", exc)
                self._offset = handle.tell()
        except OSError as exc:
            logger.error("Error reading profiling log: %s", exc)
            return 0

        if entries:
            db = SessionLocal()
            try:
                for entry in entries:
                    ingest_profiling_entry(db, entry)
                drop_oldest_anomalies(db)
                db.commit()
            except Exception as exc:
                logger.error("Error processing profiling batch: %s", exc)
                db.rollback()
                return 0
            finally:
                db.close()
        try:
            self._save_offset(stat.st_ino)
            self._inode = stat.st_ino
        except OSError as exc:
            logger.error("Error persisting profiling offset: %s", exc)
        return len(entries)


def read_rotated_tail(log_path: str, inode: int, offset: int) -> list[dict]:
    """Read samples left in ``log_path.1`` after the active log was renamed."""
    rotated = log_path + ".1"
    if inode <= 0 or not os.path.exists(rotated):
        return []
    try:
        stat = os.stat(rotated)
    except OSError:
        return []
    if stat.st_ino != inode or stat.st_size <= offset:
        return []
    rows: list[dict] = []
    try:
        with open(rotated) as handle:
            handle.seek(offset)
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError, KeyError:
                    continue
    except OSError:
        return rows
    return rows


def ingest_profiling_entry(db: Session, entry: dict) -> None:
    """Process a single profiling log entry — upsert the endpoint profile and record anomalies.

    This is public so it can be called both by the background sampler and by
    the manual /api-armor/profiles/ingest test endpoint.
    """
    from .api_armor_paths import PathRejected

    method = entry.get("method", "")
    path = entry.get("path", "")
    if not method or not path:
        return

    try:
        normalized_path = normalize_path(path)
    except PathRejected:
        return

    # Find or create the profile
    profile = (
        db.query(ApiProfile).filter(ApiProfile.method == method).filter(ApiProfile.path == normalized_path).first()
    )

    # The agent denied it for another version of the profile, or a check after
    # that one did. That is nothing to learn from.
    if entry.get("denied") and not (profile and profile.learned):
        return

    if not profile:
        profile = ApiProfile(
            method=method,
            path=normalized_path,
            dimensions={},
            sample_count=0,
            status_codes={},
            learned=False,
        )
        db.add(profile)
        db.flush()

    if profile.learned:
        _record_anomaly(db, profile, entry)
    else:
        _learn_dimensions(profile, entry)
    profile.sample_count = (profile.sample_count or 0) + 1
    profile.last_seen = datetime.now(UTC)
    if not profile.enforcement:
        profile.enforcement = "log_only"

    # Update status codes
    status = entry.get("response_status")
    if status:
        codes = profile.status_codes or {}
        status_str = str(status)
        codes[status_str] = codes.get(status_str, 0) + 1
        profile.status_codes = codes
        flag_modified(profile, "status_codes")


def _learn_dimensions(profile: ApiProfile, entry: dict) -> None:
    """Add the values of a request to a profile that still learns."""
    dims = profile.dimensions or {}
    for dim in DIMENSIONS:
        value = extract_dimension(entry, dim)
        if value is not None:
            if dim not in dims:
                dims[dim] = {"values": [], "count": 0}
            dim_data = dims[dim]
            # Add value if not already seen (cap at 1000 unique values)
            value_str = json.dumps(value) if not isinstance(value, str) else value
            if value_str not in dim_data["values"] and len(dim_data["values"]) < 1000:
                dim_data["values"].append(value_str)
            dim_data["count"] = dim_data.get("count", 0) + 1

    profile.dimensions = dims
    flag_modified(profile, "dimensions")


def _record_anomaly(db: Session, profile: ApiProfile, entry: dict) -> None:
    """Record how a request differs from a learned profile, if it does."""
    dimension = check_anomaly(profile, entry)
    if dimension is None:
        return
    observed = json.dumps(extract_dimension(entry, dimension))
    if len(observed) > ANOMALY_VALUE_CHARS:
        observed = observed[:ANOMALY_VALUE_CHARS] + "…"
    expected = profile.dimensions[dimension].get("values", [])
    db.add(
        ApiAnomaly(
            listener_id=entry.get("listener_id"),
            method=profile.method,
            path=profile.path,
            dimension=dimension,
            observed_value=observed,
            expected_values={"values": expected[:ANOMALY_EXPECTED_VALUES], "count": len(expected)},
            request_id=entry.get("request_id"),
            client_ip=entry.get("client_ip"),
        )
    )


def drop_oldest_anomalies(db: Session, keep: int = ANOMALIES_KEPT) -> None:
    """Keep only the newest anomalies."""
    newest = db.query(func.max(ApiAnomaly.id)).scalar()
    if newest and newest > keep:
        db.query(ApiAnomaly).filter(ApiAnomaly.id <= newest - keep).delete(synchronize_session=False)


def normalize_path(path: str) -> str:
    """Canonicalize a path, then replace numeric/UUID/ObjectId segments with ``:id``.

    Example: ``/API/v1/users/123/`` → ``/api/v1/users/:id``.
    ``%2F`` and ``%00`` raise ``PathRejected``.
    """
    from .api_armor_paths import learning_path

    return learning_path(path)


def extract_dimension(entry: dict, dimension: str) -> Any:
    """Extract a dimension value from a profiling log entry."""
    if dimension == "body_structure":
        bs = entry.get("body_structure")
        if bs and isinstance(bs, dict):
            keys = bs.get("top_keys", [])
            return sorted(keys) if keys else None
        return None
    elif dimension == "graphql":
        gql = entry.get("graphql")
        if gql and isinstance(gql, dict):
            return {
                "operation": gql.get("operation", ""),
                "depth": gql.get("depth", 0),
                "query_hash": gql.get("query_hash", ""),
            }
        return None
    elif dimension == "content_type":
        return entry.get("content_type")
    elif dimension == "auth_type":
        return entry.get("auth_type", "n")
    elif dimension in ("req_fp", "req_fp_param_keys", "req_fp_param_types"):
        # Empty without parameters. The policy agent does not compare that either.
        return entry.get(dimension) or None
    return None


def check_anomaly(profile: ApiProfile, entry: dict) -> str | None:
    """Check if a request entry is anomalous compared to the learned profile.

    Returns the dimension name that is anomalous, or None if no anomaly.
    Decides like ``profile_decision`` in the policy agent: a dimension that
    the profile has no values for is not compared.
    """
    dims = profile.dimensions or {}
    for dim in DIMENSIONS:
        value = extract_dimension(entry, dim)
        if value is None or dim not in dims:
            continue
        value_str = json.dumps(value) if not isinstance(value, str) else value
        if value_str not in dims[dim].get("values", []):
            return dim
    return None


def finalize_profile(db: Session, profile_id: int, min_samples: int = 100) -> bool:
    """Mark a profile as learned (baseline confirmed).

    Requires at least min_samples observations.
    Returns True if the profile was finalized.
    """
    profile = db.get(ApiProfile, profile_id)
    if not profile:
        return False
    if (profile.sample_count or 0) < min_samples:
        return False
    profile.learned = True
    db.commit()
    return True


# Singleton instance. The lock serializes start/stop across the settings
# request and the leader-renewal thread so two callers cannot each spawn
# a tailer.
_profiler: ApiArmorProfiler | None = None
_learner_lock = threading.Lock()


def ensure_profiling_log_dir() -> None:
    """Create the profiling-log directory so HAProxy can append to it.

    The API often creates this directory as root with mode 0755. HAProxy may
    run as a different user and then cannot create profiling.log; the module
    used to drop those lines. The directory is on the private data volume.
    """
    directory = os.path.dirname(profiling_log_path()) or "."
    os.makedirs(directory, exist_ok=True)
    try:
        os.chmod(directory, 0o755)
    except OSError:
        pass


def start_profiler() -> None:
    """Start the API Armor profiler if enabled.

    Returns immediately when the tailer thread is already alive. A disabled
    setting does not stop a running thread; ``sync_api_armor_learners`` does.
    """
    global _profiler
    with _learner_lock:
        if _thread_alive(_profiler):
            return
        db = SessionLocal()
        try:
            if not api_armor_learning_on(db, "api_armor_profiling_learning_enabled"):
                logger.info("API Armor profiling not enabled, skipping profiler start")
                return
            interval = float(get_setting(db, "api_armor_profiler_interval", "5"))
        finally:
            db.close()
        ensure_profiling_log_dir()
        _profiler = ApiArmorProfiler(sample_interval=interval)
        _profiler.start()


def stop_profiler() -> None:
    """Stop the API Armor profiler if running."""
    global _profiler
    with _learner_lock:
        if _profiler:
            _profiler.stop()
            _profiler = None


def sync_api_armor_learners(db: Session | None = None) -> None:
    """Start or stop each learner so it matches the current settings.

    A running thread is left alone. Interval changes apply the next time
    that thread is started. A caller-supplied session is not closed.
    """
    owns_session = db is None
    if owns_session:
        db = SessionLocal()
    try:
        profiling_on = api_armor_learning_on(db, "api_armor_profiling_learning_enabled")
        schema_on = api_armor_learning_on(db, "api_armor_schema_learning_enabled")
        try:
            from .api_discovery import discovery_enabled

            discovery_on = discovery_enabled(db)
        except Exception as exc:  # never break learner sync
            logger.warning("API discovery setting read failed: %s", exc)
            discovery_on = False
    finally:
        if owns_session and db is not None:
            db.close()

    if profiling_on:
        start_profiler()
    else:
        stop_profiler()

    # Imported lazily so this module can be imported by the schema learner.
    from .api_armor_schema_learner import start_schema_learner, stop_schema_learner

    if schema_on:
        start_schema_learner()
    else:
        stop_schema_learner()

    # API discovery ingest follows its own setting (lazy import: the
    # posture module imports this one).
    try:
        from .api_discovery_posture import start_ingest, stop_ingest

        if discovery_on:
            start_ingest()
        else:
            stop_ingest()
    except Exception as exc:  # never break learner sync
        logger.warning("API discovery ingest sync failed: %s", exc)
