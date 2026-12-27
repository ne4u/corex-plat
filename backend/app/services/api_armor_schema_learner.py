"""API Armor schema-learning sampler.

Tails the same profiling log as the profiler and, when schema learning is
enabled, merges observed request bodies ("body_sample") into per-endpoint
learned JSON Schemas. It also prunes old learned schemas by retention.
"""

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.api_armor import ApiSchema
from .api_armor_profiler import api_armor_learning_on, ensure_profiling_log_dir, profiling_log_path, read_rotated_tail
from .api_armor_schemas import merge_learned_schema, merge_learned_shape
from .settings import get_setting

logger = logging.getLogger(__name__)
settings = get_settings()

# Default cap on body sample size to avoid storing huge payloads.
_MAX_BODY_SAMPLE_SIZE = 4096


class ApiArmorSchemaLearner:
    """Background thread that tails the profiling log and learns schemas."""

    def __init__(self, log_path: str | None = None, sample_interval: float = 5.0):
        self.log_path = log_path or profiling_log_path()
        self.sample_interval = sample_interval
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._offset = 0
        self._inode = 0
        self._last_prune_at = 0.0  # throttle DB prune to once per hour
        self._load_offset()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="api-armor-schema-learner")
        self._thread.start()
        logger.info("API Armor schema learner started (log: %s)", self.log_path)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=10)
        logger.info("API Armor schema learner stopped")

    def _run(self) -> None:
        # Stagger: offset 7.5s within the 10s window (5s default interval
        # means this fires at 7.5, 12.5, 17.5... — interleaved with the
        # profiler at 2.5, 7.5, 12.5...).
        self._stop_event.wait(7.5)
        while not self._stop_event.is_set():
            try:
                self._process_new_lines()
                self._prune_old_schemas()
            except Exception as e:
                logger.error("API Armor schema learner error: %s", e)
            self._stop_event.wait(self.sample_interval)

    def _state_path(self) -> str:
        return self.log_path + ".schema.offset"

    def _load_offset(self) -> None:
        try:
            with open(self._state_path()) as handle:
                data = json.load(handle)
            self._offset = int(data.get("offset", 0))
            self._inode = int(data.get("inode", 0))
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            self._offset = 0
            self._inode = 0

    def _save_offset(self, inode: int) -> None:
        tmp = self._state_path() + ".tmp"
        with open(tmp, "w") as handle:
            json.dump({"offset": self._offset, "inode": inode}, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._state_path())

    def _process_new_lines(self) -> int:
        if not os.path.exists(self.log_path):
            return 0

        try:
            stat = os.stat(self.log_path)
        except OSError:
            return 0

        rotated_entries: list[dict[str, Any]] = []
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
                    logger.error("Error persisting schema-learner offset: %s", exc)
            return 0

        entries: list[dict[str, Any]] = list(rotated_entries)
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
                        logger.debug("Skipping malformed schema-learning log line: %s", exc)
                self._offset = handle.tell()
        except OSError as exc:
            logger.error("Error reading profiling log for schema learning: %s", exc)
            return 0

        if entries:
            db = SessionLocal()
            try:
                for entry in entries:
                    ingest_schema_learning_entry(db, entry, commit=False)
                db.commit()
            except Exception as exc:
                logger.error("Error merging learned schemas: %s", exc)
                db.rollback()
                return 0
            finally:
                db.close()
        try:
            self._save_offset(stat.st_ino)
            self._inode = stat.st_ino
        except OSError as exc:
            logger.error("Error persisting schema-learner offset: %s", exc)
        return len(entries)

    def _prune_old_schemas(self) -> None:
        now = time.monotonic()
        if now - self._last_prune_at < 3600:
            return
        self._last_prune_at = now
        db = SessionLocal()
        try:
            retention_days = int(
                get_setting(
                    db,
                    "api_armor_schema_learn_retention_days",
                    str(getattr(settings, "API_ARMOR_SCHEMA_LEARN_RETENTION_DAYS", 30)),
                )
            )
            prune_learned_schemas(db, retention_days)
            db.commit()
        except Exception as e:
            logger.error("Error pruning learned schemas: %s", e)
            db.rollback()
        finally:
            db.close()


def ingest_schema_learning_entry_from_log(entry: dict[str, Any]) -> None:
    """Ingest one profiling line in its own transaction."""
    db = SessionLocal()
    try:
        ingest_schema_learning_entry(db, entry, commit=True)
    except Exception as exc:
        logger.error("Error merging learned schema: %s", exc)
        db.rollback()
    finally:
        db.close()


def ingest_schema_learning_entry(db: Session, entry: dict[str, Any], *, commit: bool = True) -> None:
    """Merge one profiling entry. Structural shapes never carry raw values."""
    method = entry.get("method", "")
    path = entry.get("path", "")
    if not method or not path:
        return
    if entry.get("auth_valid") is False or entry.get("denied"):
        return

    body = entry.get("body_sample")
    if isinstance(body, dict) and body.get("__armor_shape"):
        merge_learned_shape(db, method, path, body, commit=commit)
        return
    if body is None:
        graphql = entry.get("graphql")
        if graphql and isinstance(graphql, dict):
            body = {"operation": graphql.get("operation", ""), "hash": graphql.get("query_hash", "")}
        else:
            return
    if not isinstance(body, dict):
        return
    merge_learned_schema(db, method, path, _truncate_body_sample(body), commit=commit)


def _truncate_body_sample(body: Any) -> Any:
    """Truncate string values in a body sample to avoid huge payloads."""
    if isinstance(body, dict):
        out = {}
        for k, v in body.items():
            if isinstance(v, str) and len(v) > _MAX_BODY_SAMPLE_SIZE:
                out[k] = v[:_MAX_BODY_SAMPLE_SIZE]
            else:
                out[k] = _truncate_body_sample(v)
        return out
    if isinstance(body, list):
        return [_truncate_body_sample(item) for item in body[:8]]
    return body


def prune_learned_schemas(db: Session, retention_days: int) -> int:
    """Delete learned schemas older than the configured retention."""
    if retention_days <= 0:
        return 0
    cutoff = datetime.now(UTC) - timedelta(days=retention_days)
    count = (
        db.query(ApiSchema)
        .filter(ApiSchema.source == "learned")
        .filter(ApiSchema.updated_at < cutoff)
        .delete(synchronize_session=False)
    )
    return count


# Singleton management
_learner: ApiArmorSchemaLearner | None = None


def start_schema_learner() -> None:
    """Start the API Armor schema learner if globally enabled.

    Returns immediately when the tailer thread is already alive. A disabled
    setting does not stop a running thread; ``sync_api_armor_learners`` does.
    """
    global _learner
    from .api_armor_profiler import _learner_lock

    with _learner_lock:
        if _learner is not None and _learner._thread is not None and _learner._thread.is_alive():
            return

        db = SessionLocal()
        try:
            if not api_armor_learning_on(db, "api_armor_schema_learning_enabled"):
                logger.info("API Armor schema learning not enabled, skipping learner start")
                return
            interval = float(get_setting(db, "api_armor_schema_learn_interval", "30"))
        finally:
            db.close()
        ensure_profiling_log_dir()
        _learner = ApiArmorSchemaLearner(sample_interval=interval)
        _learner.start()


def stop_schema_learner() -> None:
    """Stop the API Armor schema learner if running."""
    global _learner
    from .api_armor_profiler import _learner_lock

    with _learner_lock:
        if _learner:
            _learner.stop()
            _learner = None
