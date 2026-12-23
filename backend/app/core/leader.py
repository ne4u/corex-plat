"""Leader election: one API worker runs the migrations and background jobs.

The leader holds a PostgreSQL advisory lock on a connection of its own.
PostgreSQL frees the lock when that connection ends, however it ends. SQLite
has no such locks; there the single worker always leads.

A worker that loses the lock pauses its jobs in ``pause_while_lost`` until it
leads again. A new leader waits ``HANDOVER_SECONDS`` before it starts jobs, so
that the old one has noticed by then.
"""

import logging
import threading

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.pool import NullPool

from .config import get_settings
from .database import _is_sqlite

logger = logging.getLogger(__name__)

# How often the leader checks its lock, and the others try to get it.
CHECK_SECONDS = 5
# Longer than CHECK_SECONDS plus the time a check on a dead connection takes.
HANDOVER_SECONDS = 15

_ADVISORY_KEY = 0x434F524558  # "COREX" as a bigint

_engine: Engine | None = None
_conn: Connection | None = None
_conn_lock = threading.Lock()
_held = False
# Cleared from losing the lock until jobs may run again.
_may_work = threading.Event()
_may_work.set()


def _connect() -> Connection:
    global _engine
    if _engine is None:
        _engine = create_engine(
            get_settings().DATABASE_URL,
            poolclass=NullPool,
            # No open transaction: it would hold back vacuum, and
            # idle_in_transaction_session_timeout could end the session.
            isolation_level="AUTOCOMMIT",
            connect_args={
                "connect_timeout": 5,
                "keepalives": 1,
                "keepalives_idle": 5,
                "keepalives_interval": 2,
                "keepalives_count": 2,
                "tcp_user_timeout": 5000,
            },
        )
    return _engine.connect()


def _close() -> None:
    global _conn
    if _conn is not None:
        try:
            _conn.close()
        except Exception as exc:
            logger.debug("Closing the leader connection failed: %s", exc)
    _conn = None


def acquire_leader_lock() -> bool:
    """Try to become the leader. True if this process now is."""
    global _conn, _held
    if _is_sqlite:
        _held = True
        return True
    with _conn_lock:
        if _conn is not None:
            return True
        try:
            conn = _connect()
        except Exception as exc:
            logger.warning("Leader election cannot reach the database: %s", exc)
            return False
        try:
            # The server must also notice when this host disappears; its own
            # default takes two hours.
            for option in ("tcp_keepalives_idle = 10", "tcp_keepalives_interval = 5", "tcp_keepalives_count = 3"):
                conn.execute(text(f"SET {option}"))
            acquired = conn.execute(text("SELECT pg_try_advisory_lock(:key)"), {"key": _ADVISORY_KEY}).scalar()
        except Exception as exc:
            logger.warning("Leader election failed: %s", exc)
            acquired = False
        if not acquired:
            conn.close()
            return False
        _conn = conn
        _held = True
        return True


def renew_leader_lock() -> bool:
    """Check that this process still holds the lock; pause its jobs if not."""
    global _held
    if _is_sqlite:
        return True
    with _conn_lock:
        held = False
        if _conn is not None:
            try:
                # Asks for the lock itself: behind a connection pooler the
                # session may have changed.
                held = bool(
                    _conn.execute(
                        text(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted"
                            " AND pid = pg_backend_pid() AND objsubid = 1"
                            " AND classid::bigint = :high AND objid::bigint = :low)"
                        ),
                        {"high": _ADVISORY_KEY >> 32, "low": _ADVISORY_KEY & 0xFFFFFFFF},
                    ).scalar()
                )
            except Exception as exc:
                logger.warning("The leader connection was lost: %s", exc)
        if not held:
            _held = False
            _may_work.clear()
            _close()
        return held


def release_leader_lock() -> None:
    """Give up the lock. Closing the connection frees it."""
    global _held
    _held = False
    with _conn_lock:
        _close()


def holds_leader_lock() -> bool:
    """True when this process is the leader."""
    return _held


def allow_work() -> None:
    """Let jobs run again after the lock was lost and regained."""
    _may_work.set()


def pause_while_lost(stop: threading.Event | None = None) -> None:
    """Block while this process has lost the lock, or until ``stop`` is set.

    Every background job that only the leader may run calls this before each
    round.
    """
    while not _may_work.wait(1):
        if stop is not None and stop.is_set():
            return
