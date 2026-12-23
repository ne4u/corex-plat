"""Leader election with a PostgreSQL advisory lock (the connection is faked)."""

import threading
from unittest.mock import MagicMock

import pytest
from app.core import leader


class FakePostgres:
    """One advisory lock, held by at most one open session."""

    def __init__(self):
        self.owner = None
        self.up = True

    def connect(self):
        if not self.up:
            raise ConnectionError("down")
        conn = MagicMock()

        def execute(statement, params=None):
            if not self.up:
                raise ConnectionError("down")
            sql = str(statement)
            result = MagicMock()
            if "pg_try_advisory_lock" in sql:
                if self.owner is None:
                    self.owner = conn
                result.scalar.return_value = self.owner is conn
            elif "pg_locks" in sql:
                result.scalar.return_value = self.owner is conn
            return result

        def close():
            if self.owner is conn:
                self.owner = None

        conn.execute.side_effect = execute
        conn.close.side_effect = close
        return conn


@pytest.fixture
def postgres(monkeypatch):
    server = FakePostgres()
    monkeypatch.setattr(leader, "_is_sqlite", False)
    monkeypatch.setattr(leader, "_connect", server.connect)
    monkeypatch.setattr(leader, "_conn", None)
    return server


def _paused() -> bool:
    return not leader._may_work.is_set()


def test_sqlite_always_leads():
    assert leader.acquire_leader_lock() is True
    assert leader.renew_leader_lock() is True
    assert leader.holds_leader_lock() is True


def test_only_one_session_gets_the_lock(postgres):
    postgres.owner = "another worker"
    assert leader.acquire_leader_lock() is False
    assert leader.holds_leader_lock() is False

    postgres.owner = None
    assert leader.acquire_leader_lock() is True
    assert leader.acquire_leader_lock() is True  # still the same session
    assert leader.renew_leader_lock() is True
    assert not _paused()

    leader.release_leader_lock()
    assert postgres.owner is None
    assert leader.holds_leader_lock() is False


def test_unreachable_database_elects_nobody(postgres):
    postgres.up = False
    assert leader.acquire_leader_lock() is False


@pytest.mark.parametrize("how", ["connection", "lock"])
def test_losing_the_lock_pauses_the_jobs(postgres, how):
    assert leader.acquire_leader_lock()
    if how == "connection":
        postgres.up = False
    else:
        postgres.owner = "another worker"
    assert leader.renew_leader_lock() is False
    assert leader.holds_leader_lock() is False
    assert _paused()

    rounds = []
    job = threading.Thread(target=lambda: (leader.pause_while_lost(), rounds.append(1)), daemon=True)
    job.start()
    job.join(0.1)
    assert rounds == []

    # Getting the lock back is not enough: the caller decides when.
    postgres.up, postgres.owner = True, None
    assert leader.acquire_leader_lock()
    assert _paused()
    leader.allow_work()
    job.join(2)
    assert rounds == [1]


def test_a_paused_job_can_still_be_stopped(postgres):
    assert leader.renew_leader_lock() is False
    stop = threading.Event()
    stop.set()
    leader.pause_while_lost(stop)
