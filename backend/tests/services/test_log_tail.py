"""The place in a log of the policy agent only moves past what was saved."""

import json
import logging
import os
import time
from datetime import UTC, datetime

import pytest
from app.models.api_armor import ApiEndpoint, ApiProfile, ApiSchema
from app.models.mcp import McpEvent
from app.models.models import WafMetric
from app.services import (
    api_armor_profiler,
    api_armor_schema_learner,
    api_discovery_posture,
    log_tail,
    mcp_metrics,
    waf_metrics,
)
from app.services.log_tail import LogTail, drain_pair, parse_object
from sqlalchemy.exc import IntegrityError, OperationalError, TimeoutError


class Refused(Exception):
    """What psycopg2 raises, with the code of the error."""

    def __init__(self, code):
        super().__init__(f"code {code}")
        self.pgcode = code


class Database:
    """Saves numbers, except the ones it has an error for, and nothing while it is down."""

    def __init__(self):
        self.rows, self.errors, self.down = [], {}, None

    def save(self, entries):
        if self.down:
            raise self.down
        for entry in entries:
            if entry["n"] in self.errors:
                raise self.errors[entry["n"]]
        self.rows += [entry["n"] for entry in entries]


@pytest.fixture
def database():
    return Database()


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "samples.log")


def _tail(path, database, **options):
    return LogTail(path, path + ".offset", database.save, **options)


def _log(path, *numbers):
    with open(path, "a") as log:
        log.writelines(json.dumps({"n": n}) + "\n" for n in numbers)


def _outage(code=None):
    return OperationalError("INSERT", {}, Refused(code))


@pytest.mark.parametrize(
    "error",
    [
        _outage(),  # no connection
        _outage("57P01"),  # shut down
        _outage("40P01"),  # deadlock
        _outage("53100"),  # disk full
        TimeoutError("no free connection"),
        ConnectionError("gone"),
    ],
)
def test_samples_wait_until_the_database_is_back(path, database, error):
    tail = _tail(path, database)
    _log(path, 1)
    assert tail.drain() == 1
    _log(path, 2, 3)
    database.down = error
    assert tail.drain() == 0
    # Also after a restart of the backend.
    tail = _tail(path, database)
    assert tail.drain() == 0
    database.down = None
    _log(path, 4)
    assert tail.drain() == 3
    assert tail.drain() == 0
    assert database.rows == [1, 2, 3, 4]


def test_samples_wait_while_the_log_is_renamed(path, database):
    tail = _tail(path, database)
    _log(path, 1)
    tail.drain()
    _log(path, 2)
    database.down = _outage()
    tail.drain()
    os.rename(path, path + ".1")
    _log(path, 3)
    assert tail.drain() == 0
    database.down = None
    assert _tail(path, database).drain() == 2
    assert database.rows == [1, 2, 3]


@pytest.mark.parametrize(
    "error",
    [
        _outage("54000"),  # a value too long for its index
        IntegrityError("INSERT", {}, Refused("23505")),
        IntegrityError("INSERT", {}, Exception("SQLite has no codes")),
        TypeError("not what it should be"),
    ],
)
def test_only_the_sample_that_is_refused_is_skipped(path, database, error, caplog):
    database.errors = {3: error, 8: error}
    _log(path, *range(10))
    tail = _tail(path, database)
    with caplog.at_level(logging.WARNING):
        assert tail.drain() == 8
    assert database.rows == [0, 1, 2, 4, 5, 6, 7, 9]
    assert [r.getMessage().split(",")[0] for r in caplog.records] == [f"Skipped 2 entries of {path}"]
    assert tail.drain() == 0


def test_an_outage_after_a_refused_sample_neither_loses_nor_repeats_any(path, database):
    database.errors = {1: _outage("54000"), 6: _outage()}
    _log(path, *range(8))
    tail = _tail(path, database)
    tail.drain()
    database.errors.popitem()
    tail.drain()
    assert database.rows == [0, 2, 3, 4, 5, 6, 7]


def test_a_line_that_is_still_being_written_is_read_later(path, database):
    tail = _tail(path, database)
    with open(path, "a") as log:
        log.write('{"n": 1}\nnot json\n[]\n{"n"')
        log.flush()
        assert tail.drain() == 1
        log.write(": 2}\n")
    assert tail.drain() == 1
    assert database.rows == [1, 2]


def test_a_long_log_is_saved_in_parts_and_can_be_stopped(path, database, monkeypatch):
    monkeypatch.setattr(log_tail, "BATCH", 2)
    _log(path, *range(5))
    tail = _tail(path, database, stopped=lambda: len(database.rows) >= 4)
    assert tail.drain() == 4
    assert _tail(path, database).drain() == 1
    assert database.rows == [0, 1, 2, 3, 4]


@pytest.mark.parametrize(
    "module, reader, model, sample",
    [
        (api_armor_profiler, "ApiArmorProfiler", ApiProfile, {"content_type": "text/plain"}),
        (api_armor_schema_learner, "ApiArmorSchemaLearner", ApiSchema, {"body_sample": {"a": 1}}),
        (api_discovery_posture, "ApiDiscoveryIngest", ApiEndpoint, {"v": 1, "count": 1}),
    ],
)
def test_api_armor_keeps_its_samples_during_an_outage(db, path, monkeypatch, module, reader, model, sample):
    with open(path, "w") as log:
        log.write(json.dumps({"method": "POST", "path": "/a", **sample}) + "\n")
    worker = getattr(module, reader)(log_path=path)

    assert _in_an_outage(monkeypatch, worker._process_new_lines) == 0
    assert db.query(model).count() == 0
    assert worker._process_new_lines() == 1
    assert db.query(model).count() == 1


# --- Logs that are read with a place in the renamed file, too ---


def _drain(path, database):
    return drain_pair(path, path + ".offset", parse_object, database.save)


def test_both_files_wait_until_the_database_is_back(path, database):
    _log(path, 1)
    assert _drain(path, database)
    _log(path, 2)
    database.down = _outage()
    assert not _drain(path, database)
    os.rename(path, path + ".1")
    _log(path, 3)
    assert not _drain(path, database)
    assert database.rows == [1]
    database.down = None
    assert _drain(path, database)
    # Its writer may not know yet that the log has another name.
    _log(path + ".1", 4)
    assert _drain(path, database)
    assert database.rows == [1, 2, 3, 4]


def test_a_refused_entry_does_not_hold_up_the_other_file(path, database):
    database.errors = {2: _outage("22001")}
    _log(path + ".1", 1, 2)
    _log(path, 3)
    assert _drain(path, database)
    assert _drain(path, database)
    assert database.rows == [1, 3]


def test_without_a_log_nothing_is_written(tmp_path, database):
    assert _drain(str(tmp_path / "missing.log"), database)
    assert list(tmp_path.iterdir()) == []


def _waf_line(**fields):
    return json.dumps({"module": "waf", "action": "deny", "client_ip": "192.0.2.1", "uri": "/x", **fields}) + "\n"


def _in_an_outage(monkeypatch, step):
    def commit(_):
        raise _outage()

    with monkeypatch.context() as outage:
        outage.setattr("sqlalchemy.orm.Session.commit", commit)
        return step()


def test_waf_events_of_an_outage_are_stored_with_their_own_time(db, temp_agent_paths, monkeypatch):
    happened = int(time.time()) - 3600
    with open(temp_agent_paths["log"], "w") as log:
        log.write(_waf_line(time=happened, rule_id=1) + _waf_line(time=1, rule_id=2) + _waf_line(time=1e30, rule_id=3))
    assert _in_an_outage(monkeypatch, waf_metrics.sample_waf_metrics) is False
    assert db.query(WafMetric).count() == 0
    assert waf_metrics.sample_waf_metrics() is True
    assert waf_metrics.sample_waf_metrics() is True
    stored = [m.captured_at.replace(tzinfo=UTC).timestamp() for m in db.query(WafMetric).order_by(WafMetric.id)]
    assert stored[0] == happened
    assert stored[1:] == pytest.approx([time.time()] * 2, abs=60)  # A time that makes no sense.


def test_the_waf_log_is_not_rotated_while_events_wait_in_it(db, temp_agent_paths, monkeypatch):
    class Stop(BaseException):
        pass

    def one_round():
        waits = iter([None])

        def sleep(_):
            if next(waits, Stop) is Stop:
                raise Stop

        monkeypatch.setattr(waf_metrics.time, "sleep", sleep)
        with pytest.raises(Stop):
            waf_metrics._waf_sampler_loop()

    monkeypatch.setattr(waf_metrics.settings, "WAF_LOG_RETENTION_LINES", 1)
    monkeypatch.setattr(waf_metrics.leader, "pause_while_lost", lambda: None)
    monkeypatch.setattr(waf_metrics, "_signal_agent_reopen", lambda: True)
    path = temp_agent_paths["log"]
    with open(path, "w") as log:
        log.write(_waf_line(rule_id=1) + _waf_line(rule_id=2))
    _in_an_outage(monkeypatch, one_round)
    assert not os.path.exists(path + ".1")
    one_round()
    assert os.path.exists(path + ".1")
    assert db.query(WafMetric).count() == 2


def test_mcp_events_of_an_outage_are_stored_later(db, path, monkeypatch):
    monkeypatch.setattr(mcp_metrics.settings, "MCP_EVENTS_LOG_PATH", path)
    with open(path, "w") as log:
        log.write('{"ts": "2026-12-20T10:00:00Z", "request_id": "r1", "method": "tools/list"}\n{}\n')
    _in_an_outage(monkeypatch, mcp_metrics.sample_mcp_metrics)
    assert db.query(McpEvent).count() == 0
    mcp_metrics.sample_mcp_metrics()
    mcp_metrics.sample_mcp_metrics()
    assert [(e.request_id, e.captured_at) for e in db.query(McpEvent)] == [("r1", datetime(2026, 12, 20, 10))]
