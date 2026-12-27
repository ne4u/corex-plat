"""The place in a log of the policy agent only moves past what was saved."""

import json
import logging
import os

import pytest
from app.models.api_armor import ApiEndpoint, ApiProfile, ApiSchema
from app.services import api_armor_profiler, api_armor_schema_learner, api_discovery_posture, log_tail
from app.services.log_tail import LogTail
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
    assert [r.getMessage().split(",")[0] for r in caplog.records] == [f"Skipped 2 samples from {path}"]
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

    def commit(_):
        raise _outage()

    with monkeypatch.context() as outage:
        outage.setattr("sqlalchemy.orm.Session.commit", commit)
        assert worker._process_new_lines() == 0
    assert db.query(model).count() == 0
    assert worker._process_new_lines() == 1
    assert db.query(model).count() == 1
