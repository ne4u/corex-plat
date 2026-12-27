"""Tests for API Armor behavioral profiling sampler."""

import json
import os
import tempfile
from datetime import UTC

from app.models.api_armor import ApiProfile
from app.services.api_armor_profiler import (
    ApiArmorProfiler,
    check_anomaly,
    extract_dimension,
    finalize_profile,
    normalize_path,
)


def test_normalize_path_numeric():
    """normalize_path replaces numeric IDs with :id."""
    assert normalize_path("/api/v1/users/123") == "/api/v1/users/:id"
    assert normalize_path("/api/v1/users/123/posts/456") == "/api/v1/users/:id/posts/:id"


def test_normalize_path_uuid():
    """normalize_path replaces UUIDs with :id."""
    assert normalize_path("/api/v1/users/550e8400-e29b-41d4-a716-446655440000") == "/api/v1/users/:id"


def test_normalize_path_mongo_objectid():
    """normalize_path replaces MongoDB ObjectIds with :id."""
    assert normalize_path("/api/v1/users/507f1f77bcf86cd799439011") == "/api/v1/users/:id"


def test_normalize_path_no_ids():
    """normalize_path leaves paths without IDs unchanged."""
    assert normalize_path("/api/v1/users") == "/api/v1/users"
    assert normalize_path("/api/v1/users/search") == "/api/v1/users/search"


def test_extract_dimension_content_type():
    """extract_dimension extracts content_type."""
    entry = {"content_type": "application/json"}
    assert extract_dimension(entry, "content_type") == "application/json"


def test_extract_dimension_body_structure():
    """extract_dimension extracts body_structure top_keys."""
    entry = {"body_structure": {"top_keys": ["name", "email", "age"]}}
    result = extract_dimension(entry, "body_structure")
    assert result == ["age", "email", "name"]  # sorted


def test_extract_dimension_graphql():
    """extract_dimension extracts GraphQL metrics."""
    entry = {"graphql": {"operation": "query", "depth": 3, "query_hash": "abc123"}}
    result = extract_dimension(entry, "graphql")
    assert result["operation"] == "query"
    assert result["depth"] == 3


def test_extract_dimension_auth_type():
    """extract_dimension extracts auth_type."""
    entry = {"auth_type": "jwt"}
    assert extract_dimension(entry, "auth_type") == "jwt"


def test_extract_dimension_unknown():
    """extract_dimension returns None for unknown dimensions."""
    entry = {}
    assert extract_dimension(entry, "unknown") is None


def test_check_anomaly_no_anomaly(db):
    """check_anomaly returns None when values are in the baseline."""
    profile = ApiProfile(
        method="POST",
        path="/api/v1/users",
        dimensions={
            "content_type": {"values": ["application/json"], "count": 10},
            "auth_type": {"values": ["jwt"], "count": 10},
        },
        sample_count=10,
        learned=True,
    )
    db.add(profile)
    db.commit()

    entry = {"content_type": "application/json", "auth_type": "jwt"}
    result = check_anomaly(profile, entry)
    assert result is None


def test_check_anomaly_detected(db):
    """check_anomaly returns the anomalous dimension name."""
    profile = ApiProfile(
        method="POST",
        path="/api/v1/users",
        dimensions={
            "content_type": {"values": ["application/json"], "count": 10},
            "auth_type": {"values": ["jwt"], "count": 10},
        },
        sample_count=10,
        learned=True,
    )
    db.add(profile)
    db.commit()

    # Content type not in baseline
    entry = {"content_type": "text/xml", "auth_type": "jwt"}
    result = check_anomaly(profile, entry)
    assert result == "content_type"


def test_finalize_profile_insufficient_samples(db):
    """finalize_profile fails with insufficient samples."""
    profile = ApiProfile(
        method="POST",
        path="/api/v1/users",
        dimensions={},
        sample_count=5,
        learned=False,
    )
    db.add(profile)
    db.commit()

    result = finalize_profile(db, profile.id, min_samples=100)
    assert result is False
    db.refresh(profile)
    assert profile.learned is False


def test_finalize_profile_success(db):
    """finalize_profile succeeds with sufficient samples."""
    profile = ApiProfile(
        method="POST",
        path="/api/v1/users",
        dimensions={},
        sample_count=150,
        learned=False,
    )
    db.add(profile)
    db.commit()

    result = finalize_profile(db, profile.id, min_samples=100)
    assert result is True
    db.refresh(profile)
    assert profile.learned is True


def test_profiler_processes_log_file(db):
    """ApiArmorProfiler reads a log file and creates profiles."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
        # Write some profiling log entries
        entries = [
            {"method": "POST", "path": "/api/v1/users", "content_type": "application/json"},
            {"method": "POST", "path": "/api/v1/users", "content_type": "application/json"},
            {"method": "GET", "path": "/api/v1/users/123", "content_type": "application/json"},
        ]
        for entry in entries:
            f.write(json.dumps(entry) + "\n")
        f.flush()
        log_path = f.name

    try:
        profiler = ApiArmorProfiler(log_path=log_path, sample_interval=0.1)
        # Process once
        count = profiler._process_new_lines()
        assert count == 3

        # Verify profiles were created
        profiles = db.query(ApiProfile).all()
        assert len(profiles) == 2  # POST /api/v1/users and GET /api/v1/users/:id

        post_profile = next(p for p in profiles if p.method == "POST")
        assert post_profile.sample_count == 2
        assert "content_type" in (post_profile.dimensions or {})

        get_profile = next(p for p in profiles if p.method == "GET")
        assert get_profile.path == "/api/v1/users/:id"  # normalized
    finally:
        os.unlink(log_path)


def test_prune_profiles_removes_old_profiles_and_anomalies(db):
    """prune_profiles deletes old profiles and their anomalies."""
    from datetime import datetime, timedelta

    from app.models.api_armor import ApiAnomaly
    from app.services.api_armor_profiler import prune_profiles

    old = ApiProfile(
        method="POST",
        path="/old",
        dimensions={},
        sample_count=1,
        learned=False,
        last_seen=datetime.now(UTC) - timedelta(days=90),
    )
    new = ApiProfile(
        method="POST",
        path="/new",
        dimensions={},
        sample_count=1,
        learned=False,
        last_seen=datetime.now(UTC),
    )
    db.add_all([old, new])
    db.commit()
    db.refresh(old)
    db.add(
        ApiAnomaly(
            method="POST", path="/old", dimension="content_type", created_at=datetime.now(UTC) - timedelta(days=90)
        )
    )
    db.commit()

    count = prune_profiles(db, retention_days=30)
    assert count == 1
    db.commit()

    remaining = db.query(ApiProfile).all()
    assert len(remaining) == 1
    assert remaining[0].path == "/new"
    assert db.query(ApiAnomaly).count() == 0


def test_profiler_handles_log_rotation(db):
    """ApiArmorProfiler handles log rotation (file shrinks)."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
        f.write(json.dumps({"method": "POST", "path": "/api/v1/users/with/long/path"}) + "\n")
        f.flush()
        log_path = f.name

    try:
        profiler = ApiArmorProfiler(log_path=log_path, sample_interval=0.1)
        # Process the first line
        profiler._process_new_lines()
        assert profiler._tail.offset > 0

        # Simulate log rotation — truncate and write a shorter line
        with open(log_path, "w") as f:
            f.write(json.dumps({"method": "GET", "path": "/x"}) + "\n")

        # Process again — should detect rotation (file_size < offset) and reset
        count = profiler._process_new_lines()
        assert count == 1
    finally:
        os.unlink(log_path)


# --- Anomalies of learned profiles ---

SAMPLE = {
    "method": "POST",
    "path": "/api/orders",
    "content_type": "application/json",
    "auth_type": "jwt",
    "body_structure": {"top_keys": ["items"]},
    "req_fp_param_keys": "",
}


def _learned_profile(db, *samples):
    from app.services.api_armor_profiler import ingest_profiling_entry

    for sample in samples or (SAMPLE,):
        ingest_profiling_entry(db, sample)
    db.commit()
    profile = db.query(ApiProfile).one()
    profile.learned = True
    db.commit()
    return profile


def _ingest(db, **changes):
    from app.models.api_armor import ApiAnomaly
    from app.services.api_armor_profiler import ingest_profiling_entry

    ingest_profiling_entry(db, {**SAMPLE, **changes})
    db.commit()
    db.expire_all()
    return db.query(ApiAnomaly).order_by(ApiAnomaly.id).all()


def test_a_learned_profile_records_what_differs_and_stays_as_it_is(db):
    profile = _learned_profile(db)
    before = json.dumps(profile.dimensions)
    assert _ingest(db) == []

    for _ in range(2):  # the second one is not normal either
        found = _ingest(db, content_type="text/xml", client_ip="203.0.113.9", request_id="abc", listener_id=None)
    assert len(found) == 2
    assert (found[0].method, found[0].path, found[0].dimension) == ("POST", "/api/orders", "content_type")
    assert (found[0].client_ip, found[0].request_id) == ("203.0.113.9", "abc")
    assert json.loads(found[0].observed_value) == "text/xml"
    assert found[0].expected_values == {"values": ["application/json"], "count": 1}
    assert json.dumps(profile.dimensions) == before
    assert profile.sample_count == 4  # still seen, so that it is not pruned


def test_a_profile_that_still_learns_has_no_anomalies(db):
    from app.services.api_armor_profiler import ingest_profiling_entry

    ingest_profiling_entry(db, SAMPLE)
    assert _ingest(db, content_type="text/xml") == []
    assert db.query(ApiProfile).one().dimensions["content_type"]["values"] == ["application/json", "text/xml"]


def test_only_what_the_policy_agent_compares_is_an_anomaly(db):
    """Neither a dimension without learned values, nor an empty parameter fingerprint."""
    _learned_profile(db, {**SAMPLE, "body_structure": None, "req_fp_param_keys": "abc"})
    assert _ingest(db, req_fp_param_keys="") == []
    assert _ingest(db, req_fp_param_keys="abc", graphql={"operation": "query", "depth": 2, "query_hash": "h"}) == []
    assert [a.dimension for a in _ingest(db, req_fp_param_keys="other")] == ["req_fp_param_keys"]


def test_a_denied_request_is_an_anomaly_but_teaches_nothing(db):
    from app.models.api_armor import ApiSchema
    from app.services.api_armor_schema_learner import ingest_schema_learning_entry

    denied = {**SAMPLE, "path": "/api/new", "denied": True, "body_sample": {"x": 1}}
    assert _ingest(db, **denied) == []
    assert db.query(ApiProfile).count() == 0
    ingest_schema_learning_entry(db, denied)
    assert db.query(ApiSchema).count() == 0

    _learned_profile(db)
    assert len(_ingest(db, denied=True, auth_type="n")) == 1


def test_anomalies_stay_small_and_few(db):
    from app.models.api_armor import ApiAnomaly
    from app.services.api_armor_profiler import ANOMALY_VALUE_CHARS, drop_oldest_anomalies

    _learned_profile(db, *({**SAMPLE, "content_type": f"type/{n}"} for n in range(50)))
    found = _ingest(db, content_type="x" * 100_000)
    assert len(found[0].observed_value) <= ANOMALY_VALUE_CHARS + 1
    assert len(found[0].expected_values["values"]) == 20 and found[0].expected_values["count"] == 50

    for _ in range(4):
        found = _ingest(db, content_type="text/xml")
    newest = [a.id for a in found[-3:]]
    drop_oldest_anomalies(db, keep=3)
    db.commit()
    assert [a.id for a in db.query(ApiAnomaly).order_by(ApiAnomaly.id)] == newest


def test_the_migration_lets_anomalies_outlive_their_listener(tmp_path):
    import importlib.util
    from pathlib import Path

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import create_engine, text

    versions = Path(__file__).resolve().parents[2] / "app" / "db" / "versions"
    spec = importlib.util.spec_from_file_location("m", versions / "a1n2o3m4l5i6_anomalies_outlive_listeners.py")
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    engine = create_engine(f"sqlite:///{tmp_path}/anomalies.db")

    def run(step):
        with engine.begin() as conn, Operations.context(MigrationContext.configure(conn)):
            step()

    def rows(*statements):
        with engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=ON"))
            for statement in statements:
                conn.execute(text(statement))
            return conn.execute(text("SELECT id, listener_id FROM api_anomalies ORDER BY id")).all()

    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE listeners (id INTEGER PRIMARY KEY)"))
        conn.execute(
            text(
                "CREATE TABLE api_anomalies (id INTEGER PRIMARY KEY, listener_id INTEGER, "
                "FOREIGN KEY(listener_id) REFERENCES listeners (id))"
            )
        )
        conn.execute(text("INSERT INTO listeners VALUES (1)"))
        conn.execute(text("INSERT INTO api_anomalies VALUES (1, 1)"))

    run(migration.upgrade)
    assert rows("INSERT INTO api_anomalies VALUES (2, 99)", "INSERT INTO listeners VALUES (2)") == [(1, 1), (2, 99)]
    run(migration.downgrade)
    assert rows() == [(1, 1), (2, None)]
