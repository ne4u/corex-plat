"""Integration tests for the /audit-events endpoints."""

from datetime import UTC


def test_list_audit_events_empty(client, db):
    res = client.get("/api/v1/audit-events")
    assert res.status_code == 200
    assert res.json() == []


def test_list_audit_events_after_mutation(client, db):
    # Creating a backend should produce an audit event via middleware
    res = client.post("/api/v1/backends", json={"name": "test-backend", "protocol": "http"})
    assert res.status_code == 200

    res = client.get("/api/v1/audit-events")
    assert res.status_code == 200
    events = res.json()
    # At least one event should exist (the create_backend)
    audit_events = [e for e in events if e["action"] == "create_backend"]
    assert len(audit_events) >= 1

    event = audit_events[0]
    assert event["method"] == "POST"
    assert event["path"] == "/api/v1/backends"
    assert event["resource_type"] == "backend"
    assert event["snapshot_id"] is None  # not yet applied
    # Payload should be captured (JSON body)
    assert event["payload"] is not None
    assert event["payload"].get("name") == "test-backend"


def test_audit_event_payload_not_captured_for_auth(client, db):
    # Auth endpoints should not capture payload
    # We need to hit the token endpoint; it will fail but middleware still logs
    client.post("/api/v1/auth/token", data={"username": "x", "password": "y"})
    res = client.get("/api/v1/audit-events")
    events = res.json()
    auth_events = [e for e in events if e["action"] == "login"]
    if auth_events:
        assert auth_events[0]["payload"] is None


def test_audit_event_resource_id_from_response(client, db):
    res = client.post("/api/v1/backends", json={"name": "rid-test", "protocol": "http"})
    backend_id = res.json()["id"]

    res = client.get("/api/v1/audit-events")
    events = res.json()
    create_events = [e for e in events if e["action"] == "create_backend"]
    assert len(create_events) >= 1
    # The resource_id should be populated from the response body
    assert create_events[0]["resource_id"] == str(backend_id)


def test_audit_events_filter_by_action(client, db):
    client.post("/api/v1/backends", json={"name": "filter-test-1", "protocol": "http"})
    client.post("/api/v1/listeners", json={"name": "listener-1", "address": "*:8080", "protocol": "http"})

    res = client.get("/api/v1/audit-events", params={"action": "create_backend"})
    assert res.status_code == 200
    events = res.json()
    assert all("create_backend" in e["action"] for e in events)


def test_audit_events_has_snapshot_filter(client, db):
    """Pending/applied filter uses last_applied_at timestamp, not snapshot_id FK."""
    from datetime import datetime

    from app.services.settings import set_setting

    # Create a backend (will be pending — no last_applied_at set yet)
    client.post("/api/v1/backends", json={"name": "snap-filter-test", "protocol": "http"})

    # With no last_applied_at, all config events are pending
    res = client.get("/api/v1/audit-events", params={"has_snapshot": "false"})
    assert res.status_code == 200
    events = res.json()
    assert len(events) >= 1
    assert all(e["snapshot_id"] is None for e in events)

    # Set last_applied_at to now — the event was created before this, so it's applied
    now = datetime.now(UTC)
    set_setting(db, "last_applied_at", now.isoformat())
    db.commit()

    # Filter for applied only — should include the backend event
    res = client.get("/api/v1/audit-events", params={"has_snapshot": "true"})
    assert res.status_code == 200
    events = res.json()
    assert len(events) >= 1
    # Applied events have snapshot_created_at set (even if snapshot_id is null for pruned)
    assert all(e["snapshot_created_at"] is not None for e in events)

    # Filter for pending — should be empty (no events after last_applied_at)
    res = client.get("/api/v1/audit-events", params={"has_snapshot": "false"})
    assert res.status_code == 200
    events = res.json()
    assert len(events) == 0


def test_audit_events_pending_after_apply_then_new_event(client, db):
    """After last_applied_at is set, new events show as pending, old as applied."""
    from datetime import datetime, timedelta

    from app.services.settings import set_setting

    # Set last_applied_at to 10 minutes ago
    past = datetime.now(UTC) - timedelta(minutes=10)
    set_setting(db, "last_applied_at", past.isoformat())
    db.commit()

    # Create a backend NOW (after last_applied_at) — should be pending
    client.post("/api/v1/backends", json={"name": "after-apply-test", "protocol": "http"})

    res = client.get("/api/v1/audit-events", params={"has_snapshot": "false"})
    assert res.status_code == 200
    events = res.json()
    assert len(events) >= 1
    assert any(e["action"] == "create_backend" for e in events)


def test_audit_events_export_csv(client, db):
    client.post("/api/v1/backends", json={"name": "export-test", "protocol": "http"})

    res = client.get("/api/v1/audit-events/export")
    assert res.status_code == 200
    assert "text/csv" in res.headers.get("content-type", "")
    assert "attachment" in res.headers.get("content-disposition", "")

    lines = res.text.strip().splitlines()
    # Header row
    header = lines[0].split(",")
    assert "action" in header
    assert "method" in header
    assert "payload" in header
    assert "snapshot_id" in header
    # At least one data row
    assert len(lines) >= 2


def test_get_request_not_audited(client, db):
    # GET requests should not produce audit events
    client.get("/api/v1/backends")
    res = client.get("/api/v1/audit-events")
    events = res.json()
    # No event should have method GET
    assert all(e["method"] != "GET" for e in events)


def test_audit_event_filter_options(client, db):
    # Create some events with known values
    client.post("/api/v1/backends", json={"name": "filter-opts-1", "protocol": "http"})
    client.post("/api/v1/listeners", json={"name": "listener-opts-1", "address": "*:8081", "protocol": "http"})

    res = client.get("/api/v1/audit-events/filters")
    assert res.status_code == 200
    data = res.json()
    assert "usernames" in data
    assert "actions" in data
    assert "resource_types" in data
    assert "ip_addresses" in data
    # Actions should include create_backend and create_listener
    assert "create_backend" in data["actions"]
    assert "create_listener" in data["actions"]
    # Resource types should include backend and listener
    assert "backend" in data["resource_types"]
    assert "listener" in data["resource_types"]


def test_audit_event_config_change_false_for_validate(client, db):
    """POST /security-rules/validate (validation-only) should create a config_change=False event."""
    client.post("/api/v1/security-rules/validate", json={"expression": "ip == '1.2.3.4'"})

    res = client.get("/api/v1/audit-events")
    events = res.json()
    validate_events = [e for e in events if e["action"] == "validate_security_rule"]
    assert len(validate_events) >= 1
    assert validate_events[0]["config_change"] is False


def test_audit_event_config_change_true_for_backend(client, db):
    """POST /backends should create a config_change=True event."""
    client.post("/api/v1/backends", json={"name": "cc-test", "protocol": "http"})

    res = client.get("/api/v1/audit-events")
    events = res.json()
    backend_events = [e for e in events if e["action"] == "create_backend"]
    assert len(backend_events) >= 1
    assert backend_events[0]["config_change"] is True


def test_audit_events_pending_filter_excludes_non_config(client, db):
    """has_snapshot=false should exclude config_change=False events."""
    # Create a non-config event (validation-only)
    client.post("/api/v1/security-rules/validate", json={"expression": "ip == '1.2.3.4'"})
    # Create a config-affecting event
    client.post("/api/v1/backends", json={"name": "pending-filter-test", "protocol": "http"})

    # Filter for pending only — should include backend but NOT validate
    res = client.get("/api/v1/audit-events", params={"has_snapshot": "false"})
    assert res.status_code == 200
    events = res.json()
    assert all(e["snapshot_id"] is None for e in events)
    # All pending events should be config_change=True
    assert all(e["config_change"] is True for e in events)
    # Should NOT include the validate event
    assert not any(e["action"] == "validate_security_rule" for e in events)
    # Should include the backend event
    assert any(e["action"] == "create_backend" for e in events)


def test_audit_events_all_includes_non_config(client, db):
    """has_snapshot unset (all) should include both config and non-config events."""
    client.post("/api/v1/security-rules/validate", json={"expression": "ip == '1.2.3.4'"})
    client.post("/api/v1/backends", json={"name": "all-filter-test", "protocol": "http"})

    res = client.get("/api/v1/audit-events")
    events = res.json()
    # Should include both types
    assert any(e["config_change"] is False for e in events)
    assert any(e["config_change"] is True for e in events)


def _event(db, **over):
    from app.models.base import utcnow
    from app.models.models import AuditEvent

    event = AuditEvent(**{
        "action": "create_backend", "method": "POST", "path": "/api/v1/backends", "username": "alex",
        "resource_type": "backend", "ip_address": "10.20.0.14", "status_code": 200, "config_change": True,
        "created_at": utcnow(), **over,
    })  # fmt: skip
    db.add(event)
    db.commit()
    return event.id


def _ids(client, **params):
    res = client.get("/api/v1/audit-events", params=params)
    assert res.status_code == 200
    return [e["id"] for e in res.json()]


def _applied(db, when):
    from app.services.settings import set_setting

    set_setting(db, "last_applied_at", when.isoformat())
    db.commit()


def test_exact_filters_match_the_whole_value(client, db):
    wanted = _event(db)
    other = _event(
        db, username="alexandra", ip_address="10.20.0.140", action="create_backend_rule", resource_type="backend_rule"
    )
    for name, value in {
        "username": "alex", "ip_address": "10.20.0.14", "action": "create_backend", "resource": "backend",
    }.items():  # fmt: skip
        assert _ids(client, **{name: value, "exact": "true"}) == [wanted], name
        # Without it, a part is enough, as before.
        assert _ids(client, **{name: value}) == [other, wanted], name


def test_failed_filter(client, db):
    good, refused, broken = _event(db), _event(db, status_code=422), _event(db, status_code=500)
    assert _ids(client, failed="true") == [broken, refused]
    assert _ids(client, failed="false") == [good]


def test_only_changes_are_pending_or_applied(client, db):
    from datetime import timedelta

    from app.models.base import utcnow

    now = utcnow()
    ids = {}
    for when, at in {"applied": now - timedelta(hours=2), "pending": now}.items():
        ids[when] = _event(db, created_at=at)
        # Nobody knows what a request changed that ended with an error of the server.
        ids[f"{when} 500"] = _event(db, created_at=at, status_code=500)
        ids[f"{when} refused"] = _event(db, created_at=at, status_code=422)
        ids[f"{when} login"] = _event(db, created_at=at, action="login", config_change=False)
    _applied(db, now - timedelta(hours=1))

    states = {e["id"]: e["state"] for e in client.get("/api/v1/audit-events").json()}
    assert {name: states[i] for name, i in ids.items()} == {
        "applied": "applied", "applied 500": "applied", "applied refused": None, "applied login": None,
        "pending": "pending", "pending 500": "pending", "pending refused": None, "pending login": None,
    }  # fmt: skip
    # The filters say the same as the field.
    for state, has_snapshot in {"applied": "true", "pending": "false"}.items():
        assert set(_ids(client, has_snapshot=has_snapshot)) == {ids[state], ids[f"{state} 500"]}


def test_nothing_is_applied_before_the_first_apply(client, db):
    pending = _event(db)
    assert _ids(client, has_snapshot="true") == []
    assert _ids(client, has_snapshot="false") == [pending]


def test_events_before_a_deleted_snapshot_are_not_put_under_a_later_one(client, db):
    import csv
    import io
    from datetime import timedelta

    from app.models.base import utcnow
    from app.models.tasks import ConfigSnapshot

    now = utcnow()
    old, same, new = (_event(db, created_at=now - timedelta(hours=hours)) for hours in (5, 3, 2))
    for number, hours in {7: 3, 8: 1}.items():
        db.add(ConfigSnapshot(id=number, snapshot_path=f"/tmp/{number}.json", created_at=now - timedelta(hours=hours)))
    _applied(db, now - timedelta(hours=1))

    events = {e["id"]: e for e in client.get("/api/v1/audit-events").json()}
    assert events[new]["snapshot_id"] == 8
    # All that are gone are older than 7, so none of them can be the first after an event of that moment.
    assert events[same]["snapshot_id"] == 7
    # Snapshots 1 to 6 are gone. One of them may have been the first after it.
    assert events[old]["snapshot_id"] is None
    assert events[old]["state"] == "applied"

    rows = csv.DictReader(io.StringIO(client.get("/api/v1/audit-events/export").text))
    assert {int(row["id"]): row["snapshot_id"] for row in rows} == {old: "", same: "7", new: "8"}


def test_export_uses_the_same_filters_as_the_list(client, db):
    import csv
    import io

    _event(db, username="alexandra")
    _event(db, status_code=422)
    wanted = _event(db)
    params = {"username": "alex", "exact": "true", "failed": "false", "has_snapshot": "false"}
    res = client.get("/api/v1/audit-events/export", params=params)
    assert [int(row["id"]) for row in csv.DictReader(io.StringIO(res.text))] == [wanted] == _ids(client, **params)


def test_a_sign_in_says_who_it_was(client, db):
    from app.core.security import get_password_hash
    from app.models.models import User

    db.add(User(username="sam", hashed_password=get_password_hash("Correct-horse-9"), role="admin"))
    db.commit()
    for password in ("wrong", "Correct-horse-9"):
        client.post("/api/v1/auth/token", data={"username": "sam", "password": password})
    events = client.get("/api/v1/audit-events", params={"action": "login"}).json()
    # The name of a failed one is not recorded: people type passwords there.
    assert [(e["status_code"], e["username"]) for e in events] == [(200, "sam"), (401, None)]
    assert all(e["payload"] is None for e in events)
