"""Tests for backend API persistence of restore_client_ip fields."""

from tests.factories import make_backend, make_server


def test_create_backend_with_restore_client_ip(client, db):
    """POST /backends with restore_client_ip=true persists the field."""
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "cdn_pool",
            "protocol": "http",
            "algorithm": "roundrobin",
            "restore_client_ip": True,
            "client_ip_header": "CF-Connecting-IP",
            "servers": [{"name": "srv1", "address": "10.0.0.1", "port": 80}],
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["restore_client_ip"] is True
    assert data["client_ip_header"] == "CF-Connecting-IP"


def test_create_backend_defaults_restore_client_ip(client, db):
    """POST /backends without restore_client_ip defaults to False + X-Forwarded-For."""
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "origin_pool",
            "protocol": "http",
            "algorithm": "roundrobin",
            "servers": [{"name": "srv1", "address": "10.0.0.1", "port": 80}],
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["restore_client_ip"] is False
    assert data["client_ip_header"] == "X-Forwarded-For"


def test_update_backend_restore_client_ip(client, db):
    """PUT /backends/{id} updates restore_client_ip and client_ip_header."""
    backend = make_backend(db, name="pool")
    make_server(db, backend.id)

    r = client.put(
        f"/api/v1/backends/{backend.id}",
        json={
            "restore_client_ip": True,
            "client_ip_header": "True-Client-IP",
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["restore_client_ip"] is True
    assert data["client_ip_header"] == "True-Client-IP"


def test_create_backend_rejects_invalid_header_name(client, db):
    """POST /backends with invalid header name (semicolons) returns 422."""
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "bad_pool",
            "protocol": "http",
            "algorithm": "roundrobin",
            "restore_client_ip": True,
            "client_ip_header": "X-Forwarded-For; rm -rf /",
            "servers": [{"name": "srv1", "address": "10.0.0.1", "port": 80}],
        },
    )
    assert r.status_code == 422


def test_create_backend_route_affinity_without_cookie_name(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "route_affinity",
            "protocol": "http",
            "algorithm": "roundrobin",
            "sticky_sessions": True,
            "cookie_name": None,
            "options": {
                "sticky_mode": "route",
                "sticky_route_sources": "$cookie_route\n$arg_route",
                "sticky_strict": True,
                "sticky_secret": "static.$remote_addr",
            },
            "servers": [{"name": "srv1", "address": "10.0.0.1", "port": 80}],
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["options"]["sticky_mode"] == "route"
    assert data["options"]["sticky_strict"] is True


def test_create_backend_cookie_affinity_still_requires_cookie_name(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "cookie_affinity_missing_name",
            "protocol": "http",
            "sticky_sessions": True,
            "cookie_name": None,
            "options": {"sticky_mode": "cookie"},
        },
    )
    assert r.status_code == 400
    assert "cookie_name is required" in r.json()["detail"]


def test_create_backend_route_affinity_requires_sources(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "route_affinity_missing_sources",
            "protocol": "http",
            "sticky_sessions": True,
            "options": {"sticky_mode": "route"},
        },
    )
    assert r.status_code == 400
    assert "sticky_route_sources is required" in r.json()["detail"]


def test_create_backend_learn_affinity_requires_create_and_lookup(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "learn_affinity_incomplete",
            "protocol": "http",
            "sticky_sessions": True,
            "options": {
                "sticky_mode": "learn",
                "sticky_learn_create": "$upstream_cookie_session",
            },
        },
    )
    assert r.status_code == 400
    assert "sticky_learn_lookup is required" in r.json()["detail"]


def test_create_backend_rejects_unsafe_affinity_tokens(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "route_affinity_injection",
            "protocol": "http",
            "sticky_sessions": True,
            "options": {
                "sticky_mode": "route",
                "sticky_route_sources": "$cookie_route;reset_timedout_connection on",
            },
        },
    )
    assert r.status_code == 400
    assert "invalid route token" in r.json()["detail"]


def test_create_backend_rejects_sticky_secret_for_learn_mode(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "learn_affinity_bad_secret",
            "protocol": "http",
            "sticky_sessions": True,
            "options": {
                "sticky_mode": "learn",
                "sticky_learn_create": "$upstream_cookie_session",
                "sticky_learn_lookup": "$cookie_session",
                "sticky_secret": "secret",
            },
        },
    )
    assert r.status_code == 400
    assert "cookie and route" in r.json()["detail"]


def _rule_setup(db):
    from tests.factories import make_listener

    backend = make_backend(db, name="rule_target")
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, bind_port=8090)
    return backend, listener


def _rule_payload(backend, listener, **kw):
    data = {
        "listener_id": listener.id,
        "backend_id": backend.id,
        "priority": 1,
        "condition_type": "path",
        "operator": "beg",
        "value": "/",
        "enabled": True,
    }
    data.update(kw)
    return data


def test_create_backend_rule_rejects_invalid_len_value(client, db):
    backend, listener = _rule_setup(db)

    r = client.post("/api/v1/backend-rules", json=_rule_payload(
        backend, listener, operator="len", value="not-a-number",
    ))

    assert r.status_code == 400
    assert "len requires a numeric value" in r.json()["detail"]


def test_create_backend_rule_rejects_invalid_regex(client, db):
    backend, listener = _rule_setup(db)

    r = client.post("/api/v1/backend-rules", json=_rule_payload(
        backend, listener, operator="reg", value="(",
    ))

    assert r.status_code == 400
    assert "invalid regular expression" in r.json()["detail"]


def test_create_backend_rule_rejects_condition_name_on_path(client, db):
    backend, listener = _rule_setup(db)

    r = client.post("/api/v1/backend-rules", json=_rule_payload(
        backend, listener, condition_name="X-Test",
    ))

    assert r.status_code == 400
    assert "condition_name is only valid" in r.json()["detail"]


def test_update_backend_rule_merges_existing_fields_before_validation(client, db):
    backend, listener = _rule_setup(db)
    created = client.post("/api/v1/backend-rules", json=_rule_payload(backend, listener))
    assert created.status_code == 200

    # The update alone omits condition_name, but validation must evaluate the
    # merged rule and therefore reject the incomplete hdr condition.
    r = client.put(
        f"/api/v1/backend-rules/{created.json()['id']}",
        json={"condition_type": "hdr"},
    )

    assert r.status_code == 400
    assert "condition_name is required" in r.json()["detail"]


def test_create_backend_rule_accepts_compound_matrix(client, db):
    backend, listener = _rule_setup(db)

    r = client.post("/api/v1/backend-rules", json=_rule_payload(
        backend,
        listener,
        condition_type="host",
        operator="eq",
        value="example.com",
        conditions=[
            {"condition_type": "cookie", "condition_name": "sess", "operator": "beg", "value": "abc", "join": "and"},
            {"condition_type": "url_param", "condition_name": "debug", "operator": "found", "join": "or"},
        ],
    ))

    assert r.status_code == 200
    assert len(r.json()["conditions"]) == 2
