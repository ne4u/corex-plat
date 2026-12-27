import pytest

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


def test_create_backend_canonical_upstream_tls_fields(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "upstream_tls_pool",
            "protocol": "http",
            "upstream_tls_enabled": True,
            "upstream_tls_verify": "none",
            "upstream_tls_sni": "origin.example.com",
            "upstream_tls_ciphers": "ECDHE-RSA-AES128-GCM-SHA256",
        },
    )

    assert r.status_code == 200
    data = r.json()
    assert data["upstream_tls_enabled"] is True
    assert data["upstream_tls_verify"] == "none"
    assert data["upstream_tls_sni"] == "origin.example.com"
    assert data["upstream_tls_ciphers"] == "ECDHE-RSA-AES128-GCM-SHA256"


def test_create_backend_rejects_legacy_server_tls_write(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "legacy_server_tls",
            "servers": [{"name": "srv1", "address": "10.0.0.1", "port": 443, "ssl": True}],
        },
    )

    assert r.status_code == 400
    assert "backend-level upstream_tls_*" in r.json()["detail"]


def test_add_server_rejects_legacy_server_tls_write(client, db):
    backend = make_backend(db, name="server_tls_target")

    r = client.post(
        f"/api/v1/backends/{backend.id}/servers",
        json={"name": "srv1", "address": "10.0.0.1", "port": 443, "verify": "required"},
    )

    assert r.status_code == 400
    assert "backend-level upstream_tls_*" in r.json()["detail"]


def test_backend_required_upstream_verification_requires_ca(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "verify_without_ca",
            "upstream_tls_enabled": True,
            "upstream_tls_verify": "required",
            "upstream_tls_sni": "origin.example.com",
        },
    )

    assert r.status_code == 400
    assert "requires a CA certificate" in r.json()["detail"]


def test_backend_optional_upstream_verification_is_invalid(client, db):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "verify_optional",
            "upstream_tls_enabled": True,
            "upstream_tls_verify": "optional",
        },
    )

    assert r.status_code == 422


def test_migrated_optional_upstream_verification_remains_readable(client, db):
    backend = make_backend(db, name="migrated_optional_verify")
    backend.upstream_tls_enabled = True
    backend.upstream_tls_verify = "optional"
    db.commit()

    r = client.get("/api/v1/backends")

    assert r.status_code == 200
    row = next(b for b in r.json() if b["name"] == "migrated_optional_verify")
    assert row["upstream_tls_verify"] == "optional"


def test_backend_upstream_tls_rejects_fastcgi_protocol(client):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "fastcgi_tls",
            "protocol": "fastcgi",
            "upstream_tls_enabled": True,
        },
    )

    assert r.status_code == 400
    assert "FastCGI" in r.json()["detail"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("redispatch", True),
        ("timeout_queue", 100),
        ("fullconn", 10),
        ("stick_table", True),
        ("stick_table_size", "2m"),
        ("stick_table_expire", "1h"),
        ("stick_table_type", "string"),
        ("resolvers", "dns1"),
        ("balance_args", "hdr(host)"),
        ("algorithm", "first"),
    ],
)
def test_create_backend_rejects_deprecated_advanced_writes(client, field, value):
    r = client.post(
        "/api/v1/backends",
        json={"name": f"legacy_{field}", "protocol": "http", field: value},
    )

    assert r.status_code == 400
    assert "deprecated" in r.json()["detail"] or "unsupported" in r.json()["detail"]


def test_backend_timeout_for_silent_connections(client):
    good = client.post("/api/v1/backends", json={"name": "chat", "timeout_tunnel": 3600000})
    assert good.status_code == 200
    assert good.json()["timeout_tunnel"] == 3600000

    for value in (-1, 2**31):
        bad = client.put(f"/api/v1/backends/{good.json()['id']}", json={"timeout_tunnel": value})
        assert bad.status_code == 400
        assert "timeout_tunnel" in bad.json()["detail"]
    cleared = client.put(f"/api/v1/backends/{good.json()['id']}", json={"timeout_tunnel": None})
    assert cleared.json()["timeout_tunnel"] is None


def test_backend_retries_bounds_and_round_trip(client):
    bad = client.post("/api/v1/backends", json={"name": "bad_retries", "retries": -1})
    assert bad.status_code == 422

    good = client.post("/api/v1/backends", json={"name": "good_retries", "retries": 5})
    assert good.status_code == 200
    assert good.json()["retries"] == 5

    zero = client.post("/api/v1/backends", json={"name": "zero_retries", "retries": 0})
    assert zero.status_code == 200
    assert zero.json()["retries"] == 0


def test_update_backend_tolerates_unchanged_legacy_value_and_allows_clearing(client, db):
    backend = make_backend(db, name="legacy_redispatch")
    backend.redispatch = True
    db.commit()

    unchanged = client.put(f"/api/v1/backends/{backend.id}", json={"redispatch": True})
    assert unchanged.status_code == 200
    assert unchanged.json()["redispatch"] is True

    changed = client.put(f"/api/v1/backends/{backend.id}", json={"redispatch": False})
    assert changed.status_code == 200
    assert changed.json()["redispatch"] is False

    new_write = client.put(f"/api/v1/backends/{backend.id}", json={"redispatch": True})
    assert new_write.status_code == 400


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("maxqueue", 1),
        ("init_addr", "10.0.0.1"),
        ("agent_check", True),
        ("agent_port", 5555),
        ("track", "other/server"),
        ("protocol", "tcp"),
    ],
)
def test_add_server_rejects_deprecated_advanced_writes(client, db, field, value):
    backend = make_backend(db, name=f"server_legacy_{field}")
    payload = {"name": "srv1", "address": "10.0.0.1", "port": 80, field: value}

    r = client.post(f"/api/v1/backends/{backend.id}/servers", json=payload)

    assert r.status_code == 400
    assert "deprecated" in r.json()["detail"] or "unsupported" in r.json()["detail"]


def test_create_backend_validates_nested_deprecated_server_write(client):
    r = client.post(
        "/api/v1/backends",
        json={
            "name": "nested_legacy_server",
            "servers": [{"name": "srv1", "address": "10.0.0.1", "port": 80, "maxqueue": 1}],
        },
    )

    assert r.status_code == 400
    assert "maxqueue" in r.json()["detail"]


def test_update_server_tolerates_unchanged_legacy_value_and_allows_clearing(client, db):
    backend = make_backend(db, name="server_legacy_update")
    server = make_server(db, backend.id)
    server.maxqueue = 3
    db.commit()

    unchanged = client.put(f"/api/v1/servers/{server.id}", json={"maxqueue": 3})
    assert unchanged.status_code == 200
    assert unchanged.json()["maxqueue"] == 3

    cleared = client.put(f"/api/v1/servers/{server.id}", json={"maxqueue": None})
    assert cleared.status_code == 200
    assert cleared.json()["maxqueue"] is None

    new_write = client.put(f"/api/v1/servers/{server.id}", json={"maxqueue": 3})
    assert new_write.status_code == 400


@pytest.mark.parametrize("fields, setting, refused", [
    ({"algorithm": "source"}, {"backup": True}, "backup servers with 'source' balancing"),
    ({"algorithm": "uri"}, {"backup": True}, "backup servers with 'uri' balancing"),
    ({"algorithm": "random"}, {"slowstart": 30}, "slow start with 'random' balancing"),
    ({"algorithm": "leastconn"}, {"backup": True, "slowstart": 30}, None),
    ({"protocol": "tcp", "algorithm": "uri"}, {"backup": True}, None),
    ({"algorithm": "source"}, {"backup": False, "slowstart": None}, None),
])
def test_server_settings_that_the_balancing_method_lacks(client, db, fields, setting, refused):
    """Angie would refuse them, so angie.conf leaves them out."""
    server = {"name": "s2", "address": "10.0.0.2", "port": 80, **setting}

    def check(response):
        assert response.status_code == (400 if refused else 200), response.text
        if refused:
            assert f"server 's2': Angie has no {refused}" in response.json()["detail"]

    check(client.post("/api/v1/backends", json={"name": "all_at_once", **fields, "servers": [server]}))

    backend = make_backend(db, name="step_by_step", **fields)
    check(client.post(f"/api/v1/backends/{backend.id}/servers", json=server))

    old = make_server(db, backend.id, name="s2")
    check(client.put(f"/api/v1/servers/{old.id}", json=setting))

    plain = make_backend(db, name="plain")
    other = make_server(db, plain.id, name="s2")
    for key, value in setting.items():
        setattr(other, key, value)
    db.flush()
    check(client.put(f"/api/v1/backends/{plain.id}", json=fields))


def test_slow_start_is_in_seconds(client, db):
    """The API and Terraform took milliseconds: 30000 of them are no 8 hours."""
    backend = make_backend(db, name="app")
    server = {"name": "s2", "address": "10.0.0.2", "port": 80}

    for value, status in ((900, 200), (901, 422), (-1, 422)):
        fields = {**server, "slowstart": value}
        assert client.post(f"/api/v1/backends/{backend.id}/servers", json=fields).status_code == status
        whole = {"name": f"app{value}", "servers": [fields]}
        assert client.post("/api/v1/backends", json=whole).status_code == status

    old = make_server(db, backend.id, name="old")
    old.slowstart = 30000
    db.flush()
    assert client.put(f"/api/v1/servers/{old.id}", json={"slowstart": 30000}).status_code == 422
    kept = client.put(f"/api/v1/servers/{old.id}", json={"port": 81})
    assert (kept.status_code, kept.json()["slowstart"]) == (200, 30000)


def test_backends_with_settings_that_the_method_lacks_stay_editable(client, db):
    backend = make_backend(db, name="old", algorithm="source")
    server = make_server(db, backend.id, name="standby")
    server.backup = True
    db.flush()
    assert client.put(f"/api/v1/servers/{server.id}", json={"backup": True, "port": 81}).status_code == 200
    assert client.put(f"/api/v1/backends/{backend.id}", json={"algorithm": "source", "retries": 2}).status_code == 200
    assert client.put(f"/api/v1/servers/{server.id}", json={"slowstart": 5}).status_code == 400
    assert client.put(f"/api/v1/servers/{server.id}", json={"backup": False}).status_code == 200


def test_send_proxy_true_is_tcp_only(client, db):
    http_backend = make_backend(db, name="http_pp", protocol="http", mode="http")
    tcp_backend = make_backend(db, name="tcp_pp", protocol="tcp", mode="tcp")

    http_v1 = client.post(
        f"/api/v1/backends/{http_backend.id}/servers",
        json={"name": "http1", "address": "10.0.0.1", "port": 80, "send_proxy": True},
    )
    assert http_v1.status_code == 400
    assert "TCP backend pools" in http_v1.json()["detail"]

    http_v2 = client.post(
        f"/api/v1/backends/{http_backend.id}/servers",
        json={"name": "http2", "address": "10.0.0.1", "port": 80, "send_proxy_v2": True},
    )
    assert http_v2.status_code == 400

    tcp_v1 = client.post(
        f"/api/v1/backends/{tcp_backend.id}/servers",
        json={"name": "tcp1", "address": "10.0.0.1", "port": 3306, "send_proxy": True},
    )
    assert tcp_v1.status_code == 200
    assert tcp_v1.json()["send_proxy"] is True

    tcp_v2 = client.post(
        f"/api/v1/backends/{tcp_backend.id}/servers",
        json={"name": "tcp2", "address": "10.0.0.2", "port": 3306, "send_proxy_v2": True},
    )
    assert tcp_v2.status_code == 200
    assert tcp_v2.json()["send_proxy_v2"] is True


def test_reorder_backend_rules_renumbers_from_one_per_listener(client, db):
    from tests.factories import make_listener

    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    l1 = make_listener(db, backend=backend, name="http-80", bind_port=80)
    l2 = make_listener(db, backend=backend, name="http-8080", bind_port=8080)

    r1 = client.post(
        "/api/v1/backend-rules",
        json={"listener_id": l1.id, "backend_id": backend.id, "priority": 1, "condition_type": "path", "operator": "beg", "value": "/"},
    ).json()
    r2 = client.post(
        "/api/v1/backend-rules",
        json={"listener_id": l1.id, "backend_id": backend.id, "priority": 2, "condition_type": "host", "operator": "eq", "value": "blog.example.com"},
    ).json()
    r_other = client.post(
        "/api/v1/backend-rules",
        json={"listener_id": l2.id, "backend_id": backend.id, "priority": 5, "condition_type": "path", "operator": "beg", "value": "/"},
    ).json()

    resp = client.put("/api/v1/backend-rules/reorder", json={"ordered_ids": [r2["id"], r1["id"]]})
    assert resp.status_code == 200
    assert resp.json() == {"ok": True}

    l1_rules = client.get("/api/v1/backend-rules", params={"listener_id": l1.id}).json()
    assert [(r["id"], r["priority"]) for r in l1_rules] == [(r2["id"], 1), (r1["id"], 2)]

    # Uninvolved listeners keep their priorities untouched.
    l2_rules = client.get("/api/v1/backend-rules", params={"listener_id": l2.id}).json()
    assert [(r["id"], r["priority"]) for r in l2_rules] == [(r_other["id"], 5)]


def _named(name, protocol="http"):
    return {"name": name, "protocol": protocol, "servers": [{"name": "s", "address": "10.0.0.1", "port": 80}]}


@pytest.mark.parametrize("existing, new, protocol, message", [
    ("a b", "a_b", "http", "'a_b' and 'a b' both become Angie upstream \"a_b\""),
    ("a_b", "a/b", "http", "both become Angie upstream"),
    ("1app", "_1app", "http", "both become Angie upstream"),
    ("Web", "web", "http", "differ only in case"),
    # A TCP listener puts an http backend in stream{} too, so protocols don't keep names apart.
    ("a b", "a_b", "tcp", "both become Angie upstream"),
    ("Web", "web", "tcp", "differ only in case"),
    ("web", "web", "http", "a backend named 'web' already exists"),
    ("web", "xngin_stats", "http", "reserved by Angie"),
    ("web", "xngin_peer_marks", "tcp", "reserved by Angie"),
    ("web", "angie_http_server_status_zone_http_in", "http", "reserved by Angie"),
    ("web", "angie_stream_status_zone_db", "http", "reserved by Angie"),
])
def test_backend_name_angie_would_refuse(client, db, existing, new, protocol, message):
    """Rejected on create and on rename. Terraform and the MCP tools use these endpoints."""
    make_backend(db, name=existing)
    other = make_backend(db, name="other")
    db.commit()

    created = client.post("/api/v1/backends", json=_named(new, protocol))
    renamed = client.put(f"/api/v1/backends/{other.id}", json={"name": new, "protocol": protocol})

    for r in (created, renamed):
        assert r.status_code == 400
        assert message in r.json()["detail"]
    names = {b["name"] for b in client.get("/api/v1/backends").json()}
    assert names == {existing, "other"}


@pytest.mark.parametrize("name", [
    "SSL", "policy_verdicts", "cache_x", "xngin_bans", "x_sticky",
    "mcp_gateway", "cap_api_proxy", "cap_service_proxy", "mcp_up_files",
])
def test_former_builtin_names_are_free(client, db, name):
    assert client.post("/api/v1/backends", json=_named(name)).status_code == 200


def test_backend_can_change_its_own_name_to_an_equivalent_one(client, db):
    backend = make_backend(db, name="My App")
    db.commit()
    r = client.put(f"/api/v1/backends/{backend.id}", json={"name": "my_app"})
    assert r.status_code == 200
    assert r.json()["name"] == "my_app"


def test_protocol_change_that_creates_a_clash_is_refused(client, db):
    make_backend(db, name="Web")
    backend = make_backend(db, name="web", protocol="tcp", mode="tcp")
    db.commit()
    r = client.put(f"/api/v1/backends/{backend.id}", json={"protocol": "http"})
    assert r.status_code == 400
    assert "differ only in case" in r.json()["detail"]


def test_backends_that_already_clash_stay_editable(client, db):
    """Rows from before the check: other edits work, and so does the rename that fixes them."""
    first = make_backend(db, name="a b")
    make_backend(db, name="a_b")
    db.commit()
    url = f"/api/v1/backends/{first.id}"
    assert client.put(url, json={"name": "a b", "retries": 5}).status_code == 200
    assert client.put(url, json={"name": "a-b"}).status_code == 200


def test_health_checks_of_several_backends_at_once(client, db):
    one, two, other = (make_backend(db, name=name) for name in ("one", "two", "other"))

    r = client.put("/api/v1/backends/health-checks", json={"backend_ids": [one.id, two.id], "enabled": False})
    assert r.status_code == 200
    enabled = {b["name"]: b["health_check_enabled"] for b in client.get("/api/v1/backends").json()}
    assert enabled == {"one": False, "two": False, "other": True}

    r = client.put("/api/v1/backends/health-checks", json={"backend_ids": [two.id], "enabled": True})
    assert r.status_code == 200
    enabled = {b["name"]: b["health_check_enabled"] for b in client.get("/api/v1/backends").json()}
    assert enabled == {"one": False, "two": True, "other": True}


def test_health_checks_change_no_backend_if_one_is_missing(client, db):
    backend = make_backend(db, name="pool")

    r = client.put("/api/v1/backends/health-checks", json={"backend_ids": [backend.id, 99999], "enabled": False})

    assert r.status_code == 400
    assert "99999" in r.json()["detail"]
    db.refresh(backend)
    assert backend.health_check_enabled is True


@pytest.mark.parametrize("body", [{"backend_ids": [], "enabled": False}, {"backend_ids": [1]}])
def test_health_checks_need_backends_and_a_state(client, db, body):
    assert client.put("/api/v1/backends/health-checks", json=body).status_code == 422


def test_agent_only_checks_the_backends_that_are_left(client, db):
    from app.services import policy_agent

    on, off = make_backend(db, name="on"), make_backend(db, name="off")
    for backend in (on, off):
        make_server(db, backend.id)

    client.put("/api/v1/backends/health-checks", json={"backend_ids": [off.id], "enabled": False})

    db.expire_all()
    assert {check["backend"] for check in policy_agent._health_checks(db)} == {"on"}
