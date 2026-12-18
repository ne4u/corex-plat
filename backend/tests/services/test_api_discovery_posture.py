"""API discovery: ingest merge, spec diff, posture findings, retention."""

import json
from datetime import timedelta

from app.models.api_armor import ApiEndpoint, ApiFinding, AuthPolicy, OpenApiSpec
from app.models.base import utcnow
from app.services import api_discovery as disc
from app.services import api_discovery_posture as posture
from app.services.policy_agent import _api_armor


def _ts(delta_days: float = 0) -> int:
    return int((utcnow() - timedelta(days=delta_days)).timestamp())


def _entry(path, method="GET", count=1, status=None, auth=None, auth_status=None, **extra):
    return {
        "v": 1,
        "ts": _ts(),
        "host": "api.example.com",
        "method": method,
        "path": path,
        "listener_id": 1,
        "backend_id": 2,
        "count": count,
        "denied": 0,
        "first_seen": _ts(),
        "last_seen": _ts(),
        "status": status or {"2xx": count},
        "auth": auth or {"none": count},
        "auth_status": auth_status or {"none:2xx": count},
        "auth_kinds": {},
        "content_types": {"application/json": count},
        "policy_matched": 0,
        "policy_ids": [],
        "on_failure": [],
        "pii": [],
        **extra,
    }


def _spec(db, paths, **kw):
    spec = OpenApiSpec(
        name=kw.pop("name", "spec"),
        spec=json.dumps({"paths": paths}),
        spec_json={"openapi": "3.0.3", "paths": paths, **kw},
        enabled=True,
    )
    db.add(spec)
    db.commit()
    return spec


def _kinds(db, status="open"):
    return {(f.kind, f.subject) for f in db.query(ApiFinding).filter(ApiFinding.status == status).all()}


def test_ingest_merges_deltas_and_rejects_bad_entries(db):
    posture.ingest_discovery_entry(
        db, _entry("/users/:id", count=2, pii=[{"class": "email", "loc": "req.query.e", "n": 1, "unauth": 1}])
    )
    posture.ingest_discovery_entry(
        db, _entry("/users/:id", count=3, pii=[{"class": "email", "loc": "req.query.e", "n": 2, "unauth": 0}])
    )
    assert posture.ingest_discovery_entry(db, {"v": 2, "method": "GET", "path": "/x"}) is None
    assert posture.ingest_discovery_entry(db, {"v": 1, "method": "", "path": "/x"}) is None
    assert posture.ingest_discovery_entry(db, "nope") is None
    db.commit()
    eps = db.query(ApiEndpoint).all()
    assert len(eps) == 1
    ep = eps[0]
    assert ep.request_count == 5
    assert ep.status_counts == {"2xx": 5}
    assert ep.pii["email|req.query.e"] == {"n": 3, "unauth": 1}
    assert ep.last_2xx_at is not None


def test_shadow_method_mismatch_zombie_and_matched(db):
    _spec(
        db,
        {
            "/users/{id}": {"get": {"operationId": "getUser"}},
            "/legacy": {"get": {"deprecated": True}},
        },
    )
    for e in [
        _entry("/users/:id"),  # documented
        _entry("/users/:id", method="DELETE"),  # method not in spec
        _entry("/admin/export"),  # shadow
        _entry("/legacy"),  # zombie
        _entry("/errors", status={"4xx": 2}),  # not served 2xx: not shadow
    ]:
        posture.ingest_discovery_entry(db, e)
    db.commit()
    diff = posture.compute_diff(db)
    assert {r["path"] for r in diff["matched"]} == {"/users/:id", "/legacy"}
    assert {(r["method"], r["path"], r["reason"]) for r in diff["shadow"]} == {
        ("DELETE", "/users/:id", "method_not_in_spec"),
        ("GET", "/admin/export", "not_in_spec"),
    }
    assert [r["path"] for r in diff["zombie"]] == ["/legacy"]
    posture.analyze(db)
    kinds = {k for k, _ in _kinds(db)}
    assert {"shadow_endpoint", "method_not_in_spec", "zombie_endpoint"} <= kinds


def test_spec_base_path_and_wildcard_matching(db):
    _spec(db, {"/items/{id}/parts/{pid}": {"get": {}}}, servers=[{"url": "https://x.example/v1"}])
    posture.ingest_discovery_entry(db, _entry("/v1/items/:id/parts/:uuid"))
    posture.ingest_discovery_entry(db, _entry("/v1/items/:id"))
    db.commit()
    diff = posture.compute_diff(db)
    assert [r["path"] for r in diff["matched"]] == ["/v1/items/:id/parts/:uuid"]
    assert [r["path"] for r in diff["shadow"]] == ["/v1/items/:id"]


def test_spec_requires_security_but_served_unauthenticated(db):
    _spec(
        db,
        {
            "/secure": {"get": {}},
            "/open": {"get": {"security": []}},
            "/optional": {"get": {"security": [{}, {"bearer": []}]}},
        },
        security=[{"bearer": []}],
    )
    for p in ["/secure", "/open", "/optional"]:
        posture.ingest_discovery_entry(db, _entry(p))
    db.commit()
    posture.analyze(db)
    flagged = {s for k, s in _kinds(db) if k == "spec_requires_auth_unauthenticated"}
    assert flagged == {"GET api.example.com/secure"}


def test_auth_coverage_and_weak_config(db):
    db.add(AuthPolicy(name="p", auth_type="jwt", enabled=True, listener_ids=[1], backend_ids=[], on_failure="log_only"))
    db.commit()
    posture.ingest_discovery_entry(db, _entry("/uncovered"))
    posture.ingest_discovery_entry(
        db,
        _entry(
            "/covered",
            auth={"fail": 3},
            auth_status={"fail:2xx": 3},
            policy_matched=3,
            policy_ids=[1],
            on_failure=["log_only"],
        ),
    )
    db.commit()
    posture.analyze(db)
    k = _kinds(db)
    assert ("no_auth_policy", "GET api.example.com/uncovered") in k
    assert ("no_auth_policy", "GET api.example.com/covered") not in k
    assert ("weak_auth_config", "GET api.example.com/covered") in k
    uncovered = db.query(ApiFinding).filter_by(kind="no_auth_policy").one()
    assert uncovered.details["applicable_policies"] == 1


def test_pii_findings_by_location_and_severity(db):
    posture.ingest_discovery_entry(
        db,
        _entry(
            "/search",
            pii=[
                {"class": "email", "loc": "req.query.q", "n": 4, "unauth": 4},
                {"class": "card", "loc": "req.query.card", "n": 1, "unauth": 0},
                {"class": "ssn", "loc": "resp.$.user.ssn", "n": 2, "unauth": 2},
                {"class": "email", "loc": "resp.$.user.email", "n": 2, "unauth": 2},
                {"class": "ssn", "loc": "resp.$.auth_only", "n": 2, "unauth": 0},
            ],
        ),
    )
    db.commit()
    posture.analyze(db)
    rows = {(f.kind, f.details["location"]): f.severity for f in db.query(ApiFinding).all() if "location" in f.details}
    assert rows[("pii_in_query", "req.query.q")] == "medium"
    assert rows[("pii_in_query", "req.query.card")] == "high"
    assert rows[("pii_unauth_response", "resp.$.user.ssn")] == "critical"
    assert rows[("pii_unauth_response", "resp.$.user.email")] == "high"
    # Response PII only reachable when authenticated is not an unauth finding.
    assert ("pii_unauth_response", "resp.$.auth_only") not in rows
    # No spec uploaded → no shadow classification.
    assert not any(k == "pii_shadow_response" for k, _ in rows)


def test_pii_on_shadow_endpoint_response(db):
    _spec(db, {"/known": {"get": {}}})
    posture.ingest_discovery_entry(
        db,
        _entry(
            "/hidden",
            pii=[{"class": "email", "loc": "resp.$.e", "n": 1, "unauth": 0}],
            auth={"ok": 1},
            auth_status={"ok:2xx": 1},
        ),
    )
    db.commit()
    posture.analyze(db)
    assert any(f.kind == "pii_shadow_response" for f in db.query(ApiFinding).all())


def test_finding_lifecycle_dedupe_ack_resolve_reopen(db):
    _spec(db, {"/known": {"get": {}}})
    posture.ingest_discovery_entry(db, _entry("/hidden"))
    db.commit()
    first = posture.analyze(db)
    assert first["opened"] >= 1
    again = posture.analyze(db)
    assert again["opened"] == 0 and again["updated"] >= 1
    shadow = db.query(ApiFinding).filter_by(kind="shadow_endpoint").one()
    shadow.status = "ack"
    db.commit()
    posture.analyze(db)
    db.refresh(shadow)
    assert shadow.status == "ack"  # ack survives re-analysis
    # Spec now documents it → auto-resolve.
    _spec(db, {"/hidden": {"get": {}}}, name="spec2")
    posture.analyze(db)
    db.refresh(shadow)
    assert shadow.status == "resolved" and shadow.resolved_at is not None
    # Spec removed again → reopened, ack cleared.
    db.query(OpenApiSpec).filter_by(name="spec2").delete()
    db.commit()
    again = posture.analyze(db)
    db.refresh(shadow)
    assert shadow.status == "open" and again["reopened"] >= 1
    # Audit events were emitted for opened/reopened findings.
    from app.models.models import AuditEvent

    actions = {e.action for e in db.query(AuditEvent).all()}
    assert {"api_finding_opened", "api_finding_reopened"} <= actions


def test_dormant_requires_observation_window(db):
    _spec(db, {"/never": {"get": {}}, "/used": {"get": {}}})
    posture.ingest_discovery_entry(db, _entry("/used"))
    db.commit()
    diff = posture.compute_diff(db)
    assert diff["dormant_ready"] is False and diff["dormant"] == []
    # Pretend discovery has been collecting for longer than dormant_days.
    ep = db.query(ApiEndpoint).one()
    ep.first_seen = utcnow() - timedelta(days=45)
    db.commit()
    diff = posture.compute_diff(db)
    assert diff["dormant_ready"] is True
    assert [(d["method"], d["path"]) for d in diff["dormant"]] == [("GET", "/never")]
    posture.analyze(db)
    assert ("dormant_operation", "GET /never") in _kinds(db)


def test_ignored_endpoints_are_skipped(db):
    _spec(db, {"/known": {"get": {}}})
    posture.ingest_discovery_entry(db, _entry("/hidden"))
    db.commit()
    db.query(ApiEndpoint).update({"state": "ignored"})
    db.commit()
    assert posture.compute_diff(db)["shadow"] == []


def test_retention_prunes_stale_endpoints_and_findings(db):
    posture.ingest_discovery_entry(db, _entry("/old"))
    posture.ingest_discovery_entry(db, _entry("/fresh"))
    db.commit()
    old = db.query(ApiEndpoint).filter_by(path_template="/old").one()
    old.last_seen = utcnow() - timedelta(days=200)
    old_id = old.id
    posture.analyze(db)
    db.commit()
    removed = posture.prune_discovery(db, 90)
    db.commit()
    assert removed == 1
    assert [e.path_template for e in db.query(ApiEndpoint).all()] == ["/fresh"]
    assert all(f.endpoint_id != old_id for f in db.query(ApiFinding).all())


def test_openapi_skeleton_export(db):
    posture.ingest_discovery_entry(
        db,
        _entry("/orders/:uuid/items/:id", method="POST", status={"2xx": 1, "4xx": 1}),
    )
    db.commit()
    doc = posture.openapi_skeleton(db.query(ApiEndpoint).all())
    op = doc["paths"]["/orders/{uuid}/items/{id}"]["post"]
    assert {p["name"] for p in op["parameters"]} == {"uuid", "id"}
    assert set(op["responses"]) == {"200", "400"}
    assert "application/json" in op["requestBody"]["content"]
    assert doc["openapi"] == "3.0.3"


def test_log_tail_ingest_handles_offsets(db, tmp_path):
    log = tmp_path / "api-discovery.ndjson"
    log.write_text(json.dumps(_entry("/a", count=2)) + "\nnot json\n" + json.dumps(_entry("/b")) + "\n")
    ing = posture.ApiDiscoveryIngest(log_path=str(log))
    assert ing._process_new_lines() == 2
    assert ing._process_new_lines() == 0
    with log.open("a") as fh:
        fh.write(json.dumps(_entry("/a", count=3)) + "\n")
    assert ing._process_new_lines() == 1
    ep = db.query(ApiEndpoint).filter_by(path_template="/a").one()
    db.refresh(ep)
    assert ep.request_count == 5
    # A fresh ingest instance resumes from the persisted offset.
    ing2 = posture.ApiDiscoveryIngest(log_path=str(log))
    assert ing2._process_new_lines() == 0


def test_settings_roundtrip_bundle_and_response_gate(db):
    defaults = disc.get_discovery_settings(db)
    assert defaults["enabled"] is False
    bundle = _api_armor(db)["api_discovery"]
    assert bundle["enabled"] is False and bundle["pii"]["response"] is False

    out = disc.update_discovery_settings(
        db, {"enabled": True, "scope": "all", "pii_response": True, "pii_sample_rate": 0.5, "flush_secs": 10}
    )
    assert out["enabled"] and out["scope"] == "all" and out["flush_secs"] == 10
    bundle = _api_armor(db)["api_discovery"]
    assert bundle["scope"] == "all" and bundle["pii"] == {
        "request": True,
        "response": True,
        "sample_rate": 0.5,
        "max_bytes": 65536,
    }
    for bad in ({"scope": "nope"}, {"pii_sample_rate": 2}, {"flush_secs": 1}):
        try:
            disc.update_discovery_settings(db, bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad} should be rejected")

    class L:
        options = {}

    assert disc.listener_wants_discovery_response(db, L(), armor_enabled=False)  # scope=all
    disc.update_discovery_settings(db, {"scope": "armor"})
    assert not disc.listener_wants_discovery_response(db, L(), armor_enabled=False)
    assert not disc.listener_wants_discovery_response(db, L(), armor_enabled=True)

    class Opted:
        options = {"api_armor": True}

    assert disc.listener_wants_discovery_response(db, Opted(), armor_enabled=True)
    disc.update_discovery_settings(db, {"enabled": False})
    assert not disc.listener_wants_discovery_response(db, Opted(), armor_enabled=True)


def test_discovery_routes(client, db):
    assert client.get("/api/v1/api-armor/discovery/settings").json()["enabled"] is False
    r = client.put("/api/v1/api-armor/discovery/settings", json={"scope": "bad"})
    assert r.status_code == 400
    r = client.put("/api/v1/api-armor/discovery/settings", json={"enabled": True, "dormant_days": 7})
    assert r.status_code == 200 and r.json()["dormant_days"] == 7

    _spec(db, {"/known": {"get": {}}})
    posture.ingest_discovery_entry(db, _entry("/hidden/:id"))
    db.commit()

    eps = client.get("/api/v1/api-armor/discovery/endpoints", params={"q": "hidden"}).json()
    assert eps["total"] == 1 and eps["items"][0]["path"] == "/hidden/:id"
    assert client.get("/api/v1/api-armor/discovery/diff").json()["shadow"][0]["path"] == "/hidden/:id"
    assert client.post("/api/v1/api-armor/discovery/analyze").json()["opened"] >= 1
    findings = client.get("/api/v1/api-armor/discovery/findings", params={"status": "open"}).json()
    shadow = next(f for f in findings["items"] if f["kind"] == "shadow_endpoint")
    assert findings["open_by_severity"]["high"] >= 1
    acked = client.post(f"/api/v1/api-armor/discovery/findings/{shadow['id']}/ack", json={"note": "known"})
    assert acked.status_code == 200 and acked.json()["status"] == "ack"
    assert client.post("/api/v1/api-armor/discovery/findings/99999/ack", json={}).status_code == 404
    skeleton = client.get("/api/v1/api-armor/discovery/openapi-skeleton").json()
    assert "/hidden/{id}" in skeleton["paths"]
    ep_id = eps["items"][0]["id"]
    assert (
        client.put(f"/api/v1/api-armor/discovery/endpoints/{ep_id}/state", params={"state": "ignored"}).status_code
        == 200
    )
    assert client.get("/api/v1/api-armor/discovery/diff").json()["shadow"] == []
    assert client.post("/api/v1/api-armor/discovery/reset").json() == {"status": "ok"}
    assert client.get("/api/v1/api-armor/discovery/endpoints").json()["total"] == 0


def test_bundle_log_path_is_the_absolute_path_the_ingest_worker_tails(db):
    import os

    path = disc.discovery_bundle(db)["log_path"]
    assert os.path.isabs(path)
    assert path == disc.discovery_log_path()


def test_angie_uses_async_tap_for_discovery_unless_held_response_needed(db, monkeypatch, caplog):
    import logging

    from app.models.routing import RateLimit
    from app.services import angie
    from tests.factories import make_backend, make_listener, make_server

    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend)

    # Discovery off -> no response directive at all.
    cfg = angie.generate_config(db)
    assert "xngin_response" not in cfg

    # Discovery on, PII response off -> non-blocking async tap with minimal 4k cap,
    # NOT `xngin_response on;`!
    disc.update_discovery_settings(db, {"enabled": True, "scope": "all", "pii_response": False})
    cfg = angie.generate_config(db)
    assert "xngin_response  async;" in cfg
    assert "xngin_res_body_max  4k;" in cfg
    assert "xngin_response  on;" not in cfg

    # Discovery on, PII response on -> async tap capped to pii_max_bytes.
    disc.update_discovery_settings(db, {"pii_response": True, "pii_max_bytes": 32768})
    cfg = angie.generate_config(db)
    assert "xngin_response  async;" in cfg
    assert "xngin_res_body_max  32768;" in cfg
    assert "xngin_response  on;" not in cfg

    # Adding a held-response consumer (`response_code` rate limit) upgrades to `on`.
    db.add(
        RateLimit(
            name="resp-404",
            enabled=True,
            limit_type="response_code",
            match_status_code=404,
            events=10,
            window_seconds=60,
            listener_id=listener.id,
        )
    )
    db.commit()
    cfg = angie.generate_config(db)
    assert "xngin_response  on;" in cfg
    assert "xngin_response  async;" not in cfg

    # Exceptions inside listener_wants_discovery_response are logged, not silent.
    db.query(RateLimit).delete()
    db.commit()

    def boom(*_args, **_kwargs):
        raise RuntimeError("db glitch")

    monkeypatch.setattr(disc, "listener_wants_discovery_response", boom)
    with caplog.at_level(logging.WARNING, logger="app.services.angie"):
        cfg = angie.generate_config(db)
    assert "xngin_response" not in cfg
    assert any("Failed to evaluate API discovery response gate" in r.message for r in caplog.records)
