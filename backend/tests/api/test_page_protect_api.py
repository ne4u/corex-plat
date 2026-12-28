"""Tests for the Page Protect API endpoints."""

from tests.factories import make_csp_report, make_page_protect_policy, make_page_protect_script


def test_get_settings_default(client):
    r = client.get("/api/v1/page-protect/settings")
    assert r.status_code == 200
    data = r.json()
    assert data["monitoring_enabled"] is False
    assert data["change_detection_enabled"] is False
    assert data["report_path"] == "/_csp-report"


def test_update_settings(client, db):
    r = client.put(
        "/api/v1/page-protect/settings",
        json={
            "monitoring_enabled": True,
            "change_detection_enabled": True,
            "change_detection_interval_hours": 12,
            "report_retention_days": 14,
            "report_path": "/_csp-report",
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["monitoring_enabled"] is True
    assert data["change_detection_enabled"] is True
    assert data["change_detection_interval_hours"] == 12
    assert data["report_retention_days"] == 14


def test_beacon_requires_resp_transform(client, db):
    """Enabling beacon injection without resp_transform should be rejected."""
    # resp_transform_enabled defaults to off
    r = client.put(
        "/api/v1/page-protect/settings",
        json={
            "monitoring_enabled": True,
            "change_detection_enabled": True,
            "change_detection_interval_hours": 12,
            "report_retention_days": 14,
            "report_path": "/_csp-report",
            "beacon_injection_enabled": True,
            "beacon_path": "/_cx-assets",
            "beacon_script_path": "/_cx-assets.js",
            "beacon_content_types": "text/html",
            "beacon_path_patterns": "",
            "beacon_backend_ids": [],
        },
    )
    assert r.status_code == 403
    assert "Response Transformations" in r.json()["detail"]


def test_beacon_allowed_when_resp_transform_enabled(client, db):
    """Enabling beacon injection with resp_transform on should succeed."""
    from app.services.settings import set_setting

    set_setting(db, "resp_transform_enabled", "true")
    r = client.put(
        "/api/v1/page-protect/settings",
        json={
            "monitoring_enabled": True,
            "change_detection_enabled": True,
            "change_detection_interval_hours": 12,
            "report_retention_days": 14,
            "report_path": "/_csp-report",
            "beacon_injection_enabled": True,
            "beacon_path": "/_cx-assets",
            "beacon_script_path": "/_cx-assets.js",
            "beacon_content_types": "text/html",
            "beacon_path_patterns": "",
            "beacon_backend_ids": [],
        },
    )
    assert r.status_code == 200
    assert r.json()["beacon_injection_enabled"] is True


def test_list_policies_empty(client):
    r = client.get("/api/v1/page-protect/policies")
    assert r.status_code == 200
    assert r.json() == []


def test_create_policy(client):
    r = client.post(
        "/api/v1/page-protect/policies",
        json={
            "name": "test-policy",
            "enabled": True,
            "backend_ids": [],
            "mode": "monitor",
            "sample_rate_percent": 100,
            "report_path": "/_csp-report",
            "directives": {"script-src": ["'self'"]},
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["id"] is not None
    assert data["name"] == "test-policy"
    assert data["mode"] == "monitor"


def test_create_policy_duplicate_name(client, db):
    make_page_protect_policy(db, name="dup")
    db.commit()
    r = client.post(
        "/api/v1/page-protect/policies",
        json={
            "name": "dup",
            "enabled": True,
            "backend_ids": [],
            "mode": "monitor",
            "sample_rate_percent": 100,
            "report_path": "/_csp-report",
            "directives": {},
        },
    )
    assert r.status_code == 409


def test_update_policy(client, db):
    p = make_page_protect_policy(db, name="p1")
    db.commit()
    r = client.put(f"/api/v1/page-protect/policies/{p.id}", json={"mode": "enforce"})
    assert r.status_code == 200
    assert r.json()["mode"] == "enforce"


def test_update_policy_not_found(client):
    r = client.put("/api/v1/page-protect/policies/999", json={"mode": "enforce"})
    assert r.status_code == 404


def test_delete_policy(client, db):
    p = make_page_protect_policy(db, name="p1")
    db.commit()
    r = client.delete(f"/api/v1/page-protect/policies/{p.id}")
    assert r.status_code == 200
    r = client.get("/api/v1/page-protect/policies")
    assert r.json() == []


def test_list_reports(client, db):
    make_csp_report(db, violated_directive="script-src", backend_name="be1")
    make_csp_report(
        db, violated_directive="img-src", backend_name="be2", blocked_uri="https://evil2.example.com/img.png"
    )
    db.commit()
    r = client.get("/api/v1/page-protect/reports")
    assert r.status_code == 200
    data = r.json()
    assert len(data) == 2


def test_list_reports_filter_by_directive(client, db):
    make_csp_report(db, violated_directive="script-src")
    make_csp_report(db, violated_directive="img-src")
    db.commit()
    r = client.get("/api/v1/page-protect/reports?violated_directive=script-src")
    assert r.status_code == 200
    data = r.json()
    assert len(data) == 1
    assert data[0]["violated_directive"] == "script-src"


def test_clear_reports(client, db):
    make_csp_report(db)
    make_csp_report(db)
    db.commit()
    r = client.delete("/api/v1/page-protect/reports")
    assert r.status_code == 200
    assert r.json()["deleted"] == 2
    r = client.get("/api/v1/page-protect/reports")
    assert r.json() == []


def test_export_reports(client, db):
    make_csp_report(db)
    db.commit()
    r = client.get("/api/v1/page-protect/reports/export")
    assert r.status_code == 200
    assert "text/csv" in r.headers.get("content-type", "")


def test_list_scripts(client, db):
    make_page_protect_script(db, url="https://cdn1.example.com/a.js", resource_type="script")
    make_page_protect_script(db, url="https://cdn2.example.com/b.js", resource_type="connect")
    db.commit()
    r = client.get("/api/v1/page-protect/scripts")
    assert r.status_code == 200
    data = r.json()
    assert len(data) == 2


def test_list_scripts_filter_by_type(client, db):
    make_page_protect_script(db, url="https://cdn1.example.com/a.js", resource_type="script")
    make_page_protect_script(db, url="https://cdn2.example.com/b.js", resource_type="connect")
    db.commit()
    r = client.get("/api/v1/page-protect/scripts?resource_type=script")
    assert r.status_code == 200
    data = r.json()
    assert len(data) == 1
    assert data[0]["resource_type"] == "script"


def test_list_scripts_filter_by_changed(client, db):
    make_page_protect_script(db, url="https://cdn1.example.com/a.js", hash_changed=False)
    make_page_protect_script(db, url="https://cdn2.example.com/b.js", hash_changed=True)
    db.commit()
    r = client.get("/api/v1/page-protect/scripts?hash_changed=true")
    assert r.status_code == 200
    data = r.json()
    assert len(data) == 1
    assert data[0]["hash_changed"] is True


def test_update_script_notes(client, db):
    s = make_page_protect_script(db)
    db.commit()
    r = client.put(f"/api/v1/page-protect/scripts/{s.id}", json={"notes": "trusted CDN"})
    assert r.status_code == 200
    assert r.json()["notes"] == "trusted CDN"


def test_update_script_ignored(client, db):
    s = make_page_protect_script(db)
    db.commit()
    r = client.put(f"/api/v1/page-protect/scripts/{s.id}", json={"ignored": True})
    assert r.status_code == 200
    data = r.json()
    assert data["ignored"] is True


def test_ignoring_many_at_once(client, db):
    rows = [make_page_protect_script(db, url=f"https://cdn.example.com/{n}.js", ignored=n == 2) for n in range(4)]
    rows[1].ignored = None  # as in rows of an older version
    db.commit()
    url = "/api/v1/page-protect/scripts/ignore"

    def ignored():
        return sorted(s["url"][-4] for s in client.get("/api/v1/page-protect/scripts?ignored=true").json())

    first = [s.id for s in rows[:3]]
    # Twice the same one, and one that is gone by now.
    assert client.post(url, json={"ids": [*first, first[0], 99999]}).json() == {"updated": 2, "skipped": 2}
    assert ignored() == ["0", "1", "2"]
    assert client.post(url, json={"ids": [rows[0].id, rows[3].id], "ignored": False}).json() == {"updated": 1, "skipped": 1}
    assert ignored() == ["1", "2"]
    assert client.post(url, json={"ids": []}).status_code == 422


def test_list_scripts_filter_ignored(client, db):
    make_page_protect_script(db, url="https://cdn1.example.com/a.js", ignored=False)
    make_page_protect_script(db, url="https://cdn2.example.com/b.js", ignored=True)
    db.commit()
    r = client.get("/api/v1/page-protect/scripts?ignored=true")
    assert r.status_code == 200
    data = r.json()
    assert len(data) == 1
    assert data[0]["ignored"] is True


def test_list_scripts_has_content(client, db):
    make_page_protect_script(db, url="https://cdn1.example.com/a.js", content="console.log(1);")
    make_page_protect_script(db, url="https://cdn2.example.com/b.js")
    db.commit()
    r = client.get("/api/v1/page-protect/scripts")
    assert r.status_code == 200
    data = r.json()
    assert len(data) == 2
    by_url = {s["url"]: s for s in data}
    assert by_url["https://cdn1.example.com/a.js"]["has_content"] is True
    assert by_url["https://cdn2.example.com/b.js"]["has_content"] is False


def test_delete_script(client, db):
    s = make_page_protect_script(db)
    db.commit()
    r = client.delete(f"/api/v1/page-protect/scripts/{s.id}")
    assert r.status_code == 200
    r = client.get("/api/v1/page-protect/scripts")
    assert r.json() == []


def test_create_script_success(client, db):
    """Manually adding a URL creates a new inventory entry with source=manual."""
    r = client.post(
        "/api/v1/page-protect/scripts",
        json={
            "url": "https://cdn.example.com/new.js",
            "resource_type": "script",
        },
    )
    assert r.status_code == 201
    data = r.json()
    assert data["url"] == "https://cdn.example.com/new.js"
    assert data["source"] == "manual"
    assert data["domain"] == "cdn.example.com"
    assert data["occurrence_count"] == 0


def test_create_script_duplicate_409(client, db):
    """Adding a URL that already exists returns 409."""
    make_page_protect_script(db, url="https://cdn.example.com/existing.js")
    db.commit()
    r = client.post(
        "/api/v1/page-protect/scripts",
        json={
            "url": "https://cdn.example.com/existing.js",
        },
    )
    assert r.status_code == 409


def test_create_script_invalid_url_400(client, db):
    """Non-http URLs are rejected."""
    r = client.post(
        "/api/v1/page-protect/scripts",
        json={
            "url": "javascript:alert(1)",
        },
    )
    assert r.status_code == 400


def test_create_script_extracts_domain(client, db):
    """Domain is auto-extracted from the URL."""
    r = client.post(
        "/api/v1/page-protect/scripts",
        json={
            "url": "https://fonts.googleapis.com/css?family=Roboto",
            "resource_type": "style",
        },
    )
    assert r.status_code == 201
    assert r.json()["domain"] == "fonts.googleapis.com"


def test_create_script_with_fetch_method(client, db):
    """Creating a script with fetch_method=POST stores it correctly."""
    r = client.post(
        "/api/v1/page-protect/scripts",
        json={
            "url": "https://cdn.example.com/new.js",
            "resource_type": "script",
            "fetch_method": "POST",
        },
    )
    assert r.status_code == 201
    data = r.json()
    assert data["fetch_method"] == "POST"
    assert data["last_fetch_method"] is None


def test_create_script_invalid_fetch_method_422(client, db):
    """Invalid fetch_method values are rejected by the schema validator."""
    r = client.post(
        "/api/v1/page-protect/scripts",
        json={
            "url": "https://cdn.example.com/new.js",
            "fetch_method": "DELETE",
        },
    )
    assert r.status_code == 422


def test_update_script_fetch_method_clears_last_fetch_method(client, db):
    """Changing fetch_method clears last_fetch_method so the new setting takes effect."""
    s = make_page_protect_script(db, fetch_method="auto", last_fetch_method="POST")
    db.commit()
    assert s.last_fetch_method == "POST"
    r = client.put(f"/api/v1/page-protect/scripts/{s.id}", json={"fetch_method": "GET"})
    assert r.status_code == 200
    data = r.json()
    assert data["fetch_method"] == "GET"
    assert data["last_fetch_method"] is None


def test_check_ignored_script_400(client, db):
    """Manually checking an ignored asset returns 400."""
    s = make_page_protect_script(db, ignored=True)
    db.commit()
    r = client.post(f"/api/v1/page-protect/scripts/{s.id}/check")
    assert r.status_code == 400


def test_reset_hash_clears_fields(client, db):
    """POST /scripts/{sid}/reset-hash with recheck=false clears hash fields."""
    s = make_page_protect_script(db, url="https://cdn.example.com/a.js", hash_changed=True)
    s.first_hash = "abc123"
    s.last_hash = "abc123"
    s.first_hash_at = s.last_seen
    s.hash_checked_at = s.last_seen
    db.commit()
    r = client.post(f"/api/v1/page-protect/scripts/{s.id}/reset-hash?recheck=false")
    assert r.status_code == 200
    data = r.json()
    assert data["first_hash"] is None
    assert data["last_hash"] is None
    assert data["hash_changed"] is False
    assert data["hash_checked_at"] is None


def test_reset_hash_404(client, db):
    """Reset on non-existent script returns 404."""
    r = client.post("/api/v1/page-protect/scripts/99999/reset-hash?recheck=false")
    assert r.status_code == 404


def test_stats(client, db):
    make_page_protect_policy(db, enabled=True)
    make_csp_report(db)
    make_page_protect_script(db, hash_changed=True)
    db.commit()
    r = client.get("/api/v1/page-protect/stats")
    assert r.status_code == 200
    data = r.json()
    assert data["total_scripts"] == 1
    assert data["total_reports"] == 1
    assert data["changed_scripts"] == 1
    assert data["active_policies"] == 1


def test_get_script_content(client, db):
    s = make_page_protect_script(db, content="console.log('stored content');")
    db.commit()
    r = client.get(f"/api/v1/page-protect/scripts/{s.id}/content")
    assert r.status_code == 200
    assert r.text == "console.log('stored content');"
    assert "text/plain" in r.headers.get("content-type", "")


def test_get_script_content_404(client, db):
    s = make_page_protect_script(db)
    db.commit()
    r = client.get(f"/api/v1/page-protect/scripts/{s.id}/content")
    assert r.status_code == 404


def _client_hash_payload(**overrides):
    payload = {
        "monitoring_enabled": True,
        "beacon_injection_enabled": True,
        "beacon_trust_enabled": True,
        "client_hash_enabled": True,
        "client_hash_sample_percent": 50,
        "client_upload_max_bytes": 0,
        "client_min_reporters": 4,
        "client_tickets_per_ip_per_hour": 10,
    }
    payload.update(overrides)
    return payload


def test_client_hash_settings_defaults(client):
    data = client.get("/api/v1/page-protect/settings").json()
    assert data["client_hash_enabled"] is False
    assert data["client_hash_sample_percent"] == 25
    assert data["client_upload_max_bytes"] == 1_048_576
    assert data["client_min_reporters"] == 3
    assert data["client_tickets_per_ip_per_hour"] == 20


def test_client_hash_requires_beacon_trust(client, db):
    from app.services.settings import set_setting

    set_setting(db, "resp_transform_enabled", "true")
    r = client.put("/api/v1/page-protect/settings", json=_client_hash_payload(beacon_trust_enabled=False))
    assert r.status_code == 400


def test_client_hash_settings_saved(client, db):
    from app.services.page_protect import get_client_hash_settings
    from app.services.settings import set_setting

    set_setting(db, "resp_transform_enabled", "true")
    r = client.put("/api/v1/page-protect/settings", json=_client_hash_payload())
    assert r.status_code == 200
    data = r.json()
    assert data["client_hash_enabled"] is True
    assert data["client_min_reporters"] == 4
    cfg = get_client_hash_settings(db)
    assert cfg["active"] is True
    assert cfg["upload_max_bytes"] == 0
    assert cfg["query_path"] == "/_cx-assets/q"


def test_client_hash_settings_validated(client, db):
    from app.services.settings import set_setting

    set_setting(db, "resp_transform_enabled", "true")
    r = client.put("/api/v1/page-protect/settings", json=_client_hash_payload(client_min_reporters=1))
    assert r.status_code == 422
    r = client.put("/api/v1/page-protect/settings", json=_client_hash_payload(client_upload_max_bytes=3_000_000))
    assert r.status_code == 422


def test_list_scripts_includes_client_hash(client, db):
    s = make_page_protect_script(db)
    s.client_hash = "a" * 64
    s.client_hash_mismatch = True
    db.commit()
    data = client.get("/api/v1/page-protect/scripts").json()
    assert data[0]["client_hash"] == "a" * 64
    assert data[0]["client_hash_mismatch"] is True


def test_client_content_endpoint(client, db):
    from datetime import UTC, datetime

    from app.models.models import PageProtectAssetContent

    s = make_page_protect_script(db)
    db.commit()
    r = client.get(f"/api/v1/page-protect/scripts/{s.id}/client-content")
    assert r.status_code == 404

    s.client_hash = "a" * 64
    db.commit()
    r = client.get(f"/api/v1/page-protect/scripts/{s.id}/client-content")
    assert r.status_code == 404

    db.add(
        PageProtectAssetContent(
            hash="a" * 64, content="x()", size=3, source="client", url=s.url, created_at=datetime.now(UTC)
        )
    )
    db.commit()
    r = client.get(f"/api/v1/page-protect/scripts/{s.id}/client-content")
    assert r.status_code == 200
    body = r.json()
    assert body["source"] == "client"
    assert body["content"] == "x()"
    assert r.headers["content-type"].startswith("application/json")


# ─── Review, pages, changes and alerts ──────────────────────────────────────


def test_an_asset_added_by_hand_is_approved_by_whoever_added_it(client):
    r = client.post("/api/v1/page-protect/scripts", json={"url": "https://cdn.example.com/mine.js"})
    assert r.status_code == 201
    assert r.json()["review_status"] == "approved"
    assert r.json()["reviewed_by"]


def test_approve_a_new_script(client, db):
    s = make_page_protect_script(db, last_hash="abc")
    s.review_status = "new"
    db.commit()
    [row] = client.get("/api/v1/page-protect/scripts", params={"review_status": "new"}).json()
    assert row["id"] == s.id
    r = client.post(f"/api/v1/page-protect/scripts/{s.id}/approve", json={"hash": "abc", "note": "Our analytics"})
    assert r.status_code == 200
    assert (r.json()["review_status"], r.json()["notes"]) == ("approved", "Our analytics")
    assert client.get("/api/v1/page-protect/stats").json()["new_scripts"] == 0


def test_approving_what_changed_meanwhile_is_refused(client, db):
    s = make_page_protect_script(db, last_hash="abc", hash_changed=True)
    db.commit()
    r = client.post(f"/api/v1/page-protect/scripts/{s.id}/approve", json={"hash": "older"})
    assert r.status_code == 409
    assert "changed again" in r.json()["detail"]
    r = client.post(f"/api/v1/page-protect/scripts/{s.id}/approve", json={"note": "fine"})
    assert r.status_code == 409
    assert "with its hash" in r.json()["detail"]
    db.refresh(s)
    assert (s.hash_changed, s.notes) == (True, None)
    assert client.post("/api/v1/page-protect/scripts/99999/approve", json={}).status_code == 404


def test_approving_many_leaves_out_what_has_to_be_looked_at(client, db):
    rows = [make_page_protect_script(db, url=f"https://cdn.example.com/{n}.js", hash_changed=n == 2) for n in range(4)]
    for s in rows[:3]:
        s.review_status = "new"
    db.commit()
    r = client.post("/api/v1/page-protect/scripts/approve", json={"ids": [s.id for s in rows]})
    assert r.json() == {"approved": 2, "skipped": 2}
    assert client.post("/api/v1/page-protect/scripts/approve", json={"ids": []}).status_code == 422


def test_pages_of_a_script(client, db):
    from app.services.page_protect_pages import record_page

    s = make_page_protect_script(db)
    for path in ("a", "login"):
        record_page(db, [s], f"https://www.example.com/{path}")
    db.commit()
    rows = client.get(f"/api/v1/page-protect/scripts/{s.id}/pages").json()
    assert [(r["page"], r["sensitive"]) for r in rows] == [("www.example.com/login", True), ("www.example.com/a", False)]
    [row] = client.get("/api/v1/page-protect/scripts").json()
    assert (row["page_count"], row["sensitive_page_count"]) == (2, 1)
    assert client.get("/api/v1/page-protect/scripts/99999/pages").status_code == 404


def test_changes_of_a_script(client, db):
    from app.models.models import PageProtectAssetContent

    for h, text in (("old", "a();\n"), ("new", "a();\neval(b);\n")):
        db.add(PageProtectAssetContent(hash=h, content=text, size=len(text), source="server"))
    s = make_page_protect_script(db, last_hash="new", hash_changed=True)
    s.previous_hash = "old"
    db.commit()
    data = client.get(f"/api/v1/page-protect/scripts/{s.id}/changes").json()
    assert data["kind"] == "changed"
    assert {"type": "added", "text": "eval(b);"} in data["lines"]
    assert data["behaviors_added"]


def test_the_list_does_not_run_a_query_per_script(client, db):
    from sqlalchemy import event

    def count():
        n = []
        engine = db.get_bind()
        event.listen(engine, "before_cursor_execute", lambda *a: n.append(1))
        client.get("/api/v1/page-protect/scripts")
        return len(n)

    make_page_protect_script(db)
    db.commit()
    db.expire_all()
    one = count()
    for i in range(10):
        make_page_protect_script(db, url=f"https://cdn.example.com/n{i}.js")
    db.commit()
    db.expire_all()
    assert count() <= one + 1


def test_alert_settings(client, db, monkeypatch):
    monkeypatch.setattr("app.services.mcp_upstream.ssrf.is_url_safe", lambda url: (True, ""))
    path = "/api/v1/page-protect/alerts/settings"
    assert client.get(path).json() == {
        "webhook_host": None, "events": ["new", "changed", "risk"], "waiting": 0,
        "last_sent_at": None, "last_error": None, "signing_secret": None,
    }
    r = client.put(path, json={"webhook_url": "https://hooks.example.com/s3cret", "events": ["risk"]})
    assert r.status_code == 200
    first = r.json()["signing_secret"]
    assert first
    shown = client.get(path)
    assert (shown.json()["webhook_host"], shown.json()["events"]) == ("hooks.example.com", ["risk"])
    assert shown.json()["signing_secret"] is None
    assert "s3cret" not in shown.text
    assert client.post("/api/v1/page-protect/alerts/secret").json()["signing_secret"] not in (None, first)
    assert client.put(path, json={"webhook_url": "nonsense"}).status_code == 422
    assert client.put(path, json={"events": ["everything"]}).status_code == 422


def test_a_test_alert_says_what_went_wrong(client, db, monkeypatch):
    import httpx

    monkeypatch.setattr("app.services.mcp_upstream.ssrf.is_url_safe", lambda url: (True, ""))
    r = client.post("/api/v1/page-protect/alerts/test")
    assert (r.status_code, r.json()["detail"]) == (502, "No webhook is set")
    client.put("/api/v1/page-protect/alerts/settings", json={"webhook_url": "https://hooks.example.com/x"})
    monkeypatch.setattr(httpx, "post", lambda url, **kw: httpx.Response(404))
    r = client.post("/api/v1/page-protect/alerts/test")
    assert (r.status_code, r.json()["detail"]) == (502, "The webhook answered with status 404")
    monkeypatch.setattr(httpx, "post", lambda url, **kw: httpx.Response(204))
    assert client.post("/api/v1/page-protect/alerts/test").json() == {"status": "ok"}
