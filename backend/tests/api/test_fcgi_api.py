"""FastCGI app API: supported fields and rejection of unsupported HAProxy-only writes."""

import pytest

from tests.factories import make_fcgi_app


def test_create_fcgi_app_defaults(client):
    r = client.post(
        "/api/v1/fcgi-apps",
        json={
            "name": "php_app",
            "docroot": "/var/www",
            "index": "index.php",
            "keep_conn": True,
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["name"] == "php_app"
    assert data["log_stderr_enabled"] is False
    assert data["mpxs_conns"] is False
    assert data["max_reqs"] == 1


@pytest.mark.parametrize(
    "field,value",
    [
        ("log_stderr_enabled", True),
        ("log_stderr_target", "/var/log/fcgi.err"),
        ("mpxs_conns", True),
        ("max_reqs", 10),
    ],
)
def test_create_fcgi_app_rejects_deprecated_writes(client, field, value):
    r = client.post(
        "/api/v1/fcgi-apps",
        json={
            "name": f"bad_{field}",
            "docroot": "/var/www",
            field: value,
        },
    )
    assert r.status_code == 400
    assert "deprecated" in r.json()["detail"]


def test_update_fcgi_app_allows_unchanged_legacy_and_clear(client, db):
    app = make_fcgi_app(db, name="legacy_fcgi")
    app.log_stderr_enabled = True
    app.log_stderr_target = "/tmp/fcgi.err"
    app.mpxs_conns = True
    app.max_reqs = 5
    db.flush()

    unchanged = client.put(
        f"/api/v1/fcgi-apps/{app.id}",
        json={
            "log_stderr_enabled": True,
            "log_stderr_target": "/tmp/fcgi.err",
            "mpxs_conns": True,
            "max_reqs": 5,
        },
    )
    assert unchanged.status_code == 200

    cleared = client.put(
        f"/api/v1/fcgi-apps/{app.id}",
        json={
            "log_stderr_enabled": False,
            "log_stderr_target": None,
            "mpxs_conns": False,
            "max_reqs": 1,
        },
    )
    assert cleared.status_code == 200
    assert cleared.json()["log_stderr_enabled"] is False
    assert cleared.json()["mpxs_conns"] is False
    assert cleared.json()["max_reqs"] == 1

    new_write = client.put(
        f"/api/v1/fcgi-apps/{app.id}",
        json={"mpxs_conns": True},
    )
    assert new_write.status_code == 400
    assert "deprecated" in new_write.json()["detail"]


def test_update_fcgi_app_supported_fields(client, db):
    app = make_fcgi_app(db, name="editable")
    r = client.put(
        f"/api/v1/fcgi-apps/{app.id}",
        json={"description": "updated", "keep_conn": False},
    )
    assert r.status_code == 200
    assert r.json()["description"] == "updated"
    assert r.json()["keep_conn"] is False
