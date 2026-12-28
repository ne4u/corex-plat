"""GET /security/risks: every user may read it, only an admin sees the accounts."""

from app.api.deps import get_current_user
from app.main import app
from app.models.models import User
from tests.factories import make_backend, make_listener


def test_risks(client, db):
    make_listener(db, make_backend(db), name="open")
    db.add(User(username="amy", hashed_password="x", role="admin", is_admin=True))
    db.commit()

    body = client.get("/api/v1/security/risks").json()
    assert body["risks"][0] == {
        "area": "waf",
        "kind": "listener_without_waf",
        "severity": "high",
        "count": 1,
        "items": ["open"],
        "item_count": 1,
    }
    assert body["areas"] == {"waf": "risk", "tls": "risk", "api": "off", "pages": "off", "access": "risk"}

    app.dependency_overrides[get_current_user] = lambda: User(username="v", role="viewer", hashed_password="x")
    body = client.get("/api/v1/security/risks").json()
    assert "access" not in body["areas"]
    assert not [risk for risk in body["risks"] if risk["area"] == "access"]


def test_risks_need_a_sign_in(client):
    del app.dependency_overrides[get_current_user]
    assert client.get("/api/v1/security/risks").status_code == 401
