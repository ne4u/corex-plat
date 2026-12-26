"""Saving redirects and rewrites with expressions of HAProxy in the target."""

import pytest
from app.models.routing import Rewrite

REWRITE = {"name": "rw", "source_regex": "^/", "target": "/cyber%[path]"}
REDIRECT = {"name": "rd", "source": "/old", "target": "https://new.test%[path]"}
KINDS = [("rewrites", REWRITE), ("redirects", REDIRECT)]


@pytest.mark.parametrize("kind, body", KINDS)
def test_a_known_expression_is_saved_as_it_is(client, kind, body):
    """Terraform refuses an answer with another target than the one it sent."""
    resp = client.post(f"/api/v1/{kind}", json=body)
    assert resp.status_code == 200, resp.text
    assert (resp.json()["target"], resp.json()["target_error"]) == (body["target"], None)


@pytest.mark.parametrize("kind, body", KINDS)
def test_an_unknown_expression_is_refused(client, kind, body):
    resp = client.post(f"/api/v1/{kind}", json={**body, "target": "/x%[path,lower]"})
    assert resp.status_code == 400
    assert resp.json()["detail"].startswith("%[path,lower]: this HAProxy expression does not work")
    assert client.get(f"/api/v1/{kind}").json() == []

    saved = client.post(f"/api/v1/{kind}", json=body).json()
    resp = client.put(f"/api/v1/{kind}/{saved['id']}", json={"target": "/x%[rand]"})
    assert resp.status_code == 400
    assert client.get(f"/api/v1/{kind}").json() == [saved]


def test_a_type_that_the_target_does_not_fit_is_refused(client):
    saved = client.post("/api/v1/rewrites", json={**REWRITE, "target": "from=%[url]", "type": "query"}).json()
    assert saved["target_error"] is None
    assert client.put(f"/api/v1/rewrites/{saved['id']}", json={"type": "path"}).status_code == 400


def test_an_old_rule_with_an_unknown_expression_can_still_be_changed(client, db):
    db.add(Rewrite(name="old", source_regex="^/", target="/x%[path,lower]", type="path", priority=1))
    db.commit()
    [old] = client.get("/api/v1/rewrites").json()
    assert old["target_error"].startswith("%[path,lower]: ")
    # Moving it in the list, or saving the dialog without a new target.
    for change in ({"priority": 0}, {**old, "name": "renamed"}):
        assert client.put(f"/api/v1/rewrites/{old['id']}", json=change).status_code == 200
    fixed = client.put(f"/api/v1/rewrites/{old['id']}", json={"target": "/x$uri"})
    assert (fixed.status_code, fixed.json()["target_error"]) == (200, None)
