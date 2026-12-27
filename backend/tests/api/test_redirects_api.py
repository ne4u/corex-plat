"""Saving redirects and rewrites, and their order."""

import pytest
from app.models.logging import CustomErrorPage
from app.models.routing import Rewrite

REWRITE = {"name": "rw", "source_regex": "^/", "target": "/cyber%[path]"}
REDIRECT = {"name": "rd", "source": "/old", "target": "https://new.test%[path]"}
KINDS = [("rewrites", REWRITE), ("redirects", REDIRECT)]


# -- Expressions of HAProxy in the target -------------------------------------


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


# -- Values that Angie cannot use ---------------------------------------------

PATTERN = {"rewrites": "source_regex", "redirects": "source"}


@pytest.mark.parametrize("kind, body", KINDS)
def test_a_name_can_only_be_used_once(client, kind, body):
    """The answer was a 500."""
    saved = client.post(f"/api/v1/{kind}", json=body).json()
    resp = client.post(f"/api/v1/{kind}", json=body)
    assert (resp.status_code, resp.json()["detail"]) == (
        400, f"There is already a {kind[:-1]} with the name '{body['name']}'.")
    other = client.post(f"/api/v1/{kind}", json={**body, "name": "other"}).json()
    assert client.put(f"/api/v1/{kind}/{other['id']}", json={"name": body["name"]}).status_code == 400
    assert client.put(f"/api/v1/{kind}/{saved['id']}", json={"name": body["name"]}).status_code == 200


@pytest.mark.parametrize("kind, body", KINDS)
@pytest.mark.parametrize("field", ["name", "pattern", "target"])
def test_a_rule_without_effect_is_refused(client, kind, body, field):
    """The gateway left out rules without a path or target, and nobody noticed."""
    field = PATTERN[kind] if field == "pattern" else field
    assert client.post(f"/api/v1/{kind}", json={**body, field: ""}).status_code == 400
    assert client.get(f"/api/v1/{kind}").json() == []


@pytest.mark.parametrize("kind, body", KINDS)
@pytest.mark.parametrize("pattern, works", [
    # Angie refuses the whole configuration for one of these.
    ("^/(old", False), ("^/old)", False), ("[a-z", False), ("*.html", False), ("a**", False), ("a{3,2}", False),
    ("/old\\", False),
    # Python does not know all of these, but Angie does.
    (r"^/(?<name>[^/]+)/\k<name>$", True), (r"\h+", True), ("(?|a|b)", True), (r"\Qa(b\E", True), ("abc(?i)d", True),
])
def test_a_broken_expression_is_refused(client, kind, body, pattern, works):
    resp = client.post(f"/api/v1/{kind}", json={**body, "type": "regex" if kind == "redirects" else "path",
                                                PATTERN[kind]: pattern})
    assert resp.status_code == (200 if works else 400), resp.text
    if not works:
        assert resp.json()["detail"].startswith("The regular expression does not work: ")


def test_the_path_of_other_redirects_is_not_an_expression(client):
    assert client.post("/api/v1/redirects", json={**REDIRECT, "source": "/wiki/Mercury_(planet"}).status_code == 200
    # It would be one now.
    assert client.put("/api/v1/redirects/1", json={"type": "regex"}).status_code == 400


@pytest.mark.parametrize("kind, body", KINDS)
@pytest.mark.parametrize("target, works", [
    ("/only-5$", False), ("/$/x", False), ("/${uri", False),
    ("/$1", True), ("/${host}$uri", True), ("/x$request_uri", True),
])
def test_a_target_with_a_broken_variable_is_refused(client, kind, body, target, works):
    resp = client.post(f"/api/v1/{kind}", json={**body, "target": target})
    assert resp.status_code == (200 if works else 400), resp.text


def test_a_response_page_needs_no_target(client, db):
    page = CustomErrorPage(code=503, content="x", content_type="text/html")
    db.add(page)
    db.commit()
    body = {**REDIRECT, "target": "", "error_page_id": page.id}
    saved = client.post("/api/v1/redirects", json=body)
    assert saved.status_code == 200
    url = f"/api/v1/redirects/{saved.json()['id']}"
    assert client.put(url, json={"error_page_id": None}).status_code == 400
    assert client.put(url, json={"error_page_id": None, "target": "/new"}).status_code == 200


@pytest.mark.parametrize("sent, code", [({}, 302), ({"code": 307}, 307), ({"code": 301}, 301)])
def test_a_temporary_redirect_is_not_a_301_by_default(client, sent, code):
    """Browsers never forget a 301."""
    assert client.post("/api/v1/redirects", json={**REDIRECT, "type": "temporary", **sent}).json()["code"] == code


# -- Order --------------------------------------------------------------------

@pytest.mark.parametrize("kind, body", KINDS)
def test_the_order_can_be_changed_at_once(client, kind, body):
    def names():
        return [(rule["name"], rule["priority"]) for rule in client.get(f"/api/v1/{kind}").json()]

    ids = {name: client.post(f"/api/v1/{kind}", json={**body, "name": name}).json()["id"] for name in "abcd"}
    # The API gives them all the same priority: then the oldest comes first.
    assert names() == [("a", 0), ("b", 0), ("c", 0), ("d", 0)]
    resp = client.put(f"/api/v1/{kind}/reorder", json={"ordered_ids": [ids["c"], 999, ids["a"]]})
    assert resp.status_code == 200
    assert names() == [("c", 0), ("a", 1), ("b", 2), ("d", 3)]
