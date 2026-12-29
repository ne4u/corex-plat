"""A password that breaks the policy is refused with the reason."""

NEW = {
    "username": "tester",
    "role": "viewer",
    "email": "t@example.com",
    "first_name": "T",
    "last_name": "P",
    "organization": "Example",
}


def test_a_password_that_breaks_the_policy_is_refused_with_the_reason(client):
    resp = client.post("/api/v1/users", json={**NEW, "password": "short"})
    assert resp.status_code == 400
    assert "at least 8 characters" in resp.json()["detail"]
    assert "tester" not in [user["username"] for user in client.get("/api/v1/users").json()]


def test_changing_to_such_a_password_changes_nothing(client):
    created = client.post("/api/v1/users", json={**NEW, "password": "Long-Enough-Test-1!"})
    assert created.status_code == 200, created.text
    path = f"/api/v1/users/{created.json()['id']}"
    resp = client.put(path, json={**NEW, "first_name": "Other", "password": "short"})
    assert resp.status_code == 400
    assert "at least 8 characters" in resp.json()["detail"]
    assert client.get(path).json()["first_name"] == "T"
