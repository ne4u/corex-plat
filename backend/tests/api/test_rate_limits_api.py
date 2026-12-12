"""Tests for the /rate-limits API endpoints, including priority ordering."""


class TestRateLimitsAPI:
    def _create(self, client, name, **overrides):
        payload = {"name": name, "limit_type": "basic", "events": 100, "window_seconds": 60}
        payload.update(overrides)
        resp = client.post("/api/v1/rate-limits", json=payload)
        assert resp.status_code == 200
        return resp.json()

    def test_list_empty(self, client):
        resp = client.get("/api/v1/rate-limits")
        assert resp.status_code == 200
        assert resp.json() == []

    def test_create_assigns_incrementing_priority(self, client, db):
        r1 = self._create(client, "rl1")
        r2 = self._create(client, "rl2")
        assert r1["priority"] == 0
        assert r2["priority"] == 1

    def test_list_ordered_by_priority(self, client, db):
        self._create(client, "rl1")
        self._create(client, "rl2")
        rules = client.get("/api/v1/rate-limits").json()
        assert [r["name"] for r in rules] == ["rl1", "rl2"]

    def test_reorder(self, client, db):
        r1 = self._create(client, "rl1")
        r2 = self._create(client, "rl2")
        r3 = self._create(client, "rl3")
        resp = client.put("/api/v1/rate-limits/reorder", json={"ordered_ids": [r3["id"], r1["id"], r2["id"]]})
        assert resp.status_code == 200
        rules = client.get("/api/v1/rate-limits").json()
        assert [r["name"] for r in rules] == ["rl3", "rl1", "rl2"]
        assert [r["priority"] for r in rules] == [0, 1, 2]

    def test_create_after_reorder_appends_at_end(self, client, db):
        r1 = self._create(client, "rl1")
        r2 = self._create(client, "rl2")
        client.put("/api/v1/rate-limits/reorder", json={"ordered_ids": [r2["id"], r1["id"]]})
        r3 = self._create(client, "rl3")
        rules = client.get("/api/v1/rate-limits").json()
        assert [r["name"] for r in rules] == ["rl2", "rl1", "rl3"]
        assert r3["priority"] == 2

    def test_create_and_update_ha_rate_controls(self, client):
        r = self._create(client, "rl-ha", consistency="local", algorithm="gcra")
        assert r["consistency"] == "local"
        assert r["algorithm"] == "gcra"
        resp = client.put(f"/api/v1/rate-limits/{r['id']}", json={"consistency": "strict", "algorithm": "sliding"})
        assert resp.status_code == 200
        assert resp.json()["consistency"] == "strict"
        assert resp.json()["algorithm"] == "sliding"

    def test_invalid_ha_rate_controls_rejected(self, client):
        resp = client.post(
            "/api/v1/rate-limits",
            json={"name": "rl-invalid", "limit_type": "basic", "consistency": "sometimes", "algorithm": "token"},
        )
        assert resp.status_code == 422

    def test_update_rejects_invalid_rate_controls_without_committing(self, client):
        """A PUT with unsupported values must fail validation before the
        service commits — previously the row was corrupted and subsequent
        bundles could not deserialize in the agent."""
        r = self._create(client, "rl-update-guard", consistency="local", algorithm="gcra")
        for payload in (
            {"algorithm": "token"},
            {"consistency": "sometimes"},
            {"algorithm": None},
            {"consistency": None},
        ):
            resp = client.put(f"/api/v1/rate-limits/{r['id']}", json=payload)
            assert resp.status_code == 422, payload
        stored = client.get(f"/api/v1/rate-limits").json()
        row = next(x for x in stored if x["id"] == r["id"])
        assert row["algorithm"] == "gcra"
        assert row["consistency"] == "local"

    def test_update_accepts_valid_rate_controls(self, client):
        r = self._create(client, "rl-update-valid")
        resp = client.put(f"/api/v1/rate-limits/{r['id']}", json={"algorithm": "gcra", "consistency": "local"})
        assert resp.status_code == 200
        assert resp.json()["algorithm"] == "gcra"
        assert resp.json()["consistency"] == "local"
