"""API tests for /waf/vpatches (CVE virtual patches)."""

from app.models.waf import WafMetric
from app.services import vpatch, waf_directives
from tests.factories import make_backend, make_listener, make_waf_rule

BASE = "/api/v1/waf/vpatches"


def _first_pack():
    return vpatch.load_packs()[0]


def _gen(db):
    return "\n".join(d for _, d, _ in waf_directives.per_listener_directives(db))


def test_list_defaults_to_opt_in(client):
    res = client.get(BASE)
    assert res.status_code == 200
    data = res.json()
    assert len(data["packs"]) == len(vpatch.load_packs())
    assert data["rule_id_range"] == [vpatch.RULE_ID_MIN, vpatch.RULE_ID_MAX]
    for p in data["packs"]:
        assert p["enabled"] is False
        assert p["mode"] == "block"
        assert p["is_new"] is True
        assert p["hits_24h"] == 0
        assert "rules_text" not in p


def test_detail_includes_rules_and_tests(client):
    pack = _first_pack()
    res = client.get(f"{BASE}/{pack.id}")
    assert res.status_code == 200
    body = res.json()
    assert f"id:{pack.rule_ids[0]}" in body["rules_text"]
    assert body["tests"] and {"name", "expect", "uri"} <= set(body["tests"][0])


def test_unknown_pack_404(client):
    assert client.get(f"{BASE}/nope").status_code == 404
    assert client.put(f"{BASE}/nope", json={"enabled": True}).status_code == 404


def test_enable_pack_reaches_waf_directives(client, db):
    listener = make_listener(db, backend=make_backend(db))
    make_waf_rule(db, name="waf", listener_id=listener.id)
    pack = _first_pack()
    res = client.put(f"{BASE}/{pack.id}", json={"enabled": True, "mode": "detect"})
    assert res.status_code == 200
    body = res.json()
    assert body["enabled"] is True and body["mode"] == "detect"
    assert body["is_new"] is False  # enabling marks the revision as seen
    cfg = _gen(db)
    assert f"id:{pack.rule_ids[0]}" in cfg
    assert f'SecRuleUpdateActionById {pack.rule_ids[0]} "pass"' in cfg


def test_invalid_mode_rejected(client):
    res = client.put(f"{BASE}/{_first_pack().id}", json={"mode": "log"})
    assert res.status_code == 422


def test_excluded_listener_ids_are_filtered_to_known_listeners(client, db):
    listener = make_listener(db, backend=make_backend(db))
    res = client.put(f"{BASE}/{_first_pack().id}", json={"excluded_listener_ids": [listener.id, 99999]})
    assert res.status_code == 200
    assert res.json()["excluded_listener_ids"] == [listener.id]


def test_bulk_enable_critical_in_detect_mode(client):
    res = client.post(f"{BASE}/bulk", json={"severities": ["critical"], "enabled": True, "mode": "detect"})
    assert res.status_code == 200
    data = res.json()
    critical = {p.id for p in vpatch.load_packs() if p.severity == "critical"}
    assert set(data["updated"]) == critical
    for p in data["packs"]:
        if p["id"] in critical:
            assert p["enabled"] and p["mode"] == "detect"


def test_bulk_can_leave_alone_what_is_on(client):
    """Turning all on to detect made those that blocked only detect."""
    critical = [p for p in vpatch.load_packs() if p.severity == "critical"]
    assert client.put(f"{BASE}/{critical[0].id}", json={"enabled": True, "mode": "block"}).status_code == 200
    res = client.post(f"{BASE}/bulk", json={
        "severities": ["critical"], "enabled": True, "mode": "detect", "only_off": True,
    }).json()
    assert set(res["updated"]) == {p.id for p in critical[1:]}
    modes = {p["id"]: p["mode"] for p in res["packs"] if p["enabled"]}
    assert modes == {critical[0].id: "block", **{p.id: "detect" for p in critical[1:]}}


def test_bulk_requires_a_change(client):
    assert client.post(f"{BASE}/bulk", json={"severities": ["critical"]}).status_code == 400


def test_bulk_unknown_pack_404(client):
    res = client.post(f"{BASE}/bulk", json={"pack_ids": ["nope"], "enabled": True})
    assert res.status_code == 404


def test_bulk_only_new_skips_seen_packs(client):
    pack = _first_pack()
    assert client.post(f"{BASE}/seen", json={"pack_ids": [pack.id]}).status_code == 200
    res = client.post(f"{BASE}/bulk", json={"only_new": True, "enabled": True})
    assert pack.id not in res.json()["updated"]


def test_mark_seen(client):
    res = client.post(f"{BASE}/seen", json={})
    assert res.status_code == 200
    assert len(res.json()["seen"]) == len(vpatch.load_packs())
    packs = client.get(BASE).json()["packs"]
    assert all(not p["is_new"] and p["enabled"] is False for p in packs)


def test_hits_24h_counts_metrics(client, db):
    pack = _first_pack()
    rid = str(pack.rule_ids[0])
    db.add_all(
        [
            WafMetric(action="deny", rule_id=rid),
            WafMetric(action="pass", rule_id=rid),
            WafMetric(action="deny", rule_id="942100"),
        ]
    )
    db.commit()
    packs = {p["id"]: p for p in client.get(BASE).json()["packs"]}
    assert packs[pack.id]["hits_24h"] == 2


def test_hits_24h_counts_requests_not_rules(client, db):
    """Nothing stops a request at the first rule of a pack that only detects."""
    pack = next(p for p in vpatch.load_packs() if len(p.rule_ids) > 1)
    other = next(p for p in vpatch.load_packs() if p.id != pack.id)
    first, second = (str(rid) for rid in pack.rule_ids[:2])
    db.add_all(
        [
            WafMetric(action="pass", rule_id=first, unique_id="a"),
            WafMetric(action="pass", rule_id=second, unique_id="a"),
            WafMetric(action="pass", rule_id=second, unique_id="b"),
            WafMetric(action="deny", rule_id=str(other.rule_ids[0]), unique_id="b"),
        ]
    )
    db.commit()
    hits = {p["id"]: p["hits_24h"] for p in client.get(BASE).json()["packs"] if p["hits_24h"]}
    assert hits == {pack.id: 2, other.id: 1}
    assert client.get(f"{BASE}/{pack.id}").json()["hits_24h"] == 2


def test_the_policy_agent_knows_which_rules_only_detect(client, db):
    from app.services import policy_agent

    backend = make_backend(db)
    here = make_listener(db, backend=backend, name="here", bind_port=80)
    excluded = make_listener(db, backend=backend, name="excluded", bind_port=81)
    make_waf_rule(db, listener_id=None)
    detects, blocks = vpatch.load_packs()[:2]
    client.put(f"{BASE}/{detects.id}", json={"enabled": True, "mode": "detect", "excluded_listener_ids": [excluded.id]})
    client.put(f"{BASE}/{blocks.id}", json={"enabled": True, "mode": "block"})
    profiles = policy_agent._waf_profiles(db)["profiles"]
    assert profiles[f"listener_{here.id}"]["detect_rules"] == list(detects.rule_ids)
    assert "detect_rules" not in profiles[f"listener_{excluded.id}"]


def test_listeners_without_waf_reported(client, db):
    backend = make_backend(db)
    covered = make_listener(db, backend=backend, name="covered", bind_port=80)
    bare = make_listener(db, backend=backend, name="bare", bind_port=81)
    make_waf_rule(db, name="waf", listener_id=covered.id)
    ids = {li["id"] for li in client.get(BASE).json()["listeners_without_waf"]}
    assert bare.id in ids
    assert covered.id not in ids
