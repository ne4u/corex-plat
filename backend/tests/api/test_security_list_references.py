"""List names, and what happens to the things that use a list when it is renamed or deleted."""

import json
from unittest.mock import patch

import pytest
from app.models.base import Base
from app.models.models import (
    AgentPolicy,
    DynamicFeed,
    LogicRule,
    McpSkill,
    NetworkList,
    RateLimit,
    RiskRule,
    SecurityRule,
    Team,
    VerifiedBot,
)
from app.services.feed_fetch import FeedFetchResult
from app.services.security_lists import _condition_columns, find_list_references
from app.services.security_rules import parse_expression, rename_list
from app.services.settings import get_setting, set_setting

URL = "/api/v1/security-lists"
KINDS = ["network", "asn", "geo", "ja4", "pattern"]
OFFICE = "ip.src in $network:office"


def make(client, kind="network", name="office", **more):
    res = client.post(f"{URL}/{kind}", json={"name": name, **more})
    assert res.status_code == 200, res.text
    return res.json()["id"]


def add(db, *rows):
    db.add_all(rows)
    db.commit()


def conditions(db, expression=OFFICE):
    """One row of everything with a condition, all with the same one."""
    team = Team(name="ops", slug="ops")
    add(db, team)
    ast = parse_expression(expression)
    both = {"expression": expression, "expression_ast": ast}
    rows = {
        "security rule 'sec'": SecurityRule(name="sec", **both),
        "risk rule 'risk'": RiskRule(name="risk", points=5, ruleset_id=1, **both),
        "business-logic rule 'logic'": LogicRule(
            name="logic", path="/x", exempt_expression=expression, exempt_ast=ast
        ),
        "rate limit 'limit'": RateLimit(name="limit", limit_type="advanced", expression=expression),
        "agent policy 'policy'": AgentPolicy(name="policy", **both),
        "MCP skill 'skill'": McpSkill(name="skill", team_id=team.id, enable_when=expression, enable_when_ast=ast),
    }
    add(db, *rows.values())
    return rows


# --- Names ------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_a_name_must_be_one_that_rules_can_use(client, db, kind):
    for bad in ("", "  ", "two words", "a,b", "é", "a/b"):
        assert client.post(f"{URL}/{kind}", json={"name": bad}).status_code == 400, bad
    lid = make(client, kind, " Good_name.v2:x-1 ")
    assert client.get(f"{URL}/{kind}").json()[0]["name"] == "Good_name.v2:x-1"
    for bad in ("", "two words"):
        assert client.put(f"{URL}/{kind}/{lid}", json={"name": bad}).status_code == 400, bad


@pytest.mark.parametrize("kind", KINDS)
def test_a_name_is_used_once_for_each_type(client, db, kind):
    first, second = make(client, kind, "a_b"), make(client, kind, "other")
    for res in (
        client.post(f"{URL}/{kind}", json={"name": "a_b"}),
        client.put(f"{URL}/{kind}/{second}", json={"name": "a_b"}),
    ):
        assert res.status_code == 409 and "already a list" in res.json()["detail"]
    # Both would be written to a_b.lst.
    res = client.post(f"{URL}/{kind}", json={"name": "a:b"})
    assert res.status_code == 409 and "'a_b'" in res.json()["detail"]
    assert client.put(f"{URL}/{kind}/{first}", json={"name": "a:b"}).status_code == 200


def test_the_same_name_is_fine_for_another_type(client, db):
    make(client, "network", "office")
    make(client, "asn", "office")


def test_a_list_with_an_old_name_can_still_be_changed(client, db):
    lst = NetworkList(name="Old name")
    add(db, lst)
    res = client.put(f"{URL}/network/{lst.id}", json={"name": "Old name", "description": "new"})
    assert res.status_code == 200 and res.json()["description"] == "new"
    set_setting(db, "xdp_cidr_lists", '["Old name", "x"]')
    assert client.put(f"{URL}/network/{lst.id}", json={"name": "new"}).status_code == 200
    assert json.loads(get_setting(db, "xdp_cidr_lists")) == ["new", "x"]


def test_feed_names(client, db):
    feed = {"list_type": "network", "url": "http://example.com/x"}
    with patch("app.services.security_list_feeds.fetch_feed_url", return_value=FeedFetchResult(text="10.0.0.1\n")):
        # The new list would get this name.
        assert client.post(f"{URL}/feeds", json={"name": "My feed", **feed}).status_code == 400
        make(client, name="taken")
        assert client.post(f"{URL}/feeds", json={"name": "taken", **feed}).status_code == 409
        assert db.query(DynamicFeed).count() == 0
        # With a list of its own, a feed can have any name.
        lid = make(client, name="target")
        res = client.post(f"{URL}/feeds", json={"name": "My feed", "target_list_id": lid, **feed})
        assert res.status_code == 200
        other = client.post(f"{URL}/feeds", json={"name": "second", **feed}).json()["id"]
        res = client.post(f"{URL}/feeds", json={"name": "My feed", "target_list_id": lid, **feed})
        assert res.status_code == 409 and "already a feed" in res.json()["detail"]
    assert client.put(f"{URL}/feeds/{other}", json={"name": "My feed"}).status_code == 409
    assert client.put(f"{URL}/feeds/{other}", json={"name": "second", "enabled": False}).status_code == 200


# --- Everything that uses a list --------------------------------------------


def test_every_stored_condition_is_known():
    """A new column for a parsed condition has to go into `_condition_columns`,
    or lists that it reads could be deleted, and renamed without it."""
    stored = {(t.name, c.name) for t in Base.metadata.tables.values() for c in t.columns if c.name.endswith("_ast")}
    assert stored == {(model.__tablename__, ast) for model, _, _, ast in _condition_columns() if ast}


def test_rename_reaches_every_condition(client, db):
    lid = make(client)
    rows = conditions(db, f'({OFFICE} or not ip.src in $network:office2) and http.host != "$network:office"')
    assert client.put(f"{URL}/network/{lid}", json={"name": "hq.v2"}).status_code == 200
    renamed = '(ip.src in $network:hq.v2 or not ip.src in $network:office2) and http.host != "$network:office"'
    db.expire_all()
    for (_, _, text, ast), (what, row) in zip(_condition_columns(), rows.items(), strict=True):
        assert getattr(row, text) == renamed, what
        assert ast is None or getattr(row, ast) == parse_expression(renamed), what
    # What follows the new name also keeps the list from being deleted.
    assert find_list_references(db, "network", lid)["rule_refs"] == list(rows)


def test_rename_leaves_lists_of_other_types_alone(client, db):
    lid = make(client, "asn", "office")
    rows = conditions(db)
    set_setting(db, "xdp_cidr_lists", '["office"]')
    assert client.put(f"{URL}/asn/{lid}", json={"name": "hq"}).status_code == 200
    db.expire_all()
    assert rows["security rule 'sec'"].expression == OFFICE
    assert get_setting(db, "xdp_cidr_lists") == '["office"]'


def test_rename_reaches_settings(client, db):
    net, ja4 = make(client), make(client, "ja4", "stacks")
    set_setting(db, "restore_client_ip_trusted_network_list", "cdn, office")
    set_setting(db, "xdp_cidr_lists", '["office"]')
    set_setting(db, "xdp_ja4t_lists", '["stacks"]')
    client.put(f"{URL}/network/{net}", json={"name": "hq"})
    client.put(f"{URL}/ja4/{ja4}", json={"name": "tcp"})
    db.expire_all()
    assert get_setting(db, "restore_client_ip_trusted_network_list") == "cdn,hq"
    assert get_setting(db, "xdp_cidr_lists") == '["hq"]'
    assert get_setting(db, "xdp_ja4t_lists") == '["tcp"]'


def test_a_refused_update_renames_nothing(client, db):
    lid = make(client)
    rows = conditions(db)
    res = client.put(f"{URL}/network/{lid}", json={"name": "hq", "entries": [{"value": "nonsense"}]})
    assert res.status_code == 400
    db.rollback()  # As get_db does by closing the session.
    assert rows["security rule 'sec'"].expression == OFFICE
    assert db.get(NetworkList, lid).name == "office"


def test_rename_understands_the_other_names_of_a_type(client, db):
    lid = make(client)
    policy = AgentPolicy(name="p", expression="ip.src in $ip:office", expression_ast=None)
    add(db, policy)
    assert client.delete(f"{URL}/network/{lid}").status_code == 409
    client.put(f"{URL}/network/{lid}", json={"name": "hq"})
    db.expire_all()
    assert policy.expression == "ip.src in $ip:hq"


def test_rename_leaves_old_haproxy_conditions_alone(client, db):
    lid = make(client)
    limit = RateLimit(name="old", limit_type="advanced", expression="{ method HEAD }")
    add(db, limit)
    assert client.put(f"{URL}/network/{lid}", json={"name": "hq"}).status_code == 200
    db.expire_all()
    assert limit.expression == "{ method HEAD }"


def test_rename_list_text():
    text = "ip.src in $network:a or ip.src in $network:a.b or ip.src in $asn:a or ip.src in $network:a"
    assert rename_list(text, "network", "a", "longer") == (
        "ip.src in $network:longer or ip.src in $network:a.b or ip.src in $asn:a or ip.src in $network:longer"
    )


# --- Delete -----------------------------------------------------------------


@pytest.mark.parametrize("what", list(range(6)))
def test_a_condition_keeps_its_list(client, db, what):
    lid = make(client)
    names, rows = zip(*conditions(db).items(), strict=True)
    for i, row in enumerate(rows):
        if i != what:
            db.delete(row)
    db.commit()
    res = client.delete(f"{URL}/network/{lid}?force=true")
    assert res.status_code == 409 and names[what] in res.json()["detail"]
    db.delete(rows[what])
    db.commit()
    assert client.delete(f"{URL}/network/{lid}").status_code == 200


def test_an_expression_that_a_rate_limit_does_not_use_does_not_count(client, db):
    lid = make(client)
    add(db, RateLimit(name="basic", limit_type="basic", expression=OFFICE))
    assert client.delete(f"{URL}/network/{lid}").status_code == 200


@pytest.mark.parametrize(
    "kind, key, value",
    [
        ("network", "restore_client_ip_trusted_network_list", "cdn, office"),
        ("network", "xdp_cidr_lists", '["office"]'),
        ("ja4", "xdp_ja4t_lists", '["office"]'),
    ],
)
def test_a_setting_keeps_its_list(client, db, kind, key, value):
    lid = make(client, kind)
    set_setting(db, key, value)
    assert client.delete(f"{URL}/{kind}/{lid}").status_code == 409
    set_setting(db, key, "")
    assert client.delete(f"{URL}/{kind}/{lid}").status_code == 200


def test_a_verified_bot_keeps_its_feed_and_list(client, db):
    lid = make(client, name="googlebot")
    feed = DynamicFeed(name="googlebot", list_type="network", url="x", target_list_id=lid, catalog_id="googlebot")
    bot = VerifiedBot(slug="g", name="Googlebot", enabled=True, feed_catalog_ids=["googlebot"])
    add(db, feed, bot, VerifiedBot(slug="o", name="Other", enabled=True, feed_catalog_ids=["other"]))
    for path in (f"network/{lid}?force=true", f"feeds/{feed.id}", f"feeds/{feed.id}?delete_list=true"):
        res = client.delete(f"{URL}/{path}")
        assert res.status_code == 409 and "verified bot 'Googlebot'" in res.json()["detail"], path
        assert "Other" not in res.json()["detail"]
    bot.enabled = False
    db.commit()
    assert client.delete(f"{URL}/feeds/{feed.id}?delete_list=true").status_code == 200
    assert db.query(NetworkList).count() == 0


def test_deleting_a_feed_with_its_list_checks_the_list(client, db):
    lid = make(client)
    feed = DynamicFeed(name="f", list_type="network", url="x", target_list_id=lid)
    add(db, feed)
    conditions(db)
    res = client.delete(f"{URL}/feeds/{feed.id}?delete_list=true")
    assert res.status_code == 409 and "risk rule 'risk'" in res.json()["detail"]
    assert db.query(DynamicFeed).count() == 1 and db.query(NetworkList).count() == 1
    # The list stays, so the rules go on working.
    assert client.delete(f"{URL}/feeds/{feed.id}").status_code == 200
