"""Suggested limits and pages for business-logic rules."""

import json
import re
import time
from datetime import timedelta
from pathlib import Path

import pytest
from app.models.api_armor import ApiEndpoint
from app.models.base import utcnow
from app.models.business_logic import LogicLogin, LogicRule
from app.services import business_logic_advice as advice
from app.services.api_discovery import update_discovery_settings
from app.services.api_discovery_posture import ingest_discovery_entry
from app.services.policy_agent import generate_bundle
from tests.factories import make_listener

RULES = "/api/v1/business-logic/rules"
PAGES = "/api/v1/business-logic/pages"
ID = [{"source": "param", "name": "id"}]


def make_rule(db, **over):
    data = {"name": "orders", "rule_type": "enumeration", "path": "/order.php", "object_refs": ID, "login_ids": [1]}
    rule = LogicRule(**{**data, "window_seconds": 3600, "max_objects": 100, "denied_statuses": [404], **over})
    db.add(rule)
    db.commit()
    return rule


class Valkey:
    """The hashes agents fill, by key."""

    def __init__(self, hashes=None, down=False):
        self.hashes, self.down, self.asked = hashes or {}, down, []

    def pipeline(self, transaction=True):
        self.asked = []
        return self

    def hgetall(self, key):
        self.asked.append(key)

    def execute(self):
        if self.down:
            raise ConnectionError
        return [self.hashes.get(key, {}) for key in self.asked]


@pytest.fixture
def shop(db):
    db.add(LogicLogin(id=1, name="shop", path="/login.php", session_cookie="S"))
    db.commit()


def usage_of(client, rule):
    return client.get(f"{RULES}/{rule.id}/usage")


def names(db, rule):
    bundled = {r["id"]: r for r in json.loads(generate_bundle(db))["business_logic"]["rules"]}[rule.id]
    return bundled["objects_usage"], bundled["denied_usage"]


def reached(counts, limit):
    """What agents would have noted for windows that ended at these counts."""
    marks = {str(m): sum(c >= m for c in counts) for m in advice.MARKS if m <= limit}
    marks["over"] = sum(c > limit for c in counts)
    return {k: str(n) for k, n in marks.items() if n}


def test_the_agent_notes_the_same_counts():
    source = (Path(__file__).parents[3] / "policy-agent/src/modules/tally.rs").read_text()
    marks = re.search(r"local marks = \{([^}]*)\}", source).group(1)
    assert tuple(int(m) for m in marks.split(",")) == advice.MARKS
    assert f'"{advice._PREFIX}"' in source


@pytest.mark.parametrize(
    ("counts", "want"),
    [
        # Two of a thousand are far out, which moves nothing.
        ([1] * 500 + [7] * 490 + [12] * 8 + [101] * 2, (1000, 2, 7, 15)),
        ([1] * 1000, (1000, 0, 1, 10)),
        ([40] * 990 + [90] * 10, (1000, 0, 49, 100)),
        ([90] * 1000, (1000, 0, 99, 200)),
        # Not enough to go by, or cut off by the limit.
        ([1] * 99, (99, 0, None, None)),
        ([5] * 900 + [101] * 100, (1000, 100, None, None)),
        ([], (0, 0, None, None)),
    ],
)
def test_a_limit_leaves_room_above_what_is_usual(counts, want):
    usage = advice._usage("objects", 100, {k: int(n) for k, n in reached(counts, 100).items()})
    assert (usage.windows, usage.over, usage.usual, usage.suggested) == want


def test_usage_adds_up_four_weeks(client, db, shop, monkeypatch):
    rule = make_rule(db, max_denied=20)
    objects, denied = names(db, rule)
    today = int(time.time() // 86400)
    key = "cx:usual:v1:{}:{}".format
    valkey = Valkey(
        {
            key(objects, today): reached([3] * 80, 100),
            key(objects, today - 27): reached([3] * 80, 100),
            key(objects, today - 28): reached([99] * 80, 100),
            key(denied, today): reached([1] * 30, 20),
        }
    )
    monkeypatch.setattr(advice.valkey_client, "_get_client", lambda: valkey)
    got = usage_of(client, rule).json()
    assert got["objects"] == {"windows": 160, "over": 0, "usual": 3, "suggested": 10}
    assert got["denied"] == {"windows": 30, "over": 0, "usual": None, "suggested": None}
    assert (got["windows_needed"], got["since"]) == (100, str((utcnow() - timedelta(days=27)).date()))

    # No limit, no usage; and none without an answer.
    rule.max_denied = 0
    db.commit()
    assert usage_of(client, rule).json()["denied"] is None
    for broken in (Valkey(down=True), None):
        monkeypatch.setattr(advice.valkey_client, "_get_client", lambda broken=broken: broken)
        assert usage_of(client, rule).json()["objects"] is None
    assert client.get(f"{RULES}/999/usage").status_code == 404


def test_other_settings_start_another_count(db, shop):
    rule = make_rule(db, max_denied=20)
    objects, denied = names(db, rule)
    assert objects.startswith(f"{rule.id}:objects:") and denied.startswith(f"{rule.id}:denied:")

    def after(**change):
        before = {k: getattr(rule, k) for k in change}
        for k, v in change.items():
            setattr(rule, k, v)
        db.commit()
        now = names(db, rule)
        for k, v in before.items():
            setattr(rule, k, v)
        db.commit()
        return now[0] == objects, now[1] == denied

    assert after(name="x", action="block", ban_seconds=60, status_code=404, description="y") == (True, True)
    assert after(denied_statuses=[403]) == (True, False)
    assert after(max_denied=30) == (True, False)
    assert after(max_objects=30) == (False, True)
    assert after(window_seconds=60) == (False, False)
    assert after(path="/orders.php") == (False, False)
    shown = make_rule(db, name="shown", rule_type="unseen", max_objects=0)
    assert names(db, shown) == ("", "")


def seen(db, listener, path, ids=(), n=50, **over):
    now = int(utcnow().timestamp())
    entry = {"v": 1, "host": "shop.example.com", "method": "GET", "path": path, "listener_id": listener.id}
    counts = {"backend_id": 1, "count": n, "status": {"2xx": n}, "first_seen": now, "last_seen": now}
    fields = [{"when": when, "name": name, "n": n, "values": values} for when, name, values in ids]
    ep = ingest_discovery_entry(db, {**entry, **counts, "ids": fields, **over})
    db.commit()
    return ep


def test_field_counts_add_up_and_stay_bounded(db):
    listener = make_listener(db, name="web")
    for values in (3, 9, 2):
        ep = seen(db, listener, "/order.php", [("", "id", values)])
    today = utcnow().date().isoformat()
    assert ep.id_fields == {"|id": {"n": 150, "values": 9, "last": today}}
    ep = seen(db, listener, "/order.php", [(f"page=x{i}", "id", 1) for i in range(300)])
    assert len(ep.id_fields) == 256 and ep.id_fields["|id"]["values"] == 9
    for junk in ("x", [1, {"name": ""}, {"n": "a", "name": "b"}], None):
        ingest_discovery_entry(db, {"v": 1, "method": "GET", "path": "/junk", "ids": junk})


def test_a_new_page_gets_in_when_the_fields_are_full(db, monkeypatch):
    monkeypatch.setattr(advice, "MAX_PAGES", 1000)
    listener = make_listener(db, name="web")

    def report(names, values=20, n=12, ago=0):
        last = int((utcnow() - timedelta(days=ago)).timestamp())
        return seen(db, listener, "/index.php", [(f"page={x}", "id", values) for x in names], n=n, last_seen=last)

    def shown():
        return {p.conditions[0].value for p in advice.pages_with_ids(db).pages}

    report(["old1", "old2"], n=9000, ago=31)
    report([f"p{i}" for i in range(254)], n=9000, ago=1)
    # Pages that are not used any more are not suggested, and make room.
    assert len(shown()) == 254 and not {"old1", "old2"} & shown()
    ep = report(["new"])
    assert "new" in shown() and not any("old" in key for key in ep.id_fields)
    # Then all are in use: a busier past does not keep a page in.
    report(["new2", "new3"])
    ep = report(["junk"], values=2, n=9000)
    assert {"new", "new2", "new3"} <= shown() and len(ep.id_fields) == 256
    assert not any("junk" in key for key in ep.id_fields)


def test_pages_with_ids_and_no_rule(client, db):
    web, other = make_listener(db, name="web"), make_listener(db, name="other", bind_port=8081)
    db.add_all(
        [
            LogicLogin(id=1, name="shop", path="/login.php", session_cookie="S", listener_ids=[web.id]),
            LogicLogin(id=2, name="off", path="/login.php", session_cookie="S", enabled=False),
        ]
    )
    db.commit()
    seen(db, web, "/index.php", [("page=invoice", "id", 20), ("page=news", "id", 4), ("", "id", 20)], n=90)
    seen(db, web, "/index.php", [("page=invoice", "id", 20)], n=40, method="POST", host="www.example.com")
    seen(db, web, "/users/:id/orders/:id/on/:date", n=70)
    seen(db, other, "/api/docs/:uuid", n=60, auth={"ok": 60})
    seen(db, other, "/rare/:id", n=9)
    seen(db, other, "/img/:id/small.PNG", n=900)
    seen(db, other, "/plain", n=900)
    seen(db, other, "/refused/:id", n=900, status={"4xx": 900})
    seen(db, other, "/with%20space/:id", n=900)
    seen(db, other, "/ignored/:id", n=900).state = "ignored"
    db.add(ApiEndpoint(method="GET", path_template="/gone/:id", listener_id=99, status_counts={"2xx": 900}))
    old = seen(db, other, "/old/:id", n=900)
    old.last_seen = utcnow() - timedelta(days=31)
    db.commit()

    got = client.get(PAGES).json()
    assert got["discovery"] == "off"
    short = [
        (p["path"], [f"{c['name']}={c['value']}" for c in p["conditions"]], p["object_ref"], p["requests"])
        for p in got["pages"]
    ]
    query = {"source": "param", "name": "id"}
    assert short == [
        ("/index.php", ["page=invoice"], query, 130),
        ("/index.php", [], query, 90),
        ("/users/:id/orders/:id2/on/:date", [], {"source": "path", "name": "id2"}, 70),
        ("/api/docs/:uuid", [], {"source": "path", "name": "uuid"}, 60),
    ]
    assert [(p["login_ids"], p["verified_tokens"]) for p in got["pages"]] == [([1], False)] * 3 + [([], True)]
    assert got["pages"][0]["hosts"] == ["shop.example.com", "www.example.com"]

    # Whatever a rule looks at is not suggested again.
    make_rule(db, name="a", path="/INDEX.php", conditions=[{"source": "query", "name": "page", "value": "invoice"}])
    make_rule(db, name="b", path="/users/*", object_refs=[{"source": "path", "name": "id"}])
    make_rule(
        db, name="c", path="/api/docs/:uuid", object_refs=[{"source": "path", "name": "uuid"}], listener_ids=[web.id]
    )
    make_rule(db, name="d", path="/index.php", object_refs=[{"source": "param", "name": "user"}])
    update_discovery_settings(db, {"enabled": True, "scope": "all"})
    got = client.get(PAGES).json()
    assert got["discovery"] == "all"
    assert [(p["path"], len(p["conditions"])) for p in got["pages"]] == [("/index.php", 0), ("/api/docs/:uuid", 0)]
