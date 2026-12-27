"""Tests for the SQL GROUP BY pushdown in get_waf_metrics.

Verifies the query count is constant regardless of row count (the pushdown
returns one row per (bucket, breakdown_value) group instead of loading every
WafMetric row into Python).
"""

import json
from datetime import UTC, datetime, timedelta

from app.models.models import WafMetric
from app.services import waf_metrics
from sqlalchemy import event


def _count_queries(db, fn):
    queries = []
    engine = db.get_bind()

    def _listener(*_args, **_kwargs):
        queries.append(1)

    event.listen(engine, "before_cursor_execute", _listener)
    try:
        fn()
    finally:
        event.remove(engine, "before_cursor_execute", _listener)
    return len(queries)


def _seed(db, n, action="deny", rule_id="1"):
    now = datetime.now(UTC).replace(tzinfo=None)
    for i in range(n):
        db.add(
            WafMetric(
                captured_at=(now - timedelta(seconds=i)).replace(tzinfo=None),
                action=action,
                rule_id=rule_id,
                severity="CRITICAL",
                msg=f"msg-{i % 3}",
                client=f"1.2.3.{i % 200}",
                country="US",
                uri=f"/{i}",
            )
        )
    db.commit()


def test_get_waf_metrics_query_count_is_constant(db):
    """Query count must not grow with the number of WafMetric rows."""
    now = datetime.now(UTC)
    # Without the cache around it, which now and then reads its own settings from the database.
    get_waf_metrics = waf_metrics.get_waf_metrics.__wrapped__

    _seed(db, 5)
    n5 = _count_queries(db, lambda: get_waf_metrics(db, now - timedelta(minutes=5), breakdown="action"))

    _seed(db, 45)  # 50 total
    n50 = _count_queries(db, lambda: get_waf_metrics(db, now - timedelta(minutes=5), breakdown="action"))

    assert n5 == n50, f"query count grew from {n5} to {n50} (pushdown not effective)"


def test_get_waf_metrics_rejects_unknown_breakdown(db):
    """An unknown breakdown column falls back to 'action' (whitelist guard)."""
    now = datetime.now(UTC)
    _seed(db, 3)
    result = waf_metrics.get_waf_metrics(db, now - timedelta(minutes=5), breakdown="action'; DROP TABLE--")
    assert result["breakdown"] == "action"
    assert result["totals"] == {"deny": 3}


def test_get_waf_metrics_country_breakdown(db):
    now = datetime.now(UTC)
    for i, country in enumerate(["US", "US", "CA", "DE"]):
        db.add(
            WafMetric(
                captured_at=(now - timedelta(seconds=i)).replace(tzinfo=None),
                action="deny",
                rule_id="1",
                severity="CRITICAL",
                msg="x",
                client=f"1.2.3.{i}",
                country=country,
                uri=f"/{i}",
            )
        )
    db.commit()
    result = waf_metrics.get_waf_metrics(db, now - timedelta(minutes=5), breakdown="country")
    assert result["totals"] == {"US": 2, "CA": 1, "DE": 1}


# ---------------------------------------------------------------------------
# get_waf_summary
# ---------------------------------------------------------------------------

_summary = waf_metrics.get_waf_summary.__wrapped__


def _naive_now():
    return datetime.now(UTC).replace(tzinfo=None)


def _event(db, *, rule_id, action="pass", unique_id=None, ago=timedelta(seconds=30), client="10.0.0.1",
           country="US", uri="/login", severity="CRITICAL", msg="m"):
    db.add(
        WafMetric(
            captured_at=_naive_now() - ago,
            action=action,
            rule_id=rule_id,
            severity=severity,
            msg=msg,
            client=client,
            country=country,
            uri=uri,
            unique_id=unique_id,
        )
    )


def test_crs_category_mapping():
    assert waf_metrics._crs_category("942100") == "sqli"
    assert waf_metrics._crs_category("941110") == "xss"
    assert waf_metrics._crs_category("932160") == "rce"
    assert waf_metrics._crs_category("930120") == "lfi"
    assert waf_metrics._crs_category("920350") == "protocol"
    assert waf_metrics._crs_category("913100") == "scanner"
    assert waf_metrics._crs_category("951110") == "other"
    assert waf_metrics._crs_category("1001") == "custom"
    for anomaly in ("949110", "959100", "980170"):
        assert waf_metrics._crs_category(anomaly) is None
    assert waf_metrics._crs_category(None) is None
    assert waf_metrics._crs_category("") is None


def test_summary_counts_distinct_requests_and_anomaly_blocks(db):
    # Request A: SQLi match (pass) blocked by the 949110 anomaly rule (deny).
    _event(db, rule_id="942100", unique_id="req-a", msg="SQL Injection")
    _event(db, rule_id="949110", action="deny", unique_id="req-a", msg="Inbound Anomaly Score Exceeded")
    # Request B: XSS match that was only detected.
    _event(db, rule_id="941100", unique_id="req-b", client="10.0.0.2", country="DE", uri="/search")
    # Request C: custom rule deny, sampled without a unique_id.
    _event(db, rule_id="1001", action="deny", client="10.0.0.3", country="FR")
    db.commit()

    now = datetime.now(UTC)
    result = _summary(db, now - timedelta(minutes=5), now)
    kpis = result["kpis"]
    assert kpis["flagged"] == 3
    assert kpis["blocked"] == 2
    assert kpis["detected"] == 1
    assert kpis["block_share"] == 66.7
    assert kpis["unique_clients"] == 3
    assert kpis["unique_rules"] == 3
    assert kpis["countries"] == 3

    rules = {r["rule_id"]: r for r in result["top_rules"]}
    assert "949110" not in rules
    assert rules["942100"]["blocked"] == 1
    assert rules["942100"]["category"] == "sqli"
    assert rules["941100"]["blocked"] == 0
    assert rules["1001"]["category"] == "custom"

    assert {c["key"]: c["count"] for c in result["categories"]} == {"sqli": 1, "xss": 1, "custom": 1}
    assert sum(p["blocked"] for p in result["timeline"]) == 2
    assert sum(p["detected"] for p in result["timeline"]) == 1

    uris = {u["uri"]: u for u in result["top_uris"]}
    assert uris["/login"]["hits"] == 2
    assert uris["/login"]["clients"] == 2
    assert result["countries"] == {"US": 1, "DE": 1, "FR": 1}


def test_summary_without_unique_id_counts_each_row(db):
    _event(db, rule_id="942100")
    _event(db, rule_id="942100")
    db.commit()
    now = datetime.now(UTC)
    kpis = _summary(db, now - timedelta(minutes=5), now)["kpis"]
    assert kpis["flagged"] == 2
    assert kpis["blocked"] == 0


def test_summary_previous_period(db):
    _event(db, rule_id="942100", action="deny", unique_id="now-1", ago=timedelta(minutes=10))
    _event(db, rule_id="942100", action="deny", unique_id="now-2", ago=timedelta(minutes=20))
    _event(db, rule_id="941100", action="pass", unique_id="old-1", ago=timedelta(minutes=90))
    db.commit()
    now = datetime.now(UTC)
    result = _summary(db, now - timedelta(hours=1), now)
    assert result["kpis"]["flagged"] == 2
    assert result["kpis"]["blocked"] == 2
    assert result["previous_kpis"]["flagged"] == 1
    assert result["previous_kpis"]["blocked"] == 0
    assert result["heatmap"] is None


def test_summary_counts_allowed_decisions_as_detected(db):
    _event(db, rule_id="942100", action="allow", unique_id="allow-1", msg="Access allowed")
    _event(db, rule_id="941100", action="deny", unique_id="deny-1", client="10.0.0.2")
    db.commit()
    now = datetime.now(UTC)
    result = _summary(db, now - timedelta(minutes=5), now)
    assert result["kpis"]["flagged"] == 2
    assert result["kpis"]["blocked"] == 1
    assert result["kpis"]["detected"] == 1
    assert {c["key"] for c in result["categories"]} == {"sqli", "xss"}
    assert "942100" in {r["rule_id"] for r in result["top_rules"]}


def test_summary_counts_challenged_requests_as_blocked(db):
    """They did not reach the application, unless the visitor solved it."""
    _event(db, rule_id="942100", action="challenge", unique_id="challenged")
    _event(db, rule_id="942100", action="pass", unique_id="solved")
    db.commit()
    now = datetime.now(UTC)
    kpis = _summary(db, now - timedelta(minutes=5), now)["kpis"]
    assert (kpis["flagged"], kpis["blocked"], kpis["detected"]) == (2, 1, 1)


def test_summary_event_at_window_start_counts_only_in_current_period(db):
    end = _naive_now()
    start = end - timedelta(hours=1)
    db.add(WafMetric(captured_at=start, action="deny", rule_id="942100", unique_id="edge", client="10.0.0.9"))
    db.commit()
    result = _summary(db, start.replace(tzinfo=UTC), end.replace(tzinfo=UTC))
    assert result["kpis"]["flagged"] == 1
    assert result["previous_kpis"]["flagged"] == 0


def test_summary_clamps_unbounded_ranges_to_retention(db, monkeypatch):
    monkeypatch.setattr(waf_metrics.settings, "WAF_METRICS_RETENTION_DAYS", 7)
    _event(db, rule_id="942100", action="deny", unique_id="recent")
    db.commit()
    result = _summary(
        db,
        datetime(1900, 1, 1, tzinfo=UTC),
        datetime(9999, 1, 1, tzinfo=UTC),
    )
    first = datetime.fromisoformat(result["timeline"][0]["time"])
    last = datetime.fromisoformat(result["timeline"][-1]["time"])
    # Clamped to the 7-day retention span, not the requested millennia.
    assert last - first <= timedelta(days=7)
    assert len(result["timeline"]) <= 30
    assert result["kpis"]["flagged"] == 1


def test_summary_severity_order_and_heatmap(db):
    _event(db, rule_id="920350", severity="WARNING", unique_id="s-1")
    _event(db, rule_id="942100", severity="CRITICAL", unique_id="s-2")
    _event(db, rule_id="941100", severity="2", unique_id="s-3")
    db.commit()
    now = datetime.now(UTC)
    result = _summary(db, now - timedelta(days=1), now)
    assert result["severity"] == [{"key": "CRITICAL", "count": 2}, {"key": "WARNING", "count": 1}]
    assert result["heatmap"] is not None
    assert sum(b["count"] for b in result["heatmap"]) == 3


def test_waf_summary_route(client, db):
    _event(db, rule_id="942100", action="deny", unique_id="r-1")
    db.commit()
    resp = client.get("/api/v1/waf/summary")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["kpis"]["blocked"] == 1
    assert data["top_rules"][0]["rule_id"] == "942100"


def _agent_line(unique_id: str, action: str, rules: list[dict]) -> str:
    """What the policy agent logs for a request that the CRS denies."""
    first = rules[0] if rules else {}
    return json.dumps({
        "action": action, "client_ip": "192.0.2.1", "module": "waf", "status": 403, "time": 1,
        "msg": first.get("msg"), "rule_id": first.get("rule_id"), "severity": first.get("severity"),
        "unique_id": unique_id, "uri": "/.env",
        "detail": {"matched_rules": "930130,920350,949110", "rules": rules},
    }) + "\n"


def test_the_agents_events_fill_every_panel(db, temp_agent_paths):
    rules = [
        {"rule_id": "930130", "severity": "CRITICAL", "msg": "Restricted File Access Attempt"},
        {"rule_id": "920350", "severity": "WARNING", "msg": "Odd \x00 header"},
    ]
    with open(temp_agent_paths["log"], "w") as log:
        log.write(_agent_line("a", "deny", rules) + _agent_line("b", "pass", rules[:1]) + _agent_line("c", "deny", []))
    waf_metrics.sample_waf_metrics()

    now = datetime.now(UTC)
    result = waf_metrics.get_waf_summary(db, now - timedelta(minutes=5))
    kpis = result["kpis"]
    assert (kpis["blocked"], kpis["detected"], kpis["unique_rules"]) == (2, 1, 2)
    assert result["categories"] == [{"key": "lfi", "count": 2}, {"key": "protocol", "count": 1}]
    assert result["severity"] == [{"key": "CRITICAL", "count": 2}, {"key": "WARNING", "count": 1}]
    assert [(r["rule_id"], r["msg"], r["hits"], r["blocked"]) for r in result["top_rules"]] == [
        ("930130", "Restricted File Access Attempt", 2, 1),
        ("920350", "Odd  header", 1, 1),
    ]
    # A request with two rules is still one request.
    assert waf_metrics.get_waf_metrics(db, now - timedelta(minutes=5))["totals"] == {"deny": 2, "pass": 1}
