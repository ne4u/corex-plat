import io
import json
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from app.models.models import WafMetric
from app.services import waf_metrics


def test_parse_line_json():
    line = json.dumps(
        {
            "action": "deny",
            "rule_id": "123",
            "severity": "CRITICAL",
            "msg": "XSS attempt",
            "client": "1.2.3.4",
            "uri": "/foo",
        }
    )
    parsed = waf_metrics._parse_line(line)
    assert parsed["action"] == "deny"
    assert parsed["rule_id"] == "123"
    assert parsed["severity"] == "CRITICAL"
    assert parsed["msg"] == "XSS attempt"
    assert parsed["client"] == "1.2.3.4"
    assert parsed["uri"] == "/foo"


def test_parse_line_json_alt_keys():
    line = json.dumps(
        {
            "id": "456",
            "action": "deny",
            "message": "Access denied.",
            "client_ip": "2.3.4.5",
            "path": "/bar",
            "severity": "HIGH",
        }
    )
    parsed = waf_metrics._parse_line(line)
    assert parsed["action"] == "deny"
    assert parsed["rule_id"] == "456"
    assert parsed["client"] == "2.3.4.5"
    assert parsed["uri"] == "/bar"


def test_parse_line_plain_text():
    line = '[client "1.2.3.4"] [id "123"] [severity "CRITICAL"] [msg "XSS"] Coraza: Access denied.'
    parsed = waf_metrics._parse_line(line)
    assert parsed["action"] == "deny"
    assert parsed["rule_id"] == "123"
    assert parsed["client"] == "1.2.3.4"


def test_parse_line_coraza_message_with_phase():
    line = json.dumps(
        {
            "level": "error",
            "time": "2026-08-03T23:11:09Z",
            "message": '[client "10.1.1.112"] Coraza: Access denied (phase 2). Inbound Anomaly Score Exceeded (Total Score: 23) [file "@owasp_crs/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "7443"] [id "949110"] [severity "emergency"] [uri "/?test=%3Cscript%3Ealert(1);%3C/script%3E"] [unique_id "TIIFNMXHKXEKXLYF"]',
        }
    )
    parsed = waf_metrics._parse_line(line)
    assert parsed["action"] == "deny"
    assert parsed["rule_id"] == "949110"
    assert parsed["severity"] == "emergency"
    assert parsed["client"] == "10.1.1.112"
    assert parsed["uri"] == "/?test=%3Cscript%3Ealert(1);%3C/script%3E"
    assert parsed["unique_id"] == "TIIFNMXHKXEKXLYF"
    assert "Inbound Anomaly Score Exceeded" in parsed["msg"]
    assert parsed["time"] == "2026-08-03T23:11:09Z"
    assert parsed["level"] == "error"


def test_parse_line_unknown_action():
    line = json.dumps({"message": "Coraza: Startup complete."})
    parsed = waf_metrics._parse_line(line)
    # Non-WAF log lines should have action=None (displayed as "-" in frontend)
    assert parsed["action"] is None
    # The message should be preserved in the msg field
    assert parsed["msg"] == "Coraza: Startup complete."


def test_parse_line_plain_log_line():
    """Startup/shutdown log lines should be parsed with level as severity and message in msg."""
    line = json.dumps({"level": "info", "time": "2026-08-04T19:44:25Z", "message": "Starting coraza-spoa"})
    parsed = waf_metrics._parse_line(line)
    assert parsed is not None
    assert parsed["action"] is None  # dash in frontend
    assert parsed["msg"] == "Starting coraza-spoa"
    assert parsed["severity"] == "info"  # level mapped to severity
    assert parsed["time"] == "2026-08-04T19:44:25Z"
    assert parsed["level"] == "info"


def test_parse_line_coraza_spoa_match_json():
    """coraza-spoa main logs a zerolog JSON line with a nested match object."""
    line = json.dumps(
        {
            "level": "error",
            "time": "2026-08-05T12:00:00Z",
            "match": {
                "client": "192.168.1.50",
                "rule_id": 920420,
                "msg": "Request content type is not allowed by policy",
                "severity": "critical",
                "uri": "/",
                "unique_id": "ABCDEF123456",
                "disruptive": False,
            },
        }
    )
    parsed = waf_metrics._parse_line(line)
    assert parsed["action"] == "pass"
    assert parsed["rule_id"] == "920420"
    assert parsed["severity"] == "critical"
    assert parsed["client"] == "192.168.1.50"
    assert parsed["uri"] == "/"
    assert parsed["unique_id"] == "ABCDEF123456"
    assert parsed["time"] == "2026-08-05T12:00:00Z"
    assert parsed["level"] == "error"


def test_parse_line_non_string_message_does_not_crash():
    """A log line with a non-string message must not raise."""
    line = json.dumps({"level": "info", "time": "2026-08-05T12:00:00Z", "message": ["noise"]})
    parsed = waf_metrics._parse_line(line)
    assert parsed is not None
    assert parsed["action"] is None
    assert parsed["msg"] == "noise"


def test_geo_country_with_reader():
    reader = MagicMock()
    reader.country.return_value.country.iso_code = "US"
    assert waf_metrics._geo_country("1.2.3.4", reader) == "US"


def test_geo_country_unknown_without_reader():
    assert waf_metrics._geo_country("1.2.3.4", None) == "unknown"


def test_geo_country_lookup_error():
    reader = MagicMock()
    reader.country.side_effect = ValueError("bad ip")
    assert waf_metrics._geo_country("not-an-ip", reader) == "unknown"


def test_sample_waf_metrics(db, temp_agent_paths, monkeypatch):
    log_path = temp_agent_paths["log"]
    lines = [
        json.dumps(
            {"action": "deny", "rule_id": "1", "severity": "CRITICAL", "msg": "XSS", "client": "1.2.3.4", "uri": "/a"}
        ),
        json.dumps(
            {"action": "drop", "rule_id": "2", "severity": "HIGH", "msg": "SQLi", "client": "5.6.7.8", "uri": "/b"}
        ),
        json.dumps({"message": "noise"}),
    ]
    with open(log_path, "w") as f:
        f.write("\n".join(lines) + "\n")

    monkeypatch.setattr(waf_metrics, "_geo_country", lambda ip, reader: "US" if ip == "1.2.3.4" else "CA")
    monkeypatch.setattr(waf_metrics.settings, "GEOIP_DB_PATH", "/nonexistent.mmdb")

    waf_metrics.sample_waf_metrics()

    metrics = db.query(WafMetric).order_by(WafMetric.id).all()
    assert len(metrics) == 2
    assert metrics[0].action == "deny"
    assert metrics[0].rule_id == "1"
    assert metrics[0].country == "US"
    assert metrics[1].action == "drop"
    assert metrics[1].country == "CA"


def test_sample_waf_metrics_offset_and_truncate(db, temp_agent_paths, monkeypatch):
    log_path = temp_agent_paths["log"]
    offset_path = temp_agent_paths["offset"]
    line1 = json.dumps(
        {"action": "deny", "rule_id": "1", "severity": "CRITICAL", "msg": "XSS", "client": "1.2.3.4", "uri": "/a"}
    )

    with open(log_path, "w") as f:
        f.write(line1 + "\n")

    # Simulate a previous full read (legacy bare-int offset format)
    with open(offset_path, "w") as f:
        f.write(str(len(line1) + 1))

    # Truncate file so offset is past EOF
    with open(log_path, "w") as f:
        f.write("")

    monkeypatch.setattr(waf_metrics, "_geo_country", lambda ip, reader: "US")
    monkeypatch.setattr(waf_metrics.settings, "GEOIP_DB_PATH", "/nonexistent.mmdb")

    waf_metrics.sample_waf_metrics()
    assert db.query(WafMetric).count() == 0
    state = json.loads(Path(offset_path).read_text())
    assert state["live"] == 0
    assert state["rotated"] == 0


def test_sample_waf_metrics_drains_rotated_then_live(db, temp_agent_paths, monkeypatch):
    """After a rename rotation, the sampler drains .1 first, then the live file."""
    log_path = temp_agent_paths["log"]
    rotated_path = log_path + ".1"

    def waf_line(uri):
        return json.dumps(
            {"action": "deny", "rule_id": "1", "severity": "CRITICAL", "msg": "XSS", "client": "1.2.3.4", "uri": uri}
        )

    rotated_lines = [waf_line("/r1"), waf_line("/r2")]
    with open(rotated_path, "w") as f:
        f.write("\n".join(rotated_lines) + "\n")
    with open(log_path, "w") as f:
        f.write(waf_line("/live") + "\n")

    # The first rotated line was already sampled before the rename
    waf_metrics._write_offsets({"live": 0, "rotated": len(rotated_lines[0]) + 1})

    monkeypatch.setattr(waf_metrics, "_geo_country", lambda ip, reader: "US")
    monkeypatch.setattr(waf_metrics.settings, "GEOIP_DB_PATH", "/nonexistent.mmdb")

    waf_metrics.sample_waf_metrics()

    metrics = db.query(WafMetric).order_by(WafMetric.id).all()
    assert [m.uri for m in metrics] == ["/r2", "/live"]
    state = waf_metrics._read_offsets()
    assert state["rotated"] == sum(len(l) + 1 for l in rotated_lines)
    assert state["live"] == os.path.getsize(log_path)


def test_prune_waf_log_file_rotates_by_rename(db, temp_agent_paths, monkeypatch):
    """prune_waf_log_file renames the live file to .1 and carries the offset."""
    monkeypatch.setattr(waf_metrics.settings, "WAF_LOG_RETENTION_LINES", 3)
    log_path = temp_agent_paths["log"]

    signals = []
    monkeypatch.setattr(waf_metrics, "_signal_agent_reopen", lambda: signals.append(True) or True)

    with open(log_path, "w") as f:
        for i in range(5):
            f.write(f"line {i}\n")

    waf_metrics._write_offsets({"live": 999, "rotated": 0})

    moved = waf_metrics.prune_waf_log_file()
    assert moved == 5
    assert signals == [True]  # agent was told to reopen the log

    # The live file was renamed away; .1 holds every rotated line.
    assert not Path(log_path).exists()
    assert Path(log_path + ".1").read_text() == "".join(f"line {i}\n" for i in range(5))

    # The unsampled tail offset moved to the rotated file.
    state = waf_metrics._read_offsets()
    assert state["live"] == 0
    assert state["rotated"] == 999
    assert state["rotated_ino"] == os.stat(log_path + ".1").st_ino


def test_prune_waf_log_file_warns_when_reopen_fails(db, temp_agent_paths, monkeypatch):
    """A failed SIGHUP still rotates — agent keeps appending to .1."""
    monkeypatch.setattr(waf_metrics.settings, "WAF_LOG_RETENTION_LINES", 1)
    log_path = temp_agent_paths["log"]
    monkeypatch.setattr(waf_metrics, "_signal_agent_reopen", lambda: False)

    with open(log_path, "w") as f:
        f.write("a\nb\n")

    assert waf_metrics.prune_waf_log_file() == 2
    assert Path(log_path + ".1").exists()


def test_prune_waf_log_file_retries_reopen_when_live_missing(db, temp_agent_paths, monkeypatch):
    """If the live file is gone and .1 is over the limit, retry the reopen signal."""
    monkeypatch.setattr(waf_metrics.settings, "WAF_LOG_RETENTION_LINES", 1)
    log_path = temp_agent_paths["log"]

    calls = []
    monkeypatch.setattr(waf_metrics, "_signal_agent_reopen", lambda: calls.append(True) or True)

    with open(log_path + ".1", "w") as f:
        f.write("a\nb\nc\n")

    assert waf_metrics.prune_waf_log_file() == 0
    assert calls == [True]


def test_get_waf_metrics_breakdowns(db):
    now = datetime.now(UTC)
    for i, (action, rule_id, severity, msg, country) in enumerate(
        [
            ("deny", "1", "CRITICAL", "XSS", "US"),
            ("deny", "1", "CRITICAL", "XSS", "US"),
            ("drop", "2", "HIGH", "SQLi", "CA"),
        ]
    ):
        db.add(
            WafMetric(
                captured_at=(now - timedelta(seconds=i)).replace(tzinfo=None),
                action=action,
                rule_id=rule_id,
                severity=severity,
                msg=msg,
                client=f"1.2.3.{i}",
                country=country,
                uri=f"/{i}",
            )
        )
    db.commit()

    result = waf_metrics.get_waf_metrics(db, start=now - timedelta(minutes=5), breakdown="action")
    assert result["totals"] == {"deny": 2, "drop": 1}

    result = waf_metrics.get_waf_metrics(db, start=now - timedelta(minutes=5), breakdown="rule_id")
    assert result["totals"] == {"1": 2, "2": 1}

    result = waf_metrics.get_waf_metrics(db, start=now - timedelta(minutes=5), breakdown="country")
    assert result["totals"] == {"US": 2, "CA": 1}


def test_get_waf_metrics_empty(db):
    now = datetime.now(UTC)
    result = waf_metrics.get_waf_metrics(db, start=now - timedelta(minutes=5), breakdown="action")
    assert result == {"time": [], "series": [], "breakdown": "action", "totals": {}}


def test_get_waf_metrics_msg_breakdown_collapses_anomaly_score(db):
    """CRS 'Inbound Anomaly Score Exceeded (Total Score N)' messages group together."""
    now = datetime.now(UTC)
    for i, msg in enumerate(
        [
            "Inbound Anomaly Score Exceeded (Total Score: 23)",
            "Inbound Anomaly Score Exceeded (Total Score: 15)",
            "Inbound Anomaly Score Exceeded (Total Score: 42)",
            "SQL Injection Attack",
        ]
    ):
        db.add(
            WafMetric(
                captured_at=(now - timedelta(seconds=i)).replace(tzinfo=None),
                action="deny",
                rule_id="1",
                severity="CRITICAL",
                msg=msg,
                client=f"1.2.3.{i}",
                country="US",
                uri=f"/{i}",
            )
        )
    db.commit()

    result = waf_metrics.get_waf_metrics(db, start=now - timedelta(minutes=5), breakdown="msg")
    # The three varying-score anomaly messages collapse into one key
    assert result["totals"] == {
        "Inbound Anomaly Score Exceeded": 3,
        "SQL Injection Attack": 1,
    }


def test_prune_waf_metrics(db, monkeypatch):
    monkeypatch.setattr(waf_metrics.settings, "WAF_METRICS_RETENTION_DAYS", 1)
    old = WafMetric(
        captured_at=(datetime.now(UTC) - timedelta(days=2)).replace(tzinfo=None),
        action="deny",
        rule_id="1",
    )
    new = WafMetric(
        captured_at=datetime.now(UTC).replace(tzinfo=None),
        action="deny",
        rule_id="1",
    )
    db.add(old)
    db.add(new)
    db.commit()

    deleted = waf_metrics.prune_waf_metrics(db)
    assert deleted == 1
    assert db.query(WafMetric).count() == 1


def test_prune_waf_log_file_noop_when_under_limit(temp_agent_paths, monkeypatch):
    """prune_waf_log_file does nothing when the file is within the limit."""
    monkeypatch.setattr(waf_metrics.settings, "WAF_LOG_RETENTION_LINES", 500)
    log_path = temp_agent_paths["log"]

    with open(log_path, "w") as f:
        f.write("line 0\nline 1\n")

    removed = waf_metrics.prune_waf_log_file()
    assert removed == 0

    with open(log_path) as f:
        assert len(f.readlines()) == 2


def test_prune_waf_log_file_disabled(temp_agent_paths, monkeypatch):
    """WAF_LOG_RETENTION_LINES=0 disables pruning entirely."""
    monkeypatch.setattr(waf_metrics.settings, "WAF_LOG_RETENTION_LINES", 0)
    log_path = temp_agent_paths["log"]

    with open(log_path, "w") as f:
        for i in range(10):
            f.write(f"line {i}\n")

    removed = waf_metrics.prune_waf_log_file()
    assert removed == 0

    with open(log_path) as f:
        assert len(f.readlines()) == 10


def test_prune_waf_log_file_missing_file(temp_agent_paths, monkeypatch):
    """prune_waf_log_file returns 0 when the log file doesn't exist."""
    monkeypatch.setattr(waf_metrics.settings, "WAF_LOG_RETENTION_LINES", 3)
    # Don't create the log file — temp_agent_paths only sets the paths.
    removed = waf_metrics.prune_waf_log_file()
    assert removed == 0


@pytest.mark.parametrize("block", [1, 2, 3, 7, 1 << 16])
@pytest.mark.parametrize("content", ["", "\n", "a", "a\n", "é1\n\nbb\nccc", "é1\nbb\r\nccc\n"])
def test_backwards_has_the_same_lines_as_forwards(content, block):
    lines = list(waf_metrics._backwards(io.BytesIO(content.encode()), block))
    assert lines == content.split("\n")[::-1]


def test_latest_lines_miss_and_repeat_nothing_if_the_log_is_rotated_meanwhile(tmp_path, monkeypatch):
    log = tmp_path / "agent.log"
    monkeypatch.setattr(waf_metrics.settings, "POLICY_AGENT_LOG_PATH", str(log))
    assert list(waf_metrics.latest_lines()) == []
    log.write_text("3\n4\n")
    (tmp_path / "agent.log.1").write_text("1\n2\n")
    assert [x for x in waf_metrics.latest_lines() if x] == ["4", "3", "2", "1"]

    lines = (x for x in waf_metrics.latest_lines() if x)
    assert next(lines) == "4"
    log.rename(tmp_path / "agent.log.1")
    log.write_text("5\n")
    assert list(lines) == ["3", "2", "1"]
    assert [x for x in waf_metrics.latest_lines() if x] == ["5", "4", "3"]


def _event(n, module="waf", action="deny", listener=1, **detail):
    detail = {"profile": f"listener_{listener}", **detail}
    match = {"action": action, "module": module, "client": "1.2.3.4", "uri": f"/{n}", "unique_id": f"r{n}", "detail": detail}
    return json.dumps({"time": datetime.now(UTC).isoformat(), "match": match}, separators=(",", ":"))


def test_harmless_hits_do_not_push_out_what_was_blocked(temp_agent_paths, monkeypatch, client):
    """After half an hour of them, there was no blocked event left to make an exception from."""
    monkeypatch.setattr(waf_metrics.settings, "WAF_LOG_RETENTION_LINES", 10)
    monkeypatch.setattr(waf_metrics, "_signal_agent_reopen", lambda: True)
    log = Path(temp_agent_paths["log"])
    log.write_text("\n".join([_event("denied"), _event("found", action="pass"), _event("ban", module="bans")]) + "\n")
    for turn in range(4):
        with log.open("a") as f:
            f.writelines(_event(f"{turn}-{i}", action="pass", noticed=True) + "\n" for i in range(20))
        assert waf_metrics.prune_waf_log_file() > 10
    log.write_text(_event("last") + "\n")

    events = client.get("/api/v1/waf/logs?limit=1000").json()["events"]
    assert [e["uri"] for e in events if not e.get("noticed")] == ["/last", "/ban", "/found", "/denied"]
    # Those of the current file and the one before, as always.
    assert sum(1 for e in events if e.get("noticed")) == 20


def test_what_was_blocked_is_kept_for_each_listener_and_not_forever(temp_agent_paths, monkeypatch):
    monkeypatch.setattr(waf_metrics, "_KEPT_PER_LISTENER", 3)
    old = json.loads(_event("old")) | {"time": (datetime.now(UTC) - timedelta(days=8)).isoformat()}
    lines = [json.dumps(old), _event("quiet", listener=2), *(_event(i) for i in range(9))]
    rotated = Path(temp_agent_paths["log"] + ".1")
    rotated.write_text("\n".join(lines) + "\n")
    # The second time as if it was interrupted before the log was renamed.
    for _ in range(2):
        waf_metrics._keep_blocked()
        kept = Path(waf_metrics._kept_path()).read_text().splitlines()
        assert [json.loads(line)["match"]["uri"] for line in kept] == ["/quiet", "/6", "/7", "/8"]


def test_only_the_waf_is_counted_as_the_waf(db, temp_agent_paths):
    modules = ["waf", "bans", "rules", "ratelimit", "policy", "armor"]
    lines = [_event(m, module=m) for m in modules]
    lines.append(json.dumps({"action": "deny", "rule_id": "1", "client": "1.2.3.4", "uri": "/old-agent"}))
    Path(temp_agent_paths["log"]).write_text("\n".join(lines) + "\n")
    assert waf_metrics.sample_waf_metrics()
    assert [m.uri for m in db.query(WafMetric).order_by(WafMetric.id)] == ["/waf", "/old-agent"]


def test_an_old_line_is_not_counted_as_a_new_one(db, temp_agent_paths):
    """Such as after the database was away, or if the place in the log is lost."""
    now = datetime.now(UTC)
    times = {"old": now - timedelta(days=8), "recent": now - timedelta(days=2), "ahead": now + timedelta(hours=1)}
    lines = [json.dumps(json.loads(_event(n)) | {"time": t.isoformat()}) for n, t in times.items()]
    Path(temp_agent_paths["log"]).write_text("\n".join(lines) + "\n")
    assert waf_metrics.sample_waf_metrics()
    stored = {m.uri: m.captured_at.replace(tzinfo=UTC) for m in db.query(WafMetric)}
    assert set(stored) == {"/recent", "/ahead"}
    assert stored["/recent"] == times["recent"]
    assert now - timedelta(seconds=1) <= stored["/ahead"] <= datetime.now(UTC)


def test_top_paths_are_without_the_query(db, temp_agent_paths):
    lines = [_event(n) for n in ("shop?q=1", "shop?q=2", "shop", "cart?")]
    Path(temp_agent_paths["log"]).write_text("\n".join(lines) + "\n")
    assert waf_metrics.sample_waf_metrics()
    now = datetime.now(UTC)
    top = waf_metrics.get_waf_summary(db, now - timedelta(minutes=5), now + timedelta(minutes=1))["top_uris"]
    assert [(t["uri"], t["hits"]) for t in top] == [("/shop", 3), ("/cart", 1)]


def test_a_time_zone_does_not_move_the_window(db):
    now = datetime.now(UTC)
    db.add(WafMetric(captured_at=now.replace(tzinfo=None) - timedelta(minutes=1), action="deny", unique_id="a"))
    db.commit()
    for zone in (UTC, timezone(timedelta(hours=2))):
        local = now.astimezone(zone)
        assert waf_metrics.get_waf_metrics(db, local - timedelta(minutes=5), local)["totals"] == {"deny": 1}


def test_nothing_is_compared_with_days_that_are_no_longer_kept(db):
    now = datetime.now(UTC)
    summary = waf_metrics.get_waf_summary.__wrapped__
    assert summary(db, now - timedelta(days=7), now)["previous_kpis"] is None
    assert summary(db, now - timedelta(days=1), now)["previous_kpis"] is not None


def test_a_place_that_cannot_be_saved_is_not_lost(tmp_path, monkeypatch):
    from app.services import tail_state

    path = str(tmp_path / "offsets")
    state = {"live": 10, "live_ino": 1, "rotated": 0, "rotated_ino": 0}
    tail_state.write_offsets(path, state)
    with monkeypatch.context() as m:
        # A file that is opened for writing is empty from then on.
        m.setattr(tail_state.json, "dumps", MagicMock(side_effect=OSError("No space left on device")))
        tail_state.write_offsets(path, {**state, "live": 20})
        # Or all that was stored since is stored again with every sample.
        assert tail_state.read_offsets(path)["live"] == 20
    tail_state.write_offsets(path, {**state, "live": 30})
    assert tail_state.read_offsets(path)["live"] == 30
    assert json.loads((tmp_path / "offsets").read_text())["live"] == 30


def test_the_agent_is_told_apart_from_a_second_one():
    from types import SimpleNamespace

    from app.services.runtime.docker_runtime import DockerRuntime

    def one(name, service=None):
        return SimpleNamespace(name=name, labels={"com.docker.compose.service": service} if service else None)

    def found(*containers):
        client = MagicMock()
        client.containers.list.return_value = containers
        agent = DockerRuntime._find_agent_container(client)
        return agent and agent.name

    assert found(one("policy-agent2", "policy-agent2"), one("policy-agent", "policy-agent")) == "policy-agent"
    assert found(one("x-policy-agent2-1", "policy-agent2"), one("x-policy-agent-1", "policy-agent")) == "x-policy-agent-1"
    assert found(one("vector"), one("corex_policy-agent.1.abc")) == "corex_policy-agent.1.abc"
    assert found(one("vector")) is None
