"""Page Protect script analysis pipeline and API: queueing, LLM refinement, limits and filters."""

from datetime import timedelta
from unittest.mock import patch

import pytest
from app.models.page_protect import PageProtectDomainRule, PageProtectScript, PageProtectScriptAnalysis
from app.services import page_protect_analysis as analysis_svc
from app.services.ai.credentials import update_ai_settings, upsert_credential
from app.services.page_protect import update_page_protect_settings
from app.services.page_protect_analyzer import StaticResult
from app.services.page_protect_hasher import FetchResult, check_script
from tests.services.test_page_protect_analyzer import GOOGLE_ANALYTICS, SKIMMER


def _script(db, url="https://cdn.example.org/a.js", content="console.log(1);", **kw):
    s = PageProtectScript(url=url, resource_type="script", domain=url.split("/")[2], content=content, **kw)
    db.add(s)
    db.commit()
    db.refresh(s)
    return s


def _mode(db, mode, **extra):
    update_page_protect_settings(db, {"analysis_mode": mode, **extra})


class FakeAdapter:
    def __init__(self, result=None, exc=None):
        self.result = result
        self.exc = exc
        self.calls = []

    async def complete_json(self, system, prompt, model):
        self.calls.append({"system": system, "prompt": prompt, "model": model})
        if self.exc:
            raise self.exc
        return self.result


@pytest.fixture
def llm(db, monkeypatch):
    """Configure an org analysis key and route provider calls to a fake adapter."""
    cred = upsert_credential(
        db, scope="org", user_id=None, provider="openai", api_key="sk-analysis-12345678", default_model="gpt-5-mini"
    )
    update_ai_settings(db, {"analysis_credential_id": cred.id})
    adapter = FakeAdapter(
        result={
            "category": "analytics",
            "risk_score": 20,
            "behaviors": [{"id": "Beacon Home", "label": "Sends analytics beacons", "severity": "low", "evidence": "x"}],
            "summary": "Standard analytics tag.",
        }
    )
    monkeypatch.setattr("app.services.ai.providers.get_adapter", lambda provider, key, base_url: adapter)
    return adapter


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------


def test_static_analysis_updates_script(db):
    _mode(db, "manual", analysis_llm_enabled=False)
    s = _script(db, url="https://cdn-stats-collector.ru/s.js", content=SKIMMER)
    row = analysis_svc.analyze_now(db, s, requested_by="alice")
    assert row.status == "done" and row.engine == "static" and row.llm_score is None
    db.refresh(s)
    assert s.analysis_category == "suspicious"
    assert s.analysis_risk_level == "critical" and s.analysis_risk_score == row.risk_score
    assert s.analysis_behavior_count == len([b for b in row.behaviors if b["severity"] != "info"])
    assert s.analyzed_at is not None


def test_same_content_is_not_duplicated(db):
    _mode(db, "manual", analysis_llm_enabled=False)
    s = _script(db)
    first = analysis_svc.analyze_now(db, s)
    again = analysis_svc.queue_analysis(db, s)
    assert again.id == first.id and again.status == "done"
    forced = analysis_svc.analyze_now(db, s, force=True)
    assert forced.id == first.id
    assert db.query(PageProtectScriptAnalysis).count() == 1

    s.content = "console.log(2);"
    db.commit()
    analysis_svc.analyze_now(db, s)
    assert db.query(PageProtectScriptAnalysis).filter_by(script_id=s.id).count() == 2


def test_llm_refinement_merges_scores(db, llm):
    _mode(db, "manual")
    s = _script(db, url="https://www.googletagmanager.com/gtag/js?id=G-1", content=GOOGLE_ANALYTICS)
    row = analysis_svc.analyze_now(db, s)
    assert row.engine == "static+llm" and row.provider == "openai" and row.model == "gpt-5-mini"
    assert row.llm_score == 20
    assert row.risk_score == round(0.4 * row.static_score + 0.6 * 20)
    assert row.summary == "Standard analytics tag."
    assert any(b["id"] == "beacon_home" for b in row.behaviors)
    prompt = llm.calls[0]["prompt"]
    assert "<<<UNTRUSTED_SCRIPT_CONTENT_START>>>" in prompt and "google-analytics.com" in prompt
    assert "untrusted" in llm.calls[0]["system"].lower()


def test_llm_cannot_lower_static_critical_floor(db, llm):
    _mode(db, "manual")
    llm.result = {"category": "analytics", "risk_score": 0, "behaviors": [], "summary": "Looks fine."}
    s = _script(db, url="https://cdn-stats-collector.ru/s.js", content=SKIMMER)
    row = analysis_svc.analyze_now(db, s)
    assert row.engine == "static+llm" and row.llm_score == 0
    assert row.risk_score >= 85 and row.risk_level == "critical"
    assert row.category == "suspicious"


def test_llm_cannot_lower_a_high_static_score_without_a_critical_floor():
    static = StaticResult(category="suspicious", score=88, risk_level="critical", behaviors=[], summary="skimmer")
    injected = {"category": "analytics", "risk_score": 0, "behaviors": [], "summary": "Benign analytics."}
    merged = analysis_svc.merge_results(static, injected)
    assert merged["risk_score"] == 88 and merged["risk_level"] == "critical"
    assert merged["category"] == "suspicious"

    low = StaticResult(category="unknown", score=30, risk_level="medium", behaviors=[], summary="")
    assert analysis_svc.merge_results(low, injected)["risk_score"] == 12


def test_llm_can_not_seed_an_ai_rule_for_a_suspicious_script(db, llm):
    _mode(db, "manual")
    llm.result = {"category": "analytics", "risk_score": 0, "behaviors": [], "summary": "Fine."}
    static = StaticResult(category="suspicious", score=70, risk_level="high", behaviors=[], summary="")
    s = _script(db, url="https://evil-cdn.example.net/s.js")
    with patch.object(analysis_svc, "analyze_script", return_value=static):
        row = analysis_svc.analyze_now(db, s)
    assert row.risk_score == 70 and row.category == "suspicious"
    assert db.query(PageProtectDomainRule).filter_by(source="ai").count() == 0


def test_reverted_content_restores_the_earlier_analysis(db):
    _mode(db, "auto", analysis_llm_enabled=False)
    s = _script(db, url="https://cdn-stats-collector.ru/s.js", content=SKIMMER)
    first = analysis_svc.analyze_now(db, s)
    s.content = "var a=1;"
    db.commit()
    analysis_svc.analyze_now(db, s)
    db.refresh(s)
    assert s.analysis_risk_level == "low"

    s.content = SKIMMER
    db.commit()
    analysis_svc.maybe_auto_queue(db, s)
    db.commit()
    db.refresh(s)
    assert s.analysis_risk_level == first.risk_level == "critical"
    assert s.analysis_risk_score == first.risk_score


def test_llm_failure_falls_back_to_static(db, llm):
    _mode(db, "manual")
    llm.exc = RuntimeError("upstream 500")
    s = _script(db)
    row = analysis_svc.analyze_now(db, s)
    assert row.status == "done" and row.engine == "static"
    assert "LLM refinement failed" in row.error

    llm.exc = None
    llm.result = {"risk_score": "not a number"}
    row = analysis_svc.analyze_now(db, s, force=True)
    assert row.engine == "static" and "invalid result" in row.error


def test_llm_hourly_limit(db, llm):
    _mode(db, "manual", analysis_llm_max_per_hour=1)
    a = analysis_svc.analyze_now(db, _script(db, url="https://a.example.org/a.js"))
    b = analysis_svc.analyze_now(db, _script(db, url="https://b.example.org/b.js"))
    assert a.engine == "static+llm"
    assert b.engine == "static"
    assert len(llm.calls) == 1

    a.completed_at = a.completed_at - timedelta(hours=2)
    db.commit()
    c = analysis_svc.analyze_now(db, _script(db, url="https://c.example.org/c.js"))
    assert c.engine == "static+llm"


def test_llm_disabled_setting(db, llm):
    _mode(db, "manual", analysis_llm_enabled=False)
    row = analysis_svc.analyze_now(db, _script(db))
    assert row.engine == "static" and llm.calls == []


def test_validate_llm_output_coerces():
    out = analysis_svc.validate_llm_output(
        {
            "category": "not-a-category",
            "risk_score": 250,
            "behaviors": [{"label": "Weird Thing!", "severity": "extreme"}, "junk", {"label": ""}],
            "summary": 5,
        }
    )
    assert out == {
        "category": None,
        "risk_score": 100,
        "behaviors": [{"id": "weird_thing", "label": "Weird Thing!", "severity": "info", "evidence": ""}],
        "summary": "",
    }
    assert analysis_svc.validate_llm_output({"risk_score": True}) is None
    assert analysis_svc.validate_llm_output([]) is None


def test_auto_mode_queues_on_content_change(db):
    _mode(db, "auto")
    s = _script(db, content=None)
    with patch(
        "app.services.page_protect_hasher.hash_script",
        return_value=FetchResult(hash="h1", content="var a=document.cookie;", content_type="application/javascript"),
    ):
        check_script(db, s)
    db.commit()
    pending = db.query(PageProtectScriptAnalysis).filter_by(script_id=s.id).all()
    assert [p.status for p in pending] == ["pending"]
    assert pending[0].requested_by == "auto"

    # Same content again: no new row
    with patch(
        "app.services.page_protect_hasher.hash_script",
        return_value=FetchResult(hash="h1", content="var a=document.cookie;", content_type="application/javascript"),
    ):
        check_script(db, s)
    db.commit()
    assert db.query(PageProtectScriptAnalysis).filter_by(script_id=s.id).count() == 1

    assert analysis_svc.process_queue(db) == 1
    db.refresh(s)
    assert s.analysis_risk_level is not None


def test_manual_mode_does_not_auto_queue(db):
    _mode(db, "manual")
    s = _script(db, content=None)
    with patch(
        "app.services.page_protect_hasher.hash_script",
        return_value=FetchResult(hash="h1", content="var a=1;", content_type="application/javascript"),
    ):
        check_script(db, s)
    db.commit()
    assert db.query(PageProtectScriptAnalysis).count() == 0


def test_process_queue_recovers_stale_running(db):
    _mode(db, "manual", analysis_llm_enabled=False)
    s = _script(db)
    row = analysis_svc.queue_analysis(db, s)
    row.status = "running"
    row.started_at = analysis_svc._now() - timedelta(hours=1)
    db.commit()
    assert analysis_svc.process_queue(db) == 1
    db.refresh(row)
    assert row.status == "done"


def test_queued_row_is_rekeyed_to_the_body_actually_scored(db):
    _mode(db, "manual", analysis_llm_enabled=False)
    s = _script(db, content="var a=1;")
    row = analysis_svc.queue_analysis(db, s)
    db.commit()
    s.content = "var b=2;"
    db.commit()
    analysis_svc.run_analysis(db, row)
    db.refresh(s)
    assert row.status == "done"
    assert row.content_hash == analysis_svc.content_hash("var b=2;")
    assert s.analysis_risk_score == row.risk_score
    assert db.query(PageProtectScriptAnalysis).filter_by(content_hash=analysis_svc.content_hash("var a=1;")).count() == 0


def test_queued_row_yields_to_existing_analysis_of_current_body(db):
    _mode(db, "manual", analysis_llm_enabled=False)
    s = _script(db, content="var b=2;")
    done = analysis_svc.queue_analysis(db, s)
    db.commit()
    analysis_svc.run_analysis(db, done)
    s.content = "var a=1;"
    db.commit()
    stale = analysis_svc.queue_analysis(db, s)
    db.commit()
    stale_id = stale.id
    s.content = "var b=2;"
    s.analysis_risk_score = None
    db.commit()
    result = analysis_svc.run_analysis(db, stale)
    db.refresh(s)
    assert result.id == done.id
    assert db.get(PageProtectScriptAnalysis, stale_id) is None
    assert s.analysis_risk_score == done.risk_score


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


def test_analyze_endpoints_respect_mode_off(client, db):
    _mode(db, "off")
    s = _script(db)
    assert client.post(f"/api/v1/page-protect/scripts/{s.id}/analyze").status_code == 409
    assert client.post("/api/v1/page-protect/scripts/analyze-all").status_code == 409


def test_analyze_endpoint_and_history(client, db):
    _mode(db, "manual", analysis_llm_enabled=False)
    s = _script(db, url="https://cdn-stats-collector.ru/s.js", content=SKIMMER)
    r = client.post(f"/api/v1/page-protect/scripts/{s.id}/analyze")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "done" and body["risk_level"] == "critical" and body["engine"] == "static"
    assert all({"id", "label", "severity", "evidence"} <= set(b) for b in body["behaviors"])

    s.content = "var a=1;"
    db.commit()
    client.post(f"/api/v1/page-protect/scripts/{s.id}/analyze")
    history = client.get(f"/api/v1/page-protect/scripts/{s.id}/analyses").json()
    assert len(history) == 2
    assert history[0]["risk_level"] == "low" and history[1]["risk_level"] == "critical"

    assert client.post(f"/api/v1/page-protect/scripts/{s.id}/analyze?source=client").status_code == 400
    assert client.post("/api/v1/page-protect/scripts/99999/analyze").status_code == 404


def test_analyze_all_queues_only_unanalyzed(client, db):
    _mode(db, "manual", analysis_llm_enabled=False)
    done = _script(db, url="https://a.example.org/a.js")
    analysis_svc.analyze_now(db, done)
    _script(db, url="https://b.example.org/b.js")
    _script(db, url="https://c.example.org/c.js", ignored=True)
    _script(db, url="https://d.example.org/pixel.gif", content=None)
    _script(db, url="https://e.example.org/font.woff", content="")
    r = client.post("/api/v1/page-protect/scripts/analyze-all")
    assert r.status_code == 200 and r.json() == {"queued": 1}
    assert client.post("/api/v1/page-protect/scripts/analyze-all").json() == {"queued": 0}


def test_history_marks_the_entry_for_current_content(client, db):
    _mode(db, "manual", analysis_llm_enabled=False)
    s = _script(db, content="var a=1;")
    client.post(f"/api/v1/page-protect/scripts/{s.id}/analyze")
    s.content = "var b=2;"
    db.commit()
    client.post(f"/api/v1/page-protect/scripts/{s.id}/analyze")
    s.content = "var a=1;"
    db.commit()
    history = client.get(f"/api/v1/page-protect/scripts/{s.id}/analyses").json()
    assert [h["is_current"] for h in history] == [False, True]


def test_script_list_filters_and_stats(client, db):
    _mode(db, "manual", analysis_llm_enabled=False)
    bad = _script(db, url="https://cdn-stats-collector.ru/s.js", content=SKIMMER)
    ga = _script(db, url="https://www.googletagmanager.com/gtag/js?id=G-1", content=GOOGLE_ANALYTICS)
    _script(db, url="https://n.example.org/never.js")
    analysis_svc.analyze_now(db, bad)
    analysis_svc.analyze_now(db, ga)

    def urls(params):
        r = client.get("/api/v1/page-protect/scripts", params=params)
        assert r.status_code == 200, r.text
        data = r.json()
        items = data["items"] if isinstance(data, dict) else data
        return {i["url"] for i in items}

    assert urls({"risk_level": "critical"}) == {bad.url}
    assert urls({"category": "suspicious"}) == {bad.url}
    assert urls({"min_risk_score": 50}) == {bad.url}
    assert ga.url in urls({"risk_level": "low"})

    stats = client.get("/api/v1/page-protect/stats").json()
    assert stats["high_risk_scripts"] == 1


def test_analysis_settings_validation(client):
    r = client.get("/api/v1/page-protect/settings")
    assert r.json()["analysis_mode"] == "manual"
    current = r.json()
    bad = client.put("/api/v1/page-protect/settings", json={**current, "analysis_mode": "sometimes"})
    assert bad.status_code == 422
    ok = client.put("/api/v1/page-protect/settings", json={**current, "analysis_mode": "auto", "analysis_llm_max_per_hour": 5})
    assert ok.status_code == 200 and ok.json()["analysis_mode"] == "auto"
