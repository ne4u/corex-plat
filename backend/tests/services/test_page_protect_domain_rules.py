"""Page Protect domain rules: built-in sync, precedence, AI rules and the API."""

import pytest
from app.core.dependencies import get_current_user
from app.main import app
from app.models.models import User
from app.models.page_protect import PageProtectDomainRule, PageProtectScript, PageProtectScriptAnalysis
from app.services import page_protect_analysis as analysis_svc
from app.services import page_protect_domain_rules as rules_svc
from app.services.ai.credentials import update_ai_settings, upsert_credential
from app.services.page_protect import update_page_protect_settings
from app.services.page_protect_analyzer import BUILTIN_DOMAIN_RULES, DomainRule, DomainRuleSet, analyze_script
from tests.services.test_page_protect_analyzer import GOOGLE_ANALYTICS, SKIMMER

BENIGN = "window.widget={init:function(){var el=document.getElementById('w');el.textContent='hi';}};"


def _script(db, url, content=BENIGN):
    s = PageProtectScript(url=url, resource_type="script", domain=url.split("/")[2], content=content)
    db.add(s)
    db.commit()
    db.refresh(s)
    return s


def _rule(db, source, pattern, category, trust="neutral", enabled=True):
    row = PageProtectDomainRule(source=source, pattern=pattern, category=category, trust=trust, enabled=enabled)
    db.add(row)
    db.commit()
    return row


class FakeAdapter:
    def __init__(self, result):
        self.result = result
        self.calls = 0

    async def complete_json(self, system, prompt, model):
        self.calls += 1
        return self.result


@pytest.fixture
def llm(db, monkeypatch):
    cred = upsert_credential(db, scope="org", user_id=None, provider="openai", api_key="sk-12345678", default_model="m1")
    update_ai_settings(db, {"analysis_credential_id": cred.id})
    adapter = FakeAdapter({"category": "support_chat", "risk_score": 10, "behaviors": [], "summary": "Chat widget."})
    monkeypatch.setattr("app.services.ai.providers.get_adapter", lambda provider, key, base_url: adapter)
    update_page_protect_settings(db, {"analysis_mode": "manual"})
    return adapter


# ---------------------------------------------------------------------------
# Patterns and sync
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Example.COM", "example.com"),
        ("*.cdn.example.com", "cdn.example.com"),
        ("https://Static.Example.com:8443/a.js?x=1", "static.example.com"),
        ("203.0.113.7", "203.0.113.7"),
    ],
)
def test_normalize_pattern(raw, expected):
    assert rules_svc.normalize_pattern(raw) == expected


@pytest.mark.parametrize("raw", ["", "com", "*.com", "bad_label.example.com", "-x.example.com", "a" * 300 + ".com"])
def test_normalize_pattern_rejects(raw):
    with pytest.raises(rules_svc.RuleError):
        rules_svc.normalize_pattern(raw)


def test_builtin_patterns_are_unique_and_valid():
    patterns = [r.pattern for r in BUILTIN_DOMAIN_RULES]
    assert len(patterns) == len(set(patterns))
    assert all(rules_svc.normalize_pattern(p) == p for p in patterns)
    assert {r.trust for r in BUILTIN_DOMAIN_RULES} == {"vendor", "bad"}


def test_sync_builtin_rules_is_idempotent_and_keeps_enabled(db):
    assert rules_svc.sync_builtin_rules(db) == len(BUILTIN_DOMAIN_RULES)
    assert rules_svc.sync_builtin_rules(db) == 0
    stripe = db.query(PageProtectDomainRule).filter_by(source="builtin", pattern="js.stripe.com").one()
    stripe.enabled = False
    stripe.category = "analytics"
    _rule(db, "builtin", "retired.example.com", "analytics", "vendor")
    assert rules_svc.sync_builtin_rules(db) == 2
    db.refresh(stripe)
    assert stripe.category == "payment" and stripe.enabled is False
    assert not db.query(PageProtectDomainRule).filter_by(pattern="retired.example.com").first()


def test_load_rule_set_falls_back_to_code_builtins(db):
    _rule(db, "user", "cdn.example.com", "framework")
    rules = rules_svc.load_rule_set(db)
    assert rules.match("js.stripe.com").category == "payment"
    assert rules.match("cdn.example.com").source == "user"


# ---------------------------------------------------------------------------
# Precedence and trust
# ---------------------------------------------------------------------------


def test_precedence_user_then_builtin_then_ai_then_specificity():
    rules = DomainRuleSet(
        [
            DomainRule("example.com", "analytics", "vendor", "builtin"),
            DomainRule("cdn.example.com", "framework", "neutral", "ai"),
            DomainRule("example.com", "advertising", "neutral", "user"),
            DomainRule("tiktok.com", "social", "vendor", "builtin"),
            DomainRule("analytics.tiktok.com", "advertising", "vendor", "builtin"),
        ]
    )
    assert rules.match("cdn.example.com").source == "user"
    assert rules.match("analytics.tiktok.com").category == "advertising"
    assert rules.match("www.tiktok.com").category == "social"
    assert rules.match("notexample.com") is None


def test_user_rule_can_mark_a_vendor_domain_bad():
    rules = DomainRuleSet([*BUILTIN_DOMAIN_RULES, DomainRule("cdn.jsdelivr.net", "suspicious", "bad", "user")])
    r = analyze_script("console.log(1)", url="https://cdn.jsdelivr.net/x.js", domain_rules=rules)
    assert "known_bad_origin" in {b.id for b in r.behaviors}
    assert r.score >= 75 and "domain rule" in next(b for b in r.behaviors if b.id == "known_bad_origin").label


def test_user_rule_overrides_first_party_and_disabled_builtin_falls_through():
    rules = DomainRuleSet([DomainRule("app.example.com", "analytics", "vendor", "user")])
    r = analyze_script(BENIGN, url="https://app.example.com/a.js", first_party_hosts={"example.com"}, domain_rules=rules)
    assert r.category == "analytics" and r.vendor is True
    no_builtins = DomainRuleSet([])
    r = analyze_script(BENIGN, url="https://js.stripe.com/v3/", domain_rules=no_builtins)
    assert r.category == "unknown" and r.vendor is False


def test_ai_category_never_hides_high_risk_or_grants_vendor_discount():
    rules = DomainRuleSet([DomainRule("cdn-stats-collector.ru", "analytics", "neutral", "ai")])
    r = analyze_script(SKIMMER, url="https://cdn-stats-collector.ru/s.js", domain_rules=rules)
    assert r.category == "suspicious" and r.vendor is False and r.risk_level == "critical"


# ---------------------------------------------------------------------------
# AI rules from LLM analysis
# ---------------------------------------------------------------------------


def test_llm_creates_category_only_ai_rule_for_unknown_domain(db, llm):
    s = _script(db, "https://widget.chatvendor.example/w.js")
    row = analysis_svc.analyze_now(db, s)
    assert row.engine == "static+llm"
    ai_rule = db.query(PageProtectDomainRule).filter_by(source="ai").one()
    assert (ai_rule.pattern, ai_rule.category, ai_rule.trust) == ("widget.chatvendor.example", "support_chat", "neutral")
    assert "m1" in ai_rule.note

    other = _script(db, "https://widget.chatvendor.example/other.js")
    llm.result = {"category": "analytics", "risk_score": 5, "behaviors": [], "summary": ""}
    analysis_svc.analyze_now(db, other)
    assert db.query(PageProtectDomainRule).filter_by(source="ai").count() == 1
    static = analysis_svc.analyze_script(BENIGN, url=other.url, domain_rules=rules_svc.load_rule_set(db))
    assert static.category == "support_chat" and static.origin_rule.source == "ai"


@pytest.mark.parametrize(
    "url,content,llm_category,setup",
    [
        ("https://www.googletagmanager.com/gtag/js", GOOGLE_ANALYTICS, "analytics", None),  # built-in covers it
        ("https://cdn-stats-collector.ru/s.js", SKIMMER, "payment", None),  # critical static finding
        ("https://w.vendor.example/a.js", BENIGN, "suspicious", None),  # content verdict, not a domain label
        ("https://w.vendor.example/a.js", BENIGN, None, None),  # no category from the LLM
        ("https://w.vendor.example/a.js", BENIGN, "analytics", "disabled"),  # user disabled a rule for it
        ("https://203.0.113.9/a.js", BENIGN, "analytics", None),  # IP address
    ],
)
def test_no_ai_rule_when_not_appropriate(db, llm, url, content, llm_category, setup):
    if setup == "disabled":
        _rule(db, "ai", "vendor.example", "analytics", enabled=False)
    llm.result = {"category": llm_category, "risk_score": 5, "behaviors": [], "summary": ""}
    analysis_svc.analyze_now(db, _script(db, url, content))
    assert db.query(PageProtectDomainRule).filter_by(source="ai", enabled=True).count() == 0


def test_ai_rule_cannot_be_edited_or_deleted(db):
    row = _rule(db, "ai", "x.example.com", "analytics")
    with pytest.raises(rules_svc.ReadOnlyRuleError):
        rules_svc.update_rule(db, row, {"trust": "vendor"})
    with pytest.raises(rules_svc.ReadOnlyRuleError):
        rules_svc.delete_rule(db, row)
    rules_svc.update_rule(db, row, {"enabled": False, "category": "analytics"})
    assert row.enabled is False


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


def test_list_syncs_builtins_and_filters(client):
    rows = client.get("/api/v1/page-protect/domain-rules").json()
    assert len(rows) == len(BUILTIN_DOMAIN_RULES)
    assert all(r["source"] == "builtin" for r in rows)
    found = client.get("/api/v1/page-protect/domain-rules", params={"q": "stripe"}).json()
    assert {r["pattern"] for r in found} >= {"js.stripe.com", "m.stripe.network"}
    assert client.get("/api/v1/page-protect/domain-rules", params={"source": "user"}).json() == []


def test_create_update_delete_user_rule(client, db):
    _script(db, "https://cdn.mycorp.example/a.js")
    _script(db, "https://img.cdn.mycorp.example/b.js")
    r = client.post(
        "/api/v1/page-protect/domain-rules",
        json={"pattern": "*.CDN.mycorp.example", "category": "first_party", "trust": "vendor", "note": "Our CDN"},
    )
    assert r.status_code == 201, r.text
    rule = r.json()
    assert rule["pattern"] == "cdn.mycorp.example" and rule["source"] == "user" and rule["matching_scripts"] == 2
    dup = client.post("/api/v1/page-protect/domain-rules", json={"pattern": "cdn.mycorp.example", "category": "framework"})
    assert dup.status_code == 409
    assert client.post("/api/v1/page-protect/domain-rules", json={"pattern": "x.example", "category": "nope"}).status_code == 400
    assert client.post("/api/v1/page-protect/domain-rules", json={"pattern": "com", "category": "framework"}).status_code == 400

    r = client.put(f"/api/v1/page-protect/domain-rules/{rule['id']}", json={"category": "framework", "trust": "neutral"})
    assert r.status_code == 200 and r.json()["category"] == "framework" and r.json()["note"] == "Our CDN"
    r = client.delete(f"/api/v1/page-protect/domain-rules/{rule['id']}")
    assert r.status_code == 200 and r.json() == {"status": "deleted", "matching_scripts": 2}


def test_builtin_rules_are_read_only_but_can_be_disabled(client, db):
    client.get("/api/v1/page-protect/domain-rules")
    stripe = db.query(PageProtectDomainRule).filter_by(source="builtin", pattern="js.stripe.com").one()
    r = client.put(f"/api/v1/page-protect/domain-rules/{stripe.id}", json={"category": "analytics"})
    assert r.status_code == 403 and "read-only" in r.json()["detail"]
    assert client.delete(f"/api/v1/page-protect/domain-rules/{stripe.id}").status_code == 403
    r = client.put(f"/api/v1/page-protect/domain-rules/{stripe.id}", json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False
    t = client.post("/api/v1/page-protect/domain-rules/test", json={"url": "https://js.stripe.com/v3/"}).json()
    assert t["category"] == "unknown" and t["rule"] is None


def test_test_endpoint_explains_the_winning_rule(client, db):
    client.post("/api/v1/page-protect/domain-rules", json={"pattern": "stripe.com", "category": "analytics"})
    t = client.post("/api/v1/page-protect/domain-rules/test", json={"url": "js.stripe.com"}).json()
    assert t["host"] == "js.stripe.com" and t["category"] == "analytics" and t["vendor"] is False
    assert t["rule"]["source"] == "user" and t["rule"]["pattern"] == "stripe.com"
    assert client.post("/api/v1/page-protect/domain-rules/test", json={"url": "://"}).status_code == 400


def test_reanalyze_domain_forces_fresh_analysis(client, db):
    update_page_protect_settings(db, {"analysis_mode": "off"})
    assert client.post("/api/v1/page-protect/domain-rules/reanalyze", json={"pattern": "x.example"}).status_code == 409
    update_page_protect_settings(db, {"analysis_mode": "manual", "analysis_llm_enabled": False})
    s = _script(db, "https://w.vendor.example/a.js")
    _script(db, "https://other.example/a.js")
    analysis_svc.analyze_now(db, s)
    r = client.post("/api/v1/page-protect/domain-rules/reanalyze", json={"pattern": "vendor.example"})
    assert r.status_code == 200 and r.json() == {"queued": 1}
    assert db.query(PageProtectScriptAnalysis).filter_by(script_id=s.id).one().status == "pending"


def test_viewers_can_read_but_not_write(client):
    app.dependency_overrides[get_current_user] = lambda: User(username="v", role="viewer", is_admin=False)
    assert client.get("/api/v1/page-protect/domain-rules").status_code == 200
    r = client.post("/api/v1/page-protect/domain-rules", json={"pattern": "a.example", "category": "framework"})
    assert r.status_code == 403
