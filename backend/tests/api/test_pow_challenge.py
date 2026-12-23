"""Invisible proof-of-work challenge mode.

The agent stores ``"m":"pow"`` in the cid context for security rules with
``challenge_mode="pow"``; the backend then always renders headless Cap and
verifies against Cap, whatever ``captcha_provider`` is set to. Captcha-mode
contexts keep using the active provider.
"""

import json

from app.services import angie
from app.services.policy_agent import _security_rules
from app.services.settings import set_setting
from tests.api.test_waf_api import _seed_cid, _use_fake_valkey
from tests.factories import make_backend, make_listener, make_security_rule, make_server

_POW_CTX = {"i": 9, "t": "security", "n": "bots", "r": "req_pow", "u": "/landing", "m": "pow"}


def _recaptcha_active(db):
    set_setting(db, "captcha_provider", "recaptcha")
    set_setting(db, "recaptcha_site_key", "rc-site")
    set_setting(db, "recaptcha_secret", "rc-secret")


def test_pow_page_renders_invisible_cap_even_with_recaptcha(client, db, monkeypatch):
    _recaptcha_active(db)
    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, "pow_page", _POW_CTX)

    res = client.get("/api/v1/waf/captcha?cid=pow_page")
    assert res.status_code == 200
    html = res.text
    assert "google.com/recaptcha" not in html
    assert 'id="pow-status"' in html
    assert 'data-cap-api-endpoint="/_cap/test-site-key/"' in html
    assert "new window.Cap(" in html
    assert 'name="cap_token"' in html
    assert "<noscript>" in html
    # invisible: no Continue button, auto-submit poller present
    assert ">Continue</button>" not in html
    assert "checkAndSubmit" in html
    assert "needs no action" in html
    # the mode flag survives the TTL refresh so verify still routes to Cap
    assert json.loads(fake.store["cap:cid:pow_page"])["m"] == "pow"


def test_captcha_mode_still_uses_active_provider(client, db, monkeypatch):
    _recaptcha_active(db)
    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, "cap_page", {k: v for k, v in _POW_CTX.items() if k != "m"})

    res = client.get("/api/v1/waf/captcha?cid=cap_page")
    assert res.status_code == 200
    assert "google.com/recaptcha" in res.text
    assert 'id="pow-status"' not in res.text


def test_pow_page_without_cap_key_is_not_configured(client, db, monkeypatch):
    from app.core.config import get_settings

    _recaptcha_active(db)
    monkeypatch.setattr(get_settings(), "CAPTCHA_SITE_KEY", None)
    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, "pow_nokey", _POW_CTX)

    res = client.get("/api/v1/waf/captcha?cid=pow_nokey")
    assert res.status_code == 503
    assert "Native (Cap)" in res.text


def test_pow_verify_routes_to_cap(client, db, monkeypatch):
    from app.services.captcha_providers import CapProvider, RecaptchaProvider

    calls = []

    async def cap_verify(self, token, secret, remote_ip=None):
        calls.append(("cap", token, secret))
        return True

    async def rc_verify(self, token, secret, remote_ip=None):
        calls.append(("recaptcha", token, secret))
        return False

    monkeypatch.setattr(CapProvider, "verify", cap_verify)
    monkeypatch.setattr(RecaptchaProvider, "verify", rc_verify)
    _recaptcha_active(db)
    fake = _use_fake_valkey(monkeypatch)
    _seed_cid(fake, "pow_verify", _POW_CTX)

    res = client.post(
        "/api/v1/waf/verify-captcha",
        data={"cid": "pow_verify", "cap_token": "pow-tok"},
        follow_redirects=False,
    )
    assert res.status_code == 302
    assert res.headers["location"] == "/landing"
    assert "_cv=" in res.headers.get("set-cookie", "")
    assert calls == [("cap", "pow-tok", "test-secret")]


def test_bundle_emits_pow_mode_only_for_pow_challenges(db):
    pow_rule = make_security_rule(db, name="pow", action="challenge")
    pow_rule.challenge_mode = "pow"
    make_security_rule(db, name="cap", action="challenge")
    stale = make_security_rule(db, name="blk", action="block")
    stale.challenge_mode = "pow"
    db.commit()

    params = {r["name"]: r.get("action_params", {}) for r in _security_rules(db)}
    assert params["pow"].get("mode") == "pow"
    assert "mode" not in params["cap"]
    assert "mode" not in params["blk"]


def test_challenge_mode_api_roundtrip_and_validation(client):
    body = {"name": "pow-api", "expression": 'http.host = "a.example"', "action": "challenge"}
    res = client.post("/api/v1/security-rules", json={**body, "challenge_mode": "pow"})
    assert res.status_code in (200, 201), res.text
    assert res.json()["challenge_mode"] == "pow"
    res = client.post("/api/v1/security-rules", json={**body, "name": "dflt"})
    assert res.json()["challenge_mode"] == "captcha"
    res = client.post("/api/v1/security-rules", json={**body, "name": "bad", "challenge_mode": "js"})
    assert res.status_code == 422


def _web_listener(db):
    backend = make_backend(db, name="be-pow")
    make_server(db, backend.id)
    return make_listener(db, backend=backend, name="pow-in")


def test_pow_rule_emits_cap_service_with_other_provider(db):
    set_setting(db, "captcha_provider", "turnstile")
    listener = _web_listener(db)
    rule = make_security_rule(db, action="challenge", listener_ids=[listener.id])
    rule.challenge_mode = "pow"
    db.commit()

    cfg = angie.generate_config(db)
    assert "upstream 0cx_cap_service_proxy" in cfg
    assert "location ^~ /_cap/" in cfg


def test_captcha_rule_with_other_provider_skips_cap_service(db):
    set_setting(db, "captcha_provider", "turnstile")
    listener = _web_listener(db)
    make_security_rule(db, action="challenge", listener_ids=[listener.id])

    cfg = angie.generate_config(db)
    assert "location = /_cap/challenge" in cfg
    assert "upstream 0cx_cap_service_proxy" not in cfg
    assert "location ^~ /_cap/" not in cfg
