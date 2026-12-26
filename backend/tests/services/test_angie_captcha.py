"""CAPTCHA data-plane routing — `/_cap` location + upstream emission.

Parity with the HAProxy emit: exact-match challenge/verify locations proxy
to the backend API (HTTPS, verify-none), the prefix location strips the
proxy path into the Cap service (provider=cap only), xngin is fully
bypassed on those locations (`http-request allow if is_cap_proxy` parity),
and everything is gated on the listener actually carrying a
challenge-action rule.
"""

from app.models.api_armor import AuthPolicy
from app.services import angie
from app.services.settings import set_setting
from tests.factories import (
    make_backend,
    make_listener,
    make_rate_limit,
    make_security_rule,
    make_server,
    make_waf_rule,
)


def _web_listener(db, name="in", **kw):
    backend = make_backend(db, name=f"be-{name}")
    make_server(db, backend.id)
    return make_listener(db, backend=backend, name=name, **kw)


def test_waf_challenge_rule_emits_full_routing(db):
    listener = _web_listener(db)
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    cfg = angie.generate_config(db)

    # upstreams — api always, cap service because provider defaults to cap
    assert "upstream 0cx_cap_api_proxy" in cfg
    assert "server  api:8000 max_fails=0" in cfg
    assert "upstream 0cx_cap_service_proxy" in cfg
    assert "server  cap:3000 max_fails=0" in cfg

    # exact-match locations → rewritten api endpoints
    assert "location = /_cap/challenge" in cfg
    assert "rewrite  ^  /api/v1/waf/captcha  break;" in cfg
    assert "location = /_cap/verify" in cfg
    assert "rewrite  ^  /api/v1/waf/verify-captcha  break;" in cfg
    assert "proxy_pass  https://0cx_cap_api_proxy;" in cfg
    assert "proxy_ssl_verify  off;" in cfg

    # service prefix strip — trailing-slash proxy_pass swaps the prefix
    assert "location ^~ /_cap/" in cfg
    assert "proxy_pass  http://0cx_cap_service_proxy/;" in cfg

    # security bypass + forwarding headers
    assert "xngin_enable  off;" in cfg
    assert "proxy_set_header  X-JA4-Fingerprint  $xngin_ja4;" in cfg
    assert "proxy_set_header  X-Forwarded-For  $proxy_add_x_forwarded_for;" in cfg
    assert "proxy_set_header  Host  $host;" in cfg


def test_no_challenge_rules_emits_nothing(db):
    _web_listener(db)
    make_waf_rule(db, action="block")
    cfg = angie.generate_config(db)
    assert "cap_api_proxy" not in cfg
    assert "cap_service_proxy" not in cfg
    assert "/_cap" not in cfg


def test_non_cap_provider_skips_service_proxy(db):
    listener = _web_listener(db)
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    set_setting(db, "captcha_provider", "recaptcha")
    cfg = angie.generate_config(db)

    assert "location = /_cap/challenge" in cfg
    assert "upstream 0cx_cap_api_proxy" in cfg
    assert "cap_service_proxy" not in cfg
    assert "location ^~ /_cap/" not in cfg


def test_force_https_ssl_listener_still_gets_locations(db):
    """The challenge fires on the TLS listener after the :80 companion
    redirect — force_https only suppresses emission on plain-HTTP
    listeners (which would serve the captcha over plaintext)."""
    listener = _web_listener(db)
    listener.force_https = True
    listener.ssl_enabled = True
    listener.bind_port = 443
    db.flush()
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    cfg = angie.generate_config(db)
    assert "location = /_cap/challenge" in cfg
    assert "upstream 0cx_cap_api_proxy" in cfg


def test_plain_only_force_https_listener_emits_nothing(db):
    listener = _web_listener(db)
    listener.force_https = True
    listener.ssl_enabled = False
    db.flush()
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    cfg = angie.generate_config(db)
    assert "location = /_cap/challenge" not in cfg
    assert "upstream 0cx_cap_api_proxy" not in cfg


def test_locations_scoped_to_challenge_listener_only(db):
    first = _web_listener(db, name="in-a")
    _web_listener(db, name="in-b", bind_port=8081)
    make_waf_rule(db, listener_id=first.id, action="challenge")
    cfg = angie.generate_config(db)

    a_section = cfg.split("server_name  in-a;", 1)[1].split("server_name  in-b;", 1)[0]
    b_section = cfg.split("server_name  in-b;", 1)[1]
    assert "location = /_cap/challenge" in a_section
    assert "location = /_cap/challenge" not in b_section


def test_security_rule_challenge_emits_routing(db):
    listener = _web_listener(db)
    make_security_rule(db, action="challenge", listener_ids=[listener.id])
    cfg = angie.generate_config(db)
    assert "location = /_cap/challenge" in cfg
    assert "upstream 0cx_cap_api_proxy" in cfg


def test_rate_limit_challenge_emits_routing(db):
    listener = _web_listener(db)
    make_rate_limit(db, listener_id=listener.id, action="challenge")
    cfg = angie.generate_config(db)
    assert "location = /_cap/challenge" in cfg
    assert "upstream 0cx_cap_api_proxy" in cfg


def test_waf_rate_action_challenge_emits_routing(db):
    listener = _web_listener(db)
    make_waf_rule(db, listener_id=listener.id, action="block",
                  rate_enabled=True, rate_action="challenge")
    cfg = angie.generate_config(db)
    assert "location = /_cap/challenge" in cfg


def test_auth_policy_challenge_emits_routing(db):
    listener = _web_listener(db)
    db.add(AuthPolicy(name="jwt-challenge", on_failure="challenge",
                      enabled=True, listener_ids=[listener.id]))
    db.flush()
    cfg = angie.generate_config(db)
    assert "location = /_cap/challenge" in cfg


def test_ja4_header_gated_on_fingerprint_setting(db):
    listener = _web_listener(db)
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    set_setting(db, "ja4_enabled", "false")
    cfg = angie.generate_config(db)
    assert "X-JA4-Fingerprint" not in cfg


def test_custom_proxy_path_respected(db, monkeypatch):
    monkeypatch.setattr(angie.settings, "CAPTCHA_PROXY_PATH", "/captcha")
    listener = _web_listener(db)
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    cfg = angie.generate_config(db)
    assert "location = /captcha/challenge" in cfg
    assert "location ^~ /captcha/" in cfg
