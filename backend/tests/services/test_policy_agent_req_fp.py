"""Tests for the bundle's ``req_fp`` section — is_req_fp_body parity.

In the xngin architecture the engine always captures request bodies
(``xngin_body_inspect on`` is needed by the WAF, detokenization, and CSP
report capture anyway), so the old HAProxy ACLs collapse to agent-side
gates on the fingerprint's body-param extraction. The settings must be
emitted into policy-agent.json or toggling them produces no config diff
and the apply banner never appears.
"""

import json

from app.services.policy_agent import generate_bundle
from app.services.settings import set_setting


def _req_fp_section(db) -> dict:
    return json.loads(generate_bundle(db))["req_fp"]


def test_req_fp_section_defaults(db):
    """Defaults: req_fp off, parse_body off, 1MB cap, no enforcement."""
    sec = _req_fp_section(db)
    assert sec["enabled"] is False
    assert sec["parse_body"] is False
    assert sec["max_body_bytes"] == 1048576
    assert sec["enforce_max_body"] is False


def test_req_fp_section_reflects_settings(db):
    """All four req_fp settings land in the generated bundle."""
    set_setting(db, "req_fp_enabled", "true")
    set_setting(db, "req_fp_parse_body", "true")
    set_setting(db, "req_fp_max_body_bytes", "524288")
    set_setting(db, "req_fp_enforce_max_body", "true")
    db.commit()
    sec = _req_fp_section(db)
    assert sec["enabled"] is True
    assert sec["parse_body"] is True
    assert sec["max_body_bytes"] == 524288
    assert sec["enforce_max_body"] is True


def test_req_fp_setting_change_produces_config_diff(db):
    """Toggling req_fp_parse_body must change the generated bundle — that
    is what makes /config/status report unapplied and show the banner."""
    set_setting(db, "req_fp_parse_body", "false")
    db.commit()
    before = generate_bundle(db)
    set_setting(db, "req_fp_parse_body", "true")
    db.commit()
    after = generate_bundle(db)
    assert before != after
