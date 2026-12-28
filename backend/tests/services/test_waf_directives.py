import os
import re
from datetime import datetime

import pytest
from app.models.models import WafException
from app.services import vpatch, waf_directives
from tests.factories import (
    make_backend,
    make_listener,
    make_server,
    make_waf_exception,
    make_waf_rule,
)


def _gen(db):
    """Flatten per-listener directive blocks into one string (assertion helper).

    ``generate_coraza_spoa_config`` produced a single YAML document; the
    agent bundle now carries ``per_listener_directives`` — the same SecLang
    bodies keyed by listener. Joining them reproduces the old haystack.
    """
    return "\n".join(d for _, d, _ in waf_directives.per_listener_directives(db))


def _listener_cfg(db, listener_id):
    for lid, directives, _rules in waf_directives.per_listener_directives(db):
        if lid == listener_id:
            return directives
    return ""


def _use_downloaded_crs(db, tmp_path, monkeypatch, version="4.0.0"):
    """Point CRS_DIR at tmp_path with a fake extracted CRS tree marked active."""
    from app.services import crs_downloader
    from app.services.settings import set_setting

    monkeypatch.setattr(crs_downloader.settings, "CRS_DIR", str(tmp_path))
    crs_dir = os.path.join(str(tmp_path), version)
    os.makedirs(os.path.join(crs_dir, "rules"))
    with open(os.path.join(crs_dir, "crs-setup.conf.example"), "w") as f:
        f.write("# CRS setup\n")
    with open(os.path.join(crs_dir, "rules", "REQUEST-901.conf"), "w") as f:
        f.write("# rule\n")
    set_setting(db, "crs_active_version", version)
    return version


def test_rules_for_listener_empty(db):
    listener = make_listener(db)
    assert waf_directives.rules_for_listener(db, listener.id) == []


def test_rules_for_listener_global_no_backend(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="global", listener_id=None, backend_id=None)
    rules = waf_directives.rules_for_listener(db, listener.id)
    assert len(rules) == 1
    assert rules[0].name == "global"


def test_rules_for_listener_global_with_matching_backend(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    other_backend = make_backend(db, name="other")
    make_waf_rule(db, name="global-match", listener_id=None, backend_id=backend.id)
    make_waf_rule(db, name="global-no-match", listener_id=None, backend_id=other_backend.id)
    rules = waf_directives.rules_for_listener(db, listener.id)
    assert len(rules) == 1
    assert rules[0].name == "global-match"


def test_rules_for_listener_specific(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    other_listener = make_listener(db, backend=backend, name="other_listener")
    rule = make_waf_rule(db, name="specific", listener_id=listener.id)
    make_waf_rule(db, name="other", listener_id=other_listener.id)
    rules = waf_directives.rules_for_listener(db, listener.id)
    assert len(rules) == 1
    assert rules[0].id == rule.id


def test_rules_for_listener_merges_specific_and_global(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    specific = make_waf_rule(db, name="specific", listener_id=listener.id)
    global_rule = make_waf_rule(db, name="global", listener_id=None)
    rules = waf_directives.rules_for_listener(db, listener.id)
    assert [r.name for r in rules] == ["specific", "global"]
    assert rules[0].id == specific.id


def test_rules_for_listener_disabled_excluded(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="disabled", listener_id=None, enabled=False)
    assert waf_directives.rules_for_listener(db, listener.id) == []


def test_waf_profile_for_listener_specific(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="specific", listener_id=listener.id)
    assert waf_directives.waf_profile_for_listener(listener.id, db) == f"listener_{listener.id}"


def test_waf_profile_for_listener_global(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="global", listener_id=None)
    assert waf_directives.waf_profile_for_listener(listener.id, db) == f"listener_{listener.id}"


def test_waf_profile_for_listener_no_rules(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    assert waf_directives.waf_profile_for_listener(listener.id, db) == "default"


def test_listeners_without_waf_rules_have_a_profile_too(db):
    """The agent did not know the one that Angie sent for them, and answered
    every request with 500."""
    from app.services import policy_agent

    protected = make_listener(db, backend=make_backend(db), name="protected")
    other = make_listener(db, backend=make_backend(db, name="other"), name="other", bind_port=81)
    make_waf_rule(db, name="specific", listener_id=protected.id)

    waf = policy_agent._waf_profiles(db)
    assert set(waf["profiles"]) == {f"listener_{protected.id}", waf_directives.waf_profile_for_listener(other.id, db)}
    assert waf["profiles"]["default"] == {"directives": "SecRuleEngine Off"}
    assert waf["default_profile"] == "default"


def test_the_action_of_a_rule_goes_to_the_policy_agent(db):
    """It was saved and shown, but nothing sent it: every action blocked."""
    from app.services import policy_agent

    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_server(db, backend.id)
    rule = make_waf_rule(db, name="shop", listener_id=listener.id, redirect_url="https://example.test/sorry")
    # The first rule that covers a listener decides, as for its other settings.
    make_waf_rule(db, name="everywhere", action="redirect")

    def sent(action):
        rule.action = action
        db.flush()
        profile = policy_agent._waf_profiles(db)["profiles"][f"listener_{listener.id}"]
        assert "SecRuleEngine On" in profile.pop("directives")
        return profile

    named = {"rule_id": rule.id, "rule_name": "shop"}
    page = {"redirect_url": "https://example.test/sorry"}
    # Without an action it blocks, also in an agent that does not know this yet.
    assert sent("block") == sent(None) == {}
    # Those that block nothing do not refuse long requests either.
    long = {"body_prefix": waf_directives.INSPECTED_BODY_MAX}
    assert sent("allow") == {"action": "allow", **named, **long}
    assert sent("log") == {"action": "log", **named, **long}
    assert sent("redirect") == {"action": "redirect", **named, **page}
    assert sent("challenge") == {"action": "challenge", **named, **page}

    # Neither did the status of what it blocks.
    rule.status_code = 429
    assert sent("block") == {"status": 429}
    assert sent("challenge") == {"action": "challenge", "status": 429, **named, **page}
    rule.status_code = None
    assert sent("block") == {}


def test_per_listener_directives_no_rules(db):
    assert waf_directives.per_listener_directives(db) == []


def test_per_listener_directives_per_listener_block(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_server(db, backend.id)
    make_waf_rule(db, name="waf", listener_id=listener.id)
    cfg = _listener_cfg(db, listener.id)
    assert "SecRequestBodyAccess On" in cfg
    assert "not installed" in cfg


def test_per_listener_directives_rate_limit(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(
        db,
        name="waf",
        listener_id=listener.id,
        rate_enabled=True,
        rate_events=10,
        rate_window_seconds=60,
        rate_action="block",
    )
    cfg = _gen(db)
    # Coraza's setvar only supports the TX collection, so IP-based rate rules
    # are intentionally not emitted from the Coraza config.
    assert "initcol:ip" not in cfg
    assert "IP:RATE_COUNT" not in cfg
    assert "setvar:ip" not in cfg


def test_per_listener_directives_scope_checks(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(
        db,
        name="waf",
        listener_id=listener.id,
        path_pattern="/api",
        http_methods="GET,PUT,POST,DELETE",
        content_types="application/json",
    )
    cfg = _gen(db)
    # The engine stays on: other policies can have signatures for the rest.
    assert "ctl:ruleEngine" not in cfg
    # http_methods feeds tx.allowed_methods (CRS rule 911100) instead of a
    # scope skip — listed methods are allowed, others are denied by CRS.
    assert "!@within" not in cfg
    assert "tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |DELETE|" in cfg
    # Whoever sends it says what type it is, so only the body goes unchecked.
    assert '"!@contains json" "t:none,t:lowercase,ctl:requestBodyAccess=Off"' in cfg


def test_the_path_of_a_policy_is_for_its_own_signatures(db):
    listener = make_listener(db, backend=make_backend(db))
    more = {"listener_id": listener.id, "rule_set": "custom"}
    make_waf_rule(db, name="a", path_pattern="/api", sec_rules='SecRule ARGS "@rx a" "id:100001,deny"', **more)
    make_waf_rule(db, name="b", sec_rules='SecRule ARGS "@rx b" "id:100002,deny"', **more)
    lines = _listener_cfg(db, listener.id).splitlines()
    start = next(i for i, line in enumerate(lines) if "id:9850030" in line)
    skipped = lines[start : lines.index('SecMarker "COREX-END-3"')]
    # A rule skips only those of its own phase.
    assert [f"phase:{n},pass,nolog,skipAfter:COREX-END-3" in "\n".join(skipped) for n in range(1, 6)] == [True] * 5
    assert any("id:100001" in line for line in skipped)
    assert not any("id:100002" in line for line in skipped)


def test_many_policies_with_a_path_have_ids_of_their_own(db):
    listener = make_listener(db, backend=make_backend(db))
    for i in range(120):
        own = f'SecRule ARGS "@rx a" "id:{100001 + i},deny"'
        make_waf_rule(db, name=f"p{i}", listener_id=listener.id, rule_set="custom", path_pattern=f"/p{i}", sec_rules=own)
    # The IDs of these come after one another in the same range.
    make_waf_rule(db, name="methods", listener_id=listener.id, rule_set="custom", http_methods="PUT")
    for i in range(20):
        make_waf_exception(db, name=f"e{i}", rule_id="1", condition_variable="ARGS:a", condition_value="1")
    ids = re.findall(r"\bid:(\d+)", _listener_cfg(db, listener.id))
    assert len(ids) == len(set(ids)) > 120 * 7


@pytest.mark.parametrize("end", ["\\", "\\\n", " \\ \n\n"])
def test_a_backslash_at_the_end_of_own_signatures_takes_no_other_line_in(db, end):
    """SecRuleEngine DetectionOnly was the next one, so the policy blocked."""
    own = 'SecRule ARGS "@rx a" \\\n  "id:100001,deny"'
    rule = make_waf_rule(db, name="a", rule_set="custom", engine="DetectionOnly", sec_rules=own + end)
    rule.rule_set_version = "1\\"
    db.flush()
    lines = _gen(db).splitlines()
    assert lines[-3:] == ['SecRule ARGS "@rx a" \\', '"id:100001,deny"', "SecRuleEngine DetectionOnly"]
    assert "# Rule set custom version 1" in lines


@pytest.mark.parametrize("pattern", ["/", "^/api", "*.php", "/a|/b", "/%61pi", "//api", "/x/../api"])
def test_what_is_not_a_plain_path_does_not_limit_a_policy(db, pattern):
    """No address starts with it, so nothing at all would be checked."""
    make_waf_rule(db, name="waf", path_pattern=pattern)
    assert "skipAfter:COREX-END" not in _gen(db)


def test_virtual_patches_stay_on_outside_the_path_of_a_policy(db):
    from app.services import vpatch

    listener = make_listener(db, backend=make_backend(db))
    own = 'SecRule ARGS "@rx a" "id:100001,deny"'
    make_waf_rule(db, name="waf", listener_id=listener.id, path_pattern="/api", rule_set="custom", sec_rules=own)
    vpatch.apply_update(db, vpatch.load_packs()[0], enabled=True)
    db.flush()
    cfg = _listener_cfg(db, listener.id)
    assert "ctl:ruleEngine=Off" not in cfg
    before, skip, _ = cfg.partition("skipAfter:COREX-END")
    assert skip
    assert f"id:{vpatch.RULE_ID_MIN // 100_000}" in before


def test_the_paranoia_level_reaches_the_crs(db):
    """CRS 4 does not read tx.paranoia_level, so the setting did nothing."""
    make_waf_rule(db, name="waf", paranoia_level=3)
    cfg = _gen(db)
    for variable in ("paranoia_level", "blocking_paranoia_level", "detection_paranoia_level"):
        assert f"setvar:tx.{variable}=3" in cfg


def test_allowed_methods_not_set_without_http_methods(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="waf", listener_id=listener.id)
    cfg = _gen(db)
    assert "tx.allowed_methods" not in cfg


def test_allowed_methods_subsets_of_defaults_emit_nothing(db):
    """A rule listing only default-allowed methods adds no redundant setvar."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="waf", listener_id=listener.id, http_methods="GET,POST")
    cfg = _gen(db)
    assert "tx.allowed_methods" not in cfg


def test_per_listener_directives_exceptions(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(db, waf_rule_id=rule.id, rule_id="123", action="remove")
    make_waf_exception(db, waf_rule_id=rule.id, rule_tag="sqli", action="remove")
    make_waf_exception(db, waf_rule_id=rule.id, rule_msg="xss", action="remove")
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="456",
        action="allow",
        zone="ARGS",
        variable="foo",
    )
    cfg = _gen(db)
    assert "SecRuleRemoveById 123" in cfg
    assert "SecRuleRemoveByTag sqli" in cfg
    assert 'SecRuleRemoveByMsg "xss"' in cfg
    assert "SecRuleUpdateTargetById 456 !ARGS:foo" in cfg


def test_exception_conditional_remove_by_id(db):
    """Conditional exception: only remove rule when REMOTE_ADDR equals a value."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100",
        action="remove",
        condition_variable="REMOTE_ADDR",
        condition_operator="equals",
        condition_value="10.0.0.1",
    )
    cfg = _gen(db)
    assert "ctl:ruleRemoveById=942100" in cfg
    assert 'REMOTE_ADDR "@streq 10.0.0.1"' in cfg
    # Should NOT emit the unconditional SecRuleRemoveById
    assert "SecRuleRemoveById 942100" not in cfg


def test_exception_conditional_allow_by_id(db):
    """Conditional allow: exclude a target only when a condition matches."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100",
        action="allow",
        zone="ARGS",
        variable="foo",
        condition_variable="REMOTE_ADDR",
        condition_operator="regex",
        condition_value="^192.168.",
    )
    cfg = _gen(db)
    assert "ctl:ruleRemoveTargetById=942100;ARGS:foo" in cfg
    assert 'REMOTE_ADDR "@rx ^192.168."' in cfg


def test_exception_conditional_remove_by_tag(db):
    """Conditional exception by tag with condition."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_tag="sqli",
        action="remove",
        condition_variable="REQUEST_METHOD",
        condition_operator="equals",
        condition_value="GET",
    )
    cfg = _gen(db)
    assert "ctl:ruleRemoveByTag=sqli" in cfg
    assert 'REQUEST_METHOD "@streq GET"' in cfg


def test_exception_matcher_only(db):
    """Matcher-only exception: exclude a variable when its content matches."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100",
        action="allow",
        zone="ARGS",
        variable="foo",
        matcher="contains",
        value="bar",
    )
    cfg = _gen(db)
    assert "ctl:ruleRemoveTargetById=942100;ARGS:foo" in cfg
    assert 'ARGS:foo "@contains bar"' in cfg


def test_exception_conditional_with_matcher(db):
    """Both condition and matcher: chained SecRule."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100",
        action="allow",
        zone="ARGS",
        variable="foo",
        matcher="contains",
        value="bar",
        condition_variable="REMOTE_ADDR",
        condition_operator="equals",
        condition_value="10.0.0.1",
    )
    cfg = _gen(db)
    assert "chain" in cfg
    assert 'REMOTE_ADDR "@streq 10.0.0.1"' in cfg
    assert 'ARGS:foo "@contains bar"' in cfg
    assert "ctl:ruleRemoveTargetById=942100;ARGS:foo" in cfg


def test_exception_global_appears_in_config(db):
    """A global exception (waf_rule_id=None) is included in the generated config.

    Regression: previously _exceptions_for_rules filtered on
    `e.waf_rule_id in rule_ids`, and `None in {1,2}` is False, so global
    exceptions were silently dropped and the on-disk config never changed
    (so the "unapplied changes" banner never appeared after creating one).
    """
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=None,
        rule_tag="OWASP_CRS",
        action="remove",
        condition_variable="REQUEST_URI",
        condition_operator="regex",
        condition_value=r"^\/upload\?n\=.+$",
    )
    cfg = _gen(db)
    assert "ctl:ruleRemoveByTag=OWASP_CRS" in cfg
    # _escape_pattern doubles backslashes, so the emitted regex has literal \\.
    assert r'REQUEST_URI "@rx ^\\/upload\\?n\\=.+$"' in cfg


def test_exception_conditional_remove_all_rules(db, tmp_path, monkeypatch):
    """Conditional "remove" with no rule_id/tag/msg disables the whole engine.

    This is the "bypass all security rules when <condition>" case. The correct
    Coraza directive is ``ctl:ruleEngine=Off``, which skips every rule for the
    remainder of the transaction. Previously this configuration was silently
    dropped because _exception_ctl_action returned None when no specific rule
    target was supplied.
    """
    _use_downloaded_crs(db, tmp_path, monkeypatch)
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        action="remove",
        condition_variable="REQUEST_URI",
        condition_operator="contains",
        condition_value="/upload?n=",
    )
    cfg = _gen(db)
    assert "ctl:ruleEngine=Off" in cfg
    assert 'REQUEST_URI "@contains /upload?n="' in cfg
    # Must precede CRS includes so it takes effect before any CRS rule fires.
    ctl_pos = cfg.find("ctl:ruleEngine=Off")
    include_pos = cfg.find("Include /app/data/crs/4.0.0/rules/*.conf")
    assert ctl_pos != -1
    assert include_pos != -1 and ctl_pos < include_pos


def test_exception_global_appears_in_every_app_block(db):
    """A global exception is applied to every listener app block, not just one."""
    backend = make_backend(db)
    listener_a = make_listener(db, backend=backend, name="a")
    listener_b = make_listener(db, backend=backend, name="b")
    make_waf_rule(db, name="waf-a", listener_id=listener_a.id)
    make_waf_rule(db, name="waf-b", listener_id=listener_b.id)
    make_waf_exception(
        db,
        waf_rule_id=None,
        rule_id="942100",
        action="remove",
        condition_variable="REMOTE_ADDR",
        condition_operator="equals",
        condition_value="10.0.0.1",
    )
    cfg = _gen(db)
    # The conditional ctl: directive should appear once per listener app block.
    assert cfg.count("ctl:ruleRemoveById=942100") == 2


def test_conditional_exception_precedes_crs_includes(db, tmp_path, monkeypatch):
    """Conditional exceptions (ctl:) must appear before CRS Include directives.

    ctl:ruleRemoveByTag is a runtime action that only affects rules evaluated
    AFTER it in the transaction. If the SecRule containing the ctl action is
    emitted after the CRS ``Include`` directives, the CRS rules (and the
    blocking meta-rules 949110/959100) have already fired by the time the ctl
    takes effect, so the exception silently does nothing and the request is
    still blocked (403).
    """
    _use_downloaded_crs(db, tmp_path, monkeypatch)
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="waf", listener_id=listener.id, rule_set="owasp-crs")
    make_waf_exception(
        db,
        waf_rule_id=None,
        rule_tag="OWASP_CRS",
        action="remove",
        condition_variable="REQUEST_URI",
        condition_operator="regex",
        condition_value=r"^\/upload\?n\=.+$",
    )
    cfg = _gen(db)
    ctl_pos = cfg.find("ctl:ruleRemoveByTag=OWASP_CRS")
    include_pos = cfg.find("Include /app/data/crs/4.0.0/rules/*.conf")
    assert ctl_pos != -1, "conditional ctl: directive not found in config"
    assert include_pos != -1, "CRS Include directive not found in config"
    assert ctl_pos < include_pos, (
        f"conditional exception must precede CRS includes — ctl at {ctl_pos}, Include at {include_pos}"
    )


def test_unconditional_exception_after_crs_includes(db, tmp_path, monkeypatch):
    """Unconditional exceptions (SecRuleRemoveById etc.) appear after includes.

    These are config-time directives that work regardless of position, but
    keeping them after the includes matches the CRS convention and avoids
    polluting the pre-include section reserved for runtime ctl: actions.
    """
    _use_downloaded_crs(db, tmp_path, monkeypatch)
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="waf", listener_id=listener.id, rule_set="owasp-crs")
    make_waf_exception(db, waf_rule_id=None, rule_id="942100", action="remove")
    cfg = _gen(db)
    remove_pos = cfg.find("SecRuleRemoveById 942100")
    include_pos = cfg.find("Include /app/data/crs/4.0.0/rules/*.conf")
    assert remove_pos != -1
    assert include_pos != -1
    assert remove_pos > include_pos


def test_exception_unconditional_unchanged(db):
    """Unconditional exceptions (no condition/matcher) still work as before."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(db, waf_rule_id=rule.id, rule_id="123", action="remove")
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="456",
        action="allow",
        zone="ARGS",
        variable="foo",
    )
    cfg = _gen(db)
    assert "SecRuleRemoveById 123" in cfg
    assert "SecRuleUpdateTargetById 456 !ARGS:foo" in cfg
    # No ctl: directives for unconditional exceptions
    assert "ctl:ruleRemoveById" not in cfg


def test_per_listener_directives_custom_rules(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(
        db,
        name="waf",
        listener_id=listener.id,
        sec_rules='SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"',
    )
    cfg = _gen(db)
    assert "id:1,phase:1,deny" in cfg


def test_custom_rules_keep_their_quotes(db):
    """With `'` in place of `"` a rule with a message is not one anymore, and
    a profile with a line that the agent cannot read answers everything with 500."""
    listener = make_listener(db, backend=make_backend(db))
    rule = """SecRule ARGS "@rx [\\"'`]" \\
"id:1,phase:2,deny,msg:'It is a quote',setvar:'tx.score=+5'\""""
    make_waf_rule(db, name="waf", listener_id=listener.id, sec_rules=rule.replace("\n", "\r\n\r\n  ") + "\n")
    assert rule in _gen(db)


def test_per_listener_directives_rule_sets(db):
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="coraza-rule", listener_id=listener.id, rule_set="coraza")
    make_waf_rule(db, name="owasp-rule", listener_id=listener.id, rule_set="owasp-crs")
    cfg = _gen(db)
    assert "SecRequestBodyAccess On" in cfg
    assert "not installed" in cfg

    listener2 = make_listener(db, backend=backend, name="l2")
    make_waf_rule(db, name="custom", listener_id=listener2.id, rule_set="custom")
    # custom-only listener block should not include CRS
    assert "SecRequestBodyAccess" not in _listener_cfg(db, listener2.id)


def test_per_listener_directives_crs_rule_set(db):
    """The 'crs' rule set value triggers CRS emit (same as coraza/owasp-crs)."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="crs-waf", listener_id=listener.id, rule_set="crs")
    cfg = _gen(db)
    assert "SecRequestBodyAccess On" in cfg
    assert "not installed" in cfg


def test_per_listener_directives_crs_filesystem_includes(db, tmp_path, monkeypatch):
    """When a CRS version is downloaded, use filesystem includes instead of embedded."""
    from app.services import crs_downloader
    from app.services.settings import set_setting

    monkeypatch.setattr(crs_downloader.settings, "CRS_DIR", str(tmp_path))
    # Simulate a downloaded CRS version
    crs_dir = os.path.join(str(tmp_path), "4.0.0")
    os.makedirs(os.path.join(crs_dir, "rules"))
    with open(os.path.join(crs_dir, "crs-setup.conf.example"), "w") as f:
        f.write("# CRS setup\n")
    with open(os.path.join(crs_dir, "rules", "REQUEST-901.conf"), "w") as f:
        f.write("# rule\n")
    set_setting(db, "crs_active_version", "4.0.0")

    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="crs-waf", listener_id=listener.id, rule_set="crs")
    cfg = _gen(db)
    assert "SecRequestBodyAccess On" in cfg
    assert "SecResponseBodyAccess On" in cfg
    assert "Include /app/data/crs/4.0.0/crs-setup.conf.example" in cfg
    assert "Include /app/data/crs/4.0.0/rules/*.conf" in cfg
    # No @-prefixed aliases — zentinel-modsec has no embedded rule set
    assert "@coraza.conf-recommended" not in cfg
    assert "@owasp_crs" not in cfg
    assert "@crs-setup.conf.example" not in cfg


def test_per_listener_directives_crs_missing_dir_no_includes(db, tmp_path, monkeypatch):
    """When the active version dir is missing, no CRS includes are emitted."""
    from app.services import crs_downloader
    from app.services.settings import set_setting

    monkeypatch.setattr(crs_downloader.settings, "CRS_DIR", str(tmp_path))
    set_setting(db, "crs_active_version", "4.0.0")
    # Don't create the directory — simulate files deleted

    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="crs-waf", listener_id=listener.id, rule_set="crs")
    cfg = _gen(db)
    assert "SecRequestBodyAccess On" in cfg
    assert "not installed" in cfg
    assert "crs-setup.conf.example" not in cfg
    assert "rules/*.conf" not in cfg


def test_per_listener_directives_crs_no_active_version_no_includes(db):
    """When no active CRS version is set, no CRS includes are emitted."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="crs-waf", listener_id=listener.id, rule_set="crs")
    cfg = _gen(db)
    assert "SecRequestBodyAccess On" in cfg
    assert "SecResponseBodyAccess On" in cfg
    assert "not installed" in cfg
    assert "@coraza.conf-recommended" not in cfg
    assert "@owasp_crs" not in cfg


def test_crs_reads_only_the_bodies_of_pages(db):
    """Without a list of types the CRS reads scripts too, and refuses some."""
    listener = make_listener(db, backend=make_backend(db))
    make_waf_rule(
        db,
        name="crs-waf",
        listener_id=listener.id,
        rule_set="crs",
        sec_rules="SecResponseBodyMimeType application/json",
    )
    lines = _gen(db).splitlines()
    types = [line for line in lines if "SecResponseBodyMimeType" in line]
    # The type of the custom rule comes on top: the engine adds them up.
    assert types == [
        "SecResponseBodyMimeType text/plain text/html text/xml",
        "SecResponseBodyMimeType application/json",
    ]


def test_per_listener_directives_remote_rule_set_not_downloaded(db, tmp_path, monkeypatch):
    """Remote rule set that hasn't been downloaded emits a comment."""
    from app.services import rule_set_downloader

    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(
        db,
        name="remote-waf",
        listener_id=listener.id,
        rule_set="remote",
        rule_set_url="https://example.com/rules.conf",
    )
    cfg = _gen(db)
    assert "not yet downloaded" in cfg
    assert "Include /app/data/custom-rules/remote-waf.conf" not in cfg


def test_per_listener_directives_remote_rule_set_downloaded(db, tmp_path, monkeypatch):
    """Remote rule set that has been downloaded emits an Include."""
    from app.services import rule_set_downloader

    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(
        db,
        name="remote-waf",
        listener_id=listener.id,
        rule_set="remote",
        rule_set_url="https://example.com/rules.conf",
    )
    rule.rule_set_last_updated_at = datetime(2026, 1, 1)
    # Simulate a downloaded file
    path = rule_set_downloader._rule_file_path(rule)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write('SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"')

    cfg = _gen(db)
    assert f"Include /app/data/custom-rules/policy.{rule.id}.conf" in cfg


def test_exception_multi_rule_ids_unconditional(db):
    """Comma-separated rule IDs expand to one SecRuleRemoveById each."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(db, waf_rule_id=rule.id, rule_id="942100,942200 942300", action="remove")
    cfg = _gen(db)
    assert "SecRuleRemoveById 942100" in cfg
    assert "SecRuleRemoveById 942200" in cfg
    assert "SecRuleRemoveById 942300" in cfg


def test_exception_multi_rule_ids_conditional(db):
    """Comma-separated rule IDs expand to one ctl:ruleRemoveById SecRule each."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100,942200",
        action="remove",
        condition_variable="REQUEST_URI",
        condition_operator="contains",
        condition_value="/api/",
    )
    cfg = _gen(db)
    assert "ctl:ruleRemoveById=942100" in cfg
    assert "ctl:ruleRemoveById=942200" in cfg
    # One rule turns both off, however many there are.
    assert cfg.count('REQUEST_URI "@contains /api/"') == 1


def test_exception_multi_tags_and_msgs(db):
    """Multiple tags and messages each produce their own directives."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_tag="attack-sqli,attack-xss",
        rule_msg="Path Traversal Attack,SQL Injection Attack",
        action="remove",
    )
    cfg = _gen(db)
    assert "SecRuleRemoveByTag attack-sqli" in cfg
    assert "SecRuleRemoveByTag attack-xss" in cfg
    # Messages keep internal spaces — only commas split them.
    assert 'SecRuleRemoveByMsg "Path Traversal Attack"' in cfg
    assert 'SecRuleRemoveByMsg "SQL Injection Attack"' in cfg


def test_exception_multi_zones_unconditional_allow(db):
    """Multi-zone allow emits one SecRuleUpdateTargetById per zone."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100",
        action="allow",
        zone="ARGS,REQUEST_HEADERS",
        variable="foo",
    )
    cfg = _gen(db)
    assert "SecRuleUpdateTargetById 942100 !ARGS:foo" in cfg
    assert "SecRuleUpdateTargetById 942100 !REQUEST_HEADERS:foo" in cfg


def test_exception_multi_zones_conditional_allow(db):
    """Conditional multi-zone allow emits a chained SecRule per zone."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100",
        action="allow",
        zone="ARGS,REQUEST_COOKIES",
        variable="foo",
        matcher="contains",
        value="bar",
        condition_variable="REMOTE_ADDR",
        condition_operator="equals",
        condition_value="10.0.0.1",
    )
    cfg = _gen(db)
    assert "ctl:ruleRemoveTargetById=942100;ARGS:foo" in cfg
    assert "ctl:ruleRemoveTargetById=942100;REQUEST_COOKIES:foo" in cfg
    assert 'ARGS:foo "@contains bar"' in cfg
    assert 'REQUEST_COOKIES:foo "@contains bar"' in cfg


def test_exception_conditional_rule_id_and_tag(db):
    """A conditional exception with both id and tag emits both ctl actions."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100",
        rule_tag="attack-sqli",
        action="remove",
        condition_variable="REQUEST_METHOD",
        condition_operator="equals",
        condition_value="POST",
    )
    cfg = _gen(db)
    assert "ctl:ruleRemoveById=942100" in cfg
    assert "ctl:ruleRemoveByTag=attack-sqli" in cfg


def test_exception_ids_are_unique_per_expanded_rule(db):
    """Expanded multi-value rules get unique ids so Coraza doesn't error."""
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(db, name="waf", listener_id=listener.id)
    make_waf_exception(
        db,
        waf_rule_id=rule.id,
        rule_id="942100,942200",
        action="remove",
        condition_variable="REQUEST_URI",
        condition_operator="contains",
        condition_value="/x/",
    )
    cfg = _gen(db)
    import re

    ids = re.findall(r'"id:(\d+),phase:1', cfg)
    assert len(ids) == len(set(ids)), f"duplicate SecRule ids emitted: {ids}"


# --- CVE virtual patches --------------------------------------------------------


def _enable_vpatch(db, mode="block", excluded=None):
    from app.models.waf import WafVpatchState
    from app.services import vpatch

    pack = vpatch.load_packs()[0]
    db.add(WafVpatchState(pack_id=pack.id, enabled=True, mode=mode, excluded_listener_ids=excluded or []))
    db.commit()
    return pack


def test_vpatches_absent_until_enabled(db):
    listener = make_listener(db, backend=make_backend(db))
    make_waf_rule(db, name="waf", listener_id=listener.id)
    assert "coreX virtual patches" not in _gen(db)


def test_vpatch_after_conditional_exceptions_and_before_crs(db, tmp_path, monkeypatch):
    _use_downloaded_crs(db, tmp_path, monkeypatch)
    listener = make_listener(db, backend=make_backend(db))
    make_waf_rule(db, name="waf", listener_id=listener.id, rule_set="owasp-crs")
    make_waf_exception(
        db,
        waf_rule_id=None,
        rule_tag="OWASP_CRS",
        action="remove",
        condition_variable="REQUEST_URI",
        condition_operator="regex",
        condition_value=r"^\/upload$",
    )
    pack = _enable_vpatch(db)
    cfg = _listener_cfg(db, listener.id)
    ctl_pos = cfg.find("ctl:ruleRemoveByTag=OWASP_CRS")
    vp_pos = cfg.find(f"id:{pack.rule_ids[0]}")
    include_pos = cfg.find("Include /app/data/crs/4.0.0/crs-setup.conf.example")
    assert -1 not in (ctl_pos, vp_pos, include_pos)
    assert ctl_pos < vp_pos < include_pos
    assert cfg.rstrip().endswith("SecRuleEngine On")


def test_vpatch_rules_are_emitted_verbatim(db):
    listener = make_listener(db, backend=make_backend(db))
    make_waf_rule(db, name="waf", listener_id=listener.id)
    pack = _enable_vpatch(db)
    cfg = _listener_cfg(db, listener.id)
    for line in pack.rules_text.strip().splitlines():
        assert line in cfg


def test_vpatch_detect_mode_output(db):
    listener = make_listener(db, backend=make_backend(db))
    make_waf_rule(db, name="waf", listener_id=listener.id)
    pack = _enable_vpatch(db, mode="detect")
    cfg = _listener_cfg(db, listener.id)
    for rid in pack.rule_ids:
        assert f'SecRuleUpdateActionById {rid} "pass"' in cfg
    assert "(detect)" in cfg


def test_vpatch_skipped_when_engine_off(db):
    listener = make_listener(db, backend=make_backend(db))
    make_waf_rule(db, name="waf", listener_id=listener.id, engine="Off")
    _enable_vpatch(db)
    assert "coreX virtual patches" not in _listener_cfg(db, listener.id)


def test_vpatch_excluded_listener(db):
    backend = make_backend(db)
    l1 = make_listener(db, backend=backend, name="a", bind_port=80)
    l2 = make_listener(db, backend=backend, name="b", bind_port=81)
    make_waf_rule(db, name="w1", listener_id=l1.id)
    make_waf_rule(db, name="w2", listener_id=l2.id)
    _enable_vpatch(db, excluded=[l1.id])
    assert "coreX virtual patches" not in _listener_cfg(db, l1.id)
    assert "coreX virtual patches" in _listener_cfg(db, l2.id)


def _lines(**fields):
    conditional, unconditional = waf_directives._exception_lines([WafException(name="ex", **fields)])
    return conditional + unconditional


def test_exceptions_that_read_the_body_run_when_it_is_there():
    """Fields of a form are not known before, so the condition never matched."""
    when = {"condition_operator": "equals", "condition_value": "1"}
    assert _lines(rule_id="942100", condition_variable="ARGS:draft", **when) == [
        'SecRule ARGS:draft "@streq 1" "id:4000000000,phase:1,pass,nolog,ctl:ruleRemoveById=942100"',
        'SecRule ARGS:draft "@streq 1" "id:4000000001,phase:2,pass,nolog,ctl:ruleRemoveById=942100"',
    ]
    assert len(_lines(rule_id="942100", condition_variable="REQUEST_HEADERS:X-Draft", **when)) == 1
    matched = _lines(rule_id="942100", action="allow", zone="ARGS", variable="q", matcher="contains", value="x")
    assert ["phase:1" in matched[0], "phase:2" in matched[1]] == [True, True]


def test_exceptions_have_ids_of_their_own():
    ids = ",".join(str(942100 + i) for i in range(150))
    many = WafException(id=1, name="many", rule_id=ids, condition_variable="ARGS", condition_value="1")
    after = WafException(id=2, name="after", rule_id="1", condition_variable="ARGS", condition_value="1")
    conditional, _ = waf_directives._exception_lines([many, after])
    assert [line.split("id:")[1].split(",")[0] for line in conditional] == ["4000000100", "4000000101", "4000000200", "4000000201"]

    names = ",".join(f"n{i}" for i in range(60))
    many = WafException(id=1, name="many", action="allow", rule_id="1", zone="ARGS", variable=names, value="x")
    ids = re.findall(r'"id:(\d+)', "\n".join(waf_directives._exception_lines([many, after, many])[0]))
    assert len(ids) == len(set(ids)) == 60 * 2 + 2 + 60 * 2


def test_several_fields_are_left_out_at_once():
    assert _lines(rule_id="942100", action="allow", zone="ARGS,REQUEST_COOKIES", variable="a, b") == [
        f"SecRuleUpdateTargetById 942100 !{target}"
        for target in ("ARGS:a", "ARGS:b", "REQUEST_COOKIES:a", "REQUEST_COOKIES:b")
    ]


def test_a_new_action_is_enough():
    """It also needed a target, and nothing said so."""
    assert _lines(action="update", rule_id="100", update_action="pass,log") == [
        'SecRuleUpdateActionById 100 "pass,log"'
    ]
    assert _lines(action="update", rule_id="100", update_action="pass", update_target="args:q") == [
        'SecRuleUpdateActionById 100 "pass"',
        "SecRuleUpdateTargetById 100 !ARGS:q",
    ]


def test_an_old_comment_does_no_more_than_it_did():
    """What nobody had noticed would be a hole after an update."""
    by_id = ["# Exception 'ex'", "SecRuleRemoveById 942100"]
    assert _lines(action="comment", rule_id="942100", rule_tag="attack-xss") == by_id
    assert _lines(action="comment", rule_tag="attack-sqli", **_ON)
    for nothing in ({"rule_tag": "attack-sqli"}, {"rule_msg": "SQL Injection"}, _ON):
        assert _lines(action="comment", **nothing) == []


def test_old_exceptions_do_not_keep_the_agent_from_loading():
    """The engine refuses the whole config for each of these."""
    assert _lines(rule_id="abc") == []
    assert _lines(rule_id="942100,abc") == []
    assert _lines(rule_id="942100", action="allow", variable="password") == []
    assert _lines(rule_id="942100", condition_variable="REQUEST_PATH", condition_value="/x") == []
    office = {"condition_variable": "REMOTE_ADDR", "condition_operator": "ipMatch"}
    assert _lines(rule_id="942100", **office, condition_value="10.0.0.0/8,office") == []


_ON = {"condition_variable": "REQUEST_URI", "condition_value": "/x"}
_PATH = {"condition_variable": "REQUEST_FILENAME", "condition_operator": "equals"}


@pytest.mark.parametrize(
    "fields",
    [
        {"rule_id": "942100"},
        {"rule_id": "942100-942199, 913100"},
        {"rule_tag": "attack-sqli,OWASP_CRS/attack-rce"},
        {"rule_msg": "SQL Injection Attack Detected"},
        _ON,
        {"rule_id": "942100", **_ON, "condition_operator": "regex", "condition_value": r"^/x/\p{L}+$"},
        {
            "rule_id": "942100",
            "condition_variable": "REMOTE_ADDR",
            "condition_operator": "ipMatch",
            "condition_value": "10.1.0.0/8, 2001:db8::1",
        },
        {"action": "allow", "rule_id": "942100", "zone": "ARGS", "variable": "/^utm_/"},
        {"rule_id": "942100", **_PATH, "condition_value": "/über uns/..a"},
        {"rule_id": "942100", **_PATH, "condition_operator": "regex", "condition_value": r"\.php$"},
        {"action": "allow", "rule_id": "942100", "zone": "REQUEST_HEADERS", "variable": "User-Agent", **_ON},
        {"action": "allow", "rule_tag": "OWASP_CRS", "zone": "RESPONSE_BODY"},
        {"action": "update", "rule_id": "100", "update_action": "pass"},
        {"action": "update", "rule_id": "100", "update_action": "deny, status:404,msg:'No, thanks'"},
        {"action": "update", "rule_id": "100", "update_action": "redirect:'https://a.example/?a=1,2',log"},
        {"action": "update", "rule_id": "100", "update_action": "severity:'WARNING', PASS"},
        {"action": "allow", "rule_id": "942100", "zone": "XML", "variable": "/*", **_ON},
        {"rule_id": "942100", "condition_variable": "&ARGS", "condition_operator": "gt", "condition_value": "50"},
    ],
)
def test_exceptions_that_work(fields):
    assert waf_directives.exception_problem(WafException(name="ex", **fields)) is None
    assert _lines(**fields)


@pytest.mark.parametrize(
    ("fields", "problem"),
    [
        ({}, "Choose the signatures"),
        ({"rule_id": "abc"}, "not a signature ID"),
        ({"rule_id": "200-100"}, "not a signature ID"),
        ({"rule_id": "942100", "condition_variable": "REQUEST_URI"}, "value to compare"),
        ({"rule_id": "942100", "condition_value": "/x"}, "value to compare"),
        ({"rule_id": "942100", **_ON, "condition_variable": "REQUEST_PATH"}, "cannot read"),
        ({"rule_id": "942100", **_ON, "condition_variable": "RESPONSE_STATUS"}, "cannot read"),
        ({"rule_msg": "SQL Injection", **_ON}, "by message"),
        ({"rule_id": "942100", **_ON, "condition_operator": "regex", "condition_value": "("}, "regex"),
        ({"rule_id": "942100", **_ON, "condition_operator": "regex", "condition_value": "x(?!y)"}, "regex"),
        ({"rule_id": "942100", **_ON, "condition_operator": "ipMatch"}, "IP address or network"),
        ({"rule_id": "942100", **_PATH, "condition_value": "/my%20page"}, "“/my page”"),
        ({"rule_id": "942100", **_PATH, "condition_value": "/a/../b"}, "without"),
        ({"rule_id": "942100", **_PATH, "condition_value": "admin"}, "start with /"),
        ({"action": "allow", "rule_id": "942100"}, "part of the request"),
        ({"action": "allow", "rule_id": "942100", "variable": "password"}, "called “password”"),
        ({"action": "allow", "zone": "ARGS"}, "Choose the signatures"),
        ({"action": "allow", "rule_id": "1-9", "zone": "ARGS", **_ON}, "range"),
        ({"action": "update", "rule_id": "100"}, "do instead"),
        ({"action": "update", "rule_tag": "attack-sqli", "update_action": "pass"}, "by its ID"),
        ({"action": "update", "rule_id": "100", "update_action": "pass", **_ON}, "all requests"),
        ({"action": "update", "rule_id": "100", "update_target": "ARGS:q"}, "do instead"),
        ({"action": "update", "rule_id": "100", "update_action": "nonsense"}, "nothing that a signature can do"),
        ({"action": "update", "rule_id": "100", "update_action": "id:5,pass"}, "“id:5” is nothing that a signature"),
        ({"action": "update", "rule_id": "100", "update_action": "deny,,log"}, "nothing that a signature can do"),
        ({"action": "update", "rule_id": "100", "update_action": "deny,status:abc"}, "nothing that a signature can do"),
        ({"action": "update", "rule_id": "100", "update_action": "deny,msg:'a,b"}, "nothing that a signature can do"),
        # The signature would no longer block.
        ({"action": "update", "rule_id": "100", "update_action": "status:429"}, "what becomes of the request"),
        ({"action": "update", "rule_id": "100", "update_action": "block,log"}, "what becomes of the request"),
        ({"action": "update", "rule_id": "100", "update_action": "msg:'no, deny, please'"}, "what becomes of the request"),
        ({"action": "log", "rule_id": "942100", "zone": "nonsense"}, "“log” is nothing that an exception can do"),
        # A placeholder for what the sender chooses, or for nothing.
        ({"rule_id": "942100", **_ON, "condition_value": "%{x}"}, "Use a value without it"),
        ({"action": "allow", "rule_id": "942100", "variable": "ARGS:q", "value": "%{Referer}i"}, "Use a value without it"),
        ({"action": "allow", "rule_id": "942100", "variable": "ARGS:%{tx.x}"}, "Use a value without it"),
        ({"rule_id": "942100", "condition_variable": "ARGS:n", "condition_operator": "gt", "condition_value": "1,000"}, "whole number"),
        ({"action": "allow", "rule_id": "942100", "variable": "ARGS:q", "matcher": "lt", "value": "abc"}, "whole number"),
        ({"rule_id": "942100", **_ON, "condition_variable": "ARGS:/(/"}, "regex"),
        ({"rule_id": "942100", **_PATH, "condition_value": "/a/..\t/b"}, "without"),
        # The engine reads another name, the next line, or nothing at all.
        ({"action": "allow", "rule_id": "942100", "zone": "ARGS", "variable": "foo#bar"}, "does not know"),
        ({"action": "allow", "rule_id": "942100", "zone": "ARGS", "variable": "foo\\"}, "does not know"),
        ({"action": "allow", "rule_id": "942100", "zone": "ARGS", "variable": "/^(a|b)/"}, "Enter each name"),
        ({"action": "allow", "rule_id": "942100", "zone": "ARGS", "variable": "/(/"}, "regex"),
        ({"action": "allow", "rule_id": "942100", "zone": "ARGS", "variable": "/^utm_/", **_ON}, "pattern for names"),
        ({"action": "allow", "rule_id": "942100", "variable": "ARGS:/^utm_/", "value": "x"}, "pattern for names"),
        ({"rule_tag": "attack-sqli\\"}, "not a category"),
        ({"rule_tag": "attack-sqli#x"}, "not a category"),
        ({"rule_msg": "SQL Injection\\"}, "cannot end"),
        ({"rule_id": "９４２１００"}, "not a signature ID"),
        ({"rule_id": "942100", **_ON, "condition_variable": "!ARGS:q"}, "cannot read"),
        ({"rule_id": "942100", **_ON, "condition_variable": "ARGS:/a|b/"}, "cannot read"),
        ({"rule_id": "942100", **_ON, "condition_value": "/my%20page"}, "“/my page”"),
        (
            {
                "rule_id": "942100",
                "condition_variable": "REMOTE_ADDR",
                "condition_operator": "ipMatch",
                "condition_value": "fe80::1%eth0",
            },
            "IP address or network",
        ),
    ],
)
def test_exceptions_that_do_not_do_what_they_say(fields, problem):
    assert problem in waf_directives.exception_problem(WafException(name="ex", **fields))


_PATH_IS = {"condition_variable": "REQUEST_FILENAME", "condition_operator": "equals"}


@pytest.mark.parametrize(
    ("fields", "problem"),
    [
        # Each was for two other fields, or for another path.
        ({"action": "allow", "zone": "ARGS", "variable": "a\x85b"}, "special space"),
        ({"action": "allow", "zone": "ARGS", "variable": "a\xa0b"}, "special space"),
        ({"action": "allow", "zone": "ARGS", "variable": "a\x1fb"}, "control character"),
        ({**_PATH_IS, "condition_value": "/a\nb"}, "line break"),
        # Each did nothing, and nobody was told.
        ({"condition_variable": "REMOTE_ADDR", "condition_value": "10.0.0.1, 10.0.0.2"}, "ipMatch"),
        ({"condition_variable": "REMOTE_ADDR", "condition_value": "10.0.0.0/8"}, "ipMatch"),
        ({"condition_variable": "REQUEST_METHOD", "condition_value": "put"}, "capital letters"),
        ({"condition_variable": "REQUEST_HEADERS:Host", "condition_value": "Shop.Example"}, "lower case"),
        ({"condition_variable": "REQUEST_URI", "condition_value": "/shop?q=1%27"}, "decoded address"),
        (
            {"action": "allow", "zone": "REQUEST_HEADERS_NAMES", "variable": "X-Tool", **_PATH_IS, "condition_value": "/a"},
            "lower case",
        ),
        ({**_PATH_IS, "condition_value": "/100%25"}, "without “%”"),
        ({**_PATH_IS, "condition_operator": "startsWith", "condition_value": "/100%"}, "without “%”"),
    ],
)
def test_exceptions_that_would_do_nothing_or_something_else(fields, problem):
    assert problem in waf_directives.exception_problem(WafException(name="ex", rule_id="942100", **fields))
    assert not _lines(rule_id="942100", **fields)


def test_old_exceptions_do_what_they_did():
    """A part that never worked is no reason to take away the rest: what they let through was blocked again."""
    when = {**_PATH_IS, "condition_operator": "startsWith", "condition_value": "/shop"}
    by_message = {"rule_id": "942100", "rule_msg": "SQL Injection"}
    assert _lines(**by_message, **when) == _lines(rule_id="942100", **when)
    assert _lines(action="update", rule_tag="attack-sqli", update_action="pass", update_target="ARGS:q") == [
        "SecRuleUpdateTargetByTag attack-sqli !ARGS:q"
    ]
    both = {"rule_id": "100,942100-942199", "update_action": "pass", "update_target": "ARGS:q"}
    assert _lines(action="update", **both) == [
        "SecRuleUpdateTargetById 100 !ARGS:q",
        "SecRuleUpdateTargetById 942100-942199 !ARGS:q",
        'SecRuleUpdateActionById 100 "pass"',
    ]
    # They are not shown as broken. A new one like that is refused.
    for fields in ({**by_message, **when}, {"action": "update", **both}):
        ex = WafException(name="ex", **fields)
        assert waf_directives.saved_exception_problem(ex) is None
        assert waf_directives.exception_problem(ex)


@pytest.mark.parametrize(
    ("fields", "off"),
    [
        ({"rule_tag": "OWASP_CRS", "variable": "Host"}, ["920280"]),
        ({"rule_tag": "attack-protocol", "variable": "host,accept"}, ["920280", "920300"]),
        ({"rule_tag": "OWASP_CRS", "variable": None}, ["920280", "920300", "920320", "920340", "920640"]),
        ({"rule_tag": "OWASP_CRS", "variable": "/^user-/"}, ["920320"]),
        ({"rule_id": "920320", "variable": "User-Agent"}, ["920320"]),
        ({"rule_id": "920000-920999", "variable": "Content-Type"}, ["920340", "920640"]),
        # These have nothing to do with a missing one.
        ({"rule_tag": "attack-sqli", "variable": "Host"}, []),
        ({"rule_id": "942100", "variable": "Host"}, []),
        ({"rule_tag": "OWASP_CRS", "variable": "X-Tool"}, []),
    ],
)
def test_a_header_that_is_left_out_is_not_missing(fields, off):
    """The engine counts it as missing, which blocked every request."""
    lines = _lines(action="allow", zone="REQUEST_HEADERS", **fields)
    assert [line.removeprefix("SecRuleRemoveById ") for line in lines if "RemoveById" in line] == off
    if "-" in (fields.get("rule_id") or "") or "/" in (fields["variable"] or ""):
        return
    (rule,) = _lines(action="allow", zone="REQUEST_HEADERS", **fields, condition_variable="REMOTE_ADDR", condition_value="10.0.0.1")
    assert re.findall(r"ruleRemoveById=(\d+)", rule) == off


def test_exceptions_have_ids_that_nobody_uses_for_signatures():
    """From the 98th on, they were those of own signatures, and an exception for these turned others off."""
    ex = WafException(id=98, name="ex", rule_id="942100", **_PATH_IS, condition_value="/a")
    ((first, _), _) = waf_directives._exception_lines([ex])
    assert "id:4000009800," in first
    everything = WafException(id=1, name="all", **_PATH_IS, condition_value="/a")
    ((_, off), _) = waf_directives._exception_lines([everything], patched=True)
    ranges = [tuple(map(int, r)) for r in re.findall(r"ruleRemoveById=(\d+)-(\d+)", off)]
    assert not any(a <= n <= b for a, b in ranges for n in (4_000_009_800, vpatch.RULE_ID_MIN, vpatch.RULE_ID_MAX))
    assert all(any(a <= n <= b for a, b in ranges) for n in (1, 942100, 1_000_000, 9_850_000, 3_999_999_999))


def test_the_sensitivity_is_that_of_the_policy_with_the_crs(db):
    """Another policy does not show one, so its default is no choice."""
    listener = make_listener(db, backend=make_backend(db))
    make_waf_rule(db, name="own", listener_id=listener.id, rule_set="custom",
                  sec_rules='SecRule ARGS "@rx evil" "id:1,phase:2,deny"')
    crs = make_waf_rule(db, name="crs", listener_id=None, rule_set="crs", paranoia_level=2)
    crs.inbound_anomaly_threshold, crs.outbound_anomaly_threshold = 10, 8
    cfg = _gen(db)
    assert "blocking_paranoia_level=2" in cfg
    assert "inbound_anomaly_score_threshold=10" in cfg
    assert "outbound_anomaly_score_threshold=8" in cfg


@pytest.mark.parametrize("sets", [(1, 2), (1, 2, 3, 4, 5)])
def test_block_in_own_signatures_for_pages(client, db, tmp_path, monkeypatch, sets):
    """CRS 3 does not say what "block" does with a page. Its own signatures only
    add up scores there, but the others go on refusing one."""
    version = _use_downloaded_crs(db, tmp_path, monkeypatch)
    lines = "".join(f'SecDefaultAction "phase:{phase},log,auditlog,pass"\n' for phase in sets)
    (tmp_path / version / "crs-setup.conf.example").write_text(f'{lines}# SecDefaultAction "phase:4,log,deny"\n')
    own = 'SecRule RESPONSE_BODY "@contains secret" "id:7,phase:4,block"'
    make_listener(db, backend=make_backend(db))
    make_waf_rule(db, name="waf", rule_set="crs", sec_rules=own)
    ((_, text, _),) = waf_directives.per_listener_directives(db)[-1:]
    lines = [line for line in text.splitlines() if line.startswith(("SecDefaultAction", "Include", "SecRule RESPONSE_BODY"))]
    before, rules = next(i for i, line in enumerate(lines) if "crs-setup" in line), next(i for i, line in enumerate(lines) if "/rules/" in line)
    old = 3 not in sets
    assert lines[:before] == ([f'SecDefaultAction "phase:{p},log,auditlog,pass"' for p in (3, 4)] if old else [])
    assert lines[rules + 1:lines.index(own)] == ([f'SecDefaultAction "phase:{p},log,auditlog,deny"' for p in (3, 4)] if old else [])
    problem = client.get("/api/v1/waf-rules").json()[0]["signature_problem"]
    assert (problem is None) is old
