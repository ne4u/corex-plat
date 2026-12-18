"""Tests for the bundled CVE virtual-patch packs (services/vpatch.py)."""

import json
from types import SimpleNamespace

import pytest
import yaml
from app.services import vpatch

GOOD_RULES = """\
SecRule REQUEST_URI "@contains /evil" \\
    "id:9800000,\\
    phase:1,\\
    deny,\\
    status:403,\\
    log,\\
    msg:'Test patch (CVE-2099-0001)',\\
    severity:CRITICAL,\\
    tag:'corex-vpatch',\\
    tag:'CVE-2099-0001',\\
    ver:'corex-vpatch/1',\\
    t:none"
"""

GOOD_TESTS = [
    {"name": "exploit", "expect": "block", "method": "GET", "uri": "/evil"},
    {"name": "normal", "expect": "pass", "method": "GET", "uri": "/"},
]


def _manifest(**over):
    m = {
        "id": "test-pack",
        "title": "Test",
        "summary": "Test pack.",
        "cves": ["CVE-2099-0001"],
        "products": ["Example 1.0"],
        "severity": "critical",
        "published": "2099-01-01",
        "revision": 1,
        "references": ["https://example.com/advisory"],
        "rule_ids": [9800000],
        "false_positive_notes": "",
    }
    m.update(over)
    return m


def _errors(manifest=None, rules=GOOD_RULES, tests=None, dir_name="test-pack"):
    errs, _ = vpatch.validate_pack(
        manifest if manifest is not None else _manifest(), rules, GOOD_TESTS if tests is None else tests, dir_name
    )
    return errs


def _write_pack(root, name, manifest, rules=GOOD_RULES, tests=None):
    d = root / name
    d.mkdir()
    (d / "pack.yaml").write_text(yaml.safe_dump(manifest))
    (d / "rules.conf").write_text(rules)
    (d / "tests.json").write_text(json.dumps(GOOD_TESTS if tests is None else tests))


# --- bundled packs ------------------------------------------------------------


def test_bundled_packs_are_valid():
    packs = vpatch.load_packs()
    assert len(packs) >= 10
    ids = [rid for p in packs for rid in p.rule_ids]
    assert len(ids) == len(set(ids))
    for p in packs:
        assert all(vpatch.RULE_ID_MIN <= rid <= vpatch.RULE_ID_MAX for rid in p.rule_ids), p.id
        assert {t.expect for t in p.tests} == {"block", "pass"}, p.id
        assert p.severity in vpatch.SEVERITIES


def test_bundled_starter_set_covers_planned_cves():
    cves = {c for p in vpatch.load_packs() for c in p.cves}
    for cve in (
        "CVE-2025-29927",
        "CVE-2025-55182",
        "CVE-2024-3400",
        "CVE-2024-4577",
        "CVE-2023-46805",
        "CVE-2024-21887",
        "CVE-2023-4966",
        "CVE-2022-26134",
        "CVE-2023-22527",
        "CVE-2022-22965",
        "CVE-2024-1709",
        "CVE-2024-38856",
        "CVE-2024-36401",
        "CVE-2025-31324",
        "CVE-2021-44228",
    ):
        assert cve in cves


def test_pack_for_rule_id():
    pack = vpatch.load_packs()[0]
    assert vpatch.pack_for_rule_id(pack.rule_ids[0]) is pack
    assert vpatch.pack_for_rule_id(str(pack.rule_ids[0])) is pack
    assert vpatch.pack_for_rule_id(942100) is None
    assert vpatch.pack_for_rule_id("abc") is None
    assert vpatch.is_vpatch_rule_id("9800001")
    assert not vpatch.is_vpatch_rule_id(None)


# --- validator ----------------------------------------------------------------


def test_valid_pack_has_no_errors():
    assert _errors() == []


@pytest.mark.parametrize(
    "manifest_over, needle",
    [
        ({"id": "Bad_ID"}, "id must match"),
        ({"cves": ["CVE-99-1"]}, "invalid CVE id"),
        ({"severity": "urgent"}, "severity"),
        ({"published": "yesterday"}, "ISO date"),
        ({"revision": 0}, "revision"),
        ({"references": ["ftp://x"]}, "not an http(s) URL"),
        ({"rule_ids": [9800000, 9800001]}, "have no rule in rules.conf"),
        ({"rule_ids": []}, "rule_ids must be"),
        ({"cves": ["CVE-2099-0001", "CVE-2099-0002"]}, "no rule is tagged for CVE-2099-0002"),
    ],
)
def test_manifest_errors(manifest_over, needle):
    errs = _errors(_manifest(**manifest_over))
    assert any(needle in e for e in errs), errs


def test_directory_name_must_match_id():
    assert any("must equal the directory name" in e for e in _errors(dir_name="other"))


@pytest.mark.parametrize(
    "old, new, needle",
    [
        ("id:9800000", "id:942100", "outside 9800000-9849999"),
        ("tag:'corex-vpatch',", "", "must carry tag:'corex-vpatch'"),
        ("ver:'corex-vpatch/1'", "ver:'corex-vpatch/2'", "must set ver:'corex-vpatch/1'"),
        ("deny,", "pass,", "the only disruptive action must be 'deny'"),
        ("severity:CRITICAL", "severity:WARNING", "severity:CRITICAL"),
        ("status:403", "status:200", "status:403"),
        ("@contains /evil", "@rbl bl.example", "operator @rbl"),
        ("t:none", "t:none,ctl:ruleEngine=Off", "action 'ctl'"),
        ("t:none", "t:none,setvar:ip.score=+1", "persistent collection"),
        ("phase:1", "phase:3", "phase must be 1 or 2"),
    ],
)
def test_rule_errors(old, new, needle):
    rules = GOOD_RULES.replace(old, new)
    errs = _errors(rules=rules)
    assert any(needle in e for e in errs), errs


def test_only_secrule_directives_allowed():
    errs = _errors(rules=GOOD_RULES + "\nSecRuleEngine Off\n")
    assert any("only SecRule directives" in e for e in errs)


def test_chained_rule_must_not_carry_metadata():
    rules = GOOD_RULES.replace('t:none"', 't:none,chain"') + (
        'SecRule REQUEST_METHOD "@streq POST" "id:9800001,deny"\n'
    )
    errs = _errors(rules=rules)
    assert any("chained rule must not set" in e for e in errs)


def test_dangling_chain_is_an_error():
    errs = _errors(rules=GOOD_RULES.replace('t:none"', 't:none,chain"'))
    assert any("ends with 'chain'" in e for e in errs)


@pytest.mark.parametrize(
    "tests, needle",
    [
        ([], "tests must be a non-empty list"),
        ([GOOD_TESTS[0]], "needs at least one 'pass' test"),
        ([GOOD_TESTS[1]], "needs at least one 'block' test"),
        ([{**GOOD_TESTS[0], "uri": "evil"}, GOOD_TESTS[1]], "uri must start with '/'"),
        ([{**GOOD_TESTS[0], "expect": "deny"}, GOOD_TESTS[1]], "expect must be"),
        ([{**GOOD_TESTS[0], "headers": {"Bad Header": "x"}}, GOOD_TESTS[1]], "headers must map"),
    ],
)
def test_test_case_errors(tests, needle):
    errs = _errors(tests=tests)
    assert any(needle in e for e in errs), errs


def test_load_rejects_rule_ids_shared_between_packs(tmp_path):
    _write_pack(tmp_path, "pack-a", _manifest(id="pack-a"))
    _write_pack(tmp_path, "pack-b", _manifest(id="pack-b"))
    with pytest.raises(vpatch.VpatchManifestError, match="already used by pack pack-a"):
        vpatch.load_packs_from(tmp_path)


def test_load_requires_all_three_files(tmp_path):
    (tmp_path / "pack-a").mkdir()
    (tmp_path / "pack-a" / "pack.yaml").write_text(yaml.safe_dump(_manifest(id="pack-a")))
    with pytest.raises(vpatch.VpatchManifestError, match="needs pack.yaml, rules.conf and tests.json"):
        vpatch.load_packs_from(tmp_path)


def test_load_valid_directory(tmp_path):
    _write_pack(tmp_path, "pack-a", _manifest(id="pack-a"))
    (pack,) = vpatch.load_packs_from(tmp_path)
    assert pack.id == "pack-a"
    assert pack.rule_ids == (9800000,)
    assert pack.tests[0].expect == "block"
    assert "id:9800000" in pack.rules_text


# --- directive generation -------------------------------------------------------


def _state(**kw):
    base = {"enabled": True, "mode": "block", "excluded_listener_ids": []}
    base.update(kw)
    return SimpleNamespace(**base)


def test_directive_lines_empty_when_nothing_enabled():
    pack = vpatch.load_packs()[0]
    assert vpatch.directive_lines({}, 1) == []
    assert vpatch.directive_lines({pack.id: _state(enabled=False)}, 1) == []


def test_directive_lines_block_mode():
    pack = vpatch.load_packs()[0]
    lines = vpatch.directive_lines({pack.id: _state()}, 1)
    text = "\n".join(lines)
    assert lines[0].startswith("# coreX virtual patches")
    assert f"id:{pack.rule_ids[0]}" in text
    assert "SecRuleUpdateActionById" not in text


def test_directive_lines_detect_mode():
    pack = vpatch.load_packs()[0]
    text = "\n".join(vpatch.directive_lines({pack.id: _state(mode="detect")}, 1))
    for rid in pack.rule_ids:
        assert f'SecRuleUpdateActionById {rid} "pass"' in text


def test_directive_lines_respects_excluded_listeners():
    pack = vpatch.load_packs()[0]
    states = {pack.id: _state(excluded_listener_ids=[7])}
    assert vpatch.directive_lines(states, 7) == []
    assert vpatch.directive_lines(states, 8) != []
    # The global fallback profile is not tied to a listener.
    assert vpatch.directive_lines(states, None) != []
