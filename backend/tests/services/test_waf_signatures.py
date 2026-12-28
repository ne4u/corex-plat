import pytest
from app.services.waf_signatures import has_signatures, signature_problem


@pytest.mark.parametrize(("text", "reason"), [
    ('SecRulle ARGS "@rx evil" "id:1,phase:2,deny"', "SecRulle"),
    ('SecRule ARGS "@rx (?=evil)evil" "id:1,phase:2,deny"', "look ahead"),
    ('SecRule ARGS "!@rx (?<!a)b" "id:1,phase:2,deny"', "look ahead"),
    ('SecRule ARGS "(a)\\1" "id:1,phase:2,deny"', "refer back"),
    ('SecRule ARGS "a{b" "id:1,phase:2,deny"', "write \\{"),
    ('SecRule ARGS "@rx a{b" "id:1,phase:2,deny"', "write \\{"),
    ('SecRule ARGS \\\n  "@rx (?!x)y" \\\n  "id:1,phase:2,deny"', "look ahead"),
])
def test_signatures_that_never_match_are_named(text, reason):
    assert reason in signature_problem(text)


@pytest.mark.parametrize("text", [
    None, "", "# SecRulle is only a comment\n",
    'SecRule\tARGS "@rx evil" "id:1,phase:2,deny"',
    'SecRule ARGS "@pm (?= {" "id:1,phase:2,deny"',
    'SecRule ARGS "@rx [(?=]+\\(\\?=x{2,5}\\x{e2}[\\1]" "id:1,phase:2,deny"',
    'SecRule ARGS "@rx ^(?:\\?+|[a*+]+)$" "id:1,phase:2,deny"',
    'SecMarker END\nSecAction "id:2,phase:1,pass,nolog"',
])
def test_signatures_that_work_are_left_alone(text):
    assert signature_problem(text, beside_crs=True) is None


def test_block_beside_the_crs():
    late = 'SecRule ARGS "@rx evil" "id:1,phase:2,block,msg:\'no, block\'"'
    assert signature_problem(late) is None
    assert "deny" in signature_problem(late, beside_crs=True)
    # The CRS sums up in phase 2 what phase 1 added.
    early = 'SecRule ARGS "@rx evil" "id:1,phase:1,block,setvar:\'tx.inbound_anomaly_score_pl1=+5\'"'
    assert signature_problem(early, beside_crs=True) is None
    assert signature_problem(early.replace("phase:1", "phase:2"), beside_crs=True)
    assert signature_problem('SecRule ARGS "@rx evil" "id:1,phase:2,deny,msg:\'a, block, b\'"', beside_crs=True) is None


def test_what_is_a_rule_set():
    assert has_signatures('# mine\nSecRule\tARGS "@rx evil" "id:1,phase:2,deny"')
    assert not has_signatures("")
    assert not has_signatures("# SecRule ARGS\n\n")
    assert not has_signatures("<html><p>SecRule is not found</p></html>")
