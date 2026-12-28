import pytest
from app.services.waf_signatures import CRS_PHASES, has_signatures, signature_problem
from tests.factories import make_backend, make_listener, make_waf_rule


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
    assert signature_problem(text, CRS_PHASES) is None


def test_block_beside_the_crs():
    late = 'SecRule ARGS "@rx evil" "id:1,phase:2,block,msg:\'no, block\'"'
    assert signature_problem(late) is None
    assert "deny" in signature_problem(late, CRS_PHASES)
    # The CRS sums up in phase 2 what phase 1 added.
    early = 'SecRule ARGS "@rx evil" "id:1,phase:1,block,setvar:\'tx.inbound_anomaly_score_pl1=+5\'"'
    assert signature_problem(early, CRS_PHASES) is None
    assert signature_problem(early.replace("phase:1", "phase:2"), CRS_PHASES)
    assert signature_problem('SecRule ARGS "@rx evil" "id:1,phase:2,deny,msg:\'a, block, b\'"', CRS_PHASES) is None


def test_block_does_what_the_signatures_say_themselves():
    rule = 'SecRule ARGS "@rx evil" "id:1,phase:2,block"'
    assert signature_problem(f'SecDefaultAction "phase:2,log,deny,status:403"\n{rule}', CRS_PHASES) is None
    for other in ("phase:1,log,deny", "phase:2,log,pass"):
        assert "deny" in signature_problem(f'SecDefaultAction "{other}"\n{rule}', CRS_PHASES)
    assert "deny" in signature_problem(f'{rule}\nSecDefaultAction "phase:2,deny"', CRS_PHASES)


BLOCK = 'SecRule ARGS "@rx evil" "id:1,phase:2,block"'


def test_block_beside_the_crs_of_another_policy(client, db):
    """They share a listener, and the CRS says for all of it what "block" does."""
    pool = make_backend(db)
    web, api = make_listener(db, backend=pool, name="web"), make_listener(db, backend=pool, name="api", bind_port=8444)
    own = make_waf_rule(db, name="own", rule_set="custom", sec_rules=BLOCK, listener_id=web.id)
    crs = make_waf_rule(db, name="company", rule_set="crs", listener_id=api.id)

    def named():
        return next(r["signature_problem"] for r in client.get("/api/v1/waf-rules").json() if r["name"] == "own")

    assert named() is None
    for listener_id, enabled, there in ((None, True, True), (web.id, True, True), (None, False, False)):
        crs.listener_id, crs.enabled = listener_id, enabled
        db.commit()
        assert ("deny" in (named() or "")) is there, (listener_id, enabled)
    crs.enabled = True
    db.commit()
    # It works on other listeners, or once the other policy is gone, so it can be saved.
    assert client.put(f"/api/v1/waf-rules/{own.id}", json={"sec_rules": BLOCK + "\n# mine"}).status_code == 200
    assert client.put(f"/api/v1/waf-rules/{own.id}", json={"rule_set": "crs"}).status_code == 400


def test_block_in_a_downloaded_rule_set_beside_the_crs(client, db, tmp_path, monkeypatch):
    from app.services import rule_set_downloader

    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    listener = make_listener(db, backend=make_backend(db))
    feed = make_waf_rule(db, name="feed", rule_set="remote", rule_set_url="https://example.com/a", listener_id=listener.id)
    (tmp_path / f"policy.{feed.id}.conf").write_text(BLOCK)
    assert client.get("/api/v1/waf-rules").json()[0]["signature_problem"] is None
    make_waf_rule(db, name="company", rule_set="crs")
    assert "deny" in client.get("/api/v1/waf-rules").json()[0]["signature_problem"]


def test_what_is_a_rule_set():
    assert has_signatures('# mine\nSecRule\tARGS "@rx evil" "id:1,phase:2,deny"')
    assert not has_signatures("")
    assert not has_signatures("# SecRule ARGS\n\n")
    assert not has_signatures("<html><p>SecRule is not found</p></html>")
