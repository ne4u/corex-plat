import json

import pytest

"""Tests for the response transform service layer."""

from app.schemas.resp_transform import (
    ResponseTransformCreate,
    ResponseTransformUpdate,
    ResponseTransformValidateRequest,
)
from app.services import resp_transform as rt_svc
from app.services.resp_transform import (
    create_response_transform,
    delete_response_transform,
    get_response_transform,
    list_response_transforms,
    reorder_response_transforms,
    update_response_transform,
    validate_response_transform,
)
from tests.factories import make_backend, make_response_transform, make_server


def test_create_and_get(db):
    t_in = ResponseTransformCreate(
        name="rt_svc_create",
        transform_type="replace",
        find_regex="foo",
        replace_string="bar",
    )
    obj = create_response_transform(db, t_in)
    assert obj.id > 0
    fetched = get_response_transform(db, obj.id)
    assert fetched is not None
    assert fetched.name == "rt_svc_create"


def test_list_ordered_by_priority(db):
    make_response_transform(db, name="rt_p1", transform_type="replace", find_regex="a", replace_string="b", priority=1)
    make_response_transform(db, name="rt_p0", transform_type="replace", find_regex="c", replace_string="d", priority=0)
    items = list_response_transforms(db)
    assert items[0].priority <= items[1].priority


def test_update(db):
    rt = make_response_transform(db, name="rt_upd", transform_type="replace", find_regex="old", replace_string="old")
    t_in = ResponseTransformUpdate(replace_string="new_value")
    updated = update_response_transform(db, rt.id, t_in)
    assert updated is not None
    assert updated.replace_string == "new_value"


def test_update_not_found(db):
    t_in = ResponseTransformUpdate(replace_string="x")
    assert update_response_transform(db, 99999, t_in) is None


def test_delete(db):
    rt = make_response_transform(db, name="rt_del", transform_type="replace", find_regex="a", replace_string="b")
    assert delete_response_transform(db, rt.id) is True
    assert get_response_transform(db, rt.id) is None


def test_delete_not_found(db):
    assert delete_response_transform(db, 99999) is False


def test_reorder(db):
    rt1 = make_response_transform(
        db, name="rt_r1", transform_type="replace", find_regex="a", replace_string="b", priority=0
    )
    rt2 = make_response_transform(
        db, name="rt_r2", transform_type="replace", find_regex="c", replace_string="d", priority=1
    )
    reorder_response_transforms(db, [rt2.id, rt1.id])
    db.expire_all()
    assert get_response_transform(db, rt2.id).priority == 0
    assert get_response_transform(db, rt1.id).priority == 1


def test_validate_response_transform_valid():
    req = ResponseTransformValidateRequest(
        transform_type="replace",
        find_regex="foo",
        replace_string="bar",
    )
    valid, error = validate_response_transform(req)
    assert valid is True
    assert error is None


def test_validate_response_transform_invalid_regex():
    req = ResponseTransformValidateRequest(
        transform_type="replace",
        find_regex="[bad",
        replace_string="bar",
    )
    valid, error = validate_response_transform(req)
    assert valid is False
    assert error is not None


def test_validate_response_transform_missing_fields():
    req = ResponseTransformValidateRequest(
        transform_type="replace",
        find_regex=None,
        replace_string="bar",
    )
    valid, error = validate_response_transform(req)
    assert valid is False


def test_backends_with_transforms_scoped(db):
    be_a = make_backend(db, name="be_a")
    make_server(db, be_a.id)
    be_b = make_backend(db, name="be_b")
    make_server(db, be_b.id)
    make_response_transform(
        db, name="rt_a", backend_id=be_a.id, transform_type="replace", find_regex="x", replace_string="y"
    )
    ids = rt_svc.backends_with_transforms(db)
    assert be_a.id in ids
    assert be_b.id not in ids


def test_backends_with_transforms_via_ids(db):
    be_a = make_backend(db, name="be_a")
    make_server(db, be_a.id)
    be_b = make_backend(db, name="be_b")
    make_server(db, be_b.id)
    make_response_transform(
        db, name="rt_both", backend_ids=[be_a.id, be_b.id], transform_type="replace", find_regex="x", replace_string="y"
    )
    ids = rt_svc.backends_with_transforms(db)
    assert be_a.id in ids
    assert be_b.id in ids


def test_backends_with_transforms_disabled_excluded(db):
    be_a = make_backend(db, name="be_a")
    make_server(db, be_a.id)
    make_response_transform(
        db,
        name="rt_dis",
        backend_id=be_a.id,
        transform_type="replace",
        find_regex="x",
        replace_string="y",
        enabled=False,
    )
    ids = rt_svc.backends_with_transforms(db)
    assert be_a.id not in ids


def test_matches_backend_any_with_scoped_rule(db):
    be_a = make_backend(db, name="be_a")
    make_server(db, be_a.id)
    be_b = make_backend(db, name="be_b")
    make_server(db, be_b.id)
    make_response_transform(
        db, name="rt_a", backend_id=be_a.id, transform_type="replace", find_regex="x", replace_string="y"
    )
    assert rt_svc._matches_backend_any(db, be_a) is True
    assert rt_svc._matches_backend_any(db, be_b) is False


def test_matches_backend_any_global_rule(db):
    be_a = make_backend(db, name="be_a")
    make_server(db, be_a.id)
    make_response_transform(db, name="rt_global", transform_type="replace", find_regex="x", replace_string="y")
    assert rt_svc._matches_backend_any(db, be_a) is True


def test_matches_backend_any_no_rules(db):
    be_a = make_backend(db, name="be_a")
    make_server(db, be_a.id)
    assert rt_svc._matches_backend_any(db, be_a) is False


def test_rule_to_dict_replace(db):
    rt = make_response_transform(
        db,
        name="rt_dict",
        transform_type="replace",
        find_regex="foo",
        replace_string="bar",
        content_types="text/html, application/json",
        max_body_size=2048,
    )
    d = rt_svc._rule_to_dict(rt)
    assert d["transform_type"] == "replace"
    assert d["find_regex"] == "foo"
    assert d["replace_string"] == "bar"
    assert d["content_types"] == ["text/html", "application/json"]
    assert d["max_body_size"] == 2048


def test_rule_to_dict_mask(db):
    rt = make_response_transform(
        db,
        name="rt_dict_mask",
        transform_type="mask",
        mask_mode="detector",
        detector="email",
        token_mode="tokenize",
        token_prefix="TOK_",
        token_ttl=1800,
    )
    d = rt_svc._rule_to_dict(rt)
    assert d["transform_type"] == "mask"
    assert d["mask_mode"] == "detector"
    assert d["detector"] == "email"
    assert d["token_mode"] == "tokenize"
    assert d["token_prefix"] == "TOK_"
    assert d["token_ttl"] == 1800


def _baseline_configs(db, tmp_path, monkeypatch):
    """Point config paths at tmp_path and write .applied baselines for every
    generated config so get_config_status starts False. Only resp-transform
    edits can subsequently move it."""
    import os

    from app.core.config import get_settings
    from app.services import haproxy
    from app.services.settings import set_setting

    s = get_settings()
    rt_dir = tmp_path / "resp-transform"
    rt_dir.mkdir()
    lists_dir = tmp_path / "lists"
    lists_dir.mkdir()
    monkeypatch.setattr(s, "RESP_TRANSFORM_DIR", str(rt_dir))
    monkeypatch.setattr(s, "SECURITY_LISTS_DIR", str(lists_dir))
    monkeypatch.setattr(s, "HAPROXY_CONFIG_PATH", str(tmp_path / "haproxy.cfg"))
    monkeypatch.setattr(s, "CORAZA_SPOA_ENABLED", False)
    monkeypatch.setattr(s, "MCP_GATEWAY_ENABLED", False)
    # Enable the resp_transform filter so the backend filter line is stable.
    set_setting(db, "resp_transform_enabled", "true")

    cfg_path = str(tmp_path / "haproxy.cfg")
    baseline = haproxy.generate_config(db)
    with open(cfg_path, "w") as f:
        f.write(baseline)
    with open(f"{cfg_path}.applied", "w") as f:
        f.write(baseline)

    # Risk rules data file baseline (if risk scoring is importable).
    try:
        from app.services.risk_scoring import _risk_rules_data_path, generate_risk_rules_data

        rrd_path = _risk_rules_data_path()
        rrd = generate_risk_rules_data(db)
        os.makedirs(os.path.dirname(rrd_path), exist_ok=True)
        with open(rrd_path, "w") as f:
            f.write(rrd)
        with open(f"{rrd_path}.applied", "w") as f:
            f.write(rrd)
    except Exception:
        pass


@pytest.mark.skip(reason="tests the removed HAProxy/Varnish/Lua emitters — superseded by angie.py + the policy-agent bundle; kept for port reference (see docs/parity.md)")
def test_config_status_detects_resp_transform_edit(db, tmp_path, monkeypatch):
    """Editing a ResponseTransform should make get_config_status report unapplied
    changes (the change banner appears) even when haproxy.cfg itself is unchanged."""
    from app.services.config import get_config_status
    from app.services.resp_transform import write_resp_transform_files

    be = make_backend(db, name="be_rt")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt1",
        backend_id=be.id,
        transform_type="replace",
        find_regex="foo",
        replace_string="bar",
    )

    _baseline_configs(db, tmp_path, monkeypatch)

    # Apply: writes the per-backend JSON → status should be False.
    write_resp_transform_files(db)
    assert get_config_status(db) is False

    # Edit the transform's replace_string. haproxy.cfg is unchanged (the filter
    # line is identical) — only the JSON config content changes. The banner
    # must still appear.
    rt = rt_svc.list_response_transforms(db)[0]
    rt_svc.update_response_transform(db, rt.id, ResponseTransformUpdate(replace_string="baz"))
    assert get_config_status(db) is True

    # Re-apply → status back to False.
    write_resp_transform_files(db)
    assert get_config_status(db) is False


@pytest.mark.skip(reason="tests the removed HAProxy/Varnish/Lua emitters — superseded by angie.py + the policy-agent bundle; kept for port reference (see docs/parity.md)")
def test_config_status_detects_resp_transform_add(db, tmp_path, monkeypatch):
    """Adding a ResponseTransform to a backend that already had one (so the
    filter line is already present) must trigger the banner via the JSON diff."""
    from app.services.config import get_config_status
    from app.services.resp_transform import write_resp_transform_files

    be = make_backend(db, name="be_rt2")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt1",
        backend_id=be.id,
        transform_type="replace",
        find_regex="foo",
        replace_string="bar",
    )

    _baseline_configs(db, tmp_path, monkeypatch)
    write_resp_transform_files(db)
    assert get_config_status(db) is False

    # Add a second transform to the same backend. haproxy.cfg's filter line is
    # unchanged; only the JSON rules array grows.
    make_response_transform(
        db,
        name="rt2",
        backend_id=be.id,
        transform_type="replace",
        find_regex="a",
        replace_string="b",
        priority=1,
    )
    assert get_config_status(db) is True

    write_resp_transform_files(db)
    assert get_config_status(db) is False


@pytest.mark.skip(reason="tests the removed HAProxy/Varnish/Lua emitters — superseded by angie.py + the policy-agent bundle; kept for port reference (see docs/parity.md)")
def test_config_status_detects_resp_transform_delete(db, tmp_path, monkeypatch):
    """Deleting a ResponseTransform must trigger the banner (orphan/stale detection)."""
    from app.services.config import get_config_status
    from app.services.resp_transform import write_resp_transform_files

    be = make_backend(db, name="be_rt3")
    make_server(db, be.id)
    rt = make_response_transform(
        db,
        name="rt1",
        backend_id=be.id,
        transform_type="replace",
        find_regex="foo",
        replace_string="bar",
    )

    _baseline_configs(db, tmp_path, monkeypatch)
    write_resp_transform_files(db)
    assert get_config_status(db) is False

    rt_svc.delete_response_transform(db, rt.id)
    # The on-disk JSON still holds the old rule (stale) → generated is empty → diff.
    assert get_config_status(db) is True


def test_generate_resp_transform_file_contents_matches_write(db, tmp_path, monkeypatch):
    """generate_resp_transform_file_contents must produce identical text to what
    write_resp_transform_files writes to disk."""
    import json
    import os

    from app.core.config import get_settings
    from app.services.resp_transform import (
        generate_resp_transform_file_contents,
        write_resp_transform_files,
    )

    s = get_settings()
    rt_dir = tmp_path / "resp-transform"
    rt_dir.mkdir()
    monkeypatch.setattr(s, "RESP_TRANSFORM_DIR", str(rt_dir))

    be = make_backend(db, name="be_match")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt1",
        backend_id=be.id,
        transform_type="replace",
        find_regex="foo",
        replace_string="bar",
    )

    generated = generate_resp_transform_file_contents(db)
    assert "be_match.json" in generated
    # Round-trip: the generated text is valid JSON with a rules array.
    parsed = json.loads(generated["be_match.json"])
    assert parsed["rules"][0]["replace_string"] == "bar"

    write_resp_transform_files(db)
    with open(os.path.join(str(rt_dir), "be_match.json")) as f:
        on_disk = f.read()
    assert on_disk == generated["be_match.json"]


# ---------------------------------------------------------------------------
# detokenize_query — query-string detokenization config
# ---------------------------------------------------------------------------


def test_rule_to_dict_includes_detokenize_query(db):
    """_rule_to_dict includes detokenize_query when True."""
    rt = make_response_transform(
        db,
        name="rt_detok",
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=True,
    )
    d = rt_svc._rule_to_dict(rt)
    assert d["detokenize_query"] is True


def test_rule_to_dict_omits_detokenize_query_when_false(db):
    """_rule_to_dict does not include detokenize_query when False (default)."""
    rt = make_response_transform(
        db,
        name="rt_no_detok",
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=False,
    )
    d = rt_svc._rule_to_dict(rt)
    assert "detokenize_query" not in d


def test_build_query_detok_config_includes_enabled_mask_rules(db):
    """_build_query_detok_config includes enabled mask rules with detokenize_query=True."""
    be = make_backend(db, name="be_detok")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt_detok_on",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=True,
    )
    config = rt_svc._build_query_detok_config(db)
    assert len(config["rules"]) == 1
    assert config["rules"][0]["token_prefix"] == "SSN_"
    assert config["rules"][0]["token_mode"] == "tokenize"


def test_build_query_detok_config_excludes_detokenize_query_false(db):
    """_build_query_detok_config excludes mask rules with detokenize_query=False."""
    be = make_backend(db, name="be_no_detok")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt_detok_off",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=False,
    )
    config = rt_svc._build_query_detok_config(db)
    assert len(config["rules"]) == 0


def test_build_query_detok_config_excludes_non_mask_rules(db):
    """_build_query_detok_config excludes replace/inject rules even with detokenize_query=True."""
    be = make_backend(db, name="be_replace_detok")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt_replace_detok",
        backend_id=be.id,
        transform_type="replace",
        find_regex="foo",
        replace_string="bar",
        detokenize_query=True,
    )
    config = rt_svc._build_query_detok_config(db)
    assert len(config["rules"]) == 0


def test_build_query_detok_config_excludes_disabled(db):
    """_build_query_detok_config excludes disabled mask rules."""
    be = make_backend(db, name="be_disabled_detok")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt_disabled_detok",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=True,
        enabled=False,
    )
    config = rt_svc._build_query_detok_config(db)
    assert len(config["rules"]) == 0


def test_build_query_detok_config_mixed_modes(db):
    """_build_query_detok_config includes both tokenize and encrypt mode rules."""
    be = make_backend(db, name="be_mixed")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt_tok",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=True,
    )
    make_response_transform(
        db,
        name="rt_enc",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="credit_card",
        token_mode="encrypt",
        token_prefix="ENC_",
        encrypt_key_env="RESP_TRANSFORM_KEY",
        detokenize_query=True,
    )
    config = rt_svc._build_query_detok_config(db)
    assert len(config["rules"]) == 2
    prefixes = {r["token_prefix"] for r in config["rules"]}
    assert prefixes == {"SSN_", "ENC_"}


def test_write_query_detokenize_config_writes_file(db, tmp_path, monkeypatch):
    """write_query_detokenize_config writes the global JSON config file."""
    import json
    import os

    from app.core.config import get_settings

    s = get_settings()
    rt_dir = tmp_path / "resp-transform"
    rt_dir.mkdir()
    monkeypatch.setattr(s, "RESP_TRANSFORM_DIR", str(rt_dir))

    be = make_backend(db, name="be_write_detok")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt_write_detok",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=True,
    )
    result = rt_svc.write_query_detokenize_config(db)
    assert result["rule_count"] == 1

    filepath = os.path.join(str(rt_dir), "query_detokenize.json")
    with open(filepath) as f:
        config = json.load(f)
    assert len(config["rules"]) == 1
    assert config["rules"][0]["token_prefix"] == "SSN_"


def test_mask_detokenize_prefixes_for_backend_scoped(db):
    """_mask_detokenize_prefixes_for_backend returns prefixes only for matching backends."""
    be_a = make_backend(db, name="be_detok_a")
    make_server(db, be_a.id)
    be_b = make_backend(db, name="be_detok_b")
    make_server(db, be_b.id)
    make_response_transform(
        db,
        name="rt_detok_a",
        backend_id=be_a.id,
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=True,
    )
    assert rt_svc._mask_detokenize_prefixes_for_backend(db, be_a) == ["SSN_"]
    assert rt_svc._mask_detokenize_prefixes_for_backend(db, be_b) == []


def test_mask_detokenize_prefixes_for_backend_multiple(db):
    """_mask_detokenize_prefixes_for_backend returns multiple prefixes when multiple rules apply."""
    be = make_backend(db, name="be_multi_detok")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt_ssn",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=True,
    )
    make_response_transform(
        db,
        name="rt_cc",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="credit_card",
        token_mode="encrypt",
        token_prefix="ENC_",
        encrypt_key_env="RESP_TRANSFORM_KEY",
        detokenize_query=True,
    )
    prefixes = rt_svc._mask_detokenize_prefixes_for_backend(db, be)
    assert set(prefixes) == {"SSN_", "ENC_"}


def test_generate_resp_transform_file_contents_includes_query_detokenize(db, tmp_path, monkeypatch):
    """generate_resp_transform_file_contents includes query_detokenize.json."""
    import json

    from app.core.config import get_settings

    s = get_settings()
    rt_dir = tmp_path / "resp-transform"
    rt_dir.mkdir()
    monkeypatch.setattr(s, "RESP_TRANSFORM_DIR", str(rt_dir))

    be = make_backend(db, name="be_gen_detok")
    make_server(db, be.id)
    make_response_transform(
        db,
        name="rt_gen_detok",
        backend_id=be.id,
        transform_type="mask",
        mask_mode="detector",
        detector="ssn",
        token_mode="tokenize",
        token_prefix="SSN_",
        token_ttl=3600,
        detokenize_query=True,
    )
    generated = rt_svc.generate_resp_transform_file_contents(db)
    assert "query_detokenize.json" in generated
    parsed = json.loads(generated["query_detokenize.json"])
    assert len(parsed["rules"]) == 1
    assert parsed["rules"][0]["token_prefix"] == "SSN_"


# ---------------------------------------------------------------------------
# Masks
# ---------------------------------------------------------------------------

_MASK = {"transform_type": "mask", "mask_mode": "detector", "detector": "email"}


@pytest.mark.parametrize("mode", ["hide", "partial", "tokenize", "encrypt"])
def test_a_mask_needs_nothing_but_its_mode(mode):
    assert validate_response_transform(ResponseTransformValidateRequest(**_MASK, token_mode=mode)) == (True, None)


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"token_mode": "blur"}, "token_mode must be one of"),
        ({"token_mode": "tokenize", "token_ttl": 0}, "token_ttl must be more than 0"),
        ({"token_mode": "tokenize", "token_prefix": "a b"}, "token_prefix needs"),
        ({"token_mode": "hide", "mask_mode": "regex"}, "requires find_regex"),
        # Python knows these, the agent does not.
        ({"token_mode": "hide", "mask_mode": "regex", "find_regex": "(?=x)y"}, "lookahead"),
        ({"token_mode": "hide", "mask_mode": "regex", "find_regex": r"(a)\1"}, "backreferences"),
    ],
)
def test_what_is_wrong_with_a_mask(change, problem):
    valid, error = validate_response_transform(ResponseTransformValidateRequest(**{**_MASK, **change}))
    assert not valid
    assert problem in error
    assert not error.startswith("Value error")


def test_an_update_is_checked_together_with_the_rest(db):
    rt = make_response_transform(db, name="m", find_regex="(?=x)y", replace_string="z")
    # Its pattern never worked, and still it can be switched off.
    assert update_response_transform(db, rt.id, ResponseTransformUpdate(enabled=False)).enabled is False
    with pytest.raises(ValueError, match="lookahead"):
        update_response_transform(db, rt.id, ResponseTransformUpdate(replace_string="a"))
    with pytest.raises(ValueError, match="inject_string"):
        update_response_transform(db, rt.id, ResponseTransformUpdate(transform_type="inject", find_regex="y"))
    assert update_response_transform(db, rt.id, ResponseTransformUpdate(find_regex="y")).find_regex == "y"


@pytest.mark.parametrize("size", [-1, 0, 16 * 1024 * 1024 + 1])
def test_a_size_that_the_gateway_cannot_keep_is_refused(db, size):
    rule = {"name": "a", "transform_type": "replace", "find_regex": "a", "replace_string": "b"}
    with pytest.raises(ValueError, match="max_body_size must be from 1 to 16777216 bytes"):
        ResponseTransformCreate(**rule, max_body_size=size)
    with pytest.raises(ValueError, match="max_body_size must be"):
        ResponseTransformUpdate(max_body_size=size)
    assert ResponseTransformCreate(**rule, max_body_size=16 * 1024 * 1024).max_body_size == 16 * 1024 * 1024


@pytest.mark.parametrize(("size", "sent"), [(-1, 1048576), (0, 1048576), (50 * 1024 * 1024, 16 * 1024 * 1024)])
def test_the_agent_gets_a_size_that_it_can_read(db, size, sent):
    """From a rule that was saved before sizes were checked."""
    make_response_transform(db, name="old", find_regex="a", replace_string="b", max_body_size=size)
    assert _bundle(db)["rules"][0]["max_body_size"] == sent
    assert "max_body_size" in rt_svc.list_response_transforms(db)[0].problem


def test_names_are_unique_and_not_blank(db):
    make_response_transform(db, name="one", find_regex="a", replace_string="b")
    two = make_response_transform(db, name="two", find_regex="a", replace_string="b")
    new = {"transform_type": "replace", "find_regex": "a", "replace_string": "b"}
    for name, problem in ((" one ", "already exists"), ("  ", "required")):
        with pytest.raises(ValueError, match=problem):
            create_response_transform(db, ResponseTransformCreate(name=name, **new))
        with pytest.raises(ValueError, match=problem):
            update_response_transform(db, two.id, ResponseTransformUpdate(name=name))
    assert update_response_transform(db, two.id, ResponseTransformUpdate(name=" two ")).name == "two"


def _bundle(db):
    from app.services.policy_agent import generate_bundle

    return json.loads(generate_bundle(db))["resp_transform"]


def test_the_agent_gets_a_key_when_a_rule_needs_one(db):
    from app.services.policy_agent import redact_bundle_text

    rt = make_response_transform(db, name="mails", transform_type="mask", token_mode="partial", detector="email")
    section = _bundle(db)
    assert "mask_key" not in section
    assert section["rules"][0]["name"] == "mails"
    rt.token_mode = "encrypt"
    db.flush()
    section = _bundle(db)
    assert len(section["mask_key"].encode()) == 32
    assert section["mask_key"] == _bundle(db)["mask_key"]
    assert section["mask_key"] not in redact_bundle_text(json.dumps(section))
    rt.enabled = False
    db.flush()
    assert "mask_key" not in _bundle(db)


def _config(db, backend, **transform):
    from app.services import angie
    from app.services.settings import set_setting
    from tests.factories import make_listener

    set_setting(db, "resp_transform_enabled", "true")
    make_listener(db, name="l", backend=backend, bind_port=8080)
    make_response_transform(db, **transform)
    return angie.generate_config(db)


@pytest.mark.parametrize(
    ("size", "limit"),
    [(1048576, "1m"), (1000, "1m"), (5_000_000, "5000000"), (10**9, str(16 * 1024 * 1024))],
)
def test_the_gateway_holds_as_much_as_the_largest_rule_needs(db, size, limit):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    cfg = _config(db, backend, name="r", find_regex="a", replace_string="b", max_body_size=size)
    assert f"xngin_res_body_max  {limit};" in cfg


def test_a_rule_of_another_backend_does_not_raise_the_limit(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    make_response_transform(db, name="small", find_regex="a", replace_string="b", backend_ids=[backend.id])
    other = make_backend(db, name="other")
    cfg = _config(db, backend, name="r", find_regex="a", replace_string="b", max_body_size=5_000_000, backend_ids=[other.id])
    assert "xngin_res_body_max  1m;" in cfg


@pytest.mark.parametrize(("mode", "reads"), [("hide", False), ("partial", False), ("encrypt", True), (None, True)])
def test_only_tokens_need_the_request_body(db, mode, reads):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    cfg = _config(db, backend, name="m", transform_type="mask", mask_mode="detector", detector="ip", token_mode=mode)
    assert "xngin_response  on;" in cfg
    assert ("xngin_body_inspect  on;" in cfg) is reads


def test_preview_asks_the_agent(monkeypatch):
    import httpx
    from app.schemas.resp_transform import ResponseTransformPreviewRequest

    sent = {}

    def post(url, json, headers, timeout):
        sent.update(json, url=url)
        return httpx.Response(200, json={"status": "ok", "text": "j***@example.com"}, request=httpx.Request("POST", url))

    monkeypatch.setattr(rt_svc, "debug_auth_headers", dict)
    monkeypatch.setattr(rt_svc.httpx, "post", post)
    req = ResponseTransformPreviewRequest(**_MASK, token_mode="partial", text="jane@example.com", content_type="text/html")
    assert rt_svc.preview_response_transform(req).text == "j***@example.com"
    assert sent["url"].endswith("/debug/transforms/preview")
    assert (sent["text"], sent["content_type"]) == ("jane@example.com", "text/html")
    assert sent["rule"]["token_mode"] == "partial"
    assert sent["rule"]["max_body_size"] > 0

    # An agent from before has no such address.
    monkeypatch.setattr(
        rt_svc.httpx, "post", lambda url, **_: httpx.Response(404, json={}, request=httpx.Request("POST", url))
    )
    assert rt_svc.preview_response_transform(req).available is False
    # What is wrong is known without the agent.
    bad = ResponseTransformPreviewRequest(transform_type="replace", find_regex="(", replace_string="", text="a")
    assert "Invalid regex" in rt_svc.preview_response_transform(bad).error
