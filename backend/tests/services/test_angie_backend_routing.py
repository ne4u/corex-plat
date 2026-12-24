"""Uniform rewrite-phase compilation for the full backend-rule matrix."""

import re

import pytest
from app.models.proxy import BackendRule
from app.services import angie
from tests.factories import (
    make_backend,
    make_listener,
    make_rewrite,
    make_server,
    make_waf_rule,
)


def _listener_with_rule(
    db,
    *,
    rule_backend_name="routed",
    default_backend=True,
    bind_port=8081,
    **rule_fields,
):
    routed = make_backend(db, name=rule_backend_name)
    make_server(db, routed.id)
    default = None
    if default_backend:
        default = make_backend(db, name="default")
        make_server(db, default.id)
    listener = make_listener(db, backend=default, bind_port=bind_port)
    fields = {
        "listener_id": listener.id,
        "backend_id": routed.id,
        "name": "route",
        "priority": 1,
        "condition_type": "path",
        "operator": "beg",
        "value": "/",
        "enabled": True,
    }
    fields.update(rule_fields)
    rule = BackendRule(**fields)
    db.add(rule)
    db.flush()
    return listener, routed, rule


def test_path_eq_rule_compiles_to_rewrite_goto_and_named_location(db):
    """Rules for a whole host need none of this: see test_angie_sites.py."""
    _listener_with_rule(db, condition_type="path", operator="eq", value="/login")

    cfg = angie.generate_config(db)

    assert 'if ($uri ~* "^/login$")' in cfg
    assert "goto  @cx_br_1;" in cfg
    assert "location @cx_br_1" in cfg
    assert "proxy_pass  http://routed;" in cfg
    assert "proxy_pass  http://default;" in cfg


def test_header_rule_uses_normalized_http_variable(db):
    _listener_with_rule(
        db, condition_type="hdr", condition_name="X-Test",
        operator="sub", value="yes",
    )

    cfg = angie.generate_config(db)

    assert 'if ($http_x_test ~* "yes")' in cfg


def test_cookie_rule_extracts_bare_or_valued_cookie(db):
    _listener_with_rule(
        db, condition_type="cookie", condition_name="sess",
        operator="beg", value="abc",
    )

    cfg = angie.generate_config(db)

    assert '(?:^|;\\\\s*)sess(?:=([^;]*)|(?=;|$))' in cfg
    assert "set  $cx_br1_p1" not in cfg  # primary extraction is index 0
    assert "set  $cx_br1_p0 1;" in cfg
    assert 'if ($cx_br1_v0 ~* "^abc")' in cfg


def test_url_param_found_tracks_presence_including_bare_key(db):
    _listener_with_rule(
        db, condition_type="url_param", condition_name="debug", operator="found", value=None,
    )

    cfg = angie.generate_config(db)

    assert '(?:^|[&;])debug(?:=([^&;]*)|(?=[&;]|$))' in cfg
    assert "if ($cx_br1_p0 = 1)" in cfg


@pytest.mark.parametrize("operator, value, network, var", [
    ("eq", "192.0.2.10", "192.0.2.10/32", "$cx_src_192_0_2_10_32"),
    # As text, a network never matched any address.
    ("eq", "192.0.2.77/24", "192.0.2.0/24", "$cx_src_192_0_2_0_24"),
    ("beg", "10.0.0.0/8", "10.0.0.0/8", "$cx_src_10_0_0_0_8"),
    ("eq", "2001:DB8::/32", "2001:db8::/32", "$cx_src_2001_db8___32"),
])
def test_source_rule_matches_addresses_of_a_network(db, operator, value, network, var):
    _listener_with_rule(db, condition_type="src", operator=operator, value=value)

    cfg = re.sub(r"(?m)^\s+", "", angie.generate_config(db))

    assert f"geo {var} {{\ndefault  0;\n{network}  1;\n}}" in cfg
    assert f"if ({var}) {{" in cfg
    assert "if ($remote_addr" not in cfg


@pytest.mark.parametrize("operator, value, pattern", [("beg", "192.0.2.", "^192"), ("reg", "^192[.]", "^192[.]")])
def test_source_rule_can_be_about_the_text_of_an_address(db, operator, value, pattern):
    _listener_with_rule(db, condition_type="src", operator=operator, value=value)

    cfg = angie.generate_config(db)

    assert f'if ($remote_addr ~ "{pattern}' in cfg
    assert "geo $cx_src_" not in cfg


@pytest.mark.parametrize(
    ("operator", "value", "fragment"),
    [
        ("beg", "/api", '"^/api"'),
        ("end", ".jpg", '"\\\\.jpg$"'),
        ("sub", "admin", '"admin"'),
        ("eq", "/exact", '"^/exact$"'),
        ("dir", "/api/", '"(^|/)api(/|$)"'),
        ("reg", r"^/items/\d+$", r'"^/items/\\d+$"'),
        ("len", "8", '"^.{8}$"'),
    ],
)
def test_path_operators_compile_without_prefix_fallback(db, operator, value, fragment):
    _listener_with_rule(db, condition_type="path", operator=operator, value=value)

    cfg = angie.generate_config(db)

    assert fragment in cfg
    assert "location /api" not in cfg  # no legacy location-prefix routing


def test_compound_expression_uses_haproxy_and_before_or_precedence(db):
    _listener_with_rule(
        db,
        condition_type="hdr", condition_name="X-Test", operator="eq", value="yes",
        conditions=[
            {"condition_type": "path", "operator": "beg", "value": "/api", "join": "and"},
            {"condition_type": "url_param", "condition_name": "debug", "operator": "found", "join": "or"},
        ],
    )

    cfg = angie.generate_config(db)

    # (A and B) or C: every C=1 assignment plus A&B with C=0.
    assert '"^(?:0001|0011|0101|0110|0111)$"' in cfg


def test_five_condition_chain_compiles_all_bits(db):
    _listener_with_rule(
        db,
        condition_type="path", operator="beg", value="/",
        conditions=[
            {"condition_type": "host", "operator": "beg", "value": "a", "join": "and"},
            {"condition_type": "host", "operator": "beg", "value": "b", "join": "or"},
            {"condition_type": "path", "operator": "sub", "value": "x", "join": "and"},
            {"condition_type": "src", "operator": "beg", "value": "192.", "join": "or"},
        ],
    )

    cfg = angie.generate_config(db)

    assert 'set  $cx_br1_bits  "${cx_internal_path}${cx_br1_c0}${cx_br1_c1}${cx_br1_c2}${cx_br1_c3}${cx_br1_c4}";' in cfg
    assert re.search(r'"\^\(\?:[01|]{5,}\)\$"', cfg)


def test_first_rule_in_priority_order_wins_before_less_specific_rule(db):
    specific = make_backend(db, name="specific")
    make_server(db, specific.id)
    generic = make_backend(db, name="generic")
    make_server(db, generic.id)
    listener = make_listener(db, bind_port=8081)
    db.add_all([
        BackendRule(listener_id=listener.id, backend_id=generic.id, name="generic",
                    priority=20, condition_type="path", operator="beg", value="/", enabled=True),
        BackendRule(listener_id=listener.id, backend_id=specific.id, name="specific",
                    priority=10, condition_type="path", operator="beg", value="/api", enabled=True),
    ])
    db.flush()

    cfg = angie.generate_config(db)

    specific_goto = cfg.find("goto  @cx_br_2;")
    generic_goto = cfg.find("goto  @cx_br_1;")
    assert specific_goto != -1 and generic_goto != -1
    assert specific_goto < generic_goto


def test_invalid_direct_db_rule_fails_generation_closed(db):
    _listener_with_rule(db, operator="bogus", value="/")

    with pytest.raises(ValueError, match="unsupported operator"):
        angie.generate_config(db)


def test_uniform_restore_client_ip_moves_to_server_level(db):
    listener, routed, _ = _listener_with_rule(
        db, condition_type="src", operator="eq", value="192.0.2.10",
    )
    routed.restore_client_ip = True
    default = routed  # keep query simple; replace default below
    # Point the listener's default at a second uniformly-restoring backend.
    default = make_backend(db, name="default2")
    make_server(db, default.id)
    default.restore_client_ip = True
    listener.default_backend_id = default.id
    db.flush()

    cfg = angie.generate_config(db)

    assert cfg.count("real_ip_header  X-Forwarded-For;") == 1
    assert cfg.find("real_ip_header  X-Forwarded-For;") < cfg.find("goto  @cx_br_")
    assert "# restore_client_ip must precede rewrite-phase src routing" in cfg


def test_mixed_restore_client_ip_with_src_rule_is_rejected(db):
    listener, routed, _ = _listener_with_rule(
        db, condition_type="src", operator="eq", value="192.0.2.10",
    )
    routed.restore_client_ip = True
    # default backend created by the fixture remains restore_client_ip=False
    db.flush()

    with pytest.raises(ValueError, match="mixed restore_client_ip"):
        angie.generate_config(db)


def test_ungated_restore_client_ip_emits_realip_trusted_wildcards(db):
    listener, routed, _ = _listener_with_rule(
        db, condition_type="src", operator="eq", value="192.0.2.10",
    )
    routed.restore_client_ip = True
    default = make_backend(db, name="default3")
    make_server(db, default.id)
    default.restore_client_ip = True
    listener.default_backend_id = default.id
    db.flush()

    cfg = angie.generate_config(db)

    # nginx does not restore anything without a trusted source; preserve the
    # documented ungated HAProxy set-src behavior explicitly.
    assert "set_real_ip_from  0.0.0.0/0;" in cfg
    assert "set_real_ip_from  ::/0;" in cfg

def test_catchall_rule_cannot_steal_proxy_owned_acme_paths(db):
    _listener_with_rule(db, condition_type="path", operator="beg", value="/")

    cfg = angie.generate_config(db)

    assert "set  $cx_internal_path 0;" in cfg
    assert 'if ($uri ~ "^/\\\\.well-known/acme-challenge/")' in cfg
    # The one user-condition bit string is prefixed by internal=0, so an
    # internal-path request falls through to the ACME locations instead of
    # taking the catch-all backend `goto`.
    assert '"^(?:01)$"' in cfg


def test_path_rewrite_does_not_suppress_later_backend_rule_routing(db):
    listener, _, _ = _listener_with_rule(
        db, condition_type="path", operator="eq", value="/api",
    )
    make_rewrite(
        db, name="rewrite-to-api", listener_id=listener.id,
        source_regex="^/old", target="/api", type="path",
    )
    db.flush()

    cfg = angie.generate_config(db)
    rewrite_pos = cfg.find('rewrite ^ "/api";')
    bit_pos = cfg.find("set  $cx_br1_c0 0;")

    assert rewrite_pos != -1
    assert 'rewrite ^ "/api"  break' not in cfg
    assert 'rewrite ^ "/api" break' not in cfg
    # The route bit is still emitted after the rewrite, so `$uri` in the
    # condition observes the rewritten path in HAProxy request-phase order.
    assert rewrite_pos < bit_pos

def test_catchall_rule_cannot_steal_captcha_endpoints(db):
    listener, _, _ = _listener_with_rule(db, condition_type="path", operator="beg", value="/")
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    db.flush()

    cfg = angie.generate_config(db)

    assert 'if ($uri ~ "^/_cap/")' in cfg
    assert "location = /_cap/challenge" in cfg

