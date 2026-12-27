"""Verdict-cache / shared-ban xngin emit for the policy agent group."""

from app.services import angie
from tests.factories import make_backend, make_listener, make_server


def test_http_emits_verdict_cache_zone_and_shared_bans(db):
    backend = make_backend(db, name="cache_be")
    make_server(db, backend.id)
    listeners = [make_listener(db, backend=backend, name=f"cache_in{n}", bind_port=8080 + n) for n in range(2)]
    db.flush()

    cfg = angie.generate_config(db)

    assert "xngin_cache_zone  0cx_policy_verdicts:8m;" in cfg
    assert "xngin_ip_bans     shared:0cx_xngin_bans:1m;" in cfg
    assert "xngin_ja4_bans    shared:0cx_xngin_bans:1m;" in cfg
    # What one listener refuses must not be the answer of another one.
    for listener in listeners:
        assert f'xngin_cache_key  "$binary_remote_addr:{listener.id}";' in cfg
    assert "xngin_agent_group policy" in cfg
