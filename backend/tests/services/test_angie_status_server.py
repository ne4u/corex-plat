"""Internal :8404 status server: monitoring polls must not reach the access log."""

import re

from app.services import angie


def _location(block: str, path: str) -> str:
    match = re.search(rf"location {re.escape(path)} \{{(.*?)\}}", block, re.S)
    assert match, f"missing location {path}"
    return match.group(1)


def test_status_server_monitoring_locations_disable_access_log(db):
    block = angie.generate_status_server(angie._GenCtx(db), db)

    for path in ("/status/", "/prometheus", "/healthz"):
        assert "access_log  off;" in _location(block, path)


def test_generated_config_includes_unlogged_status_server(db):
    cfg = angie.generate_config(db)
    ctx = angie._GenCtx(db)
    # The status server is emitted inside http { }, so every line is indented once.
    status = angie.generate_status_server(ctx, db)

    assert angie._indent(status) in cfg
