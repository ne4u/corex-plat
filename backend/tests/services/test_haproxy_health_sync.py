"""HAProxy health sync patches `down` on server lines that have no semicolon."""

from app.services import health_sync


HAPROXY_CFG = """\
backend stream_pool
    mode tcp
    server origin 10.1.1.16:8080 check
"""


def test_haproxy_marks_a_failed_server_down(monkeypatch):
    monkeypatch.setattr(health_sync, "is_haproxy", lambda db=None: True)
    check = {
        "backend": "stream_pool",
        "server_name": "origin",
        "upstream": None,
        "peer": "10.1.1.16:8080",
        "address": "10.1.1.16",
        "port": 8080,
    }
    patched = health_sync.apply_health_down_flags(HAPROXY_CFG, [check], {"stream_pool/origin"})
    assert "server origin 10.1.1.16:8080 check down" in patched
    cleared = health_sync.apply_health_down_flags(patched, [check], set())
    assert " down" not in cleared
