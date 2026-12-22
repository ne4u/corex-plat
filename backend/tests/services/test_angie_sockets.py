"""Unix sockets that Angie listens on.

A killed Angie leaves them behind in the /run/xngin volume, and refuses to
start as long as they are there. angie/entrypoint.sh clears them first.
"""

import re
from fnmatch import fnmatch
from pathlib import Path

from app.core.config import get_settings
from app.services import angie
from app.services.page_protect import update_page_protect_settings
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server

ENTRYPOINT = Path(__file__).resolve().parents[3] / "angie" / "entrypoint.sh"


def _cleared_before_start() -> str:
    """The pattern that the entrypoint removes before anything uses Angie."""
    script = ENTRYPOINT.read_text()
    [clear] = re.finditer(r"^rm -f (/run/xngin/\S+)$", script, re.M)
    for later in ("receiver.py &", "\nangie -t ", '\nexec "$@"'):
        assert clear.start() < script.index(later)
    return clear[1]


def test_entrypoint_clears_every_socket_angie_listens_on(db):
    backend = make_backend(db, name="img", options={"img_2_webp_enabled": True})
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="web")
    set_setting(db, "page_protect_monitoring_enabled", "true")
    update_page_protect_settings(db, {"beacon_injection_enabled": True, "beacon_trust_enabled": True})
    db.commit()

    sockets = re.findall(r"listen\s+unix:([^;\s]+)", angie.generate_config(db))

    assert len(sockets) == 2  # Page Protect sink and WebP converter
    assert [s for s in sockets if not fnmatch(s, _cleared_before_start())] == []


def test_entrypoint_keeps_the_policy_agent_socket():
    policy = get_settings().POLICY_AGENT_SOCKET.removeprefix("unix:")
    assert policy.startswith("/run/xngin/")
    assert not fnmatch(policy, _cleared_before_start())


def test_internal_servers_take_no_port_a_listener_could_use(db):
    """Angie does not start when a TCP listener has the same port."""
    backend = make_backend(db, name="img", options={"img_2_webp_enabled": True})
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="web", bind_port=80)
    set_setting(db, "page_protect_monitoring_enabled", "true")
    db.commit()

    ports = re.findall(r"listen\s+(?:[\d.]+:)?(\d+)[;\s]", angie.generate_config(db))

    assert set(ports) == {"80", "8404"}
