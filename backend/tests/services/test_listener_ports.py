"""Listeners on a port that something else in the Angie container has.

`angie -t` accepts them, but Angie then does not start, so no site works.
"""

import re
from pathlib import Path

import pytest
from app.core.config import get_settings
from app.models.mcp import McpServer, McpServerReplica, Team
from app.models.models import Task
from app.schemas.listeners import ListenerCreate, ListenerUpdate
from app.services import angie, listener_validation
from app.services import tasks as tasks_mod
from app.services.listeners import create_listener, update_listener
from tests.factories import make_backend, make_listener, make_server

settings = get_settings()
ANY, LOCAL = "0.0.0.0", "127.0.0.1"


def _create(db, protocol="http", address=ANY, port=7000, name="new", **kw):
    return create_listener(db, ListenerCreate(
        name=name, bind_address=address, bind_port=port, protocol=protocol, mode=protocol, **kw))


def _old_row(db, protocol="http", address=ANY, port=7000, name="old", force_https_source_port=None):
    """A listener as it can be in the database, without the check on save."""
    backend = make_backend(db, name=f"be-{name}", protocol=protocol, mode=protocol)
    make_server(db, backend.id)
    row = make_listener(db, backend=backend, name=name, bind_address=address, bind_port=port,
                        protocol=protocol, mode=protocol)
    if force_https_source_port:
        row.ssl_enabled = row.force_https = True
        row.options = {"force_https_source_port": force_https_source_port}
    db.commit()
    return row


def _mcp_server(db, enabled=True, replica=True):
    team = Team(name="t", slug="t")
    db.add(team)
    db.flush()
    server = McpServer(team_id=team.id, name="files", namespace="files", url="http://files", enabled=enabled)
    db.add(server)
    db.flush()
    if replica:
        db.add(McpServerReplica(server_id=server.id, url="http://files2", enabled=True))
    db.commit()
    return server


def _listens(cfg, port):
    return re.findall(rf"listen  (\S*?):?{port}\b([^;]*);", cfg)


# ------------------------------------------------------------------ save ----

@pytest.mark.parametrize("protocol", ["http", "tcp"])
@pytest.mark.parametrize("address", [ANY, LOCAL, "*"])
@pytest.mark.parametrize("port, user", [(8404, "status page"), (9100, "configuration updates")])
def test_ports_of_the_angie_container_are_refused(db, protocol, address, port, user):
    with pytest.raises(ValueError, match=f"port {port} is already used by .*{user}"):
        _create(db, protocol, address, port)


def test_the_reserved_ports_are_the_real_ones(db):
    receiver = Path(__file__).resolve().parents[3] / "angie" / "receiver.py"
    assert _listens(angie.generate_config(db), listener_validation.STATUS_PORT)
    assert f'"REMOTE_NODE_API_LISTEN", "{settings.REMOTE_NODE_API_LISTEN}"' in receiver.read_text()


def test_the_receiver_can_have_another_port(db, monkeypatch):
    monkeypatch.setattr(settings, "REMOTE_NODE_API_LISTEN", "127.0.0.1:9200")
    assert _create(db, port=9100).id
    with pytest.raises(ValueError, match="port 9200 is already used by .*configuration updates"):
        _create(db, port=9200, name="second")


@pytest.mark.parametrize("address", ["[::]", "[::1]"])
@pytest.mark.parametrize("port", [8404, 9100, settings.MCP_UPSTREAM_PORT])
def test_ipv6_listeners_can_have_those_ports(db, address, port):
    """Angie and the receiver listen on them on IPv4 only, so both can bind."""
    _mcp_server(db)
    assert _create(db, address=address, port=port).id
    assert not angie.left_out_listeners(db)
    assert all(":" not in host for host, _ in _listens(angie.generate_config(db), port) if host.strip("[]") not in ("::", "::1"))


def test_receiver_port_is_free_without_the_receiver(db, monkeypatch):
    monkeypatch.setattr(settings, "REMOTE_NODE_API_DISABLED", "1")
    assert _create(db, port=9100).id


def test_mcp_port_is_refused_only_while_angie_uses_it(db):
    port = settings.MCP_UPSTREAM_PORT
    listener = _create(db, port=port)
    update_listener(db, listener.id, ListenerUpdate(enabled=False))
    _mcp_server(db)

    with pytest.raises(ValueError, match="MCP servers with replicas"):
        update_listener(db, listener.id, ListenerUpdate(enabled=True))


@pytest.mark.parametrize("old, new", [("http", "tcp"), ("tcp", "http")])
@pytest.mark.parametrize("old_address, new_address", [(ANY, LOCAL), (LOCAL, ANY)])
def test_http_and_tcp_cannot_share_a_port(db, old, new, old_address, new_address):
    _create(db, old, old_address, name="first")
    with pytest.raises(ValueError, match=f"{old.upper()} listener 'first' on {old_address}"):
        _create(db, new, new_address)


@pytest.mark.parametrize("old, old_address, new, new_address", [
    ("http", ANY, "http", LOCAL),
    ("tcp", LOCAL, "tcp", ANY),
    ("tcp", LOCAL, "http", "127.0.0.2"),
    ("tcp", ANY, "http", "[::]"),
])
def test_listeners_that_can_share_a_port_are_accepted(db, old, old_address, new, new_address):
    _create(db, old, old_address, name="first")
    assert _create(db, new, new_address).id


def test_force_https_redirect_port_is_checked(db):
    tls = {"ssl_enabled": True, "force_https": True}
    with pytest.raises(ValueError, match="port 8404 of the force-HTTPS redirect"):
        _create(db, port=443, options={"force_https_source_port": 8404}, **tls)

    _create(db, "tcp", LOCAL, port=80, name="first")
    with pytest.raises(ValueError, match="port 80 of the force-HTTPS redirect"):
        _create(db, port=443, **tls)


def test_a_tcp_listener_cannot_take_the_port_of_a_redirect(db):
    _create(db, port=443, name="first", ssl_enabled=True, force_https=True)
    with pytest.raises(ValueError, match="HTTP listener 'first'"):
        _create(db, "tcp", LOCAL, port=80)


def test_an_old_row_can_be_disabled_and_does_not_block_others(db):
    old = _old_row(db, "tcp", port=8404)

    assert _create(db, port=8088).id
    with pytest.raises(ValueError, match="status page"):
        update_listener(db, old.id, ListenerUpdate(name="renamed"))
    assert update_listener(db, old.id, ListenerUpdate(enabled=False)).enabled is False


# -------------------------------------------------------------- generator ----

@pytest.mark.parametrize("protocol", ["http", "tcp"])
@pytest.mark.parametrize("port", [8404, 9100, settings.MCP_UPSTREAM_PORT])
def test_old_row_on_a_taken_port_is_left_out(db, protocol, port):
    _mcp_server(db)
    before = _listens(angie.generate_config(db), port)
    _old_row(db, protocol, port=port)
    _old_row(db, port=7001, name="site")

    cfg = angie.generate_config(db)

    assert _listens(cfg, port) == before
    assert _listens(cfg, 7001)
    assert f"# Left out: listener 'old': port {port} is already used by" in cfg


@pytest.mark.parametrize("first, second", [("http", "tcp"), ("tcp", "http")])
def test_the_older_of_two_clashing_listeners_stays(db, first, second):
    _old_row(db, first, ANY, name="first")
    _old_row(db, second, LOCAL, name="second")

    cfg = angie.generate_config(db)

    assert [address for address, _ in _listens(cfg, 7000)] == [ANY]
    assert "# Left out: listener 'second'" in cfg


def test_only_the_redirect_is_left_out(db):
    _old_row(db, port=443, name="tls", force_https_source_port=80)
    _old_row(db, "tcp", LOCAL, port=80, name="db")

    cfg = angie.generate_config(db)

    assert _listens(cfg, 443)
    assert [address for address, _ in _listens(cfg, 80)] == [LOCAL]
    assert "port 80 of the force-HTTPS redirect" in cfg


def test_redirect_of_a_left_out_listener_is_left_out_too(db):
    _old_row(db, port=8404, name="tls", force_https_source_port=80)
    assert not _listens(angie.generate_config(db), 80)


@pytest.mark.parametrize("protocol", ["http", "tcp"])
@pytest.mark.parametrize("addresses", [(ANY, LOCAL), (LOCAL, ANY)])
def test_a_specific_address_shares_the_socket_on_all_addresses(db, protocol, addresses):
    """A `backlog` would make Angie bind the specific address as well."""
    for i, address in enumerate(addresses):
        _old_row(db, protocol, address, name=f"l{i}")

    cfg = angie.generate_config(db)

    assert dict(_listens(cfg, 7000)) == {ANY: " backlog=4096", LOCAL: ""}
    assert "Left out" not in cfg


@pytest.mark.parametrize("address, shown", [
    ("::", "[::]"), ("[::]", "[::]"), ("2001:DB8::1", "[2001:db8::1]"), ("[::1]", "[::1]"), (LOCAL, LOCAL), ("*", "*")])
def test_ipv6_addresses_are_in_brackets(db, monkeypatch, address, shown):
    """`[emerg] invalid port in ":::80" of the "listen" directive`"""
    monkeypatch.setattr(angie, "_cert_paths", lambda listener, db: [("/c/site.pem", "/c/site.key")])
    monkeypatch.setattr(angie, "_listener_cert_groups", lambda listener, db: [([], [("/c/site.pem", "/c/site.key")])])
    web = _old_row(db, address=address, port=8443, name="web", force_https_source_port=8080)
    web.quic = True
    _old_row(db, "tcp", address=address, port=5432, name="db")
    db.commit()

    cfg = angie.generate_config(db)

    listens = {line.split()[1] for line in cfg.splitlines() if line.strip().startswith("listen  ")}
    assert {f"{shown}:{port}" for port in (8443, 8080, 5432)} <= listens
    assert f"listen  {shown}:8443 quic" in cfg
    assert not re.search(r"listen +[^\[\s]*:[^\s;]*:", cfg)


def test_an_ipv6_address_is_the_same_with_and_without_brackets(db):
    """`[emerg] duplicate listen options for [::]:80`"""
    _create(db, address="::", port=80, name="a")
    with pytest.raises(ValueError, match=r"'a' and 'b' both bind \[::\]:80"):
        _create(db, address="[::]", port=80, name="b")


def test_a_listener_name_cannot_break_out_of_the_comment(db):
    _old_row(db, "tcp", port=8404, name="x\nworker_processes 1;")
    [line] = [l for l in angie.generate_config(db).splitlines() if "worker_processes 1;" in l]
    assert line.startswith("# Left out: ")


# ------------------------------------------------------- MCP and the task ----

def test_enabling_a_replica_is_refused_while_a_listener_has_the_port(client, db):
    server = _mcp_server(db, replica=False)
    _create(db, port=settings.MCP_UPSTREAM_PORT, name="site")
    url = f"/api/v1/mcp/servers/{server.id}/replicas"

    r = client.post(url, json={"url": "http://files2"})
    assert r.status_code == 400
    assert "listener 'site'" in r.json()["detail"]
    assert db.query(McpServerReplica).count() == 0

    r = client.post(url, json={"url": "http://files2", "enabled": False})
    assert r.status_code == 200
    r = client.put(f"{url}/{r.json()['id']}", json={"enabled": True})
    assert r.status_code == 400


def test_enabling_a_server_with_replicas_is_refused_too(client, db):
    server = _mcp_server(db, enabled=False)
    _create(db, port=settings.MCP_UPSTREAM_PORT)

    assert client.put(f"/api/v1/mcp/servers/{server.id}", json={"enabled": True}).status_code == 400
    assert client.put(f"/api/v1/mcp/servers/{server.id}", json={"display_name": "Files"}).status_code == 200


def test_apply_reports_what_was_left_out(db, monkeypatch):
    monkeypatch.setattr(tasks_mod.angie, "write_config", lambda *a, **k: "")
    monkeypatch.setattr(tasks_mod.angie, "reload_angie", lambda *a, **k: {"status": "ok", "message": "reloaded"})

    def apply():
        task = Task(task_type="apply_config", status="pending", payload={})
        db.add(task)
        db.commit()
        tasks_mod._run_task(task, db)
        return task.status, task.result

    assert apply() == ("success", {"status": "ok", "message": "reloaded"})
    _old_row(db, "tcp", port=8404, name="db")
    status, result = apply()
    assert status == "success"
    assert "listener 'db': port 8404 is already used by Angie's status page" in result["notice"]
