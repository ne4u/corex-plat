"""Nodes with a data folder of their own get all policy files (node_sync.py),
through real receivers (angie/receiver.py)."""

import importlib.util
import io
import os
import threading
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from app.services import angie, dataplane, ha, node_sync
from app.services.settings import set_setting


def _start_receiver(monkeypatch, data: Path):
    path = Path(__file__).resolve().parents[3] / "angie" / "receiver.py"
    spec = importlib.util.spec_from_file_location("angie_receiver", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    data.mkdir(exist_ok=True)
    node = SimpleNamespace(module=module, data=data, requests=[], valid=(True, ""), reloads=0)

    def reload():
        node.reloads += 1
        return {"status": "ok", "message": "reloaded"}

    module.CONFIG_PATH = str(data / "angie.conf")
    module.BUNDLE_PATH = str(data / "policy-agent.json")
    module.USER, module.PASSWORD = "node", "secret"
    module.MIN_FREE = 0
    module._validate = lambda path: node.valid
    module._reload = reload
    module.Handler.log_message = lambda self, fmt, *args: node.requests.append(args[0])
    node.server = module.ThreadingHTTPServer(("127.0.0.1", 0), module.Handler)
    threading.Thread(target=node.server.serve_forever, args=(0.01,), daemon=True).start()
    node.url = f"http://127.0.0.1:{node.server.server_port}"
    node.files = lambda: {
        p.relative_to(data).as_posix(): p.read_text() for p in data.rglob("*") if p.is_file()
    }
    return node


@pytest.fixture
def cluster(db, tmp_path, monkeypatch):
    """This API, a node that shares its folder and one that does not."""
    home = tmp_path / "home"
    for name, text in {
        "angie.conf": "config 1\r\n",
        "policy-agent.json": '{"version": 1}',
        "GeoLite2-Country.mmdb": "countries",
        "page-protect-beacon.js": "beacon",
        "crs/4.0/crs-setup.conf.example": "setup",
        "crs/4.0/rules/a.conf": "rule a",
        "crs/4.0/rules/b.conf": "rule b",
        "custom-rules/mine.conf": "mine",
        "lists/network/office net.lst": "192.0.2.0/24",
        "policy-agent.log": "not for the nodes",
    }.items():
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    s = node_sync.settings
    for name, value in {
        "ANGIE_CONFIG_PATH": "angie.conf", "POLICY_AGENT_CONFIG_PATH": "policy-agent.json",
        "GEOIP_DB_PATH": "GeoLite2-Country.mmdb", "GEOIP_CITY_DB_PATH": "GeoLite2-City.mmdb",
        "ASN_DB_PATH": "GeoLite2-ASN.mmdb", "PAGE_PROTECT_BEACON_JS_PATH": "page-protect-beacon.js",
        "CRS_DIR": "crs", "CUSTOM_RULES_DIR": "custom-rules", "SECURITY_LISTS_DIR": "lists",
    }.items():
        monkeypatch.setattr(s, name, str(home / value))
    for state in ("_rejected", "_reported", "_hashes", "_loaded"):
        monkeypatch.setattr(node_sync, state, {})

    one, two = _start_receiver(monkeypatch, home), _start_receiver(monkeypatch, tmp_path / "two")
    set_setting(db, "ha_enabled", "true")
    set_setting(db, "haproxy_instances", ";".join(f"{n}={x.url},node,secret" for n, x in (("one", one), ("two", two))))
    yield SimpleNamespace(home=home, one=one, two=two)
    for node in (one, two):
        node.server.shutdown()
        node.server.server_close()


def _expected(home: Path) -> dict[str, str]:
    skip = ("policy-agent.log", ".config_apply.lock", ".config_generation")
    return {p.relative_to(home).as_posix(): p.read_text() for p in home.rglob("*")
            if p.is_file() and p.name not in skip}


def test_a_node_gets_everything_once(db, cluster):
    assert node_sync.sync_nodes(db) == {}
    assert cluster.two.files() == _expected(cluster.home)
    assert (cluster.two.data / "angie.conf").read_bytes() == b"config 1\r\n"
    assert os.stat(cluster.two.data / "page-protect-beacon.js").st_mode & 0o777 == 0o644
    assert [r.split()[1].split("?")[0] for r in cluster.one.requests] == ["/info", "/files"], "it has the same folder"
    assert not list(cluster.home.glob(".node-probe-*"))

    cluster.two.requests.clear()
    assert node_sync.sync_nodes(db) == {}
    assert [r.split()[1].split("?")[0] for r in cluster.two.requests] == ["/info", "/files"], "nothing changed"


def test_config_and_bundle_come_after_the_files_and_deletions_last(db, cluster):
    old = cluster.two.data / "crs" / "3.3" / "rules" / "old.conf"
    old.parent.mkdir(parents=True)
    old.write_text("old")
    node_sync.sync_nodes(db)

    calls = [r.split()[:2] for r in cluster.two.requests]
    kinds = [path if method == "POST" else method for method, path in calls]
    assert kinds == ["GET", "GET", *["PUT"] * 7, "GET", "/config", "/bundle", "DELETE"]
    assert [path.split("?")[0] for method, path in calls if method == "GET"] == ["/info", "/files", "/info"]
    assert not (cluster.two.data / "crs" / "3.3").exists()


def test_changes_without_an_apply(db, cluster):
    node_sync.sync_nodes(db)
    new = cluster.home / "new.mmdb"
    new.write_text("new countries")
    os.replace(new, cluster.home / "GeoLite2-Country.mmdb")
    (cluster.home / "crs/4.0/rules/b.conf").unlink()
    cluster.two.requests.clear()

    assert node_sync.sync_nodes(db) == {}
    assert cluster.two.files() == _expected(cluster.home)
    assert [r.split()[0] for r in cluster.two.requests] == ["GET", "GET", "PUT", "DELETE"]
    assert cluster.two.requests[0].split()[1] == "/info"
    assert cluster.one.files()["crs/4.0/rules/a.conf"] == "rule a"


def test_a_config_for_an_older_image_is_sent_once(db, cluster):
    """The node changes it, but tells which one it was sent."""
    load = "load_module  /usr/lib/angie/modules/ngx_http_{}_module.so;\n"
    (cluster.home / "angie.conf").write_text(load.format("brotli_filter") + load.format("zstd_filter"))
    assert node_sync.sync_nodes(db) == {}
    assert cluster.two.files()["angie.conf"] == load.format("recode")

    cluster.two.requests.clear()
    assert node_sync.sync_nodes(db) == {}
    assert [r.split()[1].split("?")[0] for r in cluster.two.requests] == ["/info", "/files"]

    (cluster.home / "angie.conf").write_text(load.format("recode"))
    node_sync.sync_nodes(db)
    cluster.two.requests.clear()
    node_sync.sync_nodes(db)
    assert [r.split()[1].split("?")[0] for r in cluster.two.requests] == ["/info", "/files"]


def test_a_node_with_an_older_image_is_named_as_the_reason(db, cluster):
    cluster.two.valid = (False, 'dlopen() "/usr/lib/angie/modules/ngx_http_recode_module.so" failed (No such file)')
    message = node_sync.sync_nodes(db)["two"]
    assert "the Angie image of this node has no ngx_http_recode_module; update it" in message


def test_a_missing_database_here_is_not_deleted_there(db, cluster):
    node_sync.sync_nodes(db)
    (cluster.home / "GeoLite2-Country.mmdb").unlink()
    assert node_sync.sync_nodes(db) == {}
    assert cluster.two.files()["GeoLite2-Country.mmdb"] == "countries"


def test_a_rejected_config_keeps_the_old_policy(db, cluster, monkeypatch):
    node_sync.sync_nodes(db)
    (cluster.home / "angie.conf").write_text("config 2")
    (cluster.home / "policy-agent.json").write_text('{"version": 2}')
    (cluster.home / "crs/4.0/rules/b.conf").unlink()
    cluster.two.valid = (False, "unknown directive")

    assert "unknown directive" in node_sync.sync_nodes(db)["two"]
    files = cluster.two.files()
    assert (files["angie.conf"], files["policy-agent.json"]) == ("config 1\n", '{"version": 1}')
    assert "crs/4.0/rules/b.conf" in files, "the old policy uses it"

    # Not tried every 30 seconds, but by every Apply.
    cluster.two.valid = (True, "")
    assert "unknown directive" in node_sync.sync_nodes(db)["two"]
    assert node_sync.sync_nodes(db, in_apply=True) == {}
    assert cluster.two.files() == _expected(cluster.home)


def test_a_node_that_was_down_catches_up(db, cluster, caplog):
    client = dataplane._client
    down = {"two": True}

    def refuse(request):
        raise httpx.ConnectError("connection refused")

    def _client(url=None, *args):
        if url == cluster.two.url and down["two"]:
            return httpx.Client(base_url=url, transport=httpx.MockTransport(refuse))
        return client(url, *args)

    with pytest.MonkeyPatch.context() as m:
        m.setattr(dataplane, "_client", _client)
        for _ in range(3):
            assert node_sync.sync_nodes(db) == {"two": "connection refused"}
        assert caplog.text.count("Node two is not up to date") == 1
        down["two"] = False
        assert node_sync.sync_nodes(db) == {}
    assert cluster.two.files() == _expected(cluster.home)


def test_an_old_receiver_is_named_as_the_reason(db, cluster, monkeypatch):
    monkeypatch.setattr(dataplane, "_client", lambda *a: httpx.Client(
        base_url="http://node", transport=httpx.MockTransport(lambda request: httpx.Response(404))))
    assert "too old" in node_sync.sync_nodes(db)["two"]


def test_nodes_reload_for_a_new_certificate(db, cluster):
    node_sync.sync_nodes(db)
    before = cluster.two.reloads
    for n in (1, 2):
        # Any API worker can ask, and it may restart: this is in the database.
        node_sync.request_reload()
        db.expire_all()
        node_sync.sync_nodes(db)
        node_sync.sync_nodes(db)
        assert (cluster.two.reloads, cluster.one.reloads) == (before + n, 0)


def test_pods_with_one_folder_reload_for_a_new_config(db, cluster, monkeypatch):
    """On Kubernetes, `one` is another pod with our volume. Nothing told its
    Angie of an Apply here."""
    node_sync.sync_nodes(db, in_apply=True)
    assert cluster.one.reloads == 0  # without Kubernetes it is our own

    monkeypatch.setattr(node_sync.settings, "COREX_POD_NAME", "corex-corex-0")
    for change, reloads in [(None, 1), (None, 1), ("config 2", 2), ("config 2", 2)]:
        if change:
            (cluster.home / "angie.conf").write_text(change)
        assert node_sync.sync_nodes(db, in_apply=True) == {}
        assert cluster.one.reloads == reloads

    # A pod that could not reload is told again.
    (cluster.home / "angie.conf").write_text("config 3")
    reload = cluster.one.module._reload
    cluster.one.module._reload = lambda: {"status": "error", "message": "busy"}
    assert "busy" in node_sync.sync_nodes(db, in_apply=True)["one"]
    cluster.one.module._reload = reload
    assert node_sync.sync_nodes(db) == {}
    assert cluster.one.reloads == 3

    # Our own Angie has it from the Apply, but not a certificate that the API
    # of another pod renewed.
    monkeypatch.setattr(node_sync.settings, "COREX_POD_NAME", "one")
    (cluster.home / "angie.conf").write_text("config 4")
    node_sync.sync_nodes(db)
    assert cluster.one.reloads == 3
    set_setting(db, node_sync.RELOAD_WANTED, "now")
    node_sync.sync_nodes(db)
    assert cluster.one.reloads == 4


def test_ha_apply_gives_no_config_to_a_node_without_the_files(client, db, cluster, monkeypatch):
    def write_config(db, written=None, **kwargs):
        (cluster.home / "policy-agent.json").write_text('{"version": 2}')
        (cluster.home / "angie.conf").write_text("config 2")
        return "config 2"

    node_sync.sync_nodes(db)
    monkeypatch.setattr(angie, "write_config", write_config)
    apply = lambda: client.post("/api/v1/ha/apply").json()["results"]  # noqa: E731
    (cluster.home / "custom-rules/new.conf").write_text("new")
    monkeypatch.setattr(cluster.two.module, "MIN_FREE", 1 << 62)
    results = apply()
    assert results["one"]["status"] == "ok"
    assert "almost full" in results["two"]["message"]
    files = cluster.two.files()
    assert (files["angie.conf"], files["policy-agent.json"]) == ("config 1\n", '{"version": 1}')

    monkeypatch.setattr(cluster.two.module, "MIN_FREE", 0)
    cluster.two.valid = (False, "unknown directive")
    cluster.two.requests.clear()
    assert "unknown directive" in apply()["two"]["message"]
    assert sum("/config" in r for r in cluster.two.requests) == 1, "not sent again to a node that refused it"

    cluster.two.valid = (True, "")
    assert apply()["two"]["status"] == "ok"
    assert cluster.two.files() == _expected(cluster.home)


def test_a_database_in_a_subfolder_does_not_stop_the_sync(db, cluster, monkeypatch, caplog):
    path = cluster.home / "geoip" / "x.mmdb"
    path.parent.mkdir()
    path.write_text("x")
    monkeypatch.setattr(node_sync, "_not_sent", set())
    monkeypatch.setattr(node_sync.settings, "GEOIP_DB_PATH", str(path))
    assert node_sync.sync_nodes(db) == {} and node_sync.sync_nodes(db) == {}
    assert "angie.conf" in cluster.two.files()
    assert caplog.text.count("is not sent to other nodes") == 1


def test_files_are_deleted_before_another_apply_can_start(db, cluster, monkeypatch):
    import fcntl

    (cluster.two.data / "crs").mkdir()
    (cluster.two.data / "crs" / "old.conf").write_text("old")
    locked, delete = [], cluster.two.module._delete

    def _delete(path):
        with open(cluster.home / ".config_apply.lock", "w") as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked.append(False)
            except BlockingIOError:
                locked.append(True)
        delete(path)

    monkeypatch.setattr(cluster.two.module, "_delete", _delete)
    assert node_sync.sync_nodes(db) == {}
    assert locked == [True]


def test_nothing_is_sent_without_ha(db, cluster):
    set_setting(db, "ha_enabled", "false")
    assert node_sync.sync_nodes(db) == {} and node_sync.send_files(db) == {}
    assert not cluster.one.requests and not cluster.two.requests


def test_swarm_replicas_behind_one_name(db, monkeypatch):
    monkeypatch.setattr(ha.settings, "SWARM_MODE", True)
    monkeypatch.setattr(ha.socket, "getaddrinfo", _swarm_dns)
    # The name of the service itself leads to one address, which is not a node.
    for host in ("tasks.angie", "angie"):
        nodes = ha.replicas(ha.HaproxyInstance("angie", f"http://{host}:9100", "u", "p"))
        assert [(n.name, n.url, n.user) for n in nodes] == [
            ("angie (10.0.0.2)", "http://10.0.0.2:9100", "u"), ("angie (10.0.0.3)", "http://10.0.0.3:9100", "u")]
    outside = ha.HaproxyInstance("n1", "http://n1.example.com:9100")
    assert ha.replicas(outside) == [outside]


def _swarm_dns(host, port, *args):
    """What Docker's DNS says in a stack with two replicas of Angie."""
    known = {"tasks.angie": ["10.0.0.3", "10.0.0.2"], "angie": ["10.0.0.9"], "n1.example.com": ["192.0.2.1"]}
    if host not in known:
        raise OSError("Name does not resolve")
    return [(0, 0, 0, "", (ip, port)) for ip in known[host]]


def test_every_swarm_replica_gets_config_bundle_and_reload(db, monkeypatch):
    """Two replicas on one node share a data folder, so node_sync leaves them
    alone: only the push makes both of them load the new config."""
    asked = []

    def answer(what):
        def request(*args, base_url, user, password):
            asked.append((what, base_url, user, password))
            return {"status": "ok"}
        return request

    monkeypatch.setattr(ha.settings, "SWARM_MODE", True)
    monkeypatch.setattr(ha.socket, "getaddrinfo", _swarm_dns)
    monkeypatch.setattr(ha, "get_haproxy_instances", lambda db: [
        ha.HaproxyInstance("angie", "http://tasks.angie:9100", "u", "p")])
    for name in ("push_config", "push_bundle", "reload_remote"):
        monkeypatch.setattr(ha.dataplane, name, answer(name))

    names = ["angie (10.0.0.2)", "angie (10.0.0.3)"]
    assert list(ha.push_config_to_all_instances(db, "config")) == names
    assert list(ha.push_bundle_to_all_instances(db, "bundle", {names[0]: "refused"})) == names
    assert list(ha.reload_all_instances(db)) == names
    two, three = (("http://10.0.0.2:9100", "u", "p"), ("http://10.0.0.3:9100", "u", "p"))
    assert asked == [("push_config", *two), ("push_config", *three), ("push_bundle", *three),
                     ("reload_remote", *two), ("reload_remote", *three)]


def test_apply_says_which_node_is_behind(db, monkeypatch):
    def write_config(db, written, **kwargs):
        written["bundle_version"] = 1

    monkeypatch.setattr(angie, "write_config", write_config)
    monkeypatch.setattr("app.services.policy_agent.reload_and_wait", lambda: (None, None))
    monkeypatch.setattr(angie, "reload_angie", lambda **k: {"status": "ok", "message": "Angie reloaded"})
    monkeypatch.setattr(node_sync, "sync_nodes", lambda db, in_apply: {"two": "connection refused"})
    result = angie._apply_config(db, None)
    assert result["status"] == "ok"
    assert "Node two does not have the new configuration yet: connection refused." in result["notice"]


# ------------------------------------------------------------- the receiver ----

@pytest.mark.parametrize("name", [
    "angie.conf", "policy-agent.json", "../GeoLite2-Country.mmdb", "crs/../angie.conf", "crs/%2e%2e/angie.conf",
    "%2Fetc%2Fpasswd", "crs", "crs/", "crs//a", "crs/.hidden", "certs/a.key", ".x.mmdb", "crs/link/a.conf",
])
def test_only_policy_files_can_be_written(cluster, name):
    outside = cluster.two.data.parent / "outside"
    outside.mkdir()
    (cluster.two.data / "crs").mkdir()
    (cluster.two.data / "crs" / "link").symlink_to(outside)
    for method in ("PUT", "DELETE"):
        # A raw request: httpx would tidy up the path.
        import http.client

        c = http.client.HTTPConnection("127.0.0.1", cluster.two.server.server_port, timeout=5)
        c.request(method, f"/files/{name}", b"x", {"Authorization": httpx.BasicAuth("node", "secret")._auth_header})
        assert c.getresponse().status == 400
        c.close()
    assert not list(outside.iterdir()) and not cluster.two.files()


def test_files_need_the_login(cluster):
    for method in ("GET", "PUT", "DELETE"):
        assert httpx.request(method, f"{cluster.two.url}/files/a.mmdb").status_code == 401


def test_an_upload_needs_a_valid_length(cluster):
    import http.client

    c = http.client.HTTPConnection("127.0.0.1", cluster.two.server.server_port, timeout=5)
    c.request("PUT", "/files/a.mmdb", headers={
        "Authorization": httpx.BasicAuth("node", "secret")._auth_header, "Content-Length": "-1"})
    assert c.getresponse().status == 400
    c.close()


def test_a_broken_upload_keeps_the_old_file(cluster, monkeypatch):
    module, target = cluster.two.module, cluster.two.data / "GeoLite2-City.mmdb"
    target.write_text("old")
    for source, length in ((b"new", 3), (b"ne", 3)):
        with pytest.raises(ValueError):
            module._receive(io.BytesIO(source), length, "0" * 64, str(target))
    monkeypatch.setattr(module, "MIN_FREE", 1 << 62)
    with pytest.raises(OSError, match="almost full"):
        module._receive(io.BytesIO(b"new"), 3, "0" * 64, str(target))
    assert cluster.two.files() == {"GeoLite2-City.mmdb": "old"}


def test_leftovers_are_removed_at_the_start(cluster):
    rules = cluster.two.data / "crs" / "rules"
    rules.mkdir(parents=True)
    (rules / ".receiver-abc").write_text("part")
    (cluster.two.data / ".receiver-def").write_text("part")
    (rules / "a.conf").write_text("a")
    cluster.two.module._clean_up()
    assert cluster.two.files() == {"crs/rules/a.conf": "a"}
