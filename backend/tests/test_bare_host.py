"""`install.sh --target bare`: bare-host/corex-host.py and the host runtime.

corex-host.py defines the services a second time, next to docker-compose.yml.
The first tests here fail when a change to one of them is missing in the other.
"""

import ast
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import threading
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "bare-host" / "corex-host.py"

# Settings with an address: the services of Compose have names, these have
# 127.0.0.1.
OTHER_ADDRESS = {
    "api": {
        "DATABASE_URL",
        "ANGIE_API_URL",
        "VALKEY_HOST",
        "MCP_SERVER_INTERNAL_HOST",
        "VECTOR_SYSLOG_TARGET",
    },
    "dataplane": {"REMOTE_NODE_API_LISTEN"},
    "policy-agent": {"POLICY_AGENT_DEBUG_LISTEN"},
    "cap": {"VALKEY_URL"},
    "mcp-gateway-rs": {"VALKEY_HOST", "MCP_TRUSTED_PROXY_CIDRS"},
    "mcp-server": {"MCP_BACKEND_URL", "MCP_ALLOWED_HOSTS"},
}


@pytest.fixture(scope="module")
def corex_host():
    spec = importlib.util.spec_from_file_location("corex_host", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode, before = True, sys.dont_write_bytecode
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


@pytest.fixture(scope="module")
def compose():
    return yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text())["services"]


@pytest.fixture(scope="module")
def services(corex_host):
    return corex_host.define_services("/opt/corex", {"COMPOSE_PROFILES": "xdp", "XDP_BPFFS_HOST_DIR": "/bpf"})


def test_runs_on_python_3_6():
    # openSUSE Leap 15 and Oracle Linux 8.
    ast.parse(SCRIPT.read_text(), feature_version=(3, 6))


class TestSameAsCompose:
    def test_services_and_images(self, corex_host, compose, services):
        assert set(services) == set(compose)
        images = corex_host.compose_images(str(REPO_ROOT), {})
        assert set(images) == set(compose)
        assert all("$" not in image and ":" in image for image in images.values())
        assert images["api"] == "ghcr.io/ne4u/corex-plat-api:main"

    @pytest.mark.parametrize("example", [False, True])
    def test_environment(self, corex_host, compose, example):
        values = dict(corex_host.read_env(REPO_ROOT / ".env.example")) if example else {}
        values["COMPOSE_PROFILES"] = "xdp"
        services = corex_host.define_services("/opt/corex", values)
        from app.core.config import Settings

        for name, service in compose.items():
            for entry in service.get("environment", []):
                key, _, text = entry.partition("=")
                if ":?" in text:
                    continue  # Required, so .env has it.
                ours = services[name].env.get(key)
                if ours is None and name == "api" and key in Settings.model_fields:
                    default = Settings.model_fields[key].default
                    ours = str(default).lower() if isinstance(default, bool) else default
                if key in OTHER_ADDRESS.get(name, ()):
                    assert "127.0." in ours, f"{key} of {name}"
                else:
                    wanted = corex_host.interpolate(text, values)
                    assert str(ours or "") == wanted, f"{key} of {name} differs from docker-compose.yml"

    def test_directories(self, compose, services):
        for name, service in compose.items():
            volumes = [re.sub(r"\$\{[^}]*\}", "", volume).split(":") for volume in service.get("volumes", [])]
            # The API has its code in the image, and corex-hostd in the place of Docker.
            wanted = {
                (volume[1], volume[-1] != "ro")
                for volume in volumes
                if volume[1] not in ("/app/app", "/app/shared", "/var/run/docker.sock")
            }
            missing = wanted - {(target, writable) for _, target, writable in services[name].binds}
            assert not missing, f"{name} in corex-host.py has no {sorted(missing)}"

    def test_privileges(self, corex_host, compose, services):
        for name, service in compose.items():
            if service.get("cap_drop") == ["ALL"]:
                assert set(services[name].caps) <= set(service.get("cap_add", [])), name
            else:
                assert "SYS_ADMIN" not in services[name].caps
                assert "MKNOD" not in services[name].caps
            assert services[name].read_only == service.get("read_only", False), name
            assert services[name].no_new_privileges == any(
                str(option).startswith("no-new-privileges") for option in service.get("security_opt", [])
            ), name
        # It would be for the network of the host.
        assert "NET_ADMIN" not in services["dataplane"].caps

    def test_valkey_command(self, corex_host, compose):
        def lines(text):
            # Not on one host: the name that Sentinel uses, and the comments.
            return [
                line
                for line in text.replace("$$", "$").splitlines()
                if not line.lstrip().startswith("#") and "--replica-announce-ip" not in line
            ]

        ours = [line for line in lines(corex_host.VALKEY_COMMAND) if line != 'set -- "$@" --bind 127.0.0.1']
        assert ours == lines(compose["valkey"]["command"][2])

    def test_vector_command(self, corex_host, compose):
        assert compose["vector"]["command"].replace("$$", "$") == f"sh -c '{corex_host.VECTOR_COMMAND}'"

    def test_frontend_config(self, corex_host):
        expressions = re.findall(r"-e '([^']*)'", corex_host.FRONTEND_COMMAND)
        assert len(expressions) == 3
        config = (REPO_ROOT / "frontend" / "angie.conf").read_text()
        for expression in expressions:
            pattern, replacement = re.fullmatch(r"s/(.*?)/(.*)/", expression).groups()
            pattern = pattern.replace(r"\(", "(").replace(r"\)", ")")
            config, count = re.subn(pattern, replacement.replace(r"\1", r"\g<1>"), config, flags=re.M)
            assert count, f"nothing in frontend/angie.conf matches {expression}"
        assert re.findall(r"^\s*listen (\S+)", config, re.M) == ["3000;", "3443"]
        assert "api:8000" not in config


def test_status_of_a_stopped_service(corex_host, monkeypatch, capsys, tmp_path):
    """install.sh reads this, to skip the dump of a database that does not run."""
    (tmp_path / ".env").write_text("")
    monkeypatch.setattr(corex_host, "read_state", lambda name: {"since": 0})
    monkeypatch.setattr(corex_host, "running_pid", lambda name: None if name == "postgres" else 42)
    assert corex_host.show_status(corex_host.Host(str(tmp_path))) == 1
    states = {line.split()[0]: line.split()[1] for line in capsys.readouterr().out.splitlines()}
    assert states.pop("postgres") == "STOPPED"
    assert set(states.values()) == {"running"}


def test_podman_override_covers_every_service_with_host_files(compose):
    # With SELinux, Podman keeps the others from what they mount.
    override = yaml.safe_load((REPO_ROOT / "docker-compose.podman.yml").read_text())["services"]
    assert set(override) <= set(compose)
    unlabelled = {name for name, service in override.items() if "label=disable" in service["security_opt"]}
    assert {name for name, service in compose.items() if service.get("volumes")} == unlabelled


class TestAddresses:
    """Everything that Compose keeps on its own network stays on this host."""

    def test_only_loopback(self, corex_host, services):
        api = services["api"].env
        assert api["ANGIE_STATS_LISTEN"] == "127.0.0.1:8404"
        assert api["VECTOR_SYSLOG_LISTEN"] == "127.0.0.1:601"
        assert services["dataplane"].env["REMOTE_NODE_API_LISTEN"] == "127.0.0.1:9100"
        assert services["policy-agent"].env["POLICY_AGENT_DEBUG_LISTEN"] == "tcp:127.0.0.1:9200"
        assert "listen_addresses=127.0.0.1" in services["postgres"].command
        assert "--bind 127.0.0.1\n" in services["valkey"].command[2]
        assert "0.0.0.0" not in str(services["mcp-server"].command)

    def test_postgres_wants_a_password(self, services):
        rules = services["postgres"].files["/etc/corex_pg_hba.conf"].splitlines()
        assert [rule for rule in rules if rule.startswith("host") and "scram-sha-256" not in rule] == []

    def test_gateway_reaches_only_the_mcp_server_on_loopback(self, corex_host):
        address = corex_host.MCP_SERVER_ADDRESS
        assert address.startswith("127.") and address != "127.0.0.1"
        for name in ("api", "mcp-gateway-rs"):
            for own, wanted in ((None, address), ("10.0.0.9,tools", "10.0.0.9,tools," + address)):
                values = {"MCP_UPSTREAM_ALLOWLIST": own} if own else {}
                assert corex_host.define_services("/r", values)[name].env["MCP_UPSTREAM_ALLOWLIST"] == wanted
        assert address in corex_host.MCP_SERVER_COMMAND
        assert address in corex_host.define_services("/r", {})["mcp-server"].env["MCP_ALLOWED_HOSTS"].split(",")

    def test_xdp_only_with_the_profile(self, corex_host):
        services = corex_host.define_services("/r", {})
        assert "xdp-guard" not in services
        assert "BPF" not in services["policy-agent"].caps


class TestSettings:
    @pytest.mark.parametrize(
        ("raw", "value"),
        [
            ("plain", "plain"),
            ("  spaces  ", "spaces"),
            ("value # comment", "value"),
            ("pass#word", "pass#word"),
            ('"with # and \\"quotes\\" and \\$HOME"', 'with # and "quotes" and $HOME'),
            ("'single $HOME'", "single $HOME"),
            ('"quoted" # comment', "quoted"),
            ("", ""),
        ],
    )
    def test_env_values(self, corex_host, raw, value):
        assert corex_host.parse_env_value(raw) == value

    def test_images_follow_env(self, corex_host):
        values = {"COREX_IMAGE_REGISTRY": "registry.example/x", "COREX_IMAGE_TAG": "abc", "VECTOR_IMAGE": ""}
        images = corex_host.compose_images(str(REPO_ROOT), values)
        assert images["dataplane"] == "registry.example/x/corex-plat-angie:abc"
        assert images["vector"].startswith("timberio/vector:")

    @pytest.mark.parametrize(
        ("image", "parts"),
        [
            ("postgres:19-alpine", ("registry-1.docker.io", "library/postgres", "19-alpine")),
            ("tiago2/cap", ("registry-1.docker.io", "tiago2/cap", "latest")),
            ("ghcr.io/ne4u/x:main", ("ghcr.io", "ne4u/x", "main")),
            ("localhost:5000/x:1@sha256:ab", ("localhost:5000", "x", "sha256:ab")),
        ],
    )
    def test_image_names(self, corex_host, monkeypatch, image, parts):
        monkeypatch.delenv("COREX_DOCKERHUB_MIRROR", raising=False)
        assert corex_host.parse_image(image) == parts

    def test_no_path_leaves_the_image(self, corex_host):
        assert corex_host.inside("./usr//bin/x") == "/usr/bin/x"
        with pytest.raises(corex_host.HostError):
            corex_host.inside("usr/../../etc/passwd")


@pytest.fixture
def hostd(corex_host, monkeypatch):
    """corex-hostd on a socket, with stand-ins for what it does to the host."""
    from app.services.runtime import host_runtime

    # Not tmp_path: the path of a socket can only be about 100 characters long.
    directory = tempfile.mkdtemp(prefix="corex-", dir="/tmp")
    calls = []

    class Init:
        def restart(self, name):
            calls.append(("restart", name))

    def run_self(host, *args, limit):
        calls.append(args)
        return (1, "bad config\n") if "bad.conf" in args else (0, "fine\n")

    Path(directory, ".env").write_text("")
    Path(directory, "dataplane.log").write_bytes(b"one\ntwo\nthree\n")
    monkeypatch.setattr(corex_host, "LOG_DIR", directory)
    monkeypatch.setattr(corex_host, "init_system", Init)
    monkeypatch.setattr(corex_host, "run_self", run_self)
    monkeypatch.setattr(corex_host, "running_pid", lambda name: None if name == "vector" else 4242)
    monkeypatch.setattr(corex_host.os, "kill", lambda pid, number: calls.append((pid, number.name)))
    server = corex_host.ControlServer(directory + "/s", corex_host.Control)
    server.root, server.angie_log = directory, corex_host.LogFile("dataplane")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(host_runtime.settings, "COREX_HOST_SOCKET", directory + "/s")
    yield calls
    server.shutdown()
    server.server_close()
    shutil.rmtree(directory)


class TestHostRuntime:
    """The backend and corex-hostd, over a real socket."""

    def test_selected_by_the_setting(self, monkeypatch):
        from app.core.config import get_settings
        from app.services import runtime
        from app.services.runtime.host_runtime import HostRuntime

        monkeypatch.setattr(get_settings(), "COREX_RUNTIME", "host")
        runtime.get_runtime.cache_clear()
        try:
            assert isinstance(runtime.get_runtime(), HostRuntime)
        finally:
            runtime.get_runtime.cache_clear()

    def test_angie(self, hostd):
        from app.services.runtime.host_runtime import HostRuntime

        runtime = HostRuntime()
        assert runtime.validate_dataplane_config("/app/data/angie.conf") == (True, "fine")
        assert runtime.validate_dataplane_config("bad.conf") == (False, "bad config")
        assert hostd[0] == ("exec", "dataplane", "--", "angie", "-t", "-c", "/app/data/angie.conf")
        assert runtime.reload_dataplane() is True
        assert hostd[-1] == (4242, "SIGHUP")
        assert runtime.dataplane_logs(tail=2).split() == ["two", "three"]
        assert re.match(r"\d{4}-\d\d-\d\dT\S+ three$", runtime.dataplane_logs(tail=1, timestamps=True).strip())
        assert runtime.describe() == {"available": True, "error": None, "type": "host"}

    def test_other_services(self, hostd):
        from app.services.runtime.host_runtime import HostRuntime

        runtime = HostRuntime()
        assert runtime.reopen_agent_log() is True
        assert hostd[-1] == (4242, "SIGUSR1")
        assert runtime.restart_service("valkey") == (True, "")
        assert hostd[-1] == ("restart", "valkey")
        assert runtime.describe_vector()["running"] is False
        ok, message = runtime.vector_exec(["vector", "validate"])
        assert not ok and "not running" in message

    def test_every_service_of_the_api_can_be_restarted(self, corex_host):
        from app.api.v1.system import RESTARTABLE_SERVICES

        assert set(corex_host.Control.RESTART) == RESTARTABLE_SERVICES

    @pytest.mark.parametrize(
        "request_",
        [
            {"op": "exec", "service": "postgres", "argv": ["id"]},
            {"op": "exec", "service": "dataplane", "argv": "id"},
            {"op": "exec", "service": "dataplane", "argv": []},
            {"op": "restart", "service": "postgres"},
            {"op": "restart", "service": "corex-hostd"},
            {"op": "restart", "service": "../../x"},
            {"op": "signal", "service": "dataplane", "signal": "KILL"},
            {"op": "logs", "service": "api"},
            {"op": "shell"},
            {},
        ],
    )
    def test_refuses_the_rest(self, hostd, request_):
        import socket

        from app.services.runtime.host_runtime import settings

        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(settings.COREX_HOST_SOCKET)
            sock.sendall(json.dumps(request_).encode() + b"\n")
            assert json.loads(sock.makefile("rb").read())["error"]
        assert hostd == []

    def test_without_hostd(self, monkeypatch):
        from app.services.runtime import host_runtime

        monkeypatch.setattr(host_runtime.settings, "COREX_HOST_SOCKET", "/nonexistent/s")
        runtime = host_runtime.HostRuntime()
        assert runtime.is_available() is False
        assert runtime.reload_dataplane() is False
        assert runtime.restart_service("valkey")[0] is False
        assert runtime.dataplane_logs() == ""
        assert runtime.validate_dataplane_config("x")[0] is False


class TestListenAddresses:
    def test_reserved_ports(self, db, monkeypatch):
        from app.core.config import get_settings
        from app.services.listener_validation import _reserved_ports

        assert 5432 not in _reserved_ports(db)
        monkeypatch.setattr(get_settings(), "COREX_HOST_PORTS", "5432=PostgreSQL,3000=web UI")
        assert _reserved_ports(db)[5432] == "coreX (PostgreSQL)"

    def test_status_page(self, db, monkeypatch):
        from app.core.config import get_settings
        from app.services.angie import _GenCtx, generate_status_server

        def listen():
            return re.findall(r"^\s*listen\s+(\S+);", generate_status_server(_GenCtx(db), db), re.M)

        assert listen() == ["8404"]
        monkeypatch.setattr(get_settings(), "ANGIE_STATS_LISTEN", "127.0.0.1:8404")
        assert listen() == ["127.0.0.1:8404"]

    def test_minimal_config_of_the_image_follows_the_setting(self):
        script = (REPO_ROOT / "angie" / "entrypoint.sh").read_text()
        assert "listen ${ANGIE_STATS_LISTEN:-8404};" in script


def test_the_control_socket_is_only_in_the_api(corex_host, services):
    directory = os.path.dirname(corex_host.CONTROL_SOCKET)
    assert [name for name, service in services.items() if any(source == directory for source, _, _ in service.binds)] == [
        "api"
    ]
