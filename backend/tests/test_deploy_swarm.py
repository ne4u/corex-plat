"""Tests for the Docker Swarm deploy target in deploy.py.

Covers:
- _deploy_swarm function exists
- argparse accepts --target swarm
- Swarm constants are correct
- _stack_cmd builds the right command
- _detect_swarm_active exists
- SWARM_IMAGE_NAMES mapping is correct
"""

import inspect
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
import yaml

import deploy

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestSwarmDeployFunction:
    def test_deploy_swarm_exists(self):
        assert hasattr(deploy, "_deploy_swarm")
        assert callable(deploy._deploy_swarm)

    def test_deploy_swarm_signature(self):
        sig = inspect.signature(deploy._deploy_swarm)
        params = list(sig.parameters.keys())
        assert params == ["args"]
        assert sig.return_annotation == int

    def test_detect_swarm_active_exists(self):
        assert hasattr(deploy, "_detect_swarm_active")
        assert callable(deploy._detect_swarm_active)

    def test_stack_cmd_exists(self):
        assert hasattr(deploy, "_stack_cmd")
        assert callable(deploy._stack_cmd)


class TestSwarmConstants:
    def test_swarm_stack_file(self):
        assert deploy.SWARM_STACK_FILE == "docker-swarm.yml"

    def test_swarm_image_names(self):
        assert "api" in deploy.SWARM_IMAGE_NAMES
        assert "angie" in deploy.SWARM_IMAGE_NAMES
        assert "policy-agent" in deploy.SWARM_IMAGE_NAMES
        assert "frontend" in deploy.SWARM_IMAGE_NAMES
        assert deploy.SWARM_IMAGE_NAMES["api"] == "corex-plat-api"
        assert deploy.SWARM_IMAGE_NAMES["angie"] == "corex-plat-angie"
        assert deploy.SWARM_IMAGE_NAMES["policy-agent"] == "corex-plat-policy-agent"
        assert deploy.SWARM_IMAGE_NAMES["frontend"] == "corex-plat-frontend"

    def test_swarm_full_redeploy_paths(self):
        assert "docker-swarm.yml" in deploy.SWARM_FULL_REDEPLOY_PATHS
        # .env.example changes are advisory-only for existing deployments:
        # remote .env files are seeded once and then owned by the host.
        assert ".env.example" not in deploy.SWARM_FULL_REDEPLOY_PATHS

    def test_swarm_optional_image_names(self):
        assert "mcp-gateway-rs" in deploy.SWARM_OPTIONAL_IMAGE_NAMES
        assert deploy.SWARM_OPTIONAL_IMAGE_NAMES["mcp-gateway-rs"] == "corex-plat-mcp-gateway-rs"
        assert "mcp-server" in deploy.SWARM_OPTIONAL_IMAGE_NAMES


class TestStackCmd:
    def test_stack_cmd_basic(self):
        cmd = deploy._stack_cmd("corex")
        assert "docker stack deploy" in cmd
        assert "docker-swarm.yml" in cmd
        assert "corex" in cmd

    def test_stack_cmd_with_args(self):
        cmd = deploy._stack_cmd("corex", "--with-registry-auth")
        assert "--with-registry-auth" in cmd

    def test_stack_cmd_different_name(self):
        cmd = deploy._stack_cmd("mystack")
        assert "mystack" in cmd


class TestSwarmArgparse:
    def test_swarm_in_target_choices(self):
        """The argparse --target should accept 'swarm'."""
        src = inspect.getsource(deploy.main)
        assert '"swarm"' in src or "'swarm'" in src

    def test_stack_name_arg_exists(self):
        """--stack-name should be an argparse argument."""
        src = inspect.getsource(deploy.main)
        assert "--stack-name" in src

    def test_registry_arg_exists(self):
        """--registry should be an argparse argument."""
        src = inspect.getsource(deploy.main)
        assert "--registry" in src

    def test_swarm_dispatch(self):
        """main() should dispatch to _deploy_swarm for --target swarm."""
        src = inspect.getsource(deploy.main)
        assert "_deploy_swarm" in src
        assert 'args.target == "swarm"' in src


class TestSwarmDeployFlow:
    def test_swarm_flow_does_not_use_compose(self):
        """The swarm deploy flow should NOT use docker compose."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "docker compose" not in src
        assert "_compose_cmd" not in src

    def test_swarm_flow_uses_stack_deploy(self):
        """The swarm deploy flow should use docker stack deploy."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "docker stack deploy" in src or "_stack_cmd" in src

    def test_swarm_flow_checks_swarm_active(self):
        """The swarm deploy flow should check that Swarm is active."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "_detect_swarm_active" in src

    def test_swarm_flow_does_not_reference_helm(self):
        """The swarm deploy flow should NOT reference helm or k8s."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "helm" not in src.lower()
        assert "kubectl" not in src.lower()

    def test_swarm_flow_builds_images(self):
        """The swarm deploy flow should build images on remote."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "docker build" in src

    def test_swarm_flow_uploads_manifest(self):
        """The swarm deploy flow should upload a deploy manifest."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "_upload_manifest" in src
        assert '"target": "swarm"' in src or "'target': 'swarm'" in src or '"target": "swarm"' in src

    def test_swarm_flow_sets_swarm_env(self):
        """The swarm deploy flow should set SWARM_MODE=true in the stack env."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "SWARM_MODE=true" in src

    def test_ha_swarm_defaults_to_two_policy_agents(self):
        """HA output/topology and the actual agent replica default must agree."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "SWARM_AGENT_REPLICAS=${SWARM_AGENT_REPLICAS:-2}" in src
        assert "SWARM_VALKEY_REPLICA_REPLICAS=${SWARM_VALKEY_REPLICA_REPLICAS:-1}" in src
        assert "SWARM_SENTINEL_REPLICAS=${SWARM_SENTINEL_REPLICAS:-3}" in src

    def test_ha_swarm_emits_sentinel_topology_settings(self):
        """Sentinel containers alone do not configure the API client topology."""
        src = inspect.getsource(deploy._deploy_swarm)
        assert "VALKEY_SENTINEL_ENABLED=true" in src
        assert "VALKEY_SENTINEL_HOSTS=${VALKEY_SENTINEL_HOSTS:-valkey-sentinel:26379}" in src
        assert "VALKEY_SENTINEL_SERVICE=${VALKEY_SENTINEL_SERVICE:-mymaster}" in src


@pytest.mark.parametrize(
    "path",
    [
        "docker-compose.yml",
        "docker-compose.ha.yml",
        "docker-swarm.yml",
        "k8s/charts/corex-manager/templates/valkey.yaml",
    ],
)
def test_valkey_keeps_its_data_and_has_a_memory_limit(path):
    src = (REPO_ROOT / path).read_text()
    # Without the copied snapshot, the append-only file would start empty.
    seed = src.index("cp dump.rdb appendonlydir/appendonly.aof.1.base.rdb")
    assert seed < src.index("--appendonly yes --appendfsync everysec")
    assert '_MAXMEMORY" --maxmemory-policy noeviction' in src
    # Valkey does not start with an option it does not know.
    assert "--replicaauth" not in src
    assert "--primaryauth" in src
    # Otherwise Sentinel lists a server twice and can make it follow itself.
    assert "--replica-announce-ip" in src


def test_gateway_and_captcha_follow_a_valkey_failover():
    ha = (REPO_ROOT / "docker-compose.ha.yml").read_text()
    gateway = ha[ha.index("\n  mcp-gateway-rs:") : ha.index("\n  cap:")]
    assert "VALKEY_SENTINEL_ENABLED=true" in gateway
    assert "VALKEY_SENTINELS=" in ha[ha.index("\n  cap:") :]

    swarm = (REPO_ROOT / "docker-swarm.yml").read_text()
    assert swarm.count("VALKEY_SENTINEL_ENABLED=${VALKEY_SENTINEL_ENABLED:-false}") == 2
    assert "VALKEY_SENTINELS=${CAP_VALKEY_SENTINELS:-}" in swarm
    for source in (inspect.getsource(deploy._deploy_swarm), (REPO_ROOT / "install.sh").read_text()):
        assert "VALKEY_SENTINEL_ENABLED=true" in source
        assert "CAP_VALKEY_SENTINELS=" in source

    templates = REPO_ROOT / "k8s/charts/corex-manager/templates"
    assert (templates / "statefulset.yaml").read_text().count("name: VALKEY_SENTINEL_ENABLED") == 2
    assert "name: VALKEY_SENTINELS" in (templates / "cap.yaml").read_text()


@pytest.mark.parametrize("name,angies", [
    ("docker-compose.yml", ["angie"]),
    ("docker-compose.ha.yml", ["angie", "angie2"]),
    ("docker-swarm.yml", ["angie"]),
])
def test_the_mcp_gateway_trusts_its_own_angie_by_default(name, angies):
    """Otherwise all agents have Angie's address there, and one with a wrong
    token gets all of them locked out. A value in .env wins, and .env.example
    has an empty one."""
    services = yaml.safe_load((REPO_ROOT / name).read_text())["services"]
    environment = dict(line.split("=", 1) for line in services["mcp-gateway-rs"]["environment"])
    trusted = ",".join(("tasks." if "swarm" in name else "") + angie for angie in angies)
    assert environment["MCP_TRUSTED_PROXY_CIDRS"] == f"${{MCP_TRUSTED_PROXY_CIDRS:-{trusted}}}"
    assert "\nMCP_TRUSTED_PROXY_CIDRS=\n" in (REPO_ROOT / ".env.example").read_text()

    # The names are those that containers on this network have for it.
    if name != "docker-compose.ha.yml":
        assert "dataplane" in services
    else:
        assert services["angie2"]["networks"]["corex-net"]["aliases"] == ["angie2"]


def test_swarm_angie_goes_to_the_mcp_gateway_itself():
    """Behind the address of the service, all containers on the network have the
    same address for the gateway, so it could not tell Angie from the others."""
    services = yaml.safe_load((REPO_ROOT / "docker-swarm.yml").read_text())["services"]
    environment = dict(line.split("=", 1) for line in services["api"]["environment"])
    assert environment["MCP_GATEWAY_RS_INTERNAL_HOST"] == "${MCP_GATEWAY_RS_INTERNAL_HOST-tasks.mcp-gateway-rs}"
    assert "mcp-gateway-rs" in services


def test_swarm_data_folders_are_made_after_env():
    """The command reads .env. Without the folders, Swarm rejects the tasks."""
    src = inspect.getsource(deploy._deploy_swarm)
    assert src.index("cp .env.example .env") < src.index("mkdir -p \\\"$DATA_DIR")


def _swarm_services():
    return yaml.safe_load((REPO_ROOT / "docker-swarm.yml").read_text())["services"]


@pytest.mark.parametrize("name", list(_swarm_services()))
def test_swarm_can_deploy_the_service(name):
    """What `docker compose config` accepts and `docker stack deploy` does not."""
    service = _swarm_services()[name]
    # "port published with ingress mode can't be used with dnsrr mode". And
    # Angie would keep the address of an agent from before its restart.
    assert "endpoint_mode" not in service["deploy"]
    assert service.get("entrypoint") != []  # ignored: the image's own one runs
    # Three failures in the whole life of a service would be its end. On the
    # first start, the api fails until postgres is up.
    assert "max_attempts" not in service["deploy"]["restart_policy"]
    # The inner variable would not be replaced.
    assert not re.search(r"\$\{[^}]*\$\{", (REPO_ROOT / "docker-swarm.yml").read_text())


def test_swarm_nodes_need_no_file_of_the_manager():
    """A path next to docker-swarm.yml exists on the manager only."""
    for name, service in _swarm_services().items():
        for volume in service.get("volumes", []):
            assert not str(volume).startswith("./"), name


def test_swarm_sentinels_have_the_settings_of_the_file():
    """They write it themselves, see above."""
    script = _swarm_services()["valkey-sentinel"]["command"][-1].replace("$$S", "mymaster")
    for line in (REPO_ROOT / "valkey" / "sentinel.conf").read_text().splitlines():
        if line and not line.startswith("#"):
            assert line in script


def test_swarm_dataplane_keeps_the_angie_task_name():
    """Config pushes and the remote node API still address tasks.angie."""
    service = _swarm_services()["dataplane"]
    assert service["networks"]["corex-net"]["aliases"] == ["angie", "haproxy"]
    environment = dict(line.split("=", 1) for line in _swarm_services()["api"]["environment"])
    assert environment["HAPROXY_INSTANCES"] == "${HAPROXY_INSTANCES:-angie=http://tasks.angie:9100}"
    assert environment["REMOTE_NODE_API_URL"] == "${REMOTE_NODE_API_URL:-http://tasks.angie:9100}"


def test_swarm_with_haproxy_keeps_all_ports(monkeypatch):
    """Docker merges the ports of a service by number: with the service in both
    files, 443/udp replaced 443/tcp."""
    haproxy = yaml.safe_load((REPO_ROOT / "docker-swarm.haproxy.yml").read_text())["services"]
    services = _swarm_services()
    assert "dataplane" not in haproxy
    assert {"443:443", "443:443/udp"} <= set(services["dataplane"]["ports"])
    # So the folder and the image come from variables, and the second file
    # does not deploy without the first of them.
    assert "${DATA_DIR:-./data}/${SWARM_PROXY_DATA:-angie}:/app/data" in services["dataplane"]["volumes"]
    assert "${SWARM_PROXY_DATA:?" in haproxy["api"]["volumes"][0]
    assert 'stack_env+=("SWARM_PROXY_DATA=haproxy")' in (REPO_ROOT / "install.sh").read_text()
    monkeypatch.setattr(deploy, "_COMPOSE_PROXY_ENGINE", "haproxy")
    assert deploy._proxy_stack_env() == [
        "SWARM_PROXY_DATA=haproxy", "SWARM_ANGIE_IMAGE=${SWARM_HAPROXY_IMAGE:-corex-plat-haproxy:latest}"]
    monkeypatch.setattr(deploy, "_COMPOSE_PROXY_ENGINE", "angie")
    assert deploy._proxy_stack_env() == []
    # Every other service that shares the folder of the proxy.
    folder = "${DATA_DIR:-./data}/angie:/app/data"
    shared = {n for n, s in services.items() if any(str(v).startswith(folder) for v in s.get("volumes", []))}
    assert shared == set(haproxy)


def test_swarm_angie_asks_the_agent_over_tcp():
    """.env has the unix socket of the other installations, and must not win."""
    assert "POLICY_AGENT_SOCKET=tcp:policy-agent:9000" in _swarm_services()["api"]["environment"]
    assert "POLICY_AGENT_SOCKET=unix:" in (REPO_ROOT / ".env.example").read_text()


def test_every_swarm_valkey_announces_its_service_name():
    swarm = (REPO_ROOT / "docker-swarm.yml").read_text()
    primary = swarm[swarm.index("\n  valkey:") : swarm.index("\n  valkey-replica:")]
    replica = swarm[swarm.index("\n  valkey-replica:") : swarm.index("\n  valkey-sentinel:")]
    assert "--replica-announce-ip valkey\n" in primary
    assert "--replica-announce-ip valkey-replica\n" in replica
    assert "VALKEY_REPLICAS=${SWARM_VALKEY_REPLICA_REPLICAS:-0}" in replica


@pytest.mark.parametrize("exists, calls", [
    (True, ["service inspect corex_angie", "service rm corex_angie"]),
    (False, ["service inspect corex_angie"]),
])
def test_swarm_removes_the_proxy_service_with_its_old_name(tmp_path, exists, calls):
    """`stack deploy` keeps it otherwise, and with it ports 80 and 443."""
    import subprocess

    log, docker = tmp_path / "log", tmp_path / "docker"
    docker.write_text(f'#!/bin/sh\necho "$@" >>{log}\n[ "$2" != inspect ] || exit {0 if exists else 1}\n')
    docker.chmod(0o755)
    command = f"{deploy._remove_old_proxy_cmd('corex')} && echo deployed"
    done = subprocess.run(["sh", "-c", command], env={"PATH": f"{tmp_path}:/usr/bin:/bin"}, capture_output=True, text=True)
    assert done.stdout.splitlines()[-1] == "deployed"
    assert log.read_text().splitlines() == calls
    assert "_remove_old_proxy_cmd(stack_name)" in inspect.getsource(deploy._deploy_swarm)
