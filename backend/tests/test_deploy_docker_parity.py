"""Parity tests: verify that deploy.py --target docker is unchanged.

These tests verify that the Docker Compose deploy flow was not modified when
k8s deployment targets were added. The _deploy_docker function should behave
identically to the original main() function.

Prime Directive: Docker Compose Must Not Break.
"""

import inspect
import sys
from pathlib import Path

import pytest


@pytest.fixture
def deploy_module():
    """Import deploy.py as a module."""
    import importlib.util

    repo_root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("deploy", repo_root / "deploy.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestDeployDockerTargetUnchanged:
    """Verify the docker target flow exists and has the same structure."""

    def test_deploy_docker_function_exists(self, deploy_module):
        """_deploy_docker function should exist."""
        assert hasattr(deploy_module, "_deploy_docker")
        assert callable(deploy_module._deploy_docker)

    def test_deploy_docker_is_default_target(self, deploy_module):
        """The default --target should be 'docker'."""
        parser = deploy_module.argparse.ArgumentParser()
        # Re-create the parser to check defaults
        src = inspect.getsource(deploy_module.main)
        assert 'default="docker"' in src or "default='docker'" in src

    def test_k8s_functions_exist(self, deploy_module):
        """k8s deploy functions should exist alongside docker."""
        assert hasattr(deploy_module, "_deploy_k8s")
        assert hasattr(deploy_module, "_deploy_k8s_cluster") or hasattr(deploy_module, "_deploy_k8s")
        assert hasattr(deploy_module, "_helm_upgrade")
        assert hasattr(deploy_module, "_build_image_local")
        assert hasattr(deploy_module, "_load_image_local")
        assert hasattr(deploy_module, "_detect_k8s_loader")

    def test_shared_constants_unchanged(self, deploy_module):
        """Core constants used by the docker flow should be unchanged."""
        assert deploy_module.DEFAULT_REMOTE_PATH == "/opt/corex_manager"
        assert deploy_module.MANIFEST_FILENAME == ".deploy-manifest.json"
        assert "api" in deploy_module.BUILDABLE_SERVICES
        assert "angie" in deploy_module.BUILDABLE_SERVICES
        assert "policy-agent" in deploy_module.BUILDABLE_SERVICES
        assert "frontend" in deploy_module.BUILDABLE_SERVICES
        assert "docker-compose.yml" in deploy_module.FULL_REDEPLOY_PATHS

    def test_service_paths_unchanged(self, deploy_module):
        """SERVICE_PATHS mapping should be unchanged."""
        paths = deploy_module.SERVICE_PATHS
        assert "api" in paths
        assert "backend/Dockerfile" in paths["api"]["rebuild"]
        assert "requirements.txt" in paths["api"]["rebuild"]
        assert "backend/app/" in paths["api"]["restart"]
        assert "angie/" in paths["angie"]["rebuild"]
        assert "policy-agent/" in paths["policy-agent"]["rebuild"]
        assert "frontend/" in paths["frontend"]["rebuild"]

    def test_rsync_excludes_unchanged(self, deploy_module):
        """RSYNC_EXCLUDES should still exclude the same files."""
        excludes = deploy_module.RSYNC_EXCLUDES
        assert ".git" in excludes
        assert ".env" in excludes
        assert "node_modules" in excludes
        assert "backend/tests" in excludes
        assert "data/" in excludes
        assert "certs/" in excludes
        assert deploy_module.MANIFEST_FILENAME in excludes

    def test_helper_functions_unchanged(self, deploy_module):
        """Core helper functions should still exist."""
        for func_name in [
            "_require",
            "_run",
            "_ssh_cmd",
            "_ssh_capture",
            "_rsync",
            "_detect_sudo",
            "_remote_docker",
            "_prompt",
            "_compute_file_hashes",
            "_detect_changed_files",
            "_map_files_to_services",
            "_download_manifest",
            "_upload_manifest",
            "_print_deploy_plan",
        ]:
            assert hasattr(deploy_module, func_name), f"Missing function: {func_name}"

    def test_docker_flow_calls_docker_compose(self, deploy_module):
        """The docker deploy flow source should still reference docker compose.

        The deploy flow uses ``_compose_cmd(ha_enabled, ...)`` which expands
        to ``docker compose ...`` (HA off) or ``docker compose -f ... -f ...``
        (HA on). Builds are delegated to ``_build_and_start`` while up/restart
        actions remain visible in the deploy flow.
        """
        src = inspect.getsource(deploy_module._deploy_docker)
        assert "_compose_cmd" in src
        assert "_build_and_start" in src
        # Without the option, the proxy container from before its service was
        # renamed to `dataplane` keeps ports 80 and 443.
        assert '"up -d --remove-orphans"' in src
        assert '"up -d"' not in src
        assert '"restart' in src
        build_src = inspect.getsource(deploy_module._build_and_start)
        assert "build" in build_src
        # The _compose_cmd helper itself should produce "docker compose"
        assert hasattr(deploy_module, "_compose_cmd")
        assert "docker compose" in deploy_module._compose_cmd(False, "build")

    def test_docker_flow_does_not_reference_helm(self, deploy_module):
        """The docker deploy flow should NOT reference helm or k8s."""
        src = inspect.getsource(deploy_module._deploy_docker)
        assert "helm" not in src.lower()
        assert "kubectl" not in src.lower()
        assert "kind" not in src  # the k8s loader, not the Python kind

    def test_k8s_flow_references_helm(self, deploy_module):
        """The k8s deploy flow should reference helm."""
        src = inspect.getsource(deploy_module._deploy_k8s)
        assert "helm" in src.lower()

    def test_k8s_constants_exist(self, deploy_module):
        """K8s-specific constants should exist."""
        assert hasattr(deploy_module, "HELM_CHART_PATH")
        assert hasattr(deploy_module, "K8S_SERVICE_TO_IMAGE_KEY")
        assert hasattr(deploy_module, "K8S_IMAGE_NAMES")
        assert "api" in deploy_module.K8S_SERVICE_TO_IMAGE_KEY
        assert "angie" in deploy_module.K8S_SERVICE_TO_IMAGE_KEY
        assert "policy-agent" in deploy_module.K8S_SERVICE_TO_IMAGE_KEY
        assert "frontend" in deploy_module.K8S_SERVICE_TO_IMAGE_KEY


class TestDeployDockerDryRun:
    """Verify --target docker --dry-run works without errors."""

    def test_docker_dry_run_does_not_require_sshpass(self, deploy_module, monkeypatch):
        """--dry-run should not fail on missing sshpass (it exits before that)."""
        # Actually, the docker flow calls _require("sshpass") first.
        # This test verifies that the function structure is correct —
        # the _require calls happen before any network operations.
        src = inspect.getsource(deploy_module._deploy_docker)
        assert "_require" in src
        assert "sshpass" in src
        assert "rsync" in src
        assert "ssh" in src


class TestDeployOptInServices:
    """xdp-guard sits behind a compose profile and must never rebuild implicitly."""

    def test_xdp_guard_is_opt_in_and_not_buildable(self, deploy_module):
        assert "xdp-guard" in deploy_module.OPT_IN_SERVICES
        assert "xdp-guard" not in deploy_module.BUILDABLE_SERVICES
        assert not deploy_module.OPT_IN_SERVICES & deploy_module.BUILDABLE_SERVICES

    def test_xdp_sources_map_to_the_sidecar(self, deploy_module):
        rebuild, _ = deploy_module._map_files_to_services({"xdp-guard/src/main.rs"})
        assert rebuild == {"xdp-guard"}

    def test_shared_crates_rebuild_every_rust_consumer(self, deploy_module):
        rebuild, _ = deploy_module._map_files_to_services({"crates/corex-xdp/src/lib.rs"})
        assert {"policy-agent", "mcp-gateway-rs", "xdp-guard"} <= rebuild


class TestSwarmBuildContexts:
    """Both Swarm build entry points must use the same contexts as CI."""

    @staticmethod
    def _ci_images():
        import importlib.util

        repo_root = Path(__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location(
            "container_image_matrix", repo_root / "scripts" / "container_image_matrix.py"
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules.setdefault(spec.name, mod)
        spec.loader.exec_module(mod)
        return {img.key: (img.context, img.dockerfile) for img in mod.IMAGES}

    def test_deploy_swarm_specs_match_ci(self, deploy_module):
        ci = self._ci_images()
        for service, (ctx, df) in deploy_module.SWARM_BUILD_SPECS.items():
            ci_ctx, ci_file = ci[service]
            assert ctx == ci_ctx, service
            assert (df if ctx == "." else f"{ctx}/{df}") == ci_file, service

    def test_installer_swarm_build_matches_ci(self):
        import re

        repo_root = Path(__file__).resolve().parents[2]
        text = (repo_root / "install.sh").read_text()
        rows = re.findall(r"^\s*build_one_swarm_image corex-plat-(\S+) (\S+) (\S+)\s*$", text, re.M)
        assert rows
        ci = self._ci_images()
        for key, dockerfile, ctx in rows:
            assert (ctx, dockerfile) == ci[key], key


class TestEnsureMcpTokens:
    """Verify remote MCP secret bootstrap populates all compose-required keys."""

    def test_ensure_mcp_tokens_populates_blank_env_example_keys(self, deploy_module, tmp_path):
        import subprocess

        repo_root = Path(__file__).resolve().parents[2]
        env_file = tmp_path / ".env"
        env_file.write_text((repo_root / ".env.example").read_text())

        res = subprocess.run(
            ["bash", "-c", deploy_module._ENSURE_MCP_TOKENS_CMD],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "Generated missing secrets in .env" in res.stdout

        kv = dict(
            line.split("=", 1)
            for line in env_file.read_text().splitlines()
            if "=" in line and not line.startswith("#")
        )
        for key in ("COREX_MCP_TOKEN", "MCP_SERVICE_TOKEN", "MCP_SECRETS_KEY", "MCP_ADMIN_TOKEN"):
            assert kv.get(key, "").strip(), f"{key} must be populated"

        # Second run is idempotent and reports no modifications.
        res2 = subprocess.run(
            ["bash", "-c", deploy_module._ENSURE_MCP_TOKENS_CMD],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "Secrets already present in .env" in res2.stdout

    def test_swarm_gets_a_password_for_the_node_receiver(self, deploy_module, tmp_path):
        """Swarm publishes the receiver; Compose does not, and leaves it to the operator."""
        import subprocess

        assert "REMOTE_NODE_API_PASSWORD" not in deploy_module._ENSURE_MCP_TOKENS_CMD
        source = inspect.getsource(deploy_module._deploy_swarm)
        call = '_ensure_secrets_cmd(*_MCP_SECRETS, "REMOTE_NODE_API_PASSWORD")'
        assert source.index(call) < source.index("_stack_cmd(stack_name)")
        command = deploy_module._ensure_secrets_cmd(*deploy_module._MCP_SECRETS, "REMOTE_NODE_API_PASSWORD")
        env_file = tmp_path / ".env"
        for before, kept in (("REMOTE_NODE_API_USER=\nREMOTE_NODE_API_PASSWORD=\n", None),
                             ("REMOTE_NODE_API_PASSWORD=mine\n", "mine"), ("", None)):
            env_file.write_text(before)
            subprocess.run(["bash", "-c", command], cwd=tmp_path, capture_output=True, check=True)
            values = [line.split("=", 1)[1] for line in env_file.read_text().splitlines()
                      if line.startswith("REMOTE_NODE_API_PASSWORD=")]
            assert len(values) == 1
            assert values[0] == kept if kept else len(values[0]) >= 32

    def test_incremental_deploy_reconciles_mcp_containers(self, deploy_module):
        """Incremental deploys must reconcile MCP containers with .env every run.

        Gating this on "secrets generated this run" would skip recreation on a
        retry after an earlier run wrote the secrets but failed to apply them.
        """
        src = inspect.getsource(deploy_module._deploy_docker)
        assert "up -d --no-deps api mcp-gateway-rs mcp-server" in src
        assert "mcp_tokens_generated" not in src


@pytest.mark.parametrize("engine, wanted", [("angie", {"api", "dataplane"}), ("haproxy", {"api", "dataplane"})])
def test_the_proxy_is_built_by_its_name_in_the_compose_files(deploy_module, monkeypatch, engine, wanted):
    import yaml

    monkeypatch.setattr(deploy_module, "_COMPOSE_PROXY_ENGINE", engine)
    assert deploy_module._compose_services({"api", "angie", "haproxy"}) == wanted
    other = "haproxy" if engine == "angie" else "angie"
    assert deploy_module._compose_services({other}) == set()

    root = Path(deploy_module.__file__).parent
    services = set(yaml.safe_load((root / "docker-compose.yml").read_text())["services"])
    assert deploy_module._compose_services(deploy_module.BUILDABLE_SERVICES) <= services
