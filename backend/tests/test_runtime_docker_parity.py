"""Parity tests: verify that DockerRuntime exercises the Docker SDK the same
way the inline calls did — ported to the Angie + policy-agent surface.

  haproxy -c -f <cfg>   → angie -t -c <cfg>
  haproxy -vv           → angie -V
  restart_coraza        → restart_agent (policy-agent container)
  varnish ops           → removed (cache purge is HTTP to angie now)

Prime Directive: Docker Compose Must Not Break.
"""

import sys
from unittest.mock import MagicMock

import pytest


@pytest.fixture
def mock_docker_sdk(monkeypatch):
    """Inject a mock docker module so DockerRuntime can use it.

    Patches the module-level `docker` variable in docker_runtime.py directly,
    since it was imported at module load time and won't pick up sys.modules
    changes.
    """
    mock_container = MagicMock()
    mock_client = MagicMock()
    mock_client.containers.get.return_value = mock_container
    mock_docker_mod = MagicMock()
    mock_docker_mod.from_env.return_value = mock_client

    monkeypatch.setitem(sys.modules, "docker", mock_docker_mod)

    # Patch the module-level docker variable in docker_runtime
    import app.services.runtime.docker_runtime as dr_module

    monkeypatch.setattr(dr_module, "docker", mock_docker_mod)

    # Clear the runtime cache so DockerRuntime is re-instantiated
    from app.services.runtime import get_runtime

    get_runtime.cache_clear()

    return mock_docker_mod, mock_client, mock_container


class TestDockerRuntimeAngieValidation:
    """Verify DockerRuntime.validate_dataplane_config matches original behavior."""

    def test_returns_true_on_exit_code_zero(self, mock_docker_sdk):
        """When exec_run returns ec=0, validation succeeds."""
        mock_docker, mock_client, mock_container = mock_docker_sdk
        mock_container.exec_run.return_value = (0, b"Configuration valid")

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        ok, output = rt.validate_dataplane_config("/tmp/test.conf")

        assert ok is True
        assert output == "Configuration valid"
        mock_container.exec_run.assert_called_once_with("angie -t -c /tmp/test.conf")

    def test_returns_false_on_nonzero_exit_code(self, mock_docker_sdk):
        """When exec_run returns ec=1, validation fails with the error output."""
        mock_docker, mock_client, mock_container = mock_docker_sdk
        mock_container.exec_run.return_value = (1, b"Syntax error on line 5")

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        ok, output = rt.validate_dataplane_config("/tmp/test.conf")

        assert ok is False
        assert "Syntax error" in output

    def test_returns_failure_message_when_docker_not_installed(self, monkeypatch):
        """When docker SDK is not installed, returns the same failure prefix
        as the original code so the caller can fall back."""
        # Patch the module-level docker variable to None
        import app.services.runtime.docker_runtime as dr_module

        monkeypatch.setattr(dr_module, "docker", None)

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        ok, output = rt.validate_dataplane_config("/tmp/test.conf")

        assert ok is False
        assert output.startswith("angie container check failed")


class TestDockerRuntimeAngieVersion:
    """Verify DockerRuntime.dataplane_version matches original behavior."""

    def test_returns_output_on_success(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk
        mock_container.exec_run.return_value = (0, b"Angie version 1.8\nFeature: geoip2")

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        result = rt.dataplane_version()

        assert result is not None
        assert "geoip2" in result
        mock_container.exec_run.assert_called_once_with("angie -V")

    def test_returns_none_on_exception(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk
        mock_container.exec_run.side_effect = Exception("connection refused")

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        result = rt.dataplane_version()

        assert result is None


class TestDockerRuntimeAgentRestart:
    """Verify DockerRuntime.restart_agent matches original restart_coraza behavior."""

    def test_finds_and_restarts_container_by_label(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk

        # Create a container with the compose service label
        labeled_container = MagicMock()
        labeled_container.name = "corex_policy-agent_1"
        labeled_container.labels = {"com.docker.compose.service": "policy-agent"}

        other_container = MagicMock()
        other_container.name = "corex_api_1"
        other_container.labels = {"com.docker.compose.service": "api"}

        mock_client.containers.list.return_value = [other_container, labeled_container]

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        result = rt.restart_agent()

        assert result is True
        labeled_container.restart.assert_called_once_with(timeout=10)

    def test_finds_container_by_name_fallback(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk

        named_container = MagicMock()
        named_container.name = "my-policy-agent-instance"
        named_container.labels = {}

        mock_client.containers.list.return_value = [named_container]

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        result = rt.restart_agent()

        assert result is True
        named_container.restart.assert_called_once_with(timeout=10)

    def test_returns_false_when_container_not_found(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk
        mock_client.containers.list.return_value = []

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        result = rt.restart_agent()

        assert result is False


class TestDockerRuntimeStoppedContainerRestart:
    """Stopped containers must remain visible to service restart lookups."""

    def test_restart_service_restarts_stopped_policy_agent(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk

        stopped_container = MagicMock()
        stopped_container.name = "corex_policy-agent_1"
        stopped_container.labels = {"com.docker.compose.service": "policy-agent"}
        stopped_container.status = "exited"
        mock_client.containers.list.return_value = [stopped_container]

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        ok, message = rt.restart_service("policy-agent")

        assert ok is True
        assert message == ""
        mock_client.containers.list.assert_called_with(all=True)
        stopped_container.restart.assert_called_once_with(timeout=10)

    def test_restart_service_restarts_stopped_vector(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk

        stopped_container = MagicMock()
        stopped_container.name = "corex_vector_1"
        stopped_container.labels = {"com.docker.compose.service": "vector"}
        stopped_container.status = "exited"
        mock_client.containers.list.return_value = [stopped_container]

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        ok, message = rt.restart_service("vector")

        assert ok is True
        assert message == ""
        mock_client.containers.list.assert_called_with(all=True)
        stopped_container.restart.assert_called_once_with(timeout=10)

    @pytest.mark.parametrize("asked", ["angie", "haproxy", "dataplane"])
    @pytest.mark.parametrize("installed", ["dataplane", "angie"])
    def test_restart_service_finds_the_proxy_by_any_of_its_names(self, mock_docker_sdk, asked, installed):
        """Its service was called `angie` before it became `dataplane`."""
        _, mock_client, _ = mock_docker_sdk
        other, proxy = MagicMock(labels={"com.docker.compose.service": "api"}), MagicMock()
        proxy.name = f"corex-{installed}-1"
        proxy.labels = {"com.docker.compose.service": installed}
        mock_client.containers.list.return_value = [other, proxy]

        from app.services.runtime.docker_runtime import DockerRuntime

        assert DockerRuntime().restart_service(asked) == (True, "")
        proxy.restart.assert_called_once_with(timeout=10)
        other.restart.assert_not_called()


class TestDockerRuntimeHealth:
    """Verify DockerRuntime health/describe methods."""

    def test_is_available_true_when_container_exists(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        assert rt.is_available() is True

    def test_is_available_false_on_exception(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk
        mock_client.containers.get.side_effect = Exception("not found")

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        assert rt.is_available() is False

    def test_describe_returns_docker_type(self, mock_docker_sdk):
        mock_docker, mock_client, mock_container = mock_docker_sdk

        from app.services.runtime.docker_runtime import DockerRuntime

        rt = DockerRuntime()
        desc = rt.describe()

        assert desc["type"] == "docker"
        assert desc["available"] is True
        assert desc["error"] is None


class TestDockerRuntimeLogs:
    def test_long_line_has_only_its_first_timestamp(self, mock_docker_sdk):
        """Docker puts a timestamp before each 16 KB of a line. In the middle
        of a JSON log line it breaks what the line carries."""
        from app.services.runtime.docker_runtime import DockerRuntime

        _, _, container = mock_docker_sdk
        stamp = b"2026-12-26T06:01:04.354594135Z "
        line = b'{"asset_beacon":"' + b"x" * 20_000 + b'"}'
        container.logs.return_value = (
            stamp + line[:16384] + stamp + line[16384:] + b"\n" + stamp + b"next\n"
        )
        assert DockerRuntime().dataplane_logs(timestamps=True).encode() == (
            stamp + line + b"\n" + stamp + b"next\n"
        )

    def test_error_gives_no_logs(self, mock_docker_sdk):
        from app.services.runtime.docker_runtime import DockerRuntime

        mock_docker_sdk[1].containers.get.side_effect = Exception("no such container")
        assert DockerRuntime().dataplane_logs() == ""


class TestRuntimeAutoDetection:
    """Verify the auto-detection logic selects the right runtime."""

    def test_detects_kubernetes_when_sa_token_exists(self, monkeypatch):
        monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
        monkeypatch.setattr("os.path.exists", lambda p: "serviceaccount" in p)

        from app.services.runtime import _detect_runtime

        assert _detect_runtime() == "kubernetes"

    def test_detects_docker_when_sock_exists(self, monkeypatch):
        monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)

        def mock_exists(p):
            return p == "/var/run/docker.sock"

        monkeypatch.setattr("os.path.exists", mock_exists)

        from app.services.runtime import _detect_runtime

        assert _detect_runtime() == "docker"

    def test_detects_none_when_nothing_available(self, monkeypatch):
        monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
        monkeypatch.setattr("os.path.exists", lambda p: False)

        from app.services.runtime import _detect_runtime

        assert _detect_runtime() == "none"


class TestNullRuntime:
    """Verify the null runtime gracefully degrades."""

    def test_all_operations_return_unavailable(self):
        from app.services.runtime import NullRuntime

        rt = NullRuntime()
        assert rt.is_available() is False
        assert rt.restart_agent() is False
        assert rt.reload_agent() is False
        assert rt.restart_vector() is False
        assert rt.dataplane_logs() == ""
        assert rt.dataplane_version() is None

        ok, msg = rt.validate_dataplane_config("/tmp/test.conf")
        assert ok is False
        assert "failed" in msg

        desc = rt.describe()
        assert desc["type"] == "none"
        assert desc["available"] is False
