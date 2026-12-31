"""Docker runtime backend — Angie data plane + policy-agent topology.

Same Docker-SDK mechanics as the HAProxy-era implementation: docker.from_env(),
container.exec_run(), container.restart(), container.logs(), container.kill().
Only the workload names and commands changed:

  haproxy -c -f <cfg>        → angie -t -c <cfg>
  dataplane API reload       → SIGHUP to PID 1 (angie master, daemon off)
  coraza-spoa container      → policy-agent container (SIGHUP = bundle reload;
                               SIGUSR1 = event-log reopen only)
  varnish ops                → removed (cache purge is HTTP to the angie
                               cache_purge location, see services/cache.py)
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager

from ..config import get_settings
from .base import RuntimeBackend

logger = logging.getLogger(__name__)
settings = get_settings()

try:
    import docker
except ImportError:  # pragma: no cover
    docker = None  # type: ignore


# Docker stores a line in chunks of 16 KB, and with timestamps it puts one
# before each chunk: also in the middle of a line.
_CHUNK_TIMESTAMP = re.compile(rb"(?<=[^\n])\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z ")


def _angie_container_name() -> str:
    from ..proxy_engine import container_name

    return container_name()


def _dataplane_container(client):
    """The installed proxy container: dataplane, or the older angie/haproxy name."""
    names = []
    for name in (_angie_container_name(), "dataplane", "angie", "haproxy"):
        if name and name not in names:
            names.append(name)
    last_error = None
    for name in names:
        try:
            return client.containers.get(name)
        except Exception as exc:
            last_error = exc
    raise last_error or RuntimeError("dataplane container not found")


def _agent_container_name() -> str:
    return os.environ.get("POLICY_AGENT_CONTAINER_NAME", getattr(settings, "POLICY_AGENT_CONTAINER_NAME", "policy-agent"))


@contextmanager
def _docker_client() -> Iterator:
    """Open a Docker SDK client and always close its sockets afterwards."""
    client = docker.from_env()
    try:
        yield client
    finally:
        try:
            client.close()
        except Exception:
            logger.debug("docker client close failed", exc_info=True)


class DockerRuntime(RuntimeBackend):
    """Runtime backend using the Docker SDK (docker.from_env)."""

    # ------------------------------------------------------------------
    # Data plane (Angie) operations
    # ------------------------------------------------------------------

    def validate_dataplane_config(self, config_path: str) -> tuple[bool, str]:
        """Run ``angie -t`` inside the running angie container via the Docker SDK.

        Wraps ``container.exec_run`` in a thread with a 30-second timeout because
        the Docker SDK's exec_run has no native timeout parameter and can hang
        indefinitely if the container or angie process is unresponsive.

        Note: we deliberately avoid the ``with ThreadPoolExecutor`` context manager
        because its ``__exit__`` calls ``shutdown(wait=True)``, which blocks until
        the worker thread finishes — defeating the timeout. Instead we use
        ``shutdown(wait=False)`` on timeout so the main thread can continue while
        the orphaned daemon thread cleans up on process exit.
        """
        if docker is None:
            return False, "angie container check failed: docker SDK not installed"
        container_name = _angie_container_name()

        def _run() -> tuple[int, str]:
            with _docker_client() as client:
                container = _dataplane_container(client)
                from ..proxy_engine import validate_command

                ec, output = container.exec_run(" ".join(validate_command(config_path)))
                return ec, (output or b"").decode().strip()

        import concurrent.futures

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        future = executor.submit(_run)
        try:
            ec, output = future.result(timeout=30)
            executor.shutdown(wait=True)
            return ec == 0, output
        except concurrent.futures.TimeoutError:
            executor.shutdown(wait=False)
            return False, "angie -t timed out after 30s in container"
        except Exception as e:
            executor.shutdown(wait=False)
            return False, f"angie container check failed: {e}"

    def dataplane_exec(self, command: list[str], timeout: int = 15) -> tuple[int, str]:
        """Run *command* in the angie container (same timeout pattern as
        validate_dataplane_config)."""
        if docker is None:
            return -1, "docker SDK not installed"
        container_name = _angie_container_name()

        def _run() -> tuple[int, str]:
            with _docker_client() as client:
                container = _dataplane_container(client)
                ec, output = container.exec_run(command)
                return ec, (output or b"").decode(errors="replace").strip()

        import concurrent.futures

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        future = executor.submit(_run)
        try:
            result = future.result(timeout=timeout)
            executor.shutdown(wait=True)
            return result
        except concurrent.futures.TimeoutError:
            executor.shutdown(wait=False)
            return -1, f"exec timed out after {timeout}s in container"
        except Exception as e:
            executor.shutdown(wait=False)
            return -1, f"exec in angie container failed: {e}"

    def reload_dataplane(self) -> bool:
        """SIGHUP the angie container — graceful master reload.

        Angie runs as PID 1 with ``daemon off``; SIGHUP makes the master
        re-read config and spawn fresh workers while old workers drain.
        """
        if docker is None:
            return False
        try:
            with _docker_client() as client:
                container = _dataplane_container(client)
                from ..proxy_engine import is_haproxy

                signal = "SIGUSR2" if is_haproxy() else "SIGHUP"
                container.kill(signal=signal)
                logger.info("Sent %s to dataplane container: %s", signal, container.name)
                return True
        except Exception as exc:
            logger.error("Failed to reload angie: %s", exc)
            return False

    def dataplane_version(self) -> str | None:
        """Run ``angie -V`` in the angie container via the Docker SDK."""
        if docker is None:
            return None
        try:
            with _docker_client() as client:
                container = _dataplane_container(client)
                from ..proxy_engine import version_command

                ec, out = container.exec_run(" ".join(version_command()))
                output = (out or b"").decode("utf-8", errors="replace")
                return output if output else None
        except Exception:
            return None

    def dataplane_logs(
        self,
        tail: int | None = None,
        since: int | None = None,
        timestamps: bool = False,
    ) -> str:
        """Fetch angie stdout logs via the Docker SDK."""
        if docker is None:
            return ""
        try:
            with _docker_client() as client:
                container = _dataplane_container(client)
                raw = container.logs(tail=tail, since=since, timestamps=timestamps)
                if isinstance(raw, bytes):
                    if timestamps:
                        raw = _CHUNK_TIMESTAMP.sub(b"", raw)
                    raw = raw.decode("utf-8", errors="replace")
                return raw or ""
        except Exception as exc:
            logger.debug("Could not read the Angie log: %s", exc)
            return ""

    # ------------------------------------------------------------------
    # Policy agent operations
    # ------------------------------------------------------------------

    def restart_agent(self) -> bool:
        """Restart the policy-agent container via the Docker API if available."""
        if docker is None:
            return False
        try:
            with _docker_client() as client:
                container = self._find_agent_container(client)
                if not container:
                    logger.warning("policy-agent container not found")
                    return False
                logger.info("Restarting policy-agent container: %s", container.name)
                container.restart(timeout=10)
                logger.info("policy-agent container restarted successfully")
                return True
        except Exception as exc:
            logger.error("Failed to restart policy-agent: %s", exc)
            return False

    def _signal_agent(self, signal: str) -> bool:
        """Send ``signal`` to the policy-agent container (PID 1)."""
        if docker is None:
            return False
        try:
            with _docker_client() as client:
                container = self._find_agent_container(client)
                if not container:
                    logger.warning("policy-agent container not found")
                    return False
                container.kill(signal=signal)
                logger.info(
                    "Sent %s to policy-agent container: %s", signal, container.name
                )
                return True
        except Exception as exc:
            logger.error("Failed to signal policy-agent (%s): %s", signal, exc)
            return False

    def reload_agent(self) -> bool:
        """SIGHUP — reload policy bundle (content-hash skip when unchanged)."""
        return self._signal_agent("SIGHUP")

    def reopen_agent_log(self) -> bool:
        """SIGUSR1 — reopen event log after rotation without CRS rebuild."""
        return self._signal_agent("SIGUSR1")

    @staticmethod
    def _find_agent_container(client):
        """Locate the policy-agent container by compose service label or name."""
        name = _agent_container_name()
        try:
            containers = client.containers.list(all=True)
            # With a second one, both have it in their name.
            for is_it in (
                lambda c: c.name == name,
                lambda c: (c.labels or {}).get("com.docker.compose.service") == "policy-agent",
                lambda c: "policy-agent" in c.name,
            ):
                if container := next(filter(is_it, containers), None):
                    return container
        except Exception as exc:
            logger.warning("Could not list containers: %s", exc)
        return None

    # ------------------------------------------------------------------
    # Vector operations
    # ------------------------------------------------------------------

    @staticmethod
    def _find_vector_container(client):
        """Locate the vector container by compose service label or name."""
        name = os.environ.get("VECTOR_CONTAINER_NAME", getattr(settings, "VECTOR_CONTAINER_NAME", "vector"))
        try:
            for container in client.containers.list(all=True):
                labels = container.labels or {}
                if labels.get("com.docker.compose.service") == "vector":
                    return container
                if container.name == name or "vector" in container.name:
                    return container
        except Exception as exc:
            logger.warning("Could not list containers: %s", exc)
        return None

    def restart_vector(self) -> bool:
        """Restart the vector container via the Docker API if available."""
        if docker is None:
            return False
        try:
            with _docker_client() as client:
                container = self._find_vector_container(client)
                if not container:
                    logger.warning("vector container not found")
                    return False
                logger.info("Restarting vector container: %s", container.name)
                container.restart(timeout=10)
                return True
        except Exception as exc:
            logger.error("Failed to restart vector: %s", exc)
            return False

    def vector_exec(self, command: list, timeout: int = 60) -> tuple[bool, str]:
        """Exec a command inside the vector container (exec_run + timeout)."""
        if docker is None:
            return False, "vector container not available: docker SDK not installed"

        def _run() -> tuple[int, str]:
            with _docker_client() as client:
                container = self._find_vector_container(client)
                if not container:
                    return -1, "vector container not found"
                ec, output = container.exec_run(command)
                return ec, (output or b"").decode("utf-8", errors="replace").strip()

        import concurrent.futures

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        future = executor.submit(_run)
        try:
            ec, output = future.result(timeout=timeout)
            executor.shutdown(wait=True)
            if ec == -1:
                return False, output
            return ec == 0, output
        except concurrent.futures.TimeoutError:
            executor.shutdown(wait=False)
            return False, f"vector exec timed out after {timeout}s"
        except Exception as e:
            executor.shutdown(wait=False)
            return False, f"vector exec failed: {e}"

    # ------------------------------------------------------------------
    # Health / introspection
    # ------------------------------------------------------------------

    def is_available(self) -> bool:
        """Return True if the Docker daemon is reachable and the angie container exists."""
        if docker is None:
            return False
        try:
            with _docker_client() as client:
                _dataplane_container(client)
                return True
        except Exception:
            return False

    def describe(self) -> dict:
        """Return a dict describing the Docker runtime for health endpoints."""
        if docker is None:
            return {"available": False, "error": "Docker SDK not installed", "type": "docker"}
        try:
            with _docker_client() as client:
                _dataplane_container(client)
                return {"available": True, "error": None, "type": "docker"}
        except Exception as exc:
            return {"available": False, "error": str(exc), "type": "docker"}

    def describe_vector(self) -> dict:
        """Return a dict describing the Vector container status."""
        if docker is None:
            return {"available": False, "running": False, "error": "Docker SDK not installed", "type": "docker"}
        try:
            with _docker_client() as client:
                container = self._find_vector_container(client)
                if not container:
                    return {"available": False, "running": False, "error": "vector container not found", "type": "docker"}
                # Refresh status from the daemon
                container.reload()
                running = container.status == "running"
                return {
                    "available": True,
                    "running": running,
                    "error": None if running else "container not running",
                    "type": "docker",
                }
        except Exception as exc:
            return {"available": False, "running": False, "error": str(exc), "type": "docker"}

    # ------------------------------------------------------------------
    # Generic service restart
    # ------------------------------------------------------------------

    def restart_service(self, service: str) -> tuple[bool, str]:
        """Restart a platform service container by compose service name.

        Locates the container by ``com.docker.compose.service`` label first,
        falling back to a name match. Uses the specialized restart paths for
        vector/policy-agent so behavior stays consistent with the rest of the
        codebase.
        """
        if service == "vector":
            ok = self.restart_vector()
            return ok, "" if ok else "vector container not available"
        if service == "policy-agent":
            ok = self.restart_agent()
            return ok, "" if ok else "policy-agent container not available"
        if docker is None:
            return False, "Docker SDK not installed"
        # The proxy has the name of its engine in installations from before the
        # service was called `dataplane`, and in requests of older clients.
        proxy = ("dataplane", "angie", "haproxy")
        names = proxy if service in proxy else (service,)
        try:
            with _docker_client() as client:
                containers = client.containers.list(all=True)
                container = next((
                    c for name in names for c in containers
                    if name in ((c.labels or {}).get("com.docker.compose.service"), c.name)
                ), None)
                if not container:
                    return False, f"container for service {service!r} not found"
                logger.info("Restarting %s container: %s", service, container.name)
                container.restart(timeout=10)
                return True, ""
        except Exception as exc:
            logger.error("Failed to restart %s: %s", service, exc)
            return False, str(exc)
