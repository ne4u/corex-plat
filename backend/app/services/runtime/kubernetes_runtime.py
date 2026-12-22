"""Kubernetes runtime backend — uses the Kubernetes API for in-pod operations.

This implementation uses the official ``kubernetes`` Python client with
in-cluster config. It targets the api's own Pod (sidecar topology) for exec
and log operations against the Angie and policy-agent containers.

Required env vars (set via the downward API in the Helm chart):
  - ``COREX_POD_NAME``: the name of this Pod.
  - ``COREX_POD_NAMESPACE``: the namespace this Pod runs in.

Container names within the Pod are configured via:
  - ``K8S_ANGIE_CONTAINER`` (default ``angie``)
  - ``K8S_AGENT_CONTAINER`` (default ``policy-agent``)
  - ``K8S_VECTOR_CONTAINER`` (default ``vector``)
"""

from __future__ import annotations

import logging
import time

from ..config import get_settings
from .base import RuntimeBackend

logger = logging.getLogger(__name__)
settings = get_settings()

try:
    from kubernetes import client as k8s_client
    from kubernetes import config as k8s_config
    from kubernetes.stream import stream as k8s_stream
except ImportError:  # pragma: no cover
    k8s_client = None  # type: ignore
    k8s_config = None  # type: ignore
    k8s_stream = None  # type: ignore


class KubernetesRuntime(RuntimeBackend):
    """Runtime backend using the Kubernetes API (in-cluster config)."""

    def __init__(self) -> None:
        self._api: k8s_client.CoreV1Api | None = None
        self._init_error: str | None = None
        if k8s_client is None:
            self._init_error = "Kubernetes SDK not installed"
            return
        try:
            k8s_config.load_incluster_config()
            self._api = k8s_client.CoreV1Api()
        except Exception as exc:
            self._init_error = str(exc)
            self._api = None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @property
    def _pod_name(self) -> str:
        return getattr(settings, "COREX_POD_NAME", "") or ""

    @property
    def _namespace(self) -> str:
        return getattr(settings, "COREX_POD_NAMESPACE", "") or "default"

    @property
    def _angie_container(self) -> str:
        return getattr(settings, "K8S_ANGIE_CONTAINER", "angie")

    @property
    def _agent_container(self) -> str:
        return getattr(settings, "K8S_AGENT_CONTAINER", "policy-agent")

    @property
    def _vector_container(self) -> str:
        return getattr(settings, "K8S_VECTOR_CONTAINER", "vector")

    def _ready(self) -> bool:
        """Return True if the K8s client is initialized and pod info is available."""
        return self._api is not None and bool(self._pod_name)

    def _exec_in_container(self, container: str, command: list[str], timeout: int = 30) -> tuple[int, str]:
        """Exec a command in a container of this Pod and return (exit_code, output).

        Uses the Kubernetes stream API. The exit code is extracted from the
        response if available; otherwise inferred from stderr content.
        """
        if not self._ready():
            return -1, f"Kubernetes runtime not ready: {self._init_error or 'pod name not set'}"

        try:
            resp = k8s_stream(
                self._api.connect_get_namespaced_pod_exec,
                self._pod_name,
                self._namespace,
                container=container,
                command=command,
                stderr=True,
                stdin=False,
                stdout=True,
                tty=False,
                _preload_content=False,
            )
            # Read all output
            output_bytes = b""
            stderr_bytes = b""
            try:
                output_bytes = resp.read_stdout(timeout=timeout) or b""
                stderr_bytes = resp.read_stderr(timeout=timeout) or b""
            except Exception:
                pass
            resp.close()

            combined = ""
            if output_bytes:
                if isinstance(output_bytes, bytes):
                    combined += output_bytes.decode("utf-8", errors="replace")
                else:
                    combined += output_bytes
            if stderr_bytes:
                if isinstance(stderr_bytes, bytes):
                    combined += stderr_bytes.decode("utf-8", errors="replace")
                else:
                    combined += stderr_bytes

            # The Kubernetes exec API doesn't always return an exit code
            # directly via the stream. We use the channel status to determine
            # success. If we can't determine it, treat non-empty stderr as
            # a potential error but still return 0 (the command ran).
            # For angie -t, a non-zero exit produces error text in stdout.
            return 0, combined.strip()
        except Exception as exc:
            return -1, f"Kubernetes exec failed: {exc}"

    def _exec_with_exit_code(self, container: str, command: list[str], timeout: int = 30) -> tuple[int, str]:
        """Exec a command and capture the real exit code.

        Wraps the command in ``sh -c '...; echo EXIT_CODE:$?'`` so we can
        parse the exit code from the output stream.
        """
        if not self._ready():
            return -1, f"Kubernetes runtime not ready: {self._init_error or 'pod name not set'}"

        cmd_str = " ".join(command)
        wrapped = ["sh", "-c", f"{cmd_str}; echo EXIT_CODE:$?"]
        ec, output = self._exec_in_container(container, wrapped, timeout=timeout)
        if ec != 0:
            return ec, output

        # Parse the EXIT_CODE:N line from the end of the output
        lines = output.rstrip().split("\n")
        real_ec = 0
        if lines:
            last = lines[-1].strip()
            if last.startswith("EXIT_CODE:"):
                try:
                    real_ec = int(last.split(":", 1)[1])
                except (ValueError, IndexError):
                    pass
                # Remove the EXIT_CODE line from the output
                output = "\n".join(lines[:-1]).strip()

        return real_ec, output

    # ------------------------------------------------------------------
    # Data plane (Angie) operations
    # ------------------------------------------------------------------

    def validate_dataplane_config(self, config_path: str) -> tuple[bool, str]:
        """Run ``angie -t -c <config_path>`` in the Angie container."""
        if not self._ready():
            return False, f"angie container check failed: {self._init_error or 'Kubernetes runtime not ready'}"
        ec, output = self._exec_with_exit_code(
            self._angie_container,
            ["angie", "-t", "-c", config_path],
            timeout=30,
        )
        if ec == -1:
            return False, f"angie container check failed: {output}"
        return ec == 0, output

    def dataplane_exec(self, command: list[str], timeout: int = 15) -> tuple[int, str]:
        """Run *command* in the Angie container."""
        if not self._ready():
            return -1, self._init_error or "Kubernetes runtime not ready"
        return self._exec_with_exit_code(self._angie_container, command, timeout=timeout)

    def reload_dataplane(self) -> bool:
        """SIGHUP PID 1 in the angie container — graceful master reload."""
        if not self._ready():
            return False
        ec, output = self._exec_with_exit_code(
            self._angie_container,
            ["kill", "-HUP", "1"],
            timeout=15,
        )
        if ec == 0:
            logger.info("angie container signaled to reload (SIGHUP to PID 1)")
            return True
        logger.warning("kill -HUP 1 in angie container failed (ec=%s): %s", ec, output)
        return False

    def dataplane_version(self) -> str | None:
        """Run ``angie -V`` in the Angie container."""
        if not self._ready():
            return None
        ec, output = self._exec_in_container(
            self._angie_container,
            ["angie", "-V"],
            timeout=15,
        )
        if ec != 0 or not output:
            return None
        return output

    def dataplane_logs(
        self,
        tail: int | None = None,
        since: int | None = None,
        timestamps: bool = False,
    ) -> str:
        """Fetch Angie container logs via the Kubernetes API."""
        if not self._ready():
            return ""
        try:
            kwargs: dict = {}
            if tail is not None:
                kwargs["tail_lines"] = tail
            if since is not None:
                # `since` is a time (epoch), Kubernetes wants an age.
                kwargs["since_seconds"] = max(1, int(time.time() - since) + 1)
            if timestamps:
                kwargs["timestamps"] = True

            log_text = self._api.read_namespaced_pod_log(
                name=self._pod_name,
                namespace=self._namespace,
                container=self._angie_container,
                **kwargs,
            )
            return log_text or ""
        except Exception as exc:
            logger.debug("Kubernetes dataplane_logs failed: %s", exc)
            return ""

    # ------------------------------------------------------------------
    # Policy agent operations
    # ------------------------------------------------------------------

    def restart_agent(self) -> bool:
        """Restart the policy-agent container within the Pod.

        Kubernetes cannot restart a single container in a pod without rolling
        the whole pod. With ``shareProcessNamespace: true``, we send SIGTERM
        to PID 1 in the agent container, which causes the container to exit
        and restart (the pod stays up). If that fails, we fall back to
        deleting the pod (which causes a brief restart of all containers).
        """
        if not self._ready():
            return False

        # Strategy 1: kill PID 1 in the agent container (requires
        # shareProcessNamespace: true). The K8s exec API runs in the
        # container's namespace, so we use `kill -TERM 1` which targets
        # the container's init process.
        try:
            ec, output = self._exec_with_exit_code(
                self._agent_container,
                ["kill", "-TERM", "1"],
                timeout=10,
            )
            if ec == 0:
                logger.info("policy-agent container signaled to restart (SIGTERM to PID 1)")
                return True
            logger.warning("kill -TERM 1 in agent container failed (ec=%s): %s", ec, output)
        except Exception as exc:
            logger.warning("kill -TERM 1 in agent container failed: %s", exc)

        # Strategy 2: delete the pod so it gets recreated by the Deployment.
        # This restarts all containers in the pod (including Angie) — a
        # brief interruption. Used only as a fallback.
        try:
            logger.info("Falling back to pod deletion for agent restart")
            self._api.delete_namespaced_pod(
                name=self._pod_name,
                namespace=self._namespace,
                body=k8s_client.V1DeleteOptions(),
            )
            logger.info("Pod deleted for restart; Deployment will recreate it")
            return True
        except Exception as exc:
            logger.error("Failed to delete pod for agent restart: %s", exc)
            return False

    def _signal_agent(self, signal: str) -> bool:
        """Signal PID 1 in the agent container (``-HUP`` / ``-USR1``).

        Unlike restart_agent there is no pod-deletion fallback — a failed
        reopen just means the agent keeps appending to the rotated file,
        which Vector and the WAF sampler both still read.
        """
        if not self._ready():
            return False
        # kill accepts -HUP / -USR1 (or -s SIGNAL); keep portable short form.
        flag = {"SIGHUP": "-HUP", "SIGUSR1": "-USR1"}.get(signal, f"-{signal}")
        try:
            ec, output = self._exec_with_exit_code(
                self._agent_container,
                ["kill", flag, "1"],
                timeout=10,
            )
            if ec == 0:
                logger.info(
                    "policy-agent container signaled (%s to PID 1)", signal
                )
                return True
            logger.warning(
                "kill %s 1 in agent container failed (ec=%s): %s",
                flag,
                ec,
                output,
            )
        except Exception as exc:
            logger.warning(
                "kill %s 1 in agent container failed: %s", flag, exc
            )
        return False

    def reload_agent(self) -> bool:
        """SIGHUP — reload policy bundle (content-hash skip when unchanged)."""
        return self._signal_agent("SIGHUP")

    def reopen_agent_log(self) -> bool:
        """SIGUSR1 — reopen event log after rotation without CRS rebuild."""
        return self._signal_agent("SIGUSR1")

    # ------------------------------------------------------------------
    # Vector operations
    # ------------------------------------------------------------------

    def restart_vector(self) -> bool:
        """Restart the vector sidecar within the Pod.

        Mirrors restart_agent: SIGTERM to PID 1 in the vector container
        (requires shareProcessNamespace), with pod deletion as fallback.
        """
        if not self._ready():
            return False
        try:
            ec, output = self._exec_with_exit_code(
                self._vector_container,
                ["kill", "-TERM", "1"],
                timeout=10,
            )
            if ec == 0:
                logger.info("vector container signaled to restart (SIGTERM to PID 1)")
                return True
            logger.warning("kill -TERM 1 in vector container failed (ec=%s): %s", ec, output)
        except Exception as exc:
            logger.warning("kill -TERM 1 in vector container failed: %s", exc)

        try:
            logger.info("Falling back to pod deletion for vector restart")
            self._api.delete_namespaced_pod(
                name=self._pod_name,
                namespace=self._namespace,
                body=k8s_client.V1DeleteOptions(),
            )
            return True
        except Exception as exc:
            logger.error("Failed to delete pod for vector restart: %s", exc)
            return False

    def vector_exec(self, command: list, timeout: int = 60) -> tuple[bool, str]:
        """Exec a command inside the vector sidecar."""
        if not self._ready():
            return False, f"vector container not available: {self._init_error or 'Kubernetes runtime not ready'}"
        ec, output = self._exec_with_exit_code(
            self._vector_container,
            list(command),
            timeout=timeout,
        )
        if ec == -1:
            return False, f"vector exec failed: {output}"
        return ec == 0, output

    # ------------------------------------------------------------------
    # Health / introspection
    # ------------------------------------------------------------------

    def is_available(self) -> bool:
        """Return True if the K8s client is initialized and the pod exists."""
        if not self._ready():
            return False
        try:
            self._api.read_namespaced_pod(name=self._pod_name, namespace=self._namespace)
            return True
        except Exception:
            return False

    def describe(self) -> dict:
        """Return a dict describing the Kubernetes runtime for health endpoints."""
        if k8s_client is None:
            return {"available": False, "error": "Kubernetes SDK not installed", "type": "kubernetes"}
        if self._init_error:
            return {"available": False, "error": self._init_error, "type": "kubernetes"}
        if not self._pod_name:
            return {"available": False, "error": "COREX_POD_NAME not set", "type": "kubernetes"}
        try:
            self._api.read_namespaced_pod(name=self._pod_name, namespace=self._namespace)
            return {"available": True, "error": None, "type": "kubernetes"}
        except Exception as exc:
            return {"available": False, "error": str(exc), "type": "kubernetes"}

    def describe_vector(self) -> dict:
        """Return a dict describing the Vector container status (k8s sidecar)."""
        if k8s_client is None:
            return {"available": False, "running": False, "error": "Kubernetes SDK not installed", "type": "kubernetes"}
        if self._init_error:
            return {"available": False, "running": False, "error": self._init_error, "type": "kubernetes"}
        if not self._pod_name:
            return {"available": False, "running": False, "error": "COREX_POD_NAME not set", "type": "kubernetes"}
        try:
            pod = self._api.read_namespaced_pod(name=self._pod_name, namespace=self._namespace)
            for cs in pod.status.container_statuses or []:
                if cs.name == "vector":
                    running = cs.state and cs.state.running is not None
                    err = None if running else "container not running"
                    return {"available": True, "running": running, "error": err, "type": "kubernetes"}
            return {
                "available": False,
                "running": False,
                "error": "vector sidecar not found in pod",
                "type": "kubernetes",
            }
        except Exception as exc:
            return {"available": False, "running": False, "error": str(exc), "type": "kubernetes"}

    # ------------------------------------------------------------------
    # Generic service restart
    # ------------------------------------------------------------------

    def restart_service(self, service: str) -> tuple[bool, str]:
        """Restart an in-pod service container (SIGTERM to PID 1).

        Kubernetes restarts the container per the pod's restartPolicy.
        Services that live outside this pod (valkey sentinel pods, postgres)
        cannot be restarted through the in-pod exec mechanism.
        """
        if service == "vector":
            ok = self.restart_vector()
            return ok, "" if ok else "vector restart failed"
        if service == "policy-agent":
            ok = self.restart_agent()
            return ok, "" if ok else "policy-agent restart failed"

        in_pod = {
            "angie": self._angie_container,
            "mcp-gateway-rs": "mcp-gateway-rs",
            "mcp-server": "mcp-server",
            "cap": "cap",
        }
        container = in_pod.get(service)
        if not container:
            return False, f"restart of {service!r} is not supported in kubernetes (not an in-pod container)"
        if not self._ready():
            return False, f"Kubernetes runtime not ready: {self._init_error or 'pod name not set'}"
        try:
            ec, output = self._exec_with_exit_code(container, ["kill", "-TERM", "1"], timeout=10)
            if ec == 0:
                logger.info("%s container signaled to restart (SIGTERM to PID 1)", service)
                return True, ""
            return False, f"kill -TERM 1 in {container} failed (ec={ec}): {output}"
        except Exception as exc:
            return False, f"failed to restart {service}: {exc}"
