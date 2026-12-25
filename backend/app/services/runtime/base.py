"""Runtime backend abstraction.

Provides a unified interface for interacting with sibling containers (Angie
data plane, policy-agent, Vector) regardless of whether the deployment uses
Docker Compose or Kubernetes. The backend is selected at startup via
``COREX_RUNTIME`` (see ``__init__.py``).
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class RuntimeBackend(ABC):
    """Abstract interface for container/pod management operations.

    All methods cover the Docker-SDK call sites previously scattered across
    ``services/haproxy.py``, and
    ``api/v1/system.py``. Each implementation (DockerRuntime,
    KubernetesRuntime) provides the same semantics behind this interface.
    """

    # ------------------------------------------------------------------
    # Data plane (Angie) operations
    # ------------------------------------------------------------------

    @abstractmethod
    def validate_dataplane_config(self, config_path: str) -> tuple[bool, str]:
        """Run ``angie -t -c <config_path>`` in the angie container/pod.

        Returns (is_valid, output). On failure where the runtime itself is
        unavailable, returns (False, "angie container check failed: ...")
        so the caller can fall back to a local angie binary.
        """

    def dataplane_exec(self, command: list[str], timeout: int = 15) -> tuple[int, str]:
        """Run a short command in the angie container/pod.

        Returns (exit_code, output); exit_code -1 means the runtime could not
        run it at all. Backends without exec support inherit this default.
        """
        return -1, f"{type(self).__name__} cannot exec in the dataplane"

    @abstractmethod
    def reload_dataplane(self) -> bool:
        """Graceful reload of the running data plane (SIGHUP to the master).

        Replaces the HAProxy dataplane-API + master-socket reload path. Angie
        reloads gracefully: the master re-reads config, spawns new workers,
        and old workers drain — equivalent to HAProxy's ``-sf`` seamless
        reload. Returns True if the signal was delivered.
        """

    @abstractmethod
    def dataplane_version(self) -> str | None:
        """Run ``angie -V`` in the angie container/pod.

        Returns the stdout output, or None if unavailable.
        """

    @abstractmethod
    def dataplane_logs(
        self,
        tail: int | None = None,
        since: int | None = None,
        timestamps: bool = False,
    ) -> str:
        """Fetch data-plane stdout logs.

        Args:
            tail: Number of most recent lines to fetch (None = all).
            since: Unix timestamp; fetch logs since this time (None = all).
            timestamps: Prepend a timestamp to each line.

        Returns the log text (decoded UTF-8). Returns empty string if
        unavailable.
        """

    # ------------------------------------------------------------------
    # Policy agent operations (replaces Coraza SPOA)
    # ------------------------------------------------------------------

    @abstractmethod
    def restart_agent(self) -> bool:
        """Restart the policy-agent workload. Returns True on success."""

    @abstractmethod
    def reload_agent(self) -> bool:
        """Signal the policy-agent to reload its policy bundle (SIGHUP).

        Called after ``policy_agent.py`` writes a fresh bundle so the agent
        picks it up without a restart. Returns True on success.
        """

    @abstractmethod
    def reopen_agent_log(self) -> bool:
        """Signal policy-agent to reopen its event log file (SIGUSR1).

        Used by the WAF-metrics log rotator after renaming the event log —
        must not trigger a full policy-bundle / CRS reload. Returns True on
        success.
        """

    # ------------------------------------------------------------------
    # Vector operations
    # ------------------------------------------------------------------

    @abstractmethod
    def restart_vector(self) -> bool:
        """Restart the Vector workload. Returns True on success."""

    @abstractmethod
    def vector_exec(self, command: list, timeout: int = 60) -> tuple[bool, str]:
        """Exec a command inside the Vector container.

        Returns (ok, combined output). Used for ``vector validate`` and the
        staged sink check (``vector --config <staging>``).
        """

    # ------------------------------------------------------------------
    # Health / introspection
    # ------------------------------------------------------------------

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the runtime backend is reachable and ready."""

    @abstractmethod
    def describe(self) -> dict:
        """Return a dict describing the runtime for health endpoints.

        Expected keys: ``available`` (bool), ``error`` (str or None),
        ``type`` (str: "docker" / "kubernetes" / "host" / "none").
        """

    def describe_vector(self) -> dict:
        """Return a dict describing the Vector container status.

        Expected keys: ``available`` (bool), ``running`` (bool),
        ``error`` (str or None), ``type`` (str).
        Default implementation delegates to ``describe()``.
        """
        return self.describe()

    def restart_service(self, service: str) -> tuple[bool, str]:
        """Restart a platform service by name (e.g. ``angie``, ``valkey``).

        Returns (ok, message). The default implementation reports the
        operation as unsupported; runtime backends override it.
        """
        return False, f"restart not supported for {service!r} (no runtime backend)"
