"""Host runtime backend — services that run on the host without containers.

``bare-host/corex-host.py`` starts the services and listens on a Unix socket
that only the API can reach. It takes one JSON request per connection and knows
just the operations below, unlike the Docker socket, which gives full control
over the host.
"""

from __future__ import annotations

import json
import logging
import socket
from typing import Any

from ...core.config import get_settings
from .base import RuntimeBackend

logger = logging.getLogger(__name__)
settings = get_settings()


class HostRuntimeError(Exception):
    """The control socket did not answer, or refused the request."""


def _request(op: str, *, timeout: float = 15, **params: Any) -> dict[str, Any]:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(settings.COREX_HOST_SOCKET)
            sock.sendall(json.dumps({"op": op, **params}).encode() + b"\n")
            with sock.makefile("rb") as answer:
                reply = json.loads(answer.read())
    except (OSError, ValueError) as exc:
        raise HostRuntimeError(f"corex-hostd did not answer: {exc}") from exc
    if reply.get("error"):
        raise HostRuntimeError(reply["error"])
    return reply


class HostRuntime(RuntimeBackend):
    """Runtime backend for installations with ``install.sh --target bare``."""

    def _exec(self, service: str, command: list[str], timeout: int) -> tuple[int, str]:
        # corex-hostd ends the command after `timeout`, so allow for its answer.
        reply = _request("exec", service=service, argv=command, limit=timeout, timeout=timeout + 5)
        return reply["code"], reply["output"].strip()

    def _done(self, op: str, **params: Any) -> bool:
        try:
            _request(op, **params)
            return True
        except HostRuntimeError as exc:
            logger.error("%s %s failed: %s", op, params.get("service"), exc)
            return False

    # Data plane (Angie)

    def validate_dataplane_config(self, config_path: str) -> tuple[bool, str]:
        try:
            from ..proxy_engine import host_service_name, validate_command

            code, output = self._exec(host_service_name(), validate_command(config_path), 30)
        except HostRuntimeError as exc:
            return False, f"angie container check failed: {exc}"
        return code == 0, output

    def dataplane_exec(self, command: list[str], timeout: int = 15) -> tuple[int, str]:
        try:
            from ..proxy_engine import host_service_name

            return self._exec(host_service_name(), command, timeout)
        except HostRuntimeError as exc:
            return -1, str(exc)

    def reload_dataplane(self) -> bool:
        from ..proxy_engine import host_service_name, reload_signal

        return self._done("signal", service=host_service_name(), signal=reload_signal())

    def dataplane_version(self) -> str | None:
        from ..proxy_engine import version_command

        code, output = self.dataplane_exec(version_command())
        return output if code == 0 and output else None

    def dataplane_logs(
        self,
        tail: int | None = None,
        since: int | None = None,
        timestamps: bool = False,
    ) -> str:
        try:
            from ..proxy_engine import host_service_name

            return _request("logs", service=host_service_name(), tail=tail, since=since, timestamps=timestamps)["output"]
        except HostRuntimeError as exc:
            logger.warning("Could not read the Angie log: %s", exc)
            return ""

    # Policy agent

    def restart_agent(self) -> bool:
        return self.restart_service("policy-agent")[0]

    def reload_agent(self) -> bool:
        return self._done("signal", service="policy-agent", signal="HUP")

    def reopen_agent_log(self) -> bool:
        return self._done("signal", service="policy-agent", signal="USR1")

    # Vector

    def restart_vector(self) -> bool:
        return self.restart_service("vector")[0]

    def vector_exec(self, command: list, timeout: int = 60) -> tuple[bool, str]:
        try:
            code, output = self._exec("vector", command, timeout)
        except HostRuntimeError as exc:
            return False, f"vector exec failed: {exc}"
        return code == 0, output

    # Health and restart

    def _status(self, service: str) -> dict:
        try:
            running = bool(_request("status", service=service)["running"])
        except HostRuntimeError as exc:
            return {"available": False, "running": False, "error": str(exc), "type": "host"}
        return {
            "available": True,
            "running": running,
            "error": None if running else f"{service} is not running",
            "type": "host",
        }

    def is_available(self) -> bool:
        from ..proxy_engine import host_service_name

        return self._status(host_service_name())["available"]

    def describe(self) -> dict:
        from ..proxy_engine import host_service_name

        status = self._status(host_service_name())
        return {key: status[key] for key in ("available", "error", "type")}

    def describe_vector(self) -> dict:
        return self._status("vector")

    def restart_service(self, service: str) -> tuple[bool, str]:
        try:
            # Includes the wait until the service is ready again.
            _request("restart", service=service, timeout=90)
            return True, ""
        except HostRuntimeError as exc:
            logger.error("Failed to restart %s: %s", service, exc)
            return False, str(exc)
