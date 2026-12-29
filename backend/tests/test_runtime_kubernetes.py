"""KubernetesRuntime: what a command in a container of the pod returned."""

import json

import pytest
from app.services.runtime import kubernetes_runtime
from kubernetes.stream.ws_client import ERROR_CHANNEL, STDERR_CHANNEL, STDOUT_CHANNEL, WSClient


def _status(code):
    """What Kubernetes sends last, on the error channel."""
    if not code:
        return json.dumps({"status": "Success"})
    return json.dumps({"status": "Failure", "details": {"causes": [{"reason": "ExitCode", "message": str(code)}]}})


class _Stream(WSClient):
    """The client's own reading, with frames that arrive one at a time."""

    def __init__(self, frames, ends=True):
        self._connected, self._channels, self._closed_channels = True, {}, set()
        self._returncode, self.binary, self.newline = None, False, "\n"
        self._text, self._frames, self._ends = [], list(frames), ends

    def update(self, timeout=0):
        if self._frames:
            channel, data = self._frames.pop(0)
            self._channels[channel] = self._channels.get(channel, "") + data
            if channel != ERROR_CHANNEL:
                self._text.append(data)
        elif self._ends:
            self._connected = False

    def read_all(self):
        self._channels = {}
        return "".join(self._text)

    def close(self, **kwargs):
        self._connected = False


@pytest.fixture
def pod(monkeypatch):
    """Returns the runtime, with a pod that answers with these frames, and its commands."""
    commands = []

    def use(frames, **kwargs):
        runtime = kubernetes_runtime.KubernetesRuntime()
        runtime._api = kubernetes_runtime.k8s_client.CoreV1Api()

        def run(call, name, namespace, *, container, command, **_):
            commands.append((name, namespace, container, command))
            return _Stream(frames, **kwargs)
        monkeypatch.setattr(kubernetes_runtime, "k8s_stream", run)
        return runtime
    monkeypatch.setattr(kubernetes_runtime.settings, "COREX_POD_NAME", "corex-corex-0")
    monkeypatch.setattr(kubernetes_runtime.settings, "COREX_POD_NAMESPACE", "edge")
    use.commands = commands
    return use


REFUSED = [(STDERR_CHANNEL, 'angie: [emerg] unknown directive "nonsense"\n'),
           (STDERR_CHANNEL, "angie: configuration file test failed\n"), (ERROR_CHANNEL, _status(1))]


def test_a_config_that_angie_refuses_is_refused(pod):
    """The exit code comes after the last piece of the output. Only the first
    piece was read, and the refusal passed for a success."""
    ok, output = pod(REFUSED).validate_dataplane_config("/app/data/angie.conf")
    assert ok is False
    assert output.splitlines() == ['angie: [emerg] unknown directive "nonsense"',
                                   "angie: configuration file test failed"]
    assert pod.commands == [("corex-corex-0", "edge", "angie", ["sh", "-c", "angie -t -c /app/data/angie.conf"])]


def test_a_config_that_angie_accepts(pod):
    runtime = pod([(STDERR_CHANNEL, "test is successful\n"), (ERROR_CHANNEL, _status(0))])
    assert runtime.validate_dataplane_config("/app/data/angie.conf") == (True, "test is successful")


def test_a_command_without_a_result_is_an_error(pod):
    ok, output = pod([(STDERR_CHANNEL, "still at it")], ends=False)._exec("angie", ["sleep", "9"], timeout=0.05)
    assert (ok, output) == (-1, "no result after 0.05 s")
    assert pod([(STDOUT_CHANNEL, "cut off")])._exec("angie", ["cat", "x"])[0] == -1  # the connection broke


def test_the_shell_sees_each_argument_as_one(pod):
    pod([(ERROR_CHANNEL, _status(0))]).vector_exec(["vector", "validate", "/app/data/a b;reboot"])
    assert pod.commands[-1][3] == ["sh", "-c", "vector validate '/app/data/a b;reboot'"]
