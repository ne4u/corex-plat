"""The guard in conftest.py that keeps the suite away from running containers.

These tests only read, so nothing changes if the guard is ever broken.
"""

import os

import docker
import pytest
from app.core.config import Settings, get_settings
from app.services.runtime import _NullRuntime, get_runtime
from app.services.runtime.docker_runtime import DockerRuntime
from kubernetes import client as k8s_client
from kubernetes.stream import stream


def test_tests_get_no_container_runtime():
    get_runtime.cache_clear()
    assert isinstance(get_runtime(), _NullRuntime)


def test_docker_requests_are_refused(real_container_calls):
    with pytest.raises(Exception, match="tried to reach a real Docker daemon"):
        docker.from_env().containers.list()
    with pytest.raises(RuntimeError, match="tried to reach a real Docker daemon"):
        docker.DockerClient(version="1.44").containers.list()
    assert len(real_container_calls) == 2
    real_container_calls.clear()


def test_a_docker_call_is_noticed_when_the_app_hides_the_error(real_container_calls):
    assert DockerRuntime().is_available() is False
    assert real_container_calls == ["a real Docker daemon"]
    real_container_calls.clear()


def test_kubernetes_requests_are_refused(real_container_calls):
    api = k8s_client.CoreV1Api(k8s_client.ApiClient(k8s_client.Configuration(host="http://127.0.0.1:9")))
    with pytest.raises(RuntimeError, match="tried to reach a real Kubernetes API"):
        api.list_namespace()
    with pytest.raises(RuntimeError, match="tried to reach a real Kubernetes API"):
        stream(api.connect_get_namespaced_pod_exec, "pod", "default", command=["true"])
    assert len(real_container_calls) == 2
    real_container_calls.clear()


def test_files_go_to_the_temp_directory():
    settings = get_settings()
    temp_dir = os.path.dirname(settings.ANGIE_CONFIG_PATH)
    assert os.path.isabs(temp_dir) and not temp_dir.startswith(os.getcwd())
    names = [
        n for n, f in Settings.model_fields.items() if isinstance(f.default, str) and f.default.startswith("data/")
    ]
    assert "VECTOR_CONFIG_PATH" in names
    assert [n for n in names if not getattr(settings, n).startswith(temp_dir + os.sep)] == []
