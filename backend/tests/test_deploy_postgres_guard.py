"""Tests for deploy.py's guard against deploying PostgreSQL 19 over un-migrated data."""

import importlib.util
import inspect
from pathlib import Path

import pytest


@pytest.fixture
def deploy_module():
    repo_root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("deploy", repo_root / "deploy.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize(("remote_output", "expected"), [("LEGACY_POSTGRES\n", True), ("", False)])
def test_guard_reports_remote_probe_result(deploy_module, monkeypatch, remote_output, expected):
    calls = []

    def fake_capture(host, user, command, ssh_pass, input_text=None):
        calls.append(command)
        return 0, remote_output

    monkeypatch.setattr(deploy_module, "_ssh_capture", fake_capture)

    assert deploy_module._remote_legacy_postgres_unmigrated("h", "u", "pw", "", "/opt/corex_manager") is expected
    assert len(calls) == 1
    assert calls[0].startswith("cd /opt/corex_manager && ")
    assert deploy_module.POSTGRES_IMAGE in calls[0]
    assert f"postgresql/{deploy_module.POSTGRES_MAJOR}/docker/PG_VERSION" in calls[0]


def test_guard_runs_probe_through_sudo_prefix(deploy_module, monkeypatch):
    calls = []

    def fake_capture(host, user, command, ssh_pass, input_text=None):
        calls.append(command)
        return 0, ""

    monkeypatch.setattr(deploy_module, "_ssh_capture", fake_capture)

    deploy_module._remote_legacy_postgres_unmigrated("h", "u", "pw", "sudo -n ", "/opt/corex_manager")

    assert calls[0].startswith("sudo -n bash -c ")


@pytest.mark.parametrize("flow", ["_deploy_docker", "_deploy_swarm"])
def test_remote_flows_check_before_rsync(deploy_module, flow):
    src = inspect.getsource(getattr(deploy_module, flow))
    assert src.index("_remote_legacy_postgres_unmigrated") < src.index("_rsync(")
    assert '\\"$DATA_DIR/postgresql\\"' in src
