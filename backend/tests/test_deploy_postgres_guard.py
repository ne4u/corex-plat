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


def _fake_capture(calls, rc, out):
    def fake_capture(host, user, command, ssh_pass, input_text=None):
        calls.append(command)
        return rc, out

    return fake_capture


@pytest.mark.parametrize(
    ("rc", "remote_output", "expected"),
    [
        (0, "LEGACY_POSTGRES\n", "legacy"),
        (0, "POSTGRES_OK\n", "ok"),
        # Anything short of an explicit answer is a failed probe, never "ok".
        (0, "", "unknown"),
        (125, "", "unknown"),
        (255, "POSTGRES_OK\n", "unknown"),
        (0, "LEGACY_POSTGRES\nPOSTGRES_OK\n", "unknown"),
    ],
)
def test_state_reports_remote_probe_result(deploy_module, monkeypatch, rc, remote_output, expected):
    calls = []
    monkeypatch.setattr(deploy_module, "_ssh_capture", _fake_capture(calls, rc, remote_output))

    assert deploy_module._remote_postgres_migration_state("h", "u", "pw", "", "/opt/corex_manager") == expected
    assert len(calls) == 1
    assert calls[0].startswith("cd /opt/corex_manager && ")
    assert deploy_module.POSTGRES_IMAGE in calls[0]
    assert f"/d/postgresql/{deploy_module.POSTGRES_MIGRATION_MARKER}" in calls[0]


def test_state_runs_probe_through_sudo_prefix(deploy_module, monkeypatch):
    calls = []
    monkeypatch.setattr(deploy_module, "_ssh_capture", _fake_capture(calls, 0, "POSTGRES_OK\n"))

    deploy_module._remote_postgres_migration_state("h", "u", "pw", "sudo -n ", "/opt/corex_manager")

    assert calls[0].startswith("sudo -n bash -c ")


@pytest.mark.parametrize(("state", "blocked"), [("ok", False), ("legacy", True), ("unknown", True)])
def test_only_a_positive_ok_allows_deploy(deploy_module, monkeypatch, capsys, state, blocked):
    monkeypatch.setattr(deploy_module, "_remote_postgres_migration_state", lambda *a: state)

    assert deploy_module._postgres_migration_blocks_deploy("h", "u", "pw", "", "/opt") is blocked
    assert bool(capsys.readouterr().err) is blocked


def test_swarm_flow_blocks_on_legacy_and_unknown_before_rsync(deploy_module):
    src = inspect.getsource(deploy_module._deploy_swarm)
    assert src.index("_postgres_migration_blocks_deploy") < src.index("_rsync(")
    assert '\\"$DATA_DIR/postgresql\\"' in src


def test_docker_flow_probes_before_rsync_and_auto_migrates_legacy(deploy_module):
    src = inspect.getsource(deploy_module._deploy_docker)
    assert src.index("_remote_postgres_migration_state") < src.index("_rsync(")
    assert 'pg_state == "unknown"' in src
    assert 'pg_state == "legacy"' in src
    assert '\\"$DATA_DIR/postgresql\\"' in src
