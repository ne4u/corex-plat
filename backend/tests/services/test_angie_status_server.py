"""Internal :8404 status server: monitoring polls must not reach the access log,
and a password covers all it shows."""

import os
import re
import subprocess
from pathlib import Path

import pytest
from app.services import angie


def _location(block: str, path: str) -> str:
    match = re.search(rf"location {re.escape(path)} \{{(.*?)\}}", block, re.S)
    assert match, f"missing location {path}"
    return match.group(1)


def test_status_server_monitoring_locations_disable_access_log(db):
    block = angie.generate_status_server(angie._GenCtx(db), db)

    for path in ("/status/", "/prometheus", "/healthz"):
        assert "access_log  off;" in _location(block, path)


def test_generated_config_includes_unlogged_status_server(db):
    cfg = angie.generate_config(db)
    ctx = angie._GenCtx(db)
    # The status server is emitted inside http { }, so every line is indented once.
    status = angie.generate_status_server(ctx, db)

    assert angie._indent(status) in cfg


@pytest.mark.parametrize("password", ["", "secret"])
def test_a_status_password_covers_the_metrics_too(db, monkeypatch, password):
    """/prometheus never asked for it. Probes cannot send one."""
    monkeypatch.setattr(angie.settings, "ANGIE_STATS_USER", "monitor")
    monkeypatch.setattr(angie.settings, "ANGIE_STATS_PASS", password)
    block = angie.generate_status_server(angie._GenCtx(db), db)

    asks = [path for path in ("/status/", "/prometheus", "/healthz")
            if "auth_basic_user_file  /etc/angie/.htpasswd;" in _location(block, path)]
    assert asks == (["/status/", "/prometheus"] if password else [])


@pytest.mark.parametrize("user, password", [("monitor", "pa ss$1\\"), ("monitor", ""), ("", "secret")])
def test_every_start_writes_the_status_password(tmp_path, user, password):
    """Only the very first start of all did, and Angie's workers could not read
    the file, so the status page refused the right password."""
    script = (Path(__file__).resolve().parents[3] / "angie" / "entrypoint.sh").read_text()
    name = "write_status_password"
    assert script.index(f"\n{name} /etc/angie/.htpasswd angie\n") < script.index('\nexec "$@"')
    function = re.search(rf"^{name}\(\) {{\n.*?\n}}$", script, re.M | re.S)[0]
    file = tmp_path / "htpasswd"

    def start(path):
        done = subprocess.run(
            ["sh", "-c", f'set -e\n{function}\n{name} "$1" "$2"\necho started', "sh", str(path), str(os.getgid())],
            env={**os.environ, "ANGIE_STATS_USER": user, "ANGIE_STATS_PASS": password},
            capture_output=True, text=True, check=False)
        return done.stdout.strip() == "started", done.stderr

    started, messages = start(file)
    assert started
    assert ("WARNING" in messages) == bool(user and not password)
    assert file.stat().st_mode & 0o777 == 0o640
    if not (user and password):
        # The control plane may have one: Angie then asks for it and lets nobody in.
        assert file.read_text() == ""
        assert start(tmp_path / "missing" / "htpasswd") == (True, messages)
        file.write_text("somebody's own")
        assert start(file) == (True, messages)
        assert file.read_text() == "somebody's own"
        return
    stored = file.read_text().removeprefix(f"{user}:").strip()
    salt = stored.split("$")[2]
    again = subprocess.run(["openssl", "passwd", "-apr1", "-salt", salt, "-stdin"],
                           input=f"{password}\n", capture_output=True, text=True, check=True)
    assert again.stdout.strip() == stored
