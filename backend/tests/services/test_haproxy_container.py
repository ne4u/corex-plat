"""What the HAProxy container does without the control plane: a start with a
config that is not valid at the moment, and ACME challenges."""

import importlib.util
import os
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

HAPROXY = Path(__file__).resolve().parents[3] / "haproxy"
BOOTSTRAP = "# no configuration applied yet\n"


@pytest.fixture
def start(tmp_path):
    """Runs the part of the entrypoint that decides about the config. The
    config is valid as soon as the file `valid` is there. Each start is a
    container of its own, all with the same data folder."""
    text = (HAPROXY / "entrypoint.sh").read_text()
    part = text[text.index("CFG=/app/data/haproxy.cfg"):text.index("python3 /usr/local/lib/corex/acme_http01.py")]
    data, tools = tmp_path / "data", tmp_path / "bin"
    data.mkdir()
    tools.mkdir()
    (tmp_path / "haproxy.cfg.bootstrap").write_text(BOOTSTRAP)
    script = tmp_path / "start.sh"
    script.write_text(
        "set -e\napply_bootstrap_stats() { :; }\n"
        "trap 'cp \"$DATA/haproxy.cfg\" \"$OWN/served\"; echo reloaded >> \"$OWN/log\"' USR2\n"
        + part.replace("/app/data", str(data)).replace("/usr/local/etc/haproxy", str(tmp_path))
        + '\nwhile [ ! -e "$DATA/stop" ]; do sleep 0.05; done\nkill %1 2>/dev/null || true\n')
    (tools / "haproxy").write_text('#!/bin/sh\n! grep -q broken "$3" || [ -e "$DATA/valid" ]\n')
    # `show stat` of what this container serves.
    (tools / "socat").write_text(
        "#!/bin/sh\ncat > /dev/null\n"
        "if grep -q 'no configuration applied yet' \"$OWN/served\"; then echo bootstrap,FRONTEND,; else echo cx:stats,FRONTEND,; fi\n")
    if not shutil.which("flock"):  # macOS
        (tools / "flock").write_text("#!/bin/sh\nexit 0\n")
    for tool in tools.iterdir():
        tool.chmod(0o755)
    started = []

    def run(config: str | None) -> Path:
        if config is not None:
            (data / "haproxy.cfg").write_text(config)
        own = tmp_path / f"container{len(started)}"
        own.mkdir()
        (own / "served").write_text(BOOTSTRAP)
        env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "DATA": str(data), "OWN": str(own),
               "HAPROXY_RETRY_SECONDS": "0.05"}
        started.append(subprocess.Popen(["bash", str(script)], env=env, stderr=subprocess.DEVNULL))
        return data

    yield run
    (data / "stop").touch()
    for process in started:
        process.wait(timeout=10)


def _until(check, seconds: float = 8) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return check()


def _is(path: Path, text: str):
    return lambda: path.exists() and path.read_text() == text


def test_a_config_that_is_not_valid_yet_is_kept_until_it_is(start):
    data = start("broken for now\n")
    assert _until(_is(data / "haproxy.cfg", BOOTSTRAP))
    assert (data / "haproxy.cfg.waiting").read_text() == "broken for now\n"
    (data / "valid").touch()
    assert _until(_is(data / "haproxy.cfg", "broken for now\n"))
    assert _until(_is(data.parent / "container0/served", "broken for now\n"))
    assert not (data / "haproxy.cfg.waiting").exists()


def test_all_containers_with_one_folder_leave_the_503_page(start):
    """Only one of them can put the config back. The other one kept its page."""
    data = start("broken for now\n")
    assert _until((data / "haproxy.cfg.waiting").exists)
    assert _until(_is(data / "haproxy.cfg", BOOTSTRAP))
    # It finds the page of the first one, and has to wait as well.
    start(None)
    time.sleep(0.5)
    assert (data / "haproxy.cfg").read_text() == BOOTSTRAP
    assert (data / "haproxy.cfg.waiting").read_text() == "broken for now\n"
    (data / "valid").touch()
    for container in ("container0", "container1"):
        assert _until(_is(data.parent / container / "served", "broken for now\n")), container
    # A reload empties the caches, so there is only one.
    time.sleep(0.5)
    for container in ("container0", "container1"):
        assert (data.parent / container / "log").read_text() == "reloaded\n", container


def test_a_new_config_wins_over_the_one_that_waits(start):
    data = start("broken for now\n")
    assert _until(_is(data / "haproxy.cfg", BOOTSTRAP))
    (data / "haproxy.cfg").write_text("newer\n")
    (data / "valid").touch()
    assert _until(lambda: not (data / "haproxy.cfg.waiting").exists())
    assert (data / "haproxy.cfg").read_text() == "newer\n"
    # In case that the Apply reached only another container with this folder.
    assert (data.parent / "container0/log").read_text() == "reloaded\n"
    assert (data.parent / "container0/served").read_text() == "newer\n"


def test_a_valid_config_is_used_at_once(start):
    data = start("fine\n")
    time.sleep(0.3)
    assert (data / "haproxy.cfg").read_text() == "fine\n"
    assert not (data / "haproxy.cfg.waiting").exists()


def test_a_challenge_that_nobody_knows_is_asked_for_once(monkeypatch):
    """With the API behind this HAProxy, the question came back without end."""
    spec = importlib.util.spec_from_file_location("acme_http01", HAPROXY / "acme_http01.py")
    acme = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(acme)
    asked = []

    class Handler(acme.Handler):
        def do_GET(self):
            asked.append(self.path)
            super().do_GET()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    monkeypatch.setattr(acme, "API_HOST", "127.0.0.1")
    monkeypatch.setattr(acme, "API_PORT", str(server.server_port))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/.well-known/acme-challenge/token", timeout=10)
        assert error.value.code == 404
        assert len(asked) == 2
    finally:
        server.shutdown()
        server.server_close()
