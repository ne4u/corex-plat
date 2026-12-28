"""A new container starts with the angie.conf that the one before had, until the
next Apply. That config can load modules that the image no longer has."""

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from app.services import angie
from tests.factories import make_backend, make_listener, make_server

ANGIE = Path(__file__).resolve().parents[3] / "angie"
MODULES = "/usr/lib/angie/modules"


@pytest.fixture(scope="module")
def current_config():
    spec = importlib.util.spec_from_file_location("angie_receiver", ANGIE / "receiver.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return lambda text: module.current_config(text.encode()).decode()


def _load(*names: str) -> str:
    return "".join(f"load_module  {MODULES}/ngx_http_{name}_module.so;\n" for name in names)


BEFORE = _load("xngin", "brotli_filter", "brotli_static", "zstd_filter", "geoip2", "cache_purge", "image_filter")
SERVER = """
http {
    zstd_dict_file /etc/dict;
    server {
        location / {
            zstd  on;
            zstd_comp_level  3;
            brotli  on;
            brotli_window  4096k;
            # image_filter was here
            return  200 "image_filter convert webp;";
        }
        location @backend_1 {
            proxy_pass  http://img;
            image_filter  convert webp;
            image_filter_webp_quality  75;
            image_filter_buffer  10000000;
        }
    }
}
"""


def test_modules_that_are_gone_are_replaced(current_config):
    after = current_config("user  angie;\n" + BEFORE + SERVER)
    assert after.startswith("user  angie;\n" + _load("xngin", "recode", "geoip2", "cache_purge") + "\nhttp {")
    # The directives of the two for compression are the same.
    assert re.findall(r"^ +((?:zstd|brotli).*)$", after, re.M) == [
        "zstd  on;", "zstd_comp_level  3;", "brotli  on;", "brotli_window  4096k;"]


def test_the_server_that_converted_images_goes_on(current_config):
    after = current_config(BEFORE + SERVER)
    assert """            proxy_pass  http://img;
            webp  on;
            webp_quality  75;
        }
""" in after
    assert '# image_filter was here\n            return  200 "image_filter convert webp;";' in after


def test_module_is_not_loaded_twice(current_config):
    """Angie refuses that, too."""
    after = current_config(_load("xngin", "brotli_filter", "zstd_filter", "recode") + SERVER)
    assert after.startswith(_load("xngin", "recode") + "\nhttp {")


def test_a_config_of_today_stays_as_it_is(db, current_config):
    backend = make_backend(db, name="img", options={"img_2_webp_enabled": True, "compression_algorithm": "zstd"})
    make_server(db, backend.id)
    make_listener(db, backend=backend)
    db.flush()
    cfg = angie.generate_config(db)
    assert current_config(cfg) == cfg


def test_the_entrypoint_does_that_before_angie_reads_it(tmp_path):
    script = (ANGIE / "entrypoint.sh").read_text()
    call = "python3 /usr/local/lib/corex/receiver.py --update-config /app/data/angie.conf || true"
    assert script.count(call) == 1
    for later in ("\nangie -t ", '\nexec "$@"', "receiver.py &"):
        assert script.index(call) < script.index(later)

    config = tmp_path / "angie.conf"
    config.write_text(BEFORE)
    config.chmod(0o600)
    run = [sys.executable, str(ANGIE / "receiver.py"), "--update-config", str(config)]
    first = subprocess.run(run, capture_output=True, text=True, check=True)
    assert config.read_text() == _load("xngin", "recode", "geoip2", "cache_purge")
    assert "ngx_http_recode_module.so" in first.stderr
    assert os.listdir(tmp_path) == ["angie.conf"]
    assert config.stat().st_mode & 0o777 == 0o600
    assert subprocess.run(run, capture_output=True, text=True, check=True).stderr == ""
