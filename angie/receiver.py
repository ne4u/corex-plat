#!/usr/bin/env python3
"""Remote-node receiver — the Angie-side API the backend's dataplane
client talks to (HAProxy Data Plane API parity for HA peers):

    POST /config   raw angie.conf text → `angie -t` → write → SIGHUP
    POST /reload   re-validate + SIGHUP the running master
    GET  /files    checksums of the config, the bundle and the policy files
    PUT  /files/<path>     write one policy file (X-Sha256: its checksum)
    DELETE /files/<path>   delete one from a folder of policy files
    GET  /info     version/paths/uptime
    GET  /stats    proxies Angie's own /status/ API JSON

Runs inside the angie container next to the master (only it can
validate against the real binary and signal the master pid). Stdlib
only — the image carries no framework.

With `--update-config FILE` it only does that to a config (see
`current_config`), for angie/entrypoint.sh.

Env:
    REMOTE_NODE_API_LISTEN     host:port to bind (default 0.0.0.0:9100)
    REMOTE_NODE_API_USER       basic-auth user (both empty = no auth)
    REMOTE_NODE_API_PASSWORD   basic-auth password (a user without one: all requests are refused)
    ANGIE_CONFIG_PATH          target config (default /app/data/angie.conf)
    ANGIE_PID_PATH             master pidfile (default /run/angie.pid)
    ANGIE_BINARY_PATH          angie binary (default /usr/sbin/angie)
    ANGIE_STATUS_URL           /status/ endpoint (default
                               http://127.0.0.1:8404/status/)
    ANGIE_STATS_USER           basic-auth user of that endpoint (empty = no auth)
    ANGIE_STATS_PASS           basic-auth password of that endpoint
"""

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN = os.environ.get("REMOTE_NODE_API_LISTEN", "0.0.0.0:9100")
USER = os.environ.get("REMOTE_NODE_API_USER") or None
PASSWORD = os.environ.get("REMOTE_NODE_API_PASSWORD") or None
CONFIG_PATH = os.environ.get("ANGIE_CONFIG_PATH", "/app/data/angie.conf")
BUNDLE_PATH = os.environ.get("POLICY_AGENT_CONFIG_PATH", "/app/data/policy-agent.json")
PID_PATH = os.environ.get("ANGIE_PID_PATH", "/run/angie.pid")
ANGIE = os.environ.get("ANGIE_BINARY_PATH", "/usr/sbin/angie")
STATUS_URL = os.environ.get("ANGIE_STATUS_URL", "http://127.0.0.1:8404/status/")
STATUS_USER = os.environ.get("ANGIE_STATS_USER") or None
STATUS_PASSWORD = os.environ.get("ANGIE_STATS_PASS") or ""
# How long Angie gets to take over a config before the reload counts as
# rejected. Angie retries a port it cannot bind for 2.5 s. The backend waits
# 30 s for an answer, and `angie -t` may use 15 s of that.
RELOAD_TIMEOUT = 10.0
# One at a time, or a reload could pass for the success of another.
_reload_lock = threading.Lock()

# The policy files, next to the config: all in these folders, and these files.
SYNC_DIRS = ("crs", "custom-rules", "lists")
SYNC_FILES = re.compile(r"[\w-][\w.-]*\.mmdb|page-protect-beacon\.js")
# A file is refused if it would leave less than this free on the disk.
MIN_FREE = 256 * 1024 * 1024
TMP_PREFIX = ".receiver-"

# What this image had before ngx_http_recode_module.so.
OLD_MODULES = re.compile(
    rb'^([ \t]*load_module\s+"?\S*/ngx_http_)(?:brotli_filter|brotli_static|zstd_filter|zstd_static|image_filter)'
    rb'(_module\.so"?;).*\n', re.M)

STARTED = time.time()

_hashes: dict = {}  # path -> (mtime, inode, size), checksum
# Checksum of the config here -> of the one it was made from, if that had to be
# changed. The backend compares it with its own, and would send it for ever.
_sent: dict = {}


def current_config(text: bytes) -> bytes:
    """The config with the modules of this image.

    coreX writes a new one only on the next Apply. Until then Angie starts with
    one for the image before, and a backend that is still to be updated sends
    more of them. Angie refuses all of it if one module is missing.
    """
    if not OLD_MODULES.search(text):
        return text
    if b"/ngx_http_recode_module.so" not in text:
        text = OLD_MODULES.sub(lambda m: m[1] + b"recode" + m[2] + b"\n" + m[0], text, count=1)
    text = OLD_MODULES.sub(b"", text)
    # Images went through a server on a socket, which converted them. That works
    # with the other module, too: it takes them as they come from the backend.
    text = re.sub(rb"^([ \t]*)image_filter\s+convert\s+webp;", rb"\1webp  on;", text, flags=re.M)
    text = re.sub(rb"^([ \t]*)image_filter_webp_quality\s", rb"\1webp_quality ", text, flags=re.M)
    # No module knows these any more.
    return re.sub(rb"^[ \t]*(?:image_filter(?:_\w+)?|zstd_dict_file)\s.*\n", b"", text, flags=re.M)


def _update_config(path: str) -> None:
    with open(path, "rb") as f:
        text = f.read()
    new = current_config(text)
    if new != text:
        was = os.stat(path)
        # Not for everybody to read, not even for a moment.
        with open(os.open(path + ".start", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(new)
            os.fchown(f.fileno(), was.st_uid, was.st_gid)
            os.fchmod(f.fileno(), was.st_mode & 0o777)
        os.replace(path + ".start", path)
        sys.stderr.write(f"receiver: {path} is for an older image. It now loads ngx_http_recode_module.so "
                         "instead of modules that are gone. The next Apply writes a new one.\n")


def _data_dir() -> str:
    return os.path.dirname(os.path.abspath(CONFIG_PATH))


def _sha256(path: str) -> str | None:
    """Files are only read again when they change. None: no such file."""
    try:
        st = os.stat(path)
        stamp = (st.st_mtime_ns, st.st_ino, st.st_size)
        known = _hashes.get(path)
        if known and known[0] == stamp:
            return known[1]
        with open(path, "rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
    except FileNotFoundError:
        return None
    _hashes[path] = (stamp, digest)
    return digest


def _policy_files() -> dict[str, str]:
    root = _data_dir()
    names = [n for n in os.listdir(root) if SYNC_FILES.fullmatch(n)]
    for folder in SYNC_DIRS:
        for parent, dirs, files in os.walk(os.path.join(root, folder)):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            names += [os.path.relpath(os.path.join(parent, n), root) for n in files if not n.startswith(".")]
    found = {n: _sha256(os.path.join(root, n)) for n in names if os.path.isfile(os.path.join(root, n))}
    return {n: digest for n, digest in found.items() if digest}


def _policy_path(name: str) -> str | None:
    """Where this policy file is. None if it is not one."""
    parts = name.split("/")
    if any(not p or p.startswith(".") or "\0" in p for p in parts):
        return None
    if not (SYNC_FILES.fullmatch(name) if len(parts) == 1 else parts[0] in SYNC_DIRS):
        return None
    root = os.path.realpath(_data_dir())
    path = os.path.join(root, *parts)
    # No way out through a link.
    parent = os.path.realpath(os.path.dirname(path))
    return path if os.path.commonpath([root, parent]) == root else None


def _receive(source, length: int, digest: str, path: str) -> None:
    """Write a file so that a reader sees all of the old or all of the new one."""
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    if shutil.disk_usage(folder).free < length + MIN_FREE:
        raise OSError("the disk of this node is almost full")
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=TMP_PREFIX)
    try:
        got = hashlib.sha256()
        with os.fdopen(fd, "wb") as f:
            while length:
                chunk = source.read(min(length, 1 << 20))
                if not chunk:
                    raise ValueError("the file is incomplete")
                got.update(chunk)
                f.write(chunk)
                length -= len(chunk)
            if got.hexdigest() != digest.lower():
                raise ValueError("the file does not match its checksum")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _delete(path: str) -> None:
    """Delete a file and the folders this leaves empty."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    keep = {os.path.join(os.path.realpath(_data_dir()), d) for d in SYNC_DIRS}
    folder = os.path.dirname(path)
    while folder not in keep:
        try:
            os.rmdir(folder)
        except OSError:
            return
        folder = os.path.dirname(folder)


def _clean_up() -> None:
    """Parts of files that a killed receiver left behind."""
    root = _data_dir()
    left = [os.path.join(root, n) for n in os.listdir(root) if n.startswith(TMP_PREFIX)]
    for folder in SYNC_DIRS:
        for parent, _, files in os.walk(os.path.join(root, folder)):
            left += [os.path.join(parent, n) for n in files if n.startswith(TMP_PREFIX)]
    for path in left:
        os.unlink(path)


def _validate(path: str) -> tuple[bool, str]:
    """`angie -t -c <path>` → (ok, combined output)."""
    try:
        r = subprocess.run(
            [ANGIE, "-t", "-c", path],
            capture_output=True, text=True, timeout=15,
        )
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    except Exception as e:
        return False, str(e)


def _master_pid() -> int | None:
    try:
        with open(PID_PATH) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _status(path: str = "", timeout: float = 5):
    """A branch of Angie's /status/ API."""
    req = urllib.request.Request(STATUS_URL.rstrip("/") + "/" + path)
    if STATUS_USER:
        cred = base64.b64encode(f"{STATUS_USER}:{STATUS_PASSWORD}".encode()).decode()
        req.add_header("Authorization", f"Basic {cred}")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def _config_in_use():
    """Changes with every reload Angie accepts and with every start. None if
    the status API does not tell."""
    try:
        info = _status("angie", timeout=2)
        return info["generation"], info["load_time"]
    except Exception:
        return None


def _reload() -> dict:
    """The answer to the backend. `rejected`: Angie does not use the config file.
    `notice`: what could not be checked."""
    ok, out = _validate(CONFIG_PATH)
    if not ok:
        return {"status": "error", "rejected": True, "message": f"config test failed: {out}"}
    pid = _master_pid()
    if pid is None:
        return {"status": "error", "message": f"no master pid at {PID_PATH}"}
    before = _config_in_use()
    try:
        os.kill(pid, signal.SIGHUP)
    except OSError as e:
        return {"status": "error", "message": f"SIGHUP failed: {e}"}
    # Angie can still reject a config that passed the test, and then keeps the
    # old one.
    asked = time.monotonic()
    deadline = asked + RELOAD_TIMEOUT
    unchanged = None  # when the status API last showed the old config
    while before is not None and time.monotonic() < deadline:
        time.sleep(0.2)
        asked = time.monotonic()
        now = _config_in_use()
        if now is not None and now != before:
            return {"status": "ok", "message": "reloaded"}
        if now is not None:
            unchanged = asked
    # A missed answer or two do not hide a rejection. But a longer silence can
    # also mean that the new config has another password for the status API.
    if unchanged is None or asked - unchanged >= 3:
        return {"status": "ok", "message": "told to reload", "notice": (
            "Angie's status API did not answer, so it is not known whether Angie uses the new "
            "configuration. Check ANGIE_STATUS_URL, ANGIE_STATS_USER and ANGIE_STATS_PASS.")}
    return {"status": "error", "rejected": True, "message": (
        "Angie rejected the new configuration and still runs the previous one. The Angie log on this "
        "node has the reason. If it says that an address is already in use, disable all listeners on "
        "that port and Apply, then enable them and Apply again.")}


def _install(tmp: str) -> dict:
    """Make this checked file the config and reload Angie. If Angie rejects it,
    the old file comes back, so that the next start works."""
    try:
        with open(CONFIG_PATH, "rb") as f:
            previous = f.read()
    except FileNotFoundError:
        previous = None
    os.replace(tmp, CONFIG_PATH)
    result = _reload()
    if result.get("rejected") and previous is not None:
        with open(tmp, "wb") as f:
            f.write(previous)
        os.replace(tmp, CONFIG_PATH)
    return result


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "corex-node-api/1.0"
    timeout = 60  # for a client that is gone in the middle of a file

    # -- helpers -------------------------------------------------------
    def _auth_ok(self) -> bool:
        if not (USER or PASSWORD):
            return True
        if not PASSWORD:
            # Only a name is no login. docker-swarm.yml has one by default, and
            # publishes this port.
            return False
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Basic "):
            return False
        try:
            given = base64.b64decode(hdr[6:])
        except ValueError:
            return False
        return hmac.compare_digest(given, f"{USER or ''}:{PASSWORD}".encode())

    def _send(self, code: int, obj, ctype="application/json"):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_result(self, result: dict):
        ok = result["status"] == "ok"
        self._send(200 if ok else 400 if "output" in result else 500, result)

    def _guard(self) -> bool:
        if not self._auth_ok():
            closed = {"status": "error", "message": "REMOTE_NODE_API_PASSWORD is not set on this node"}
            body = b"" if PASSWORD else json.dumps(closed).encode()
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="corex-node"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return False
        return True

    # -- routes --------------------------------------------------------
    def do_GET(self):
        if not self._guard():
            return
        if self.path == "/info":
            self._send(200, {
                "status": "ok",
                "api_version": "1.0",
                "uptime_secs": int(time.time() - STARTED),
                "config_path": CONFIG_PATH,
                "pid_path": PID_PATH,
                "master_pid": _master_pid(),
                "engine": _angie_version(),
                "proxy_engine": "angie",
            })
        elif self.path == "/stats":
            try:
                self._send(200, {"status": "ok", "data": _status()})
            except Exception as e:
                self._send(502, {"status": "error", "message": str(e)})
        elif self.path.partition("?")[0] == "/files":
            # The backend made a file with this name in its data folder.
            probe = urllib.parse.parse_qs(self.path.partition("?")[2]).get("probe", [""])[0]
            if re.fullmatch("[0-9a-f]{32}", probe) and os.path.exists(
                os.path.join(_data_dir(), f".node-probe-{probe}")
            ):
                self._send(200, {"status": "ok", "shared": True})
                return
            try:
                config = _sha256(CONFIG_PATH)
                self._send(200, {
                    "status": "ok",
                    "shared": False,
                    "config": _sent.get(config, config),
                    "bundle": _sha256(BUNDLE_PATH),
                    "files": _policy_files(),
                })
            except OSError as e:
                self._send(500, {"status": "error", "message": str(e)})
        elif self.path in ("/healthz", "/health"):
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"status": "error", "message": "not found"})

    def _file(self) -> str | None:
        """The policy file the request is for. Answers it if there is none."""
        name = urllib.parse.unquote(self.path.removeprefix("/files/"))
        path = _policy_path(name) if self.path.startswith("/files/") else None
        if path is None:
            self._send(400, {"status": "error", "message": f"{name}: not a policy file"})
        return path

    def do_PUT(self):
        # The body may be left unread.
        self.close_connection = True
        if not self._guard() or not (path := self._file()):
            return
        try:
            length = int(self.headers["Content-Length"])
            if length < 0:
                raise ValueError("invalid Content-Length")
            _receive(self.rfile, length, self.headers.get("X-Sha256", ""), path)
        except (TypeError, ValueError) as e:
            self._send(400, {"status": "error", "message": str(e)})
        except OSError as e:
            self._send(500, {"status": "error", "message": str(e)})
        else:
            self.close_connection = False
            self._send(200, {"status": "ok"})

    def do_DELETE(self):
        if not self._guard() or not (path := self._file()):
            return
        if os.path.dirname(path) == os.path.realpath(_data_dir()):
            self._send(400, {"status": "error", "message": "this file can only be replaced"})
            return
        try:
            _delete(path)
            self._send(200, {"status": "ok"})
        except OSError as e:
            self._send(500, {"status": "error", "message": str(e)})

    def do_POST(self):
        if not self._guard():
            return
        if self.path == "/config":
            length = int(self.headers.get("Content-Length") or 0)
            text = self.rfile.read(length)
            if not text.strip():
                self._send(400, {"status": "error", "message": "empty config"})
                return
            tmp = CONFIG_PATH + ".receiver-new"
            config = current_config(text)
            with _reload_lock:
                try:
                    _sent.clear()
                    if config != text:
                        _sent[hashlib.sha256(config).hexdigest()] = hashlib.sha256(text).hexdigest()
                    with open(tmp, "wb") as f:
                        f.write(config)
                    ok, out = _validate(tmp)
                    result = _install(tmp) if ok else {
                        "status": "error", "rejected": True, "message": "angie -t failed", "output": out}
                except Exception as e:
                    result = {"status": "error", "message": str(e)}
                finally:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
            self._send_result(result)
        elif self.path == "/bundle":
            # Policy-agent bundle — written next to angie.conf; the
            # agent's mtime watcher picks it up (no signal needed).
            length = int(self.headers.get("Content-Length") or 0)
            text = self.rfile.read(length)
            if not text.strip():
                self._send(400, {"status": "error", "message": "empty bundle"})
                return
            try:
                json.loads(text)
            except Exception as e:
                self._send(400, {"status": "error", "message": f"invalid json: {e}"})
                return
            tmp = BUNDLE_PATH + ".receiver-new"
            try:
                with open(tmp, "wb") as f:
                    f.write(text)
                os.replace(tmp, BUNDLE_PATH)
                self._send(200, {"status": "ok", "message": "bundle written"})
            except Exception as e:
                self._send(500, {"status": "error", "message": str(e)})
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        elif self.path == "/reload":
            with _reload_lock:
                result = _reload()
            self._send_result(result)
        else:
            self._send(404, {"status": "error", "message": "not found"})

    def log_message(self, fmt, *args):
        sys.stderr.write("receiver: " + fmt % args + "\n")


def _angie_version() -> str:
    try:
        r = subprocess.run([ANGIE, "-v"], capture_output=True, text=True, timeout=5)
        return (r.stdout + r.stderr).strip()
    except Exception:
        return "unknown"


def main():
    if sys.argv[1:2] == ["--update-config"]:
        return _update_config(sys.argv[2])
    try:
        _clean_up()
    except OSError as e:
        sys.stderr.write(f"receiver: clean-up failed: {e}\n")
    if not (USER or PASSWORD):
        sys.stderr.write(
            "receiver: WARNING: REMOTE_NODE_API_USER and REMOTE_NODE_API_PASSWORD are not set. Anyone who "
            "can reach this port can replace the configuration and the policy files.\n")
    elif not PASSWORD:
        sys.stderr.write(
            "receiver: REMOTE_NODE_API_PASSWORD is not set, so every request is refused, also an Apply. "
            "Set the same password for this container and the API.\n")
    host, _, port = LISTEN.rpartition(":")
    srv = ThreadingHTTPServer((host or "0.0.0.0", int(port)), Handler)
    sys.stderr.write(f"receiver: listening on {host or '0.0.0.0'}:{port}\n")
    srv.serve_forever()


if __name__ == "__main__":
    main()
