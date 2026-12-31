#!/usr/bin/env python3
"""Remote-node receiver — the HAProxy-side API the backend talks to.

    POST /config   raw haproxy.cfg text → `haproxy -c` → write → master reload
    POST /reload   re-validate + master CLI reload
    GET  /files    checksums of the config, the bundle and the policy files
    PUT  /files/<path>     write one policy file (X-Sha256: its checksum)
    DELETE /files/<path>   delete one from a folder of policy files
    GET  /info     version/paths/uptime
    GET  /stats    HAProxy `show stat` CSV as rows
    GET  /runtime  the answers to `show info`, `show cache` and `show stat`

Runs inside the HAProxy container next to the master. Stdlib only.

Env:
    REMOTE_NODE_API_LISTEN     host:port to bind (default 0.0.0.0:9100)
    REMOTE_NODE_API_USER       basic-auth user (both empty = no auth)
    REMOTE_NODE_API_PASSWORD   basic-auth password (a user without one: all requests are refused)
    HAPROXY_CONFIG_PATH        target config (default /app/data/haproxy.cfg)
    HAPROXY_PID_PATH           master pidfile (default /run/haproxy.pid)
    HAPROXY_BINARY_PATH        haproxy binary (default /usr/local/sbin/haproxy)
    HAPROXY_SOCKET_PATH        runtime socket (default /var/run/haproxy.sock)
"""

import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import shutil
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
CONFIG_PATH = os.environ.get("HAPROXY_CONFIG_PATH", "/app/data/haproxy.cfg")
BUNDLE_PATH = os.environ.get("POLICY_AGENT_CONFIG_PATH", "/app/data/policy-agent.json")
PID_PATH = os.environ.get("HAPROXY_PID_PATH", "/run/haproxy.pid")
HAPROXY = os.environ.get("HAPROXY_BINARY_PATH", "/usr/local/sbin/haproxy")
SOCKET_PATH = os.environ.get("HAPROXY_SOCKET_PATH", "/var/run/haproxy.sock")
MASTER_SOCKET = os.environ.get("HAPROXY_MASTER_SOCKET_PATH", "/var/run/haproxy-master.sock")
# The backend waits 30 s for an answer, and `haproxy -c` may use 15 s of that.
RELOAD_TIMEOUT = 20.0
# One at a time, or a reload could pass for the success of another.
_reload_lock = threading.Lock()

# The policy files, next to the config: all in these folders, and these files.
SYNC_DIRS = ("crs", "custom-rules", "lists")
SYNC_FILES = re.compile(r"[\w-][\w.-]*\.mmdb|page-protect-beacon\.js")
# A file is refused if it would leave less than this free on the disk.
MIN_FREE = 256 * 1024 * 1024
TMP_PREFIX = ".receiver-"

STARTED = time.time()

_hashes: dict = {}  # path -> (mtime, inode, size), checksum
# Checksum of the config here -> of the one it was made from, if that had to be
# changed. The backend compares it with its own, and would send it for ever.
_sent: dict = {}


def current_config(text: bytes) -> bytes:
    """HAProxy has no loadable modules to rewrite."""
    return text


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
        sys.stderr.write(f"receiver: {path} was rewritten for this image. The next Apply writes a new one.\n")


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
    """`haproxy -c -f <path>` → (ok, combined output)."""
    try:
        r = subprocess.run(
            [HAPROXY, "-c", "-f", path],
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


def _socket_command(command: str, timeout: float = 5) -> str:
    import socket as unix_socket

    sock = unix_socket.socket(unix_socket.AF_UNIX, unix_socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(SOCKET_PATH)
        sock.sendall((command + "\n").encode())
        chunks = []
        while True:
            piece = sock.recv(65536)
            if not piece:
                break
            chunks.append(piece)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        sock.close()


def _status(path: str = "", timeout: float = 5):
    text = _socket_command("show stat", timeout=timeout)
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return []
    header = [col.strip() for col in lines[0].lstrip("# ").split(",")]
    rows = []
    for line in lines[1:]:
        values = line.split(",")
        rows.append({header[i]: values[i] if i < len(values) else "" for i in range(len(header))})
    return rows


def _master_reload() -> str:
    """Ask the master CLI to reload. HAProxy answers Success=1 or Success=0."""
    import socket as unix_socket

    sock = unix_socket.socket(unix_socket.AF_UNIX, unix_socket.SOCK_STREAM)
    sock.settimeout(RELOAD_TIMEOUT)
    try:
        sock.connect(MASTER_SOCKET)
        sock.sendall(b"reload\n")
        sock.shutdown(unix_socket.SHUT_WR)
        chunks = []
        while True:
            piece = sock.recv(65536)
            if not piece:
                break
            chunks.append(piece)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        sock.close()


def _reload() -> dict:
    """The answer to the backend. `rejected`: HAProxy still runs the previous config."""
    ok, out = _validate(CONFIG_PATH)
    if not ok:
        return {"status": "error", "rejected": True, "message": f"config test failed: {out}"}
    try:
        answer = _master_reload()
    except OSError as e:
        return {"status": "error", "message": f"HAProxy master reload failed: {e}"}
    if "Success=0" in answer:
        return {"status": "error", "rejected": True, "message": (
            "HAProxy rejected the new configuration and still runs the previous one."),
            "output": answer}
    if "Success=1" in answer:
        return {"status": "ok", "message": "reloaded"}
    return {"status": "error", "message": f"HAProxy master reload gave no result: {answer}"}


def _install(tmp: str) -> dict:
    """Make this checked file the config and reload HAProxy. If HAProxy rejects it,
    the old file comes back, so that the next start works."""
    try:
        with open(CONFIG_PATH, "rb") as f:
            previous = f.read()
    except FileNotFoundError:
        previous = None
    _replace_config(tmp)
    result = _reload()
    if result.get("rejected") and previous is not None:
        with open(tmp, "wb") as f:
            f.write(previous)
        _replace_config(tmp)
    return result


def _replace_config(tmp: str) -> None:
    """Under the lock of the entrypoint, which puts an older config back as soon
    as that is valid, but not over a new one."""
    with open(os.path.join(_data_dir(), ".config_write.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        os.replace(tmp, CONFIG_PATH)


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
                "engine": _haproxy_version(),
                "proxy_engine": "haproxy",
            })
        elif self.path == "/runtime":
            # For the control plane, which reads them from the socket elsewhere.
            try:
                texts = {c: _socket_command(c) for c in ("show info", "show cache", "show stat")}
                self._send(200, {"status": "ok", "texts": texts})
            except Exception as e:
                self._send(502, {"status": "error", "message": str(e)})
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
                        "status": "error", "rejected": True, "message": "haproxy -c failed", "output": out}
                except Exception as e:
                    result = {"status": "error", "message": str(e)}
                finally:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
            self._send_result(result)
        elif self.path == "/bundle":
            # Policy-agent bundle, written next to haproxy.cfg. The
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


def _haproxy_version() -> str:
    try:
        r = subprocess.run([HAPROXY, "-vv"], capture_output=True, text=True, timeout=5)
        return (r.stdout + r.stderr).strip().splitlines()[0]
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
