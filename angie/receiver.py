#!/usr/bin/env python3
"""Remote-node receiver — the Angie-side API the backend's dataplane
client talks to (HAProxy Data Plane API parity for HA peers):

    POST /config   raw angie.conf text → `angie -t` → write → SIGHUP
    POST /reload   re-validate + SIGHUP the running master
    GET  /info     version/paths/uptime
    GET  /stats    proxies Angie's own /status/ API JSON

Runs inside the angie container next to the master (only it can
validate against the real binary and signal the master pid). Stdlib
only — the image carries no framework.

Env:
    REMOTE_NODE_API_LISTEN     host:port to bind (default 0.0.0.0:9100)
    REMOTE_NODE_API_USER       basic-auth user (empty = no auth)
    REMOTE_NODE_API_PASSWORD   basic-auth password
    ANGIE_CONFIG_PATH          target config (default /app/data/angie.conf)
    ANGIE_PID_PATH             master pidfile (default /run/angie.pid)
    ANGIE_BINARY_PATH          angie binary (default /usr/sbin/angie)
    ANGIE_STATUS_URL           /status/ endpoint (default
                               http://127.0.0.1:8404/status/)
    ANGIE_STATS_USER           basic-auth user of that endpoint (empty = no auth)
    ANGIE_STATS_PASS           basic-auth password of that endpoint
"""

import base64
import json
import os
import signal
import subprocess
import sys
import time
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

STARTED = time.time()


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


def _reload() -> tuple[bool, str, str | None]:
    """→ (ok, message, notice about what could not be checked)."""
    ok, out = _validate(CONFIG_PATH)
    if not ok:
        return False, f"config test failed: {out}", None
    pid = _master_pid()
    if pid is None:
        return False, f"no master pid at {PID_PATH}", None
    before = _config_in_use()
    try:
        os.kill(pid, signal.SIGHUP)
    except OSError as e:
        return False, f"SIGHUP failed: {e}", None
    # Angie can still reject a config that passed the test, and then keeps the
    # old one.
    now = None
    deadline = time.monotonic() + RELOAD_TIMEOUT
    while before is not None and time.monotonic() < deadline:
        time.sleep(0.2)
        now = _config_in_use()
        if now is not None and now != before:
            return True, "reloaded", None
    if now is None:
        return True, "told to reload", (
            "Angie's status API did not answer, so it is not known whether Angie uses the new "
            "configuration. Check ANGIE_STATUS_URL, ANGIE_STATS_USER and ANGIE_STATS_PASS.")
    return False, (
        "Angie rejected the new configuration and still runs the previous one. The Angie log on this "
        "node has the reason. If it says that an address is already in use, and a listener on that port "
        "only changed its address, restart Angie to apply the change."), None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "corex-node-api/1.0"

    # -- helpers -------------------------------------------------------
    def _auth_ok(self) -> bool:
        if not (USER or PASSWORD):
            return True
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Basic "):
            return False
        try:
            user, _, pw = base64.b64decode(hdr[6:]).decode().partition(":")
        except Exception:
            return False
        return user == (USER or "") and pw == (PASSWORD or "")

    def _send(self, code: int, obj, ctype="application/json"):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_reload(self):
        ok, message, notice = _reload()
        body = {"status": "ok" if ok else "error", "message": message}
        if notice:
            body["notice"] = notice
        self._send(200 if ok else 500, body)

    def _guard(self) -> bool:
        if not self._auth_ok():
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="corex-node"')
            self.send_header("Content-Length", "0")
            self.end_headers()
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
            })
        elif self.path == "/stats":
            try:
                self._send(200, {"status": "ok", "data": _status()})
            except Exception as e:
                self._send(502, {"status": "error", "message": str(e)})
        elif self.path in ("/healthz", "/health"):
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"status": "error", "message": "not found"})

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
            try:
                with open(tmp, "wb") as f:
                    f.write(text)
                ok, out = _validate(tmp)
                if not ok:
                    self._send(400, {
                        "status": "error",
                        "message": "angie -t failed",
                        "output": out,
                    })
                    return
                os.replace(tmp, CONFIG_PATH)
                self._send_reload()
            except Exception as e:
                self._send(500, {"status": "error", "message": str(e)})
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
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
            self._send_reload()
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
    host, _, port = LISTEN.rpartition(":")
    srv = ThreadingHTTPServer((host or "0.0.0.0", int(port)), Handler)
    sys.stderr.write(f"receiver: listening on {host or '0.0.0.0'}:{port}\n")
    srv.serve_forever()


if __name__ == "__main__":
    main()
