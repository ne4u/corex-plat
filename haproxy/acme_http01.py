#!/usr/bin/env python3
"""Serve ACME HTTP-01 tokens from the shared webroot, then the API fallback."""

from __future__ import annotations

import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEBROOT = os.environ.get("ACME_WEBROOT_PATH", "/app/data/acme-webroot")
API_HOST = os.environ.get("ACME_CHALLENGE_BACKEND_HOST", "api")
API_PORT = os.environ.get("ACME_CHALLENGE_BACKEND_PORT", "80")
PREFIX = "/.well-known/acme-challenge/"
# If the API is behind this HAProxy, the question comes back here.
ASKED = "X-Corex-Acme-Asked"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if not path.startswith(PREFIX):
            self.send_error(404)
            return
        token = path[len(PREFIX):]
        if not token or "/" in token or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for c in token):
            self.send_error(403)
            return
        file_path = os.path.join(WEBROOT, ".well-known", "acme-challenge", token)
        if os.path.isfile(file_path):
            data = open(file_path, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.headers.get(ASKED):
            self.send_error(404)
            return
        try:
            request = urllib.request.Request(f"http://{API_HOST}:{API_PORT}{path}", headers={ASKED: "1"})
            with urllib.request.urlopen(request, timeout=5) as resp:
                data = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.headers.get("Content-Type", "text/plain"))
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except urllib.error.HTTPError as exc:
            self.send_error(exc.code)
        except Exception:
            self.send_error(503)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9080), Handler).serve_forever()
