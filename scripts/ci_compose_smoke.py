#!/usr/bin/env python3
"""Isolated Docker Compose runtime smoke test for CI.

Builds nothing itself: expects the coreX service images to already be
loaded in the local Docker daemon with the ``ci-smoke`` tag (the CI workflow
builds them first). Boots the full Compose stack with an isolated temporary
DATA_DIR and project name, verifies service startup, endpoint reachability,
authenticated control-plane health, a real generated-config apply through
Angie + the XNAP policy agent, and end-to-end proxied traffic.

Standard library only so it can run in a bare workflow job. Secrets are read
from the throwaway CI ``.env`` file; they are never printed.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from base64 import b64encode
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROJECT = "corex-ci-smoke"
API = "https://localhost:8000"
ANGIE = "http://localhost"

LONG_RUNNING = [
    "api",
    "dataplane",
    "policy-agent",
    "vector",
    "postgres",
    "valkey",
    "cap",
    "frontend",
    "mcp-gateway-rs",
    "mcp-server",
]
# One-shot jobs that must exit 0 before their dependents start.
ONE_SHOT: list[str] = []
ALL_CONTAINERS = sorted(LONG_RUNNING + ONE_SHOT)

# Terminal failure markers — a config Angie can't run dies with emerg/alert;
# a panicking or unbindable agent kills the XNAP path.
ANGIE_FAILURE_MARKERS = ("[emerg]", "[alert]")
AGENT_FAILURE_MARKERS = ("panic", "failed to listen", "cannot parse")

PROXY_ENGINE = os.environ.get("COREX_PROXY_ENGINE", "angie")
COMPOSE = [
    "docker",
    "compose",
    "--env-file",
    ".env",
    "-p",
    PROJECT,
    "-f",
    "docker-compose.yml",
    "-f",
    "scripts/ci_compose_smoke.override.yml",
]
if PROXY_ENGINE == "haproxy":
    COMPOSE.extend(["-f", "docker-compose.haproxy.yml"])

_insecure_ctx = ssl.create_default_context()
_insecure_ctx.check_hostname = False
_insecure_ctx.verify_mode = ssl.CERT_NONE


class SmokeFailure(Exception):
    pass


def log(msg: str) -> None:
    print(f"[smoke] {msg}", flush=True)


def run(cmd: list[str], env: dict, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    result = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        check=False,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        text=True,
    )
    if check and result.returncode != 0:
        output = (result.stdout or "")[-2000:] if capture else ""
        raise SmokeFailure(f"command failed ({result.returncode}): {' '.join(cmd)}\n{output}")
    return result


def compose(env: dict, *args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return run(COMPOSE + list(args), env, check=check, capture=capture)


def http(
    url: str,
    method: str = "GET",
    json_body: object = None,
    form: dict | None = None,
    token: str | None = None,
    basic: tuple[str, str] | None = None,
    timeout: float = 10,
) -> tuple[int, str]:
    headers = {}
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if basic:
        creds = b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        headers["Authorization"] = f"Basic {creds}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    ctx = _insecure_ctx if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def preflight() -> None:
    """Refuse to run alongside existing containers with our fixed names."""
    result = subprocess.run(
        ["docker", "ps", "-a", "--format", "{{.Names}}"],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    existing = set(result.stdout.split())
    conflicts = sorted(existing & set(ALL_CONTAINERS))
    if conflicts:
        raise SmokeFailure(
            "Refusing to run: containers with fixed compose names already exist: "
            + ", ".join(conflicts)
            + ". This script tears down what it creates; remove those containers first."
        )


PORT_TAKEN = re.compile(r"on endpoint (\S+) \(.*failed to bind host port \S+:(\d+)/(tcp|udp): address already in use")


def start(env: dict, attempts: int = 3, pause: float = 10) -> None:
    """Boot the stack. If something else on the machine has one of our ports,
    show what it is and try again. (The proxy that GitHub's runners keep on
    127.0.0.2:443 stays there: ci_compose_smoke.override.yml avoids it.)
    Any other error is one of ours."""
    for attempt in range(1, attempts + 1):
        result = compose(env, "up", "-d", "--no-build", "--remove-orphans", check=False, capture=True)
        print(result.stdout, flush=True)
        if result.returncode == 0:
            return
        taken = PORT_TAKEN.search(result.stdout)
        if not taken or attempt == attempts:
            raise SmokeFailure(f"docker compose up failed ({result.returncode}), attempt {attempt}")
        container, port, protocol = taken.groups()
        print(f"::warning::Port {port}/{protocol} is taken by something else. Trying again.", flush=True)
        subprocess.run(["sudo", "-n", "ss", "-anp", f"--{protocol}", f"sport = :{port}"], check=False)
        # Docker could start this one without a network after such an error.
        compose(env, "rm", "-sf", container, check=False)
        time.sleep(pause)


def inspect_container(name: str) -> dict | None:
    result = subprocess.run(
        ["docker", "inspect", name],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout)[0]
    except (json.JSONDecodeError, IndexError, KeyError):
        return None


def wait_containers(timeout: int = 240) -> None:
    log("Waiting for container states...")
    deadline = time.time() + timeout
    while time.time() < deadline:
        problems = []
        ready = True
        for name in LONG_RUNNING:
            info = inspect_container(name)
            if not info:
                # Not a hard failure: container creation can lag slightly
                # behind `up` returning on some Docker versions. The overall
                # timeout still bounds this.
                ready = False
                continue
            state = info["State"]
            status = state.get("Status")
            if status in ("exited", "dead"):
                problems.append(f"{name}: {status} (exit code {state.get('ExitCode')})")
                continue
            if status != "running":
                ready = False
                continue
            health = (state.get("Health") or {}).get("Status")
            if health and health != "healthy":
                if health == "unhealthy":
                    problems.append(f"{name}: unhealthy")
                else:
                    ready = False  # still "starting"
        for name in ONE_SHOT:
            info = inspect_container(name)
            if not info:
                ready = False
                continue
            state = info["State"]
            if state.get("Status") not in ("exited", "dead"):
                ready = False
            elif state.get("ExitCode") != 0:
                problems.append(f"{name}: exited with code {state.get('ExitCode')}")
        if problems:
            raise SmokeFailure("container failure: " + "; ".join(problems))
        if ready:
            log("All containers up (healthchecks healthy).")
            return
        time.sleep(2)
    raise SmokeFailure(f"timed out after {timeout}s waiting for containers")


def is_api_health(body: str) -> bool:
    """True only for the API's own /health JSON, not e.g. the SPA index.html fallback."""
    try:
        return json.loads(body) == {"status": "ok"}
    except json.JSONDecodeError:
        return False


def wait_http(description: str, url: str, timeout: int = 90, token: str | None = None,
              basic: tuple[str, str] | None = None, expect: int = 200,
              validate=None) -> str:
    log(f"Waiting for {description} ({url})...")
    deadline = time.time() + timeout
    last = "no response"
    while time.time() < deadline:
        try:
            status, body = http(url, token=token, basic=basic, timeout=5)
            if status == expect and (validate is None or validate(body)):
                log(f"{description}: {status}")
                return body
            last = f"status {status}" if status != expect else f"unexpected body: {body[:200]!r}"
        except Exception as exc:  # connection refused, TLS handshake, timeouts
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(2)
    raise SmokeFailure(f"timed out waiting for {description}: {last}")


def api(path: str, method: str = "GET", token: str | None = None, json_body: object = None,
        form: dict | None = None) -> tuple[int, str]:
    return http(f"{API}/api/v1/{path.lstrip('/')}", method=method, json_body=json_body, form=form, token=token)


def api_json(path: str, method: str = "GET", token: str | None = None, json_body: object = None):
    status, body = api(path, method=method, token=token, json_body=json_body)
    if status >= 400:
        raise SmokeFailure(f"{method} {path} -> {status}: {body[:500]}")
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        raise SmokeFailure(f"{method} {path} -> non-JSON response: {body[:300]}")


def scan_dataplane_logs() -> None:
    for container, markers in (
        ("dataplane", ANGIE_FAILURE_MARKERS),
        ("policy-agent", AGENT_FAILURE_MARKERS),
    ):
        result = subprocess.run(
            ["docker", "logs", container, "--tail", "2000"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        found = [marker for marker in markers if marker in result.stdout]
        if found:
            lines = [l for l in result.stdout.splitlines() if any(m in l for m in found)][:10]
            raise SmokeFailure(
                f"{container} log contains failure markers "
                f"{found}:\n" + "\n".join(lines)
            )
    log("No failure markers in angie/policy-agent logs.")


def dump_diagnostics(env: dict) -> None:
    print("\n[smoke] ===== docker compose ps =====", flush=True)
    compose(env, "ps", "--all", check=False)
    print("\n[smoke] ===== service logs (tail) =====", flush=True)
    for service in ["api", "dataplane", "policy-agent", "vector", "postgres", "valkey",
                    "frontend", "mcp-gateway-rs", "mcp-server", "cap"]:
        print(f"\n[smoke] ----- logs: {service} -----", flush=True)
        compose(env, "logs", "--no-color", "--tail", "150", service, check=False)


def apply_config(token: str) -> None:
    log("Applying generated configuration...")
    applied = api_json("config/apply", method="POST", token=token, json_body={})
    task_id = applied.get("task_id")
    if not task_id:
        raise SmokeFailure(f"config/apply returned no task_id: {json.dumps(applied)[:500]}")
    task: dict = {}
    deadline = time.time() + 120
    while time.time() < deadline:
        task = api_json(f"tasks/{task_id}", token=token)
        status_value = task.get("status")
        if status_value == "success":
            break
        if status_value in ("failed", "cancelled"):
            # Capture the generated config for debugging: validation
            # errors reference line numbers in it, and the config itself
            # is otherwise lost when the stack tears down.
            excerpt = ""
            try:
                _, preview_body = api("config/preview", token=token)
                preview = json.loads(preview_body).get("config", "")
                preview_lines = preview.splitlines()
                excerpt = (
                    "\n--- generated config first 90 lines ---\n"
                    + "\n".join(preview_lines[:90])
                )
            except Exception:
                pass
            raise SmokeFailure(
                f"config apply task {task_id} {status_value}: {json.dumps(task)[:800]}{excerpt}"
            )
        time.sleep(2)
    else:
        raise SmokeFailure(f"config apply task {task_id} did not finish within 120s")

    reload_result = task.get("result") or {}
    if reload_result.get("status") == "error":
        raise SmokeFailure(
            f"config apply reload reported error: {json.dumps(reload_result)[:800]}"
        )
    log("Config applied successfully (angie -t validation + SIGHUP reload).")


# ---- agent governance (one PAT across the HTTP and MCP planes) ----

MCP_GATEWAY = "http://localhost:8089/mcp"
# The gateway lists tools as `{namespace}--{tool}` (NAMESPACE_SEP in mcp_types.rs).
MANAGER_PREFIX = "corex-manager--"
GOV_TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
GOV_TRACEPARENT = f"00-{GOV_TRACE_ID}-00f067aa0ba902b7-01"


def eventually(description: str, probe, timeout: int = 90, interval: float = 2):
    """Poll ``probe`` until it returns a truthy value. Data-plane config
    reloads are asynchronous, so every first observation after a change
    goes through here. ``probe`` returns (value, observation)."""
    deadline = time.time() + timeout
    last = "no observation"
    while time.time() < deadline:
        try:
            value, last = probe()
            if value:
                log(f"{description}: ok")
                return value
        except (OSError, ValueError, SmokeFailure) as exc:
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(interval)
    raise SmokeFailure(f"timed out waiting for {description}: {str(last)[:600]}")


def raw_request(url: str, method: str = "GET", body: bytes | None = None,
                headers: dict | None = None, timeout: float = 30) -> tuple[int, dict, str]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    ctx = _insecure_ctx if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8", "replace")


def governed_http(method: str, path: str, pat: str | None, approval: str | None = None,
                  traceparent: str | None = None) -> tuple[int, dict, dict | str]:
    headers = {}
    body = None
    if pat:
        headers["Authorization"] = f"Bearer {pat}"
    if approval:
        headers["Corex-Approval"] = approval
    if traceparent:
        headers["traceparent"] = traceparent
    if method == "POST":
        body = b"{}"
        headers["Content-Type"] = "application/json"
    status, resp_headers, text = raw_request(f"{ANGIE}{path}", method=method, body=body, headers=headers)
    try:
        return status, resp_headers, json.loads(text)
    except json.JSONDecodeError:
        return status, resp_headers, text


class McpSession:
    """Minimal streamable-HTTP MCP client for the gateway."""

    def __init__(self, url: str, pat: str):
        self.url = url
        self.pat = pat
        self.session_id = ""
        self.next_id = 0

    def _post(self, payload: dict, traceparent: str | None = None) -> tuple[int, dict, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {self.pat}",
            "MCP-Protocol-Version": "2025-11-25",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if traceparent:
            headers["traceparent"] = traceparent
        return raw_request(self.url, method="POST", body=json.dumps(payload).encode(), headers=headers)

    def initialize(self) -> None:
        status, headers, text = self._post({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "ci-smoke-agent", "version": "0"}},
        })
        if status != 200:
            raise SmokeFailure(f"gateway initialize -> {status}: {text[:300]}")
        self.session_id = headers.get("mcp-session-id", "")
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, method: str, params: dict, traceparent: str | None = None) -> dict:
        self.next_id += 1
        status, headers, text = self._post(
            {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}, traceparent
        )
        if headers.get("content-type", "").startswith("text/event-stream"):
            frames = [json.loads(line[5:]) for line in text.splitlines() if line.startswith("data:") and line[5:].strip()]
            replies = [f for f in frames if f.get("id") == self.next_id]
            if not replies:
                raise SmokeFailure(f"gateway {method}: no reply in event stream: {text[:300]}")
            return replies[-1]
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            raise SmokeFailure(f"gateway {method} -> {status}: {text[:300]}")

    def tool(self, name: str, approval: str | None = None, traceparent: str | None = None) -> dict:
        params: dict = {"name": name, "arguments": {}}
        if approval:
            params["_meta"] = {"corex_approval_id": approval}
        return self.call("tools/call", params, traceparent)


def _err(reply: dict) -> tuple[int | None, dict]:
    error = reply.get("error") or {}
    return error.get("code"), error.get("data") or {}


def _pick_tools(tools: list[dict]) -> list[str]:
    """Two corex-manager read-only tools that take no required arguments."""
    names = []
    for t in tools:
        name = t.get("name", "")
        if not name.startswith(MANAGER_PREFIX):
            continue
        if (t.get("inputSchema") or {}).get("required"):
            continue
        if not (t.get("annotations") or {}).get("readOnlyHint"):
            continue
        names.append(name)
    names.sort(key=lambda n: (0 if "health" in n else 1, n))
    return names[:2]


def governance_smoke(token: str, backend_id: int, listener_id: int) -> None:
    log("Agent governance: setting up one PAT identity for both planes...")
    servers = api_json("mcp/servers", token=token)
    server = next((s for s in servers if s.get("namespace") == "corex-manager"), None)
    if server is None:
        raise SmokeFailure("corex-manager MCP server not self-registered (MCP_GATEWAY_ENABLED?)")
    identity = api_json("mcp/identities", method="POST", token=token, json_body={
        "team_id": server["team_id"], "name": "ci-smoke-agent", "kind": "pat", "scopes": [],
    })
    iid = identity["id"]
    pat = api_json(f"mcp/identities/{iid}/tokens", method="POST", token=token)["pat"]
    mcp = McpSession(MCP_GATEWAY, pat)

    def discover():
        mcp.initialize()
        reply = mcp.call("tools/list", {})
        tools = (reply.get("result") or {}).get("tools") or []
        picked = _pick_tools(tools)
        return (picked if len(picked) == 2 else None), f"{len(tools)} tools, picked {picked}"

    read_tool, approve_tool = eventually("gateway lists corex-manager tools", discover, timeout=120)
    log(f"Governing MCP tools {read_tool} (scoped) and {approve_tool} (approval).")

    read_scope = api_json("agents/scopes", method="POST", token=token, json_body={"name": "smoke:read"})
    write_scope = api_json("agents/scopes", method="POST", token=token, json_body={"name": "smoke:write"})
    for body in (
        {"scope_id": read_scope["id"], "target_kind": "http", "backend_id": backend_id,
         "methods": ["GET"], "path_pattern": "/api/v1/health"},
        {"scope_id": write_scope["id"], "target_kind": "http", "backend_id": backend_id,
         "methods": ["POST"], "path_pattern": "/api/v1/health", "requires_approval": True},
        {"scope_id": read_scope["id"], "target_kind": "mcp", "mcp_server_id": server["id"],
         "tool_glob": read_tool.removeprefix(MANAGER_PREFIX)},
        {"scope_id": write_scope["id"], "target_kind": "mcp", "mcp_server_id": server["id"],
         "tool_glob": approve_tool.removeprefix(MANAGER_PREFIX), "requires_approval": True},
    ):
        api_json("agents/bindings", method="POST", token=token, json_body=body)
    api_json("agents/settings", method="PUT", token=token,
             json_body={"enabled": True, "http_listener_ids": [listener_id]})
    apply_config(token)

    # ---- missing scope: refused on both planes ----
    def http_unauthenticated():
        status, _, body = governed_http("GET", "/api/v1/health", None)
        return status == 401, f"{status}: {body}"

    eventually("HTTP governed listener rejects anonymous callers", http_unauthenticated)

    def http_missing_scope():
        status, headers, body = governed_http("GET", "/api/v1/health", pat)
        ok = (status == 403 and isinstance(body, dict) and body.get("error") == "insufficient_scope"
              and 'scope="smoke:read"' in headers.get("www-authenticate", ""))
        return ok, f"{status} {headers.get('www-authenticate')}: {body}"

    eventually("HTTP call without scope -> 403 insufficient_scope", http_missing_scope)

    def mcp_missing_scope():
        code, data = _err(mcp.tool(read_tool))
        return code == -32010 and data.get("error") == "insufficient_scope", f"{code}: {data}"

    eventually("MCP call without scope -> -32010 insufficient_scope", mcp_missing_scope)
    listed = [t.get("name") for t in (mcp.call("tools/list", {}).get("result") or {}).get("tools", [])]
    if read_tool in listed:
        raise SmokeFailure(f"tools/list still shows {read_tool} to a caller without smoke:read")

    # ---- scopes granted: allowed on both planes, linked by one trace ----
    api_json(f"mcp/identities/{iid}", method="PUT", token=token,
             json_body={"scopes": ["smoke:read", "smoke:write"]})
    apply_config(token)

    def http_allowed():
        status, _, body = governed_http("GET", "/api/v1/health", pat, traceparent=GOV_TRACEPARENT)
        return status == 200 and body == {"status": "ok"}, f"{status}: {body}"

    eventually("HTTP call with scope -> 200", http_allowed)

    def mcp_allowed():
        reply = mcp.tool(read_tool, traceparent=GOV_TRACEPARENT)
        return "result" in reply, json.dumps(reply)[:300]

    eventually("MCP call with scope -> result", mcp_allowed)

    # ---- approval: refused, approved by a human, identical retry passes ----
    status, headers, body = governed_http("POST", "/api/v1/health", pat)
    aid = headers.get("corex-approval-id", "")
    if status != 403 or not isinstance(body, dict) or body.get("error") != "approval_required" or not aid:
        raise SmokeFailure(f"HTTP destructive call expected approval_required, got {status}: {body}")
    approve_and_wait(token, pat, aid, body.get("status_url", ""))
    status, _, body = governed_http("POST", "/api/v1/health", pat, approval=aid)
    # The API has no POST /health: 405 proves the call passed governance and reached upstream.
    if status != 405:
        raise SmokeFailure(f"HTTP approved retry expected upstream 405, got {status}: {body}")
    log("HTTP approval: 403 approval_required -> approved -> retry reached upstream.")

    code, data = _err(mcp.tool(approve_tool))
    if code != -32030 or not data.get("approval_id"):
        raise SmokeFailure(f"MCP destructive call expected -32030 approval_required, got {code}: {data}")
    approve_and_wait(token, pat, data["approval_id"], data.get("status_url", ""))
    reply = mcp.tool(approve_tool, approval=data["approval_id"])
    if "result" not in reply:
        raise SmokeFailure(f"MCP approved retry failed: {json.dumps(reply)[:400]}")
    log("MCP approval: -32030 -> approved -> retry with _meta.corex_approval_id succeeded.")

    # ---- budget: one request budget shared by both planes ----
    api_json("agents/budgets", method="POST", token=token, json_body={
        "slug": "ci_smoke_requests", "name": "CI smoke requests", "identity_id": iid,
        "applies_to": "both", "metric": "requests", "window": "day", "limit_value": 2,
        "per": "identity", "on_exceed": "block",
    })
    apply_config(token)

    def http_budget_exhausted():
        status, headers, body = governed_http("GET", "/api/v1/health", pat)
        ok = (status == 429 and isinstance(body, dict) and body.get("error") == "budget_exceeded"
              and headers.get("corex-budget") == "ci_smoke_requests")
        return ok, f"{status}: {body}"

    eventually("HTTP calls past the budget -> 429 budget_exceeded", http_budget_exhausted, interval=1)

    def mcp_budget_exhausted():
        code, data = _err(mcp.tool(read_tool))
        return code == -32031 and data.get("budget") == "ci_smoke_requests", f"{code}: {data}"

    eventually("MCP call on the same budget -> -32031 budget_exceeded", mcp_budget_exhausted)

    # ---- audit: both planes' decisions land in agent_events under one trace ----
    def trace_linked():
        rows = api_json(f"agents/events?trace_id={GOV_TRACE_ID}", token=token)
        planes = {r.get("plane") for r in rows if r.get("decision") == "allow"}
        return planes >= {"http", "mcp"}, f"planes so far: {sorted(planes)}"

    eventually("agent_events links HTTP + MCP calls by traceparent", trace_linked, timeout=150, interval=5)
    log("Agent governance end-to-end: scope, approval, budget and audit OK on both planes.")


def approve_and_wait(token: str, pat: str, aid: str, status_url: str) -> None:
    if not status_url.startswith("/api/v1/agents/approvals/"):
        raise SmokeFailure(f"approval {aid}: unexpected status_url {status_url!r}")

    def agent_sees(expected: str):
        def probe():
            status, _, text = raw_request(f"{API}{status_url}", headers={"Authorization": f"Bearer {pat}"})
            seen = json.loads(text).get("status") if status == 200 else None
            return seen == expected, f"{status}: {text[:200]}"
        return probe

    eventually(f"approval {aid} pending (agent poll)", agent_sees("pending"), timeout=30)
    api_json(f"agents/approvals/{aid}/approve", method="POST", token=token, json_body={"note": "ci smoke"})
    eventually(f"approval {aid} approved (agent poll)", agent_sees("approved"), timeout=30)


def smoke(env: dict, env_values: dict[str, str]) -> None:
    # ---- endpoint reachability ----
    wait_http("API direct health", f"{API}/api/v1/health", validate=is_api_health)
    wait_http("frontend HTML", "http://localhost:3000/")
    wait_http("frontend-to-API proxy", "http://localhost:3000/api/v1/health", validate=is_api_health)
    if PROXY_ENGINE != "haproxy":
        wait_http("Angie status API", "http://localhost:8404/status/")
    wait_http("dataplane health", "http://localhost:8404/healthz")
    # The remote-node receiver is container-internal; probe it via exec.
    probe = run([
        "docker", "exec", "dataplane", "python3", "-c",
        "import urllib.request,os;"
        "u=os.environ.get('REMOTE_NODE_API_USER','admin');"
        "p=os.environ.get('REMOTE_NODE_API_PASSWORD','');"
        "import base64;"
        "r=urllib.request.Request('http://127.0.0.1:9100/healthz');"
        "r.add_header('Authorization','Basic '+base64.b64encode(f'{u}:{p}'.encode()).decode());"
        "print(urllib.request.urlopen(r,timeout=5).status)",
    ], env, check=False, capture=True)
    if probe.returncode != 0:
        raise SmokeFailure(f"remote-node receiver probe failed:\n{probe.stdout}")
    wait_http("mcp-server health", "http://localhost:8082/healthz")
    wait_http("mcp-gateway-rs health", "http://localhost:8089/healthz")
    wait_http("cap health", "http://localhost:3001/health", validate=is_api_health)

    # Authenticated MCP initialize (COREX_MCP_TOKEN required; anonymous refused).
    mcp_token = env_values.get("COREX_MCP_TOKEN", "")
    if not mcp_token:
        raise SmokeFailure("COREX_MCP_TOKEN missing from CI .env")
    mcp_req = urllib.request.Request(
        "http://127.0.0.1:8082/mcp",
        data=json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "ci-smoke", "version": "0"},
            },
        }).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {mcp_token}",
            "Host": "127.0.0.1:8082",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(mcp_req, timeout=10) as resp:
            mcp_body = resp.read().decode()
            mcp_status = resp.status
    except urllib.error.HTTPError as e:
        raise SmokeFailure(f"mcp initialize failed: {e.code}: {e.read()[:300]!r}") from e
    if mcp_status != 200:
        raise SmokeFailure(f"mcp initialize unexpected status {mcp_status}: {mcp_body[:300]}")
    mcp_json = json.loads(mcp_body)
    if "result" not in mcp_json or mcp_json["result"].get("serverInfo", {}).get("name") != "corex-manager":
        raise SmokeFailure(f"mcp initialize bad payload: {mcp_body[:400]}")
    # Unauthenticated must fail closed
    unauth = urllib.request.Request(
        "http://127.0.0.1:8082/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode(),
        headers={"Content-Type": "application/json", "Host": "127.0.0.1:8082"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(unauth, timeout=10) as resp:
            raise SmokeFailure(f"mcp unauthenticated call unexpectedly succeeded: {resp.status}")
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise SmokeFailure(f"mcp unauthenticated expected 401, got {e.code}") from e
    log("mcp-server authenticated initialize OK (anonymous rejected).")

    # ---- authenticated control-plane health ----
    log("Logging in as admin...")
    status, body = api("auth/token", method="POST", form={
        "username": "admin",
        "password": env_values.get("ADMIN_PASSWORD", ""),
        "grant_type": "password",
    })
    if status != 200:
        raise SmokeFailure(f"admin login failed: {status}: {body[:300]}")
    token = json.loads(body)["access_token"]
    log("Authenticated.")

    health = api_json("system/health", token=token)
    for component in ("angie_api", "valkey", "docker"):
        available = (health.get(component) or {}).get("available")
        if not available:
            raise SmokeFailure(f"system/health reports {component} unavailable: {json.dumps(health)[:500]}")
    log("system/health: Angie status API, valkey, runtime all available.")

    waf = api_json("waf/health", token=token)
    if waf.get("status") != "ok":
        raise SmokeFailure(f"waf/health not ok: {json.dumps(waf)[:500]}")
    log("waf/health: ok (policy-agent XNAP socket reachable, bundle generated).")

    # ---- apply a real generated config (write -> angie -t -> SIGHUP) ----
    log("Creating test backend and port-80 listener...")
    backend = api_json("backends", method="POST", token=token, json_body={
        "name": "ci-smoke-backend",
        "mode": "http",
        "protocol": "http",
        "algorithm": "roundrobin",
        "health_check_enabled": True,
        "health_check_uri": "/api/v1/health",
        "health_check_method": "GET",
        "upstream_tls_enabled": True,
        "upstream_tls_verify": "none",
        "servers": [{
            "name": "api",
            "address": "api",
            "port": 8000,
            "weight": 100,
            "check": True,
            "check_ssl": True,
        }],
    })
    listener = api_json("listeners", method="POST", token=token, json_body={
        "name": "ci-smoke-listener",
        "bind_address": "0.0.0.0",
        "bind_port": 80,
        "mode": "http",
        "protocol": "http",
        "enabled": True,
        "default_backend_id": backend["id"],
    })

    apply_config(token)

    # ---- end-to-end traffic through Angie + XNAP verdict ----
    wait_http("proxied API health through Angie", f"{ANGIE}/api/v1/health", timeout=90,
              validate=is_api_health)

    governance_smoke(token, backend["id"], listener["id"])

    scan_dataplane_logs()

    # ---- catch delayed crash loops ----
    log("Re-checking container states after traffic...")
    wait_containers(timeout=5)

    log("SMOKE TEST PASSED")


def main() -> int:
    env_file = REPO_ROOT / ".env"
    if not env_file.exists():
        print("[smoke] ERROR: .env file missing (CI workflow generates it)", file=sys.stderr)
        return 1
    env_values = parse_env_file(env_file)

    env = dict(os.environ)
    env.setdefault("COREX_IMAGE_TAG", "ci-smoke")
    data_dir = tempfile.mkdtemp(prefix="corex-ci-smoke-data-")
    env["DATA_DIR"] = data_dir

    failed = False
    try:
        preflight()
        log(f"Starting stack (project={PROJECT}, data dir isolated)...")
        start(env)
        wait_containers()
        smoke(env, env_values)
    except SmokeFailure as exc:
        failed = True
        print(f"\n[smoke] FAILED: {exc}", file=sys.stderr, flush=True)
    except KeyboardInterrupt:
        failed = True
        print("\n[smoke] interrupted", file=sys.stderr, flush=True)
    finally:
        if failed:
            try:
                dump_diagnostics(env)
            except Exception:
                pass
        print("\n[smoke] tearing down isolated compose project...", flush=True)
        subprocess.run(
            COMPOSE + ["down", "-v", "--remove-orphans", "-t", "10"],
            cwd=REPO_ROOT,
            env=env,
            check=False,
            stdout=subprocess.DEVNULL if not failed else None,
            stderr=subprocess.DEVNULL if not failed else None,
        )
        shutil.rmtree(data_dir, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
