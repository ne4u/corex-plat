#!/usr/bin/env python3
"""Run the coreX images as plain host services, without a container engine.

install.sh --target bare uses this file. It downloads the published images,
unpacks each one into its own directory, and has systemd or OpenRC start every
service from there:

    systemd/OpenRC -> corex-host.py run SERVICE -> the image's own start command

A service sees the unpacked image as its file system and only its own processes.
It has the capabilities that it has in docker-compose.yml, but it shares the
network with the host. So everything that Compose keeps on its internal network
listens on 127.0.0.1 here.

`serve` is the counterpart of the Docker socket. The API asks it to validate and
reload Angie, to read its log and to restart a service, and it can do no more.

Only the standard library, and Python 3.6 syntax: that is what openSUSE Leap 15
and Oracle Linux 8 have.
"""

import argparse
import base64
import collections
import concurrent.futures
import ctypes
import datetime
import errno
import gzip
import hashlib
import http.client
import itertools
import json
import os
import platform
import re
import resource
import shlex
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

# Raise this when `run` changes in a way that running services must pick up.
RUNNER_VERSION = 1

RUN_DIR = "/run/corex"
STATE_DIR = RUN_DIR + "/state"
CONTROL_SOCKET = RUN_DIR + "/control/control.sock"
LOG_DIR = "/var/log/corex"
SYSTEMD_DIR = "/etc/systemd/system"
OPENRC_DIR = "/etc/init.d"
HOSTD = "hostd"
IMAGES_FILE = ".images.json"

# The services by name, as they are called on the Compose network.
HOST_NAMES = "api dataplane angie haproxy policy-agent vector postgres valkey cap frontend mcp-gateway-rs"
# What the Angie listeners of the user cannot have, because coreX does.
PORTS = collections.OrderedDict([
    (3000, "web UI"), (3443, "web UI"), (3001, "CAPTCHA"), (5432, "PostgreSQL"), (6379, "Valkey"),
    (8000, "API"), (8082, "MCP server"), (8089, "MCP gateway"), (9200, "policy agent"),
])
ANGIE_PORTS = collections.OrderedDict([
    (80, "Angie"), (443, "Angie"), (8404, "Angie status page"), (9100, "Angie receiver"),
])

CAPABILITIES = (
    "CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP LINUX_IMMUTABLE NET_BIND_SERVICE "
    "NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT "
    "SYS_ADMIN SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP "
    "MAC_OVERRIDE MAC_ADMIN SYSLOG WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE"
).split()
# What Docker grants by default, without MKNOD: there is no device filter here,
# so a service could open the disks of the host with it.
DEFAULT_CAPS = (
    "CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE NET_RAW SYS_CHROOT AUDIT_WRITE "
    "SETFCAP"
).split()

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC, MS_SLAVE = 32, 4096, 16384, 1 << 19
MNT_DETACH = 2
CLONE_NEWNS, CLONE_NEWIPC, CLONE_NEWPID = 0x00020000, 0x08000000, 0x20000000
PR_SET_PDEATHSIG, PR_CAPBSET_DROP, PR_SET_NO_NEW_PRIVS, PR_CAP_AMBIENT = 1, 24, 38, 47
PR_CAP_AMBIENT_CLEAR_ALL = 4

MANIFEST_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)


class HostError(Exception):
    """An error that the message explains. Shown without a traceback."""


class Progress:
    """The last line of the output while a slow step runs, so that it does not
    look hung. Only for a person at a terminal: logs and pipes stay plain."""

    def __init__(self):
        self.live = sys.stdout.isatty() and os.environ.get("TERM", "dumb") != "dumb"
        utf8 = "utf" in (sys.stdout.encoding or "").lower()
        self.frames = itertools.cycle("\u280b\u2819\u2839\u2838\u283c\u2834\u2826\u2827\u2807\u280f" if utf8 else "|/-\\")
        self.shown = False

    def show(self, text):
        if self.live:
            print("\r\033[K  %s %s" % (next(self.frames), text), end="", flush=True)
            self.shown = True

    def clear(self):
        if self.shown:
            print("\r\033[K", end="", flush=True)
            self.shown = False

    def wait(self, futures, text):
        """The results of the futures; `text` returns what to show meanwhile."""
        pending = set(futures)
        try:
            while pending:
                done, pending = concurrent.futures.wait(pending, 0.1, concurrent.futures.FIRST_EXCEPTION)
                for future in done:
                    future.result()
                self.show(text())
        finally:
            for future in pending:
                future.cancel()
            self.clear()
        return [future.result() for future in futures]


PROGRESS = Progress()


def log(message):
    PROGRESS.clear()
    print(message, flush=True)


def warn(message):
    PROGRESS.clear()
    print("Warning: " + message, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

ENV_LINE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)")


def parse_env_value(raw):
    """The value after KEY= in a .env line, as install.sh and Compose read it."""
    text = raw.strip()
    if text[:1] == '"':
        value, rest = "", text[1:]
        while rest:
            char, rest = rest[0], rest[1:]
            if char == '"':
                return value
            if char == "\\" and rest[:1] and rest[0] in '"\\$`':
                char, rest = rest[0], rest[1:]
            value += char
    elif text[:1] == "'" and "'" in text[1:]:
        return text[1:].split("'", 1)[0]
    # Unquoted: a comment starts at the first # after whitespace.
    return re.split(r"\s#", raw, maxsplit=1)[0].strip()


def read_env(path):
    values = collections.OrderedDict()
    with open(path, encoding="utf-8", errors="surrogateescape") as lines:
        for line in lines:
            match = ENV_LINE.match(line.rstrip("\r\n"))
            if match:
                values[match.group(1)] = parse_env_value(match.group(2))
    return values


def interpolate(text, values):
    """${NAME}, ${NAME:-default} and ${NAME-default}, as in a Compose file."""
    def value(match):
        name, operator, default = match.group(1), match.group(2), match.group(3)
        current = values.get(name)
        if current is None or (operator == ":-" and not current):
            return default or ""
        return current
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?-)([^}]*))?\}", value, text)


def compose_images(release, values):
    """{service: image} from docker-compose.yml, so there is one place for versions."""
    images, service = collections.OrderedDict(), None
    with open(os.path.join(release, "docker-compose.yml"), encoding="utf-8") as lines:
        section = None
        for line in lines:
            top = re.match(r"([a-z]+):\s*$", line)
            if top:
                section = top.group(1)
            if section != "services":
                continue
            header = re.match(r"  ([a-z][a-z0-9-]*):\s*$", line)
            image = re.match(r"    image:\s*(\S+)\s*$", line)
            if header:
                service = header.group(1)
            elif image and service:
                images[service] = interpolate(image.group(1), values)
    if (values.get("COREX_PROXY_ENGINE") or "angie") == "haproxy":
        override = os.path.join(release, "docker-compose.haproxy.yml")
        if os.path.isfile(override):
            service = None
            section = None
            with open(override, encoding="utf-8") as lines:
                for line in lines:
                    top = re.match(r"([a-z]+):\s*$", line)
                    if top:
                        section = top.group(1)
                    if section != "services":
                        continue
                    header = re.match(r"  ([a-z][a-z0-9-]*):\s*$", line)
                    image = re.match(r"    image:\s*(\S+)\s*$", line)
                    if header:
                        service = header.group(1)
                    elif image and service:
                        images[service] = interpolate(image.group(1), values)
    return images


def host_nameservers():
    """The resolvers of this host, in the form that nginx and Angie accept."""
    found = []
    try:
        with open("/etc/resolv.conf") as lines:
            for line in lines:
                words = line.split()
                # A link-local address has a zone (fe80::1%eth0), which Angie does not know.
                if len(words) >= 2 and words[0] == "nameserver" and "%" not in words[1]:
                    found.append("[%s]" % words[1] if ":" in words[1] else words[1])
    except OSError:
        pass
    return found


# ---------------------------------------------------------------------------
# The services
# ---------------------------------------------------------------------------

# As in docker-compose.yml, except that it listens on 127.0.0.1 only.
VALKEY_COMMAND = """\
set -e
# An append-only file alone would start empty next to an older
# snapshot, so the first start copies the snapshot into it.
if [ -s dump.rdb ] && [ ! -e appendonlydir/appendonly.aof.manifest ]; then
  mkdir -p appendonlydir
  cp dump.rdb appendonlydir/appendonly.aof.1.base.rdb
  echo "file appendonly.aof.1.base.rdb seq 1 type b" > appendonlydir/manifest.tmp
  sync
  mv appendonlydir/manifest.tmp appendonlydir/appendonly.aof.manifest
fi
set -- --appendonly yes --appendfsync everysec --save 60 1 --loglevel warning
set -- "$@" --maxmemory "$VALKEY_MAXMEMORY" --maxmemory-policy noeviction
set -- "$@" --bind 127.0.0.1
if [ -n "$VALKEY_PASSWORD" ]; then
  set -- "$@" --requirepass "$VALKEY_PASSWORD" --primaryauth "$VALKEY_PASSWORD"
fi
exec valkey-server "$@"
"""

VECTOR_COMMAND = (
    "for i in $(seq 1 120); do [ -f /app/data/vector/vector.toml ] && break; sleep 1; done; "
    "exec vector --config /app/data/vector/vector.toml --watch-config"
)

# The image listens on 80 and 443, which are Angie's here, and looks `api` up in
# the DNS of the container engine.
FRONTEND_COMMAND = (
    "sed -i -e 's/^\\( *listen \\)80;/\\13000;/' -e 's/^\\( *listen \\)443 ssl;/\\13443 ssl;/' "
    "-e 's/^\\( *server \\)api:8000 resolve;/\\1127.0.0.1:8000;/' /etc/angie/http.d/default.conf && "
    "exec /entrypoint.sh angie -g 'daemon off;'"
)

# The MCP gateway refuses upstreams on the loopback network, and must: PostgreSQL,
# Valkey and others are there. The MCP server has an address of its own there, so
# that the gateway can make an exception for it alone. Programs on this host find
# it on 127.0.0.1, as with Compose.
MCP_SERVER_ADDRESS = "127.0.80.82"
MCP_SERVER_COMMAND = """\
import socket, uvicorn
sockets = [socket.create_server((address, 8082)) for address in ("127.0.0.1", "%s")]
uvicorn.Server(uvicorn.Config("server:app")).run(sockets=sockets)
""" % MCP_SERVER_ADDRESS

# The PostgreSQL image trusts every connection from 127.0.0.1. In a container
# that is only PostgreSQL itself, here it would be every user of the host.
PG_HBA = """\
# Written by corex-host.py at every start.
local all all trust
local replication all trust
host all all all scram-sha-256
"""


class Service:
    """How to run one image."""

    def __init__(self, name, title, env=None, binds=(), entrypoint=None, command=None, user=None, caps=DEFAULT_CAPS,
                 after=(), read_only=False, no_new_privileges=False, nofile=65536, files=None, stop_timeout=10):
        self.name, self.title = name, title
        self.env = env or {}
        self.binds = list(binds)  # (host path, path in the image, writable)
        self.entrypoint, self.command, self.user = entrypoint, command, user
        self.caps = sorted(set(caps))
        self.after = list(after)
        self.read_only, self.no_new_privileges = read_only, no_new_privileges
        self.nofile = nofile
        self.files = files or {}  # {path in the image: text}, written at every start
        self.stop_timeout = stop_timeout  # As Docker: the API needs up to 30 s if a client holds a connection.

    def fingerprint(self, image):
        """Changes with everything that needs a restart to take effect."""
        parts = dict(self.__dict__, image=image, runner=RUNNER_VERSION)
        return hashlib.sha256(json.dumps(parts, sort_keys=True).encode("utf-8", "surrogateescape")).hexdigest()


def define_services(root, values):
    """All services in the order in which they start."""
    def get(key, default=""):
        return values.get(key) or default

    data = get("DATA_DIR", os.path.join(root, "data"))
    proxy_engine = get("COREX_PROXY_ENGINE", "angie")
    angie_data = data + ("/haproxy" if proxy_engine == "haproxy" else "/angie")
    xngin = (RUN_DIR + "/xngin", "/run/xngin", True)
    pg_user, pg_db = get("POSTGRES_USER", "haproxy"), get("POSTGRES_DB", "haproxy_manager")
    pg_password = get("POSTGRES_PASSWORD", "haproxy")
    valkey_password = get("VALKEY_PASSWORD")
    xdp = {"xdp", "*"} & {profile.strip() for profile in get("COMPOSE_PROFILES").split(",")}

    pg_listen = get("POSTGRES_BIND", "127.0.0.1")
    if pg_listen not in ("127.0.0.1", "0.0.0.0", "*"):
        pg_listen = "127.0.0.1," + pg_listen

    # What .env.example has for the Compose network, and what it is here.
    captcha = get("CAPTCHA_SERVICE_URL", "http://cap:3000")
    captcha = "http://127.0.0.1:3001" if captcha.rstrip("/") == "http://cap:3000" else captcha
    captcha_api = get("CAPTCHA_API_BACKEND_HOST", "api")
    receiver = get("REMOTE_NODE_API_LISTEN", "127.0.0.1:9100")
    # Angie reaches the gateway from this address, so its X-Forwarded-For counts.
    trusted_proxies = get("MCP_TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128")
    mcp_upstreams = ",".join(filter(None, [get("MCP_UPSTREAM_ALLOWLIST"), MCP_SERVER_ADDRESS]))

    api_env = dict(values)
    api_env.update({
        # Quoted, unlike in docker-compose.yml, so that any password works.
        "DATABASE_URL": "postgresql+psycopg2://%s:%s@127.0.0.1:5432/%s" % (
            urllib.parse.quote(pg_user, safe=""), urllib.parse.quote(pg_password, safe=""), pg_db),
        "UVICORN_WORKERS": get("UVICORN_WORKERS", "1"),
        "COREX_RUNTIME": "host",
        "COREX_HOST_SOCKET": "/run/corex/control.sock",
        "COREX_HOST_PORTS": ",".join("%d=%s" % port for port in PORTS.items()),
        "COREX_PROXY_ENGINE": proxy_engine,
        "ANGIE_CONFIG_PATH": "/app/data/haproxy.cfg" if proxy_engine == "haproxy" else "/app/data/angie.conf",
        "HAPROXY_CONFIG_PATH": "/app/data/haproxy.cfg",
        "HAPROXY_SOCKET_PATH": "/var/run/haproxy.sock",
        "HAPROXY_BINARY_PATH": "/usr/local/sbin/haproxy",
        "ANGIE_API_URL": "http://127.0.0.1:8404/status/",
        "ANGIE_STATS_LISTEN": "%s:8404" % get("ANGIE_STATS_BIND", "127.0.0.1"),
        "ANGIE_CONTAINER_NAME": "dataplane",
        "DATAPLANE_CONTAINER_NAME": "dataplane",
        "ANGIE_BINARY_PATH": "/usr/sbin/angie",
        "POLICY_AGENT_CONFIG_PATH": "/app/data/policy-agent.json",
        "POLICY_AGENT_LOG_PATH": "/app/data/policy-agent.log",
        "POLICY_AGENT_SOCKET": "unix:/run/xngin/policy.sock",
        "POLICY_AGENT_DEBUG_URL": "http://127.0.0.1:9200",
        "REMOTE_NODE_API_URL": "http://127.0.0.1:9100",
        "REMOTE_NODE_API_LISTEN": receiver,
        "CERT_DIR": "/app/certs",
        "ACME_SH_ENABLED": "true",
        "ACME_SH_HOME": "/app/certs/.acme.sh",
        "ACME_SH_BIN": "/opt/acme.sh/acme.sh",
        "ACME_CHALLENGE_BACKEND_HOST": "127.0.0.1",
        "CAPTCHA_SERVICE_URL": captcha,
        "CAPTCHA_API_BACKEND_HOST": "127.0.0.1" if captcha_api == "api" else captcha_api,
        "HAPROXY_RESOLVER_NAMESERVER": get(
            "HAPROXY_RESOLVER_NAMESERVER", " ".join(host_nameservers()) or "127.0.0.1"),
        "VALKEY_HOST": "127.0.0.1",
        "VALKEY_PORT": "6379",
        "MCP_CONFIG_PATH": "/app/data/mcp/config.json",
        "MCP_EVENTS_LOG_PATH": "/app/data/mcp/events.ndjson",
        "MCP_GATEWAY_RS_INTERNAL_HOST": "127.0.0.1",
        "MCP_SERVER_INTERNAL_HOST": MCP_SERVER_ADDRESS,
        "MCP_SERVER_INTERNAL_PORT": "8082",
        "MCP_TRUSTED_PROXY_CIDRS": trusted_proxies,
        "MCP_UPSTREAM_ALLOWLIST": mcp_upstreams,
        "VECTOR_CONFIG_PATH": "/app/data/vector/vector.toml",
        "VECTOR_SYSLOG_TARGET": "127.0.0.1:601",
        "VECTOR_SYSLOG_LISTEN": "127.0.0.1:601",
        "VECTOR_CONTAINER_NAME": "vector",
    })

    gateway_env = dict(values)
    gateway_env.update({
        "MCP_GATEWAY_BIND": "0.0.0.0:8089",
        "MCP_CONFIG_PATH": "/app/data/mcp/config.bundle.json",
        "MCP_EVENTS_LOG_PATH": "/app/data/mcp/events.ndjson",
        "MCP_TRUSTED_PROXY_CIDRS": trusted_proxies,
        "MCP_UPSTREAM_ALLOWLIST": mcp_upstreams,
        "VALKEY_HOST": "127.0.0.1",
        "VALKEY_PORT": "6379",
        "RUST_LOG": get("RUST_LOG", "info"),
    })

    cap_valkey = "redis://%s127.0.0.1:6379" % (
        ":%s@" % urllib.parse.quote(valkey_password, safe="") if valkey_password else "")

    services = [
        Service(
            "postgres", "PostgreSQL",
            env={"POSTGRES_DB": pg_db, "POSTGRES_USER": pg_user, "POSTGRES_PASSWORD": pg_password},
            binds=[(data + "/postgresql", "/var/lib/postgresql", True)],
            command=["postgres", "-c", "listen_addresses=" + pg_listen, "-c", "hba_file=/etc/corex_pg_hba.conf"],
            files={"/etc/corex_pg_hba.conf": PG_HBA},
            stop_timeout=120,
        ),
        Service(
            "valkey", "Valkey",
            env={"VALKEY_PASSWORD": valkey_password, "VALKEY_MAXMEMORY": get("VALKEY_MAXMEMORY", "1gb")},
            binds=[(data + "/valkey", "/data", True)],
            command=["sh", "-c", VALKEY_COMMAND],
            stop_timeout=60,
        ),
        Service(
            "policy-agent", "policy agent",
            env={
                "POLICY_AGENT_DEBUG_LISTEN": "tcp:127.0.0.1:9200",
                "POLICY_AGENT_XDP_PIN_DIR": "/run/xdp-maps",
                "POLICY_AGENT_XDP_STATUS_FILE": "/run/xdp-guard/status.json",
            },
            binds=[
                (angie_data, "/app/data", True), xngin,
                (get("XDP_BPFFS_HOST_DIR") if xdp else data + "/xdp-bpffs-disabled", "/run/xdp-maps", False),
                (data + "/xdp", "/run/xdp-guard", False),
            ],
            caps=DEFAULT_CAPS + (["BPF"] if xdp else []),
            after=["xdp-guard"] if xdp else [],
        ),
        Service(
            "api", "API",
            env=api_env,
            binds=[
                (angie_data, "/app/data", True), (data + "/certs", "/app/certs", True), xngin,
                (os.path.dirname(CONTROL_SOCKET), "/run/corex", False),
            ],
            after=[HOSTD, "postgres", "valkey"],
        ),
        Service(
            "vector", "Vector log pipeline",
            binds=[(angie_data, "/app/data", False), (data + "/vector-data", "/vector-data", True)],
            entrypoint=["sh", "-c", VECTOR_COMMAND], command=[],
            after=["api"],
        ),
        Service(
            "cap", "CAPTCHA server",
            env={
                "ADMIN_KEY": get("CAP_ADMIN_KEY"),
                "VALKEY_URL": get("CAP_VALKEY_URL", cap_valkey),
                "PORT": "3001",
            },
            binds=[(data + "/cap", "/usr/src/app/data", True)],
            after=["valkey"],
        ),
        Service(
            "mcp-server", "MCP server",
            env={
                "MCP_BACKEND_URL": get("MCP_BACKEND_URL", "https://127.0.0.1:8000"),
                "MCP_BACKEND_CA": get("MCP_BACKEND_CA", "/app/certs/internal/api.crt"),
                "COREX_MCP_TOKEN": get("COREX_MCP_TOKEN"),
                "MCP_SERVICE_TOKEN": get("MCP_SERVICE_TOKEN"),
                "MCP_TOOL_SCOPE": get("MCP_TOOL_SCOPE", "read"),
                "MCP_ALLOWED_HOSTS": get("MCP_ALLOWED_HOSTS", "127.0.0.1,localhost,mcp-server," + MCP_SERVER_ADDRESS),
            },
            binds=[(data + "/certs", "/app/certs", False)],
            command=["python3", "-c", MCP_SERVER_COMMAND],
            caps=[], read_only=True, no_new_privileges=True,
            after=["api"],
        ),
        Service(
            "mcp-gateway-rs", "MCP gateway",
            env=gateway_env,
            binds=[(angie_data, "/app/data", True)],
            after=["valkey", "mcp-server"],
        ),
        Service(
            "dataplane", "HAProxy proxy" if proxy_engine == "haproxy" else "Angie proxy",
            env={
                "ANGIE_STATS_USER": get("ANGIE_STATS_USER"),
                "ANGIE_STATS_PASS": get("ANGIE_STATS_PASS"),
                "ANGIE_STATS_LISTEN": api_env["ANGIE_STATS_LISTEN"],
                "REMOTE_NODE_API_USER": get("REMOTE_NODE_API_USER"),
                "REMOTE_NODE_API_PASSWORD": get("REMOTE_NODE_API_PASSWORD"),
                "REMOTE_NODE_API_LISTEN": receiver,
                "REMOTE_NODE_API_DISABLED": get("REMOTE_NODE_API_DISABLED"),
            },
            binds=[(angie_data, "/app/data", True), (data + "/certs", "/app/certs", True), xngin],
            # NET_ADMIN is for keepalived and QUIC steering, and would be for the
            # network of the host here. Who needs it can set ANGIE_EXTRA_CAPS.
            caps=DEFAULT_CAPS + [cap for cap in re.split(r"[\s,]+", get("ANGIE_EXTRA_CAPS").upper()) if cap],
            nofile=262144,
            after=["mcp-gateway-rs", "policy-agent"],
        ),
        Service(
            "frontend", "web UI",
            entrypoint=["sh", "-c", FRONTEND_COMMAND], command=[],
            # Angie does not start with an IPv6 resolver as resolv.conf has it,
            # and the web UI has no names to look up.
            files={"/etc/resolv.conf": "nameserver 127.0.0.1\n"},
            after=["api"],
        ),
    ]
    if xdp:
        guard = {key: get(key) for key in (
            "XDP_GUARD_IFACES", "XDP_GUARD_CIDR_MODE", "XDP_GUARD_JA4T_MODE", "XDP_GUARD_ALLOW_CIDRS",
            "XDP_GUARD_ALLOW_PRIVATE", "XDP_GUARD_ATTACH", "XDP_GUARD_SAMPLE_RATE", "XDP_GUARD_MAX_BANS",
            "XDP_GUARD_MAX_CIDRS", "XDP_GUARD_MAX_JA4T")}
        guard.update({
            "XDP_GUARD_STATUS_FILE": "/run/xdp-guard/status.json",
            "XDP_GUARD_MODE": get("XDP_GUARD_MODE", "monitor"),
            "XDP_GUARD_PORTS": get("XDP_GUARD_PORTS", "80,443"),
            "XDP_GUARD_LISTEN": "127.0.0.1:" + get("XDP_GUARD_PORT", "9120"),
        })
        services.insert(2, Service(
            "xdp-guard", "XDP host defense",
            env=guard,
            binds=[("/sys/fs/bpf", "/sys/fs/bpf", True), (data + "/xdp", "/run/xdp-guard", True)],
            caps=["BPF", "NET_ADMIN", "PERFMON", "SYS_RESOURCE"], no_new_privileges=True,
        ))
    return collections.OrderedDict((service.name, service) for service in services)


class Host:
    """An installation: its settings, services and unpacked images."""

    def __init__(self, root, release=None):
        self.root = os.path.abspath(root)
        self.release = release or os.path.join(self.root, "current")
        self.images_dir = os.path.join(self.root, "images")
        env_file = os.path.join(self.root, ".env")
        # `check` runs before a first installation.
        self.values = read_env(env_file) if os.path.exists(env_file) else {}
        self.services = define_services(self.root, self.values)

    def service(self, name):
        if name in ("angie", "haproxy") and "dataplane" in self.services:
            name = "dataplane"
        if name not in self.services:
            raise HostError("unknown service %r; there are: %s" % (name, ", ".join(self.services)))
        return self.services[name]

    def images(self, release=None):
        path = os.path.join(release or self.release, IMAGES_FILE)
        try:
            with open(path) as text:
                return json.load(text)
        except FileNotFoundError:
            raise HostError("no unpacked images: %s does not exist; run the installer again" % path)

    def image(self, name):
        images = self.images()
        if name not in images:
            raise HostError("the image of %s is missing; run the installer again" % name)
        directory = os.path.join(self.images_dir, images[name]["dir"])
        with open(os.path.join(directory, "image.json")) as text:
            config = json.load(text).get("config") or {}
        return images[name], os.path.join(directory, "rootfs"), config

    def fingerprint(self, name):
        return self.service(name).fingerprint(self.images().get(name, {}).get("digest"))


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

def parse_image(image):
    """`name:tag` -> (registry host, repository, tag or digest), with Docker's defaults."""
    name, _, digest = image.partition("@")
    first, slash, rest = name.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry, name = first, rest
    else:
        registry = "docker.io"
    name, _, tag = name.partition(":")
    if registry in ("docker.io", "index.docker.io"):
        registry = os.environ.get("COREX_DOCKERHUB_MIRROR") or "registry-1.docker.io"
        name = name if "/" in name else "library/" + name
    return registry, name, digest or tag or "latest"


class Registry:
    """Read-only client for the OCI distribution API."""

    def __init__(self):
        self.tokens = {}
        self.received = {}  # digest -> bytes so far
        self.lock = threading.Lock()

    @staticmethod
    def _login(registry):
        """Credentials for a private COREX_IMAGE_REGISTRY, if there are any."""
        user = os.environ.get("COREX_REGISTRY_USER")
        own = os.environ.get("COREX_IMAGE_REGISTRY", "").split("/")[0]
        if not user or registry != own:
            return None
        pair = "%s:%s" % (user, os.environ.get("COREX_REGISTRY_PASSWORD", ""))
        return "Basic " + base64.b64encode(pair.encode()).decode()

    def _authorize(self, registry, repository, challenge):
        scheme, _, rest = challenge.partition(" ")
        login = self._login(registry)
        if scheme.lower() == "basic":
            return login
        fields = dict(re.findall(r'(\w+)="([^"]*)"', rest))
        if scheme.lower() != "bearer" or "realm" not in fields:
            return None
        query = {"scope": "repository:%s:pull" % repository}
        if "service" in fields:
            query["service"] = fields["service"]
        request = urllib.request.Request(fields["realm"] + "?" + urllib.parse.urlencode(query))
        if login and urllib.parse.urlsplit(fields["realm"]).scheme == "https":
            request.add_header("Authorization", login)
        with urllib.request.urlopen(request, timeout=30) as answer:
            body = json.loads(answer.read().decode())
        return "Bearer " + (body.get("token") or body.get("access_token") or "")

    def open(self, registry, repository, path, accept=()):
        host = registry.rpartition(":")[0] if ":" in registry else registry
        insecure = host in ("localhost", "127.0.0.1") or registry == os.environ.get("COREX_INSECURE_REGISTRY")
        url = "%s://%s/v2/%s/%s" % ("http" if insecure else "https", registry, repository, path)
        for attempt in range(6):
            request = urllib.request.Request(url)
            if accept:
                request.add_header("Accept", ", ".join(accept))
            with self.lock:
                token = self.tokens.get((registry, repository))
            if token:
                # Not for the storage that a blob request is redirected to.
                request.add_unredirected_header("Authorization", token)
            try:
                return urllib.request.urlopen(request, timeout=60)
            except urllib.error.HTTPError as error:
                challenge = error.headers.get("WWW-Authenticate", "")
                error.close()
                if error.code == 401 and attempt < 2 and challenge:
                    token = self._authorize(registry, repository, challenge)
                    if token:
                        with self.lock:
                            self.tokens[(registry, repository)] = token
                        continue
                if error.code == 429 and attempt == 5:
                    raise HostError("%s limits how much this address may download; try again later" % registry)
                if error.code < 500 and error.code != 429:
                    raise HostError("%s answered %d for %s/%s" % (registry, error.code, repository, path))
                failure = error
            except (OSError, http.client.HTTPException) as error:
                failure = error
            if attempt < 5:
                time.sleep(2 ** attempt)
        raise HostError("cannot download %s: %s" % (url, failure))

    def json(self, registry, repository, path, accept=()):
        with self.open(registry, repository, path, accept) as answer:
            body = answer.read()
        kind, _, expected = path.partition("/")
        if expected.startswith("sha256:") and "sha256:" + hashlib.sha256(body).hexdigest() != expected:
            raise HostError("%s/%s has another checksum than it should" % (repository, path))
        return json.loads(body.decode()), "sha256:" + hashlib.sha256(body).hexdigest()

    def blob(self, registry, repository, digest, target):
        """Download a layer to `target` unless it is there, and check it."""
        if os.path.exists(target):
            return
        for attempt in range(4):
            checksum = hashlib.sha256()
            fd, temporary = tempfile.mkstemp(dir=os.path.dirname(target))
            try:
                with os.fdopen(fd, "wb") as out, self.open(registry, repository, "blobs/" + digest) as answer:
                    self.received[digest] = 0
                    for chunk in iter(lambda: answer.read(1 << 20), b""):
                        checksum.update(chunk)
                        out.write(chunk)
                        self.received[digest] += len(chunk)
                if "sha256:" + checksum.hexdigest() == digest:
                    os.rename(temporary, target)
                    return
                failure = "wrong checksum"
            except (OSError, http.client.HTTPException) as error:
                if getattr(error, "errno", None) == errno.ENOSPC:
                    raise HostError("no space left on the disk of " + os.path.dirname(target))
                failure = error
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            time.sleep(2 ** attempt)
        raise HostError("cannot download layer %s of %s: %s" % (digest, repository, failure))


def host_architecture():
    machine = platform.machine().lower()
    known = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    if machine not in known:
        raise HostError("coreX images exist for x86_64 and aarch64 only, and this host is %s" % machine)
    return known[machine]


def resolve_image(client, image):
    """-> (registry, repository, digest, manifest) for this architecture."""
    registry, repository, reference = parse_image(image)
    manifest, digest = client.json(registry, repository, "manifests/" + reference, MANIFEST_TYPES)
    if "manifests" in manifest:
        architecture = host_architecture()
        for entry in manifest["manifests"]:
            wanted = entry.get("platform") or {}
            if wanted.get("os") == "linux" and wanted.get("architecture") == architecture:
                manifest, digest = client.json(registry, repository, "manifests/" + entry["digest"], MANIFEST_TYPES)
                break
        else:
            raise HostError("%s has no image for linux/%s" % (image, architecture))
    if "layers" not in manifest:
        raise HostError("%s has an unknown manifest format" % image)
    return registry, repository, digest, manifest


# ---------------------------------------------------------------------------
# Unpacking
# ---------------------------------------------------------------------------

def remove_path(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    else:
        os.unlink(path)


def inside(name):
    """A path from a layer as an absolute path in the image."""
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise HostError("the image has a path that leaves it: %r" % name)
    return "/" + "/".join(parts)


def apply_layer(archive):
    """Unpack one layer to /. Runs in a chroot, so no link can lead out of it."""
    unpacked = set()
    for member in archive:
        path = inside(member.name)
        parent, base = os.path.split(path)
        if base == ".wh..wh..opq":
            # The directory hides what earlier layers have in it.
            for entry in os.listdir(parent) if os.path.isdir(parent) else []:
                if os.path.join(parent, entry) not in unpacked:
                    remove_path(os.path.join(parent, entry))
            continue
        if base.startswith(".wh."):
            deleted = os.path.join(parent, base[4:])
            if os.path.lexists(deleted):
                remove_path(deleted)
            continue
        if path != "/":
            os.makedirs(parent, mode=0o755, exist_ok=True)
            if os.path.lexists(path) and not (member.isdir() and os.path.isdir(path) and not os.path.islink(path)):
                remove_path(path)
        if member.isdir():
            if not os.path.isdir(path):
                os.mkdir(path)
        elif member.isreg():
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(archive.extractfile(member), out, 1 << 20)
        elif member.issym():
            os.symlink(member.linkname, path)
        elif member.islnk():
            os.link(inside(member.linkname), path, follow_symlinks=False)
            unpacked.add(path)
            continue
        elif member.isfifo():
            os.mkfifo(path)
        else:
            continue  # Devices: /dev is made at every start.
        unpacked.add(path)
        while parent != "/" and parent not in unpacked:
            unpacked.add(parent)
            parent = os.path.dirname(parent)
        os.chown(path, member.uid, member.gid, follow_symlinks=False)
        if not member.issym():
            os.chmod(path, member.mode & 0o7777)
            for key, value in member.pax_headers.items():
                if key.startswith("SCHILY.xattr.") and key != "SCHILY.xattr.security.selinux":
                    try:
                        os.setxattr(path, key[len("SCHILY.xattr."):], value.encode("utf-8", "surrogateescape"))
                    except OSError:
                        pass
        os.utime(path, (member.mtime, member.mtime), follow_symlinks=False)


def unpack(rootfs, layers):
    """Unpack the layers (path, media type) into the new directory `rootfs`."""
    opened = []
    for path, media_type in layers:
        if media_type.endswith("zstd"):
            raise HostError("the image has zstd layers, which are not supported")
        raw = open(path, "rb")
        packed = raw.read(2) == b"\x1f\x8b"
        raw.seek(0)
        opened.append(gzip.GzipFile(fileobj=raw) if packed else raw)
    os.umask(0)
    # Loaded now, because the chroot has no Python.
    "".encode("idna")
    os.chroot(rootfs)
    os.chdir("/")
    for stream in opened:
        with tarfile.open(fileobj=stream, mode="r|", errors="surrogateescape") as archive:
            apply_layer(archive)


def in_child(function, *args):
    """Run it in a fork and return its pid."""
    sys.stdout.flush()
    sys.stderr.flush()
    pid = os.fork()
    if pid:
        return pid
    code = 1
    try:
        function(*args)
        code = 0
    except HostError as error:
        PROGRESS.clear()
        print("Error: %s" % error, file=sys.stderr)
    except BaseException:
        traceback.print_exc()
    finally:
        sys.stderr.flush()
        os._exit(code)


def pull(host, release, only=None):
    """Download and unpack the images of a release, and note them in it."""
    names = [name for name in host.services if not only or name in only]
    wanted = compose_images(release, dict(host.values, **{
        key: os.environ[key] for key in ("COREX_IMAGE_REGISTRY", "COREX_IMAGE_TAG") if os.environ.get(key)}))
    missing = [name for name in names if name not in wanted]
    if missing:
        raise HostError("docker-compose.yml has no image for: " + ", ".join(missing))

    # Only root: images have setuid programs, and services keep secrets here.
    os.makedirs(host.images_dir, exist_ok=True)
    os.chmod(host.images_dir, 0o700)
    blobs = os.path.join(host.images_dir, ".blobs")
    os.makedirs(blobs, exist_ok=True)
    for entry in os.listdir(host.images_dir):
        if entry.startswith(".new-"):
            shutil.rmtree(os.path.join(host.images_dir, entry))

    client = Registry()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        resolved = dict(zip(names, PROGRESS.wait(
            [pool.submit(resolve_image, client, wanted[name]) for name in names], lambda: "looking up the images")))
        result, new = collections.OrderedDict(), []
        for name in names:
            registry, repository, digest, manifest = resolved[name]
            directory = "%s-%s" % (name, digest.split(":")[1][:16])
            result[name] = {"image": wanted[name], "digest": digest, "dir": directory}
            if os.path.exists(os.path.join(host.images_dir, directory)):
                log("  %-15s unchanged" % name)
            else:
                new.append(name)

        layers = collections.OrderedDict()  # Images share layers.
        for name in new:
            registry, repository, _, manifest = resolved[name]
            for layer in manifest["layers"]:
                layers[layer["digest"]] = (registry, repository, layer["size"])
        size = sum(layer[2] for layer in layers.values())
        # The layers themselves, and about three times as much unpacked.
        free = shutil.disk_usage(host.images_dir).free
        if free < 4 * size:
            raise HostError("%s needs %d MB of free space, and there are %d MB" % (
                host.images_dir, 4 * size >> 20, free >> 20))
        if new:
            log("  downloading %d MB for: %s" % (size >> 20, ", ".join(new)))
        downloads = [
            pool.submit(client.blob, registry, repository, digest, os.path.join(blobs, digest.split(":")[1]))
            for digest, (registry, repository, _) in layers.items()]
        PROGRESS.wait(downloads, lambda: "%d of %d MB" % (sum(list(client.received.values())) >> 20, size >> 20))
        for name in new:
            registry, repository, _, manifest = resolved[name]
            resolved[name] += (client.json(registry, repository, "blobs/" + manifest["config"]["digest"])[0],)

    # All threads are gone now, so it is safe to fork.
    running, queue, failed = {}, list(new), []
    while queue or running:
        while queue and len(running) < min(4, os.cpu_count() or 1):
            name = queue.pop(0)
            manifest, config = resolved[name][3], resolved[name][4]
            temporary = os.path.join(host.images_dir, ".new-" + result[name]["dir"])
            os.makedirs(temporary + "/rootfs", mode=0o755)
            with open(temporary + "/image.json", "w") as out:
                json.dump(config, out)
            running[in_child(unpack, temporary + "/rootfs", [
                (os.path.join(blobs, layer["digest"].split(":")[1]), layer.get("mediaType", ""))
                for layer in manifest["layers"]])] = (name, temporary)
        PROGRESS.show("unpacking")
        pid, status = os.waitpid(-1, os.WNOHANG)
        if not pid:
            time.sleep(0.1)
            continue
        name, temporary = running.pop(pid)
        if status:
            failed.append(name)
            queue = []
            continue
        os.sync()
        os.rename(temporary, os.path.join(host.images_dir, result[name]["dir"]))
        log("  %-15s unpacked" % name)
    if failed:
        raise HostError("cannot unpack the image of " + ", ".join(failed))
    shutil.rmtree(blobs)

    path = os.path.join(release, IMAGES_FILE)
    with open(path + ".tmp", "w") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    os.rename(path + ".tmp", path)


def prune(host, keep_releases):
    """Delete the images that none of these releases uses."""
    used = set()
    for release in keep_releases:
        try:
            used.update(image["dir"] for image in host.images(release).values())
        except HostError:
            pass
    for entry in os.listdir(host.images_dir):
        if entry not in used:
            shutil.rmtree(os.path.join(host.images_dir, entry), ignore_errors=True)


# ---------------------------------------------------------------------------
# Running a service
# ---------------------------------------------------------------------------

LIBC = ctypes.CDLL(None, use_errno=True)


def syscall(name, *args):
    values = [arg.encode() if isinstance(arg, str) else arg for arg in args]
    if getattr(LIBC, name)(*values) != 0:
        code = ctypes.get_errno()
        raise OSError(code, "%s%r: %s" % (name, args, os.strerror(code)))


def mount(source, target, kind=None, flags=0, options=None):
    syscall("mount", source, target, kind, ctypes.c_ulong(flags), options)


def prctl(option, *args):
    padded = [ctypes.c_ulong(value) for value in (list(args) + [0, 0, 0, 0])[:4]]
    syscall("prctl", option, *padded)


def path_in(rootfs, path):
    """The host path of `path` in the image, following its links inside it."""
    current, parts, links = "/", [part for part in path.split("/") if part], 0
    while parts:
        part = parts.pop(0)
        if part in (".", ".."):
            current = os.path.dirname(current) if part == ".." else current
            continue
        candidate = os.path.join(current, part)
        real = rootfs + candidate
        if os.path.islink(real):
            links += 1
            if links > 40:
                raise HostError("too many links in the image at " + path)
            target = os.readlink(real)
            if target.startswith("/"):
                current = "/"
            parts = [piece for piece in target.split("/") if piece] + parts
            continue
        current = candidate
    return rootfs + current


def lookup_user(user, root=""):
    """USER[:GROUP] of an image -> (uid, gid, more groups, home)."""
    name, _, group = (user or "0").partition(":")
    passwd, groups = [], []
    for path, rows in (("/etc/passwd", passwd), ("/etc/group", groups)):
        try:
            with open(root + path) as lines:
                rows.extend(line.rstrip("\n").split(":") for line in lines if line.count(":") >= 3)
        except OSError:
            pass
    entry = next((row for row in passwd if len(row) > 5 and name in (row[0], row[2])), None)
    if not entry and not name.isdigit():
        raise HostError("the image has no user %r" % name)
    uid = int(entry[2]) if entry else int(name)
    gid = int(entry[3]) if entry else 0
    if group:
        match = next((row for row in groups if group in (row[0], row[2])), None)
        if not match and not group.isdigit():
            raise HostError("the image has no group %r" % group)
        gid = int(match[2]) if match else int(group)
    more = [int(row[2]) for row in groups if entry and not group and entry[0] in row[3].split(",")]
    return uid, gid, sorted(set(more + [gid])), entry[5] if entry else "/"


def make_dev(dev):
    mount("tmpfs", dev, "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=755,size=64k")
    for name in ("null", "zero", "full", "random", "urandom", "tty"):
        open(dev + "/" + name, "w").close()
        mount("/dev/" + name, dev + "/" + name, None, MS_BIND)
    for name, target in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"),
                         ("stderr", "/proc/self/fd/2"), ("ptmx", "pts/ptmx")):
        os.symlink(target, dev + "/" + name)
    os.mkdir(dev + "/pts")
    os.mkdir(dev + "/shm")
    mount("devpts", dev + "/pts", "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620")
    mount("shm", dev + "/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=1777")


def bind(rootfs, source, target, writable, owner):
    if not os.path.exists(source):
        os.makedirs(source, mode=0o755)
        os.chown(source, *owner)
    destination = path_in(rootfs, target)
    os.makedirs(destination, exist_ok=True)
    mount(source, destination, None, MS_BIND | MS_REC)
    if not writable:
        mount(None, destination, None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID)


def write_file(rootfs, path, text):
    """Replace a file of the image, also if it is a link to somewhere else."""
    parent = path_in(rootfs, os.path.dirname(path))
    os.makedirs(parent, exist_ok=True)
    target = os.path.join(parent, os.path.basename(path))
    if os.path.lexists(target):
        os.unlink(target)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w") as out:
        out.write(text)
    os.chmod(target, 0o644)


def host_file(path, default=""):
    try:
        with open(path) as text:
            return text.read()
    except OSError:
        return default


def enter_image(service, rootfs, owner):
    """Make the unpacked image the root directory of this process."""
    syscall("unshare", CLONE_NEWNS)
    # A slave, so that an unmount on the host is not held up by this copy.
    mount(None, "/", None, MS_REC | MS_SLAVE)
    files = {
        "/etc/resolv.conf": host_file("/etc/resolv.conf"),
        "/etc/hosts": "%s\n127.0.0.1 %s\n%s mcp-server\n" % (
            host_file("/etc/hosts", "127.0.0.1 localhost").rstrip("\n"), HOST_NAMES, MCP_SERVER_ADDRESS),
        "/etc/hostname": socket.gethostname() + "\n",
    }
    files.update(service.files)
    for path, text in files.items():
        write_file(rootfs, path, text)

    for name in ("proc", "sys", "dev", "tmp"):
        os.makedirs(os.path.join(rootfs, name), exist_ok=True)
    mount(rootfs, rootfs, None, MS_BIND)
    mount("proc", rootfs + "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("sysfs", rootfs + "/sys", "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)
    make_dev(rootfs + "/dev")
    for source, target, writable in service.binds:
        bind(rootfs, source, target, writable, owner)
    if service.read_only:
        mount("tmpfs", rootfs + "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777")
        mount(None, rootfs, None, MS_REMOUNT | MS_BIND | MS_RDONLY)

    # The settings of the kernel are there to read only, as in a container.
    for path in ("sys", "sysrq-trigger", "irq", "bus", "fs"):
        path = rootfs + "/proc/" + path
        if os.path.exists(path):
            mount(path, path, None, MS_BIND | MS_REC)
            mount(None, path, None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)
    for path in ("kcore", "keys", "timer_list", "sched_debug"):
        if os.path.exists(rootfs + "/proc/" + path):
            mount("/dev/null", rootfs + "/proc/" + path, None, MS_BIND)

    # With the same directory twice, the old root ends up on top of the new one.
    os.chdir(rootfs)
    syscall("pivot_root", ".", ".")
    syscall("umount2", ".", MNT_DETACH)
    os.chdir("/")


def drop_privileges(service, uid, gid, groups):
    last = int(host_file("/proc/sys/kernel/cap_last_cap", str(len(CAPABILITIES) - 1)))
    unknown = [cap for cap in service.caps if cap not in CAPABILITIES]
    if unknown:
        raise HostError("unknown capability: " + ", ".join(unknown))
    keep = {CAPABILITIES.index(cap) for cap in service.caps}
    try:
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)
    except OSError:
        pass
    os.setgroups(groups)
    for cap in range(last + 1):
        if cap not in keep:
            prctl(PR_CAPBSET_DROP, cap)
    os.setgid(gid)
    os.setuid(uid)
    if service.no_new_privileges:
        prctl(PR_SET_NO_NEW_PRIVS, 1)
    # Python ignores these, and an ignored signal stays ignored.
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)


def service_env(service, config, home):
    image = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
    image.update(entry.split("=", 1) for entry in config.get("Env") or [] if "=" in entry)
    # .env is for coreX. A PATH in it would be one for the host.
    return dict(image, HOME=home, **dict(service.env, HOSTNAME=socket.gethostname(), PATH=image["PATH"]))


def execute(argv, env):
    """execvpe() with the PATH of the image."""
    if "/" in argv[0]:
        os.execve(argv[0], argv, env)
    for directory in env["PATH"].split(":"):
        candidate = os.path.join(directory, argv[0])
        if os.access(candidate, os.X_OK) and os.path.isfile(candidate):
            os.execve(candidate, argv, env)
    raise HostError("the image has no program %r" % argv[0])


def process_start(pid):
    """When the process started, or None. Tells whether a pid was reused."""
    try:
        with open("/proc/%d/stat" % pid) as text:
            fields = text.read().rpartition(")")[2].split()
    except OSError:
        return None
    return None if fields[0] in "ZX" else fields[19]


def read_state(name):
    try:
        with open("%s/%s.json" % (STATE_DIR, name)) as text:
            return json.load(text)
    except (OSError, ValueError):
        return {}


def running_pid(name):
    """The first process of the service, or None if it does not run."""
    state = read_state(name)
    pid = state.get("pid")
    return pid if pid and process_start(pid) == state.get("start") else None


def end_leftover(name):
    """A service whose supervisor was killed can still run and hold its ports."""
    pid = running_pid(name)
    if not pid:
        return
    for number, seconds in ((signal.SIGTERM, 20), (signal.SIGKILL, 5)):
        try:
            os.kill(pid, number)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if running_pid(name) != pid:
                return
            time.sleep(0.1)


def make_run_dirs():
    # The sockets in here have no protection of their own.
    os.makedirs(RUN_DIR, mode=0o700, exist_ok=True)
    os.chmod(RUN_DIR, 0o700)
    for path in (STATE_DIR, RUN_DIR + "/xngin", os.path.dirname(CONTROL_SOCKET)):
        os.makedirs(path, mode=0o755, exist_ok=True)
    os.makedirs(LOG_DIR, mode=0o750, exist_ok=True)


def start_child(service, rootfs, config, log_fd, ready, go):
    """The first process of the service: becomes the start command of the image."""
    signal.pthread_sigmask(signal.SIG_SETMASK, [])
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGUSR1, signal.SIGUSR2, signal.SIGQUIT):
        signal.signal(number, signal.SIG_DFL)
    # Until the parent has noted the pid.
    os.close(go)
    if not os.read(ready, 1):
        os._exit(1)
    prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
    os.setsid()
    uid, gid, groups, home = lookup_user(service.user or config.get("User"), rootfs)
    null = os.open("/dev/null", os.O_RDONLY)
    resource.setrlimit(resource.RLIMIT_NOFILE, (service.nofile, service.nofile))
    enter_image(service, rootfs, (uid, gid))
    env = service_env(service, config, home)
    entrypoint = config.get("Entrypoint") if service.entrypoint is None else service.entrypoint
    command = config.get("Cmd") if service.command is None else service.command
    argv = list(entrypoint or []) + list(command or [])
    os.umask(0o022)
    workdir = config.get("WorkingDir") or "/"
    os.makedirs(workdir, exist_ok=True)
    os.chdir(workdir)
    drop_privileges(service, uid, gid, groups)
    prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
    os.dup2(null, 0)
    # Errors until here are for systemd, everything after it for the log file.
    keep_stderr = os.dup(2)
    os.dup2(log_fd, 1)
    os.dup2(log_fd, 2)
    try:
        execute(argv, env)
    except BaseException:
        os.dup2(keep_stderr, 2)
        raise


def run_service(host, name):
    """Start the service and stay as its supervisor until it ends."""
    service = host.service(name)
    image, rootfs, config = host.image(name)
    make_run_dirs()
    end_leftover(name)
    log_fd = os.open("%s/%s.log" % (LOG_DIR, name), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
    stop_signal = getattr(signal, config.get("StopSignal") or "SIGTERM", signal.SIGTERM)

    forwarded = {signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGUSR1, signal.SIGUSR2, signal.SIGQUIT}
    waited = forwarded | {signal.SIGCHLD}
    signal.pthread_sigmask(signal.SIG_BLOCK, waited)
    ready, go = os.pipe()
    # For the child: it is process 1 in a view of its own, as in a container.
    # When it ends, the kernel ends everything that it started.
    syscall("unshare", CLONE_NEWPID | CLONE_NEWIPC)
    pid = in_child(start_child, service, rootfs, config, log_fd, ready, go)
    state = {"pid": pid, "start": process_start(pid), "fingerprint": service.fingerprint(image["digest"]),
             "since": int(time.time())}
    path = "%s/%s.json" % (STATE_DIR, name)
    with open(path + ".tmp", "w") as out:
        json.dump(state, out)
    os.rename(path + ".tmp", path)
    os.write(go, b"x")

    stopping = None  # When the time to stop is up.
    while True:
        if stopping is None:
            number = signal.sigwait(waited)
        else:
            answer = signal.sigtimedwait(waited, max(0, stopping - time.monotonic()))
            number = answer.si_signo if answer else signal.SIGKILL
        if number == signal.SIGCHLD:
            ended, status = os.waitpid(pid, os.WNOHANG)
            if not ended:
                continue
            if stopping is not None:
                return 0
            code = 128 + os.WTERMSIG(status) if os.WIFSIGNALED(status) else os.WEXITSTATUS(status)
            print("%s ended with status %d; see %s/%s.log" % (name, code, LOG_DIR, name), file=sys.stderr)
            return code or 1
        if number in (signal.SIGTERM, signal.SIGINT):
            number = stop_signal
            if stopping is None:
                stopping = time.monotonic() + service.stop_timeout
        try:
            os.kill(pid, number)
        except ProcessLookupError:
            pass
        if number == signal.SIGKILL:
            stopping = time.monotonic() + 60  # Only the wait for its end is left.


def enter_running(host, name, argv):
    """Run a command next to a running service, like `docker exec`. Does not return."""
    service = host.service(name)
    _, _, config = host.image(name)
    pid = running_pid(name)
    if not pid:
        raise HostError("%s is not running" % name)
    namespaces = [os.open("/proc/%d/ns/%s" % (pid, kind), os.O_RDONLY) for kind in ("ipc", "pid", "mnt")]
    for fd in namespaces:
        syscall("setns", fd, 0)

    def command():
        prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
        uid, gid, groups, home = lookup_user(service.user or config.get("User"))
        env = service_env(service, config, home)
        os.chdir(config.get("WorkingDir") or "/")
        drop_privileges(service, uid, gid, groups)
        execute(argv, env)

    child = in_child(command)
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda number, _: os.kill(child, number))
    _, status = os.waitpid(child, 0)
    return 128 + os.WTERMSIG(status) if os.WIFSIGNALED(status) else os.WEXITSTATUS(status)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def valkey_answers(password):
    with socket.create_connection(("127.0.0.1", 6379), timeout=3) as sock:
        for words in ([["AUTH", password]] if password else []) + [["PING"]]:
            parts = [word.encode("utf-8", "surrogateescape") for word in words]
            sock.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
            answer = sock.recv(256)
            if not answer.startswith(b"+"):
                return False
    return True


def healthy(host, name):
    """Whether the service is ready for those that need it."""
    if not running_pid(name):
        return False
    try:
        if name == "postgres":
            return run_self(host, "exec", name, "--", "pg_isready", "-q", "-h", "127.0.0.1",
                            "-U", host.service(name).env["POSTGRES_USER"], limit=5)[0] == 0
        if name == "valkey":
            return valkey_answers(host.service(name).env["VALKEY_PASSWORD"])
        if name == "api":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # Self-signed, and on this host.
            with urllib.request.urlopen("https://127.0.0.1:8000/api/v1/health", timeout=3, context=context):
                return True
    except (OSError, http.client.HTTPException):
        return False
    return True


def wait_healthy(host, name, seconds):
    """Gives up early if the service ends, or does not start at all."""
    begin, first = time.monotonic(), None
    while time.monotonic() < begin + seconds:
        pid = running_pid(name)
        if first and pid != first or not pid and time.monotonic() > begin + 30:
            return False
        first = pid
        if pid and healthy(host, name):
            return True
        time.sleep(0.5)
    return False


# ---------------------------------------------------------------------------
# systemd and OpenRC
# ---------------------------------------------------------------------------

def python_path():
    # The unversioned name, which survives an update of Python.
    return shutil.which("python3") or sys.executable


def own_command(host, *args):
    script = os.path.join(host.root, "current", "bare-host", "corex-host.py")
    return [python_path(), "-I", script, "--root", host.root] + list(args)


def run_self(host, *args, **options):
    """Run a command of this file. -> (exit code, output)"""
    command = [sys.executable, "-I", os.path.abspath(__file__), "--root", host.root] + list(args)
    limit = options.get("limit", 60)
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        try:
            output, _ = child.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            child.terminate()
            try:
                child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
            return -1, "timed out after %ds" % limit
    return child.returncode, output.decode("utf-8", "replace")


def quiet(*command):
    return subprocess.call(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def checked(*command):
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        output = child.communicate()[0].decode("utf-8", "replace").strip()
    if child.returncode:
        raise HostError("%s failed: %s" % (" ".join(command), output or "exit code %d" % child.returncode))


def write_if_changed(path, text, mode):
    if host_file(path, None) == text:
        return False
    with open(path + ".corex-tmp", "w") as out:
        out.write(text)
    os.chmod(path + ".corex-tmp", mode)
    os.rename(path + ".corex-tmp", path)
    return True


class Systemd:
    name = "systemd"

    @staticmethod
    def present():
        return os.path.isdir("/run/systemd/system")

    @staticmethod
    def unit(name):
        return "corex-%s.service" % name

    def install(self, host, services):
        def quote(words):
            return " ".join('"%s"' % word.replace("%", "%%").replace('"', '\\"') for word in words)

        units = {}
        for name, title, after, stop_timeout, start in services:
            needs = " ".join(self.unit(other) for other in after)
            units[self.unit(name)] = "\n".join([
                "# Written by the coreX installer. Changes are lost with the next update.",
                "[Unit]",
                "Description=coreX %s" % title,
                "PartOf=corex.target",
                "Wants=network-online.target %s" % needs,
                "After=network-online.target %s" % needs,
                "StartLimitIntervalSec=0",
                "",
                "[Service]",
                "ExecStart=" + quote(start),
            ] + ([] if name == HOSTD else ["ExecStartPost=-" + quote(own_command(host, "wait", name))]) + [
                "Restart=always",
                "RestartSec=2",
                "TimeoutStartSec=300",
                "TimeoutStopSec=%d" % stop_timeout,
                # The supervisor passes the signal on.
                "KillMode=mixed",
                "TasksMax=infinity",
                "LimitNOFILE=1048576",
                "",
                "[Install]",
                "WantedBy=corex.target",
                "",
            ])
        units["corex.target"] = "\n".join([
            "# Written by the coreX installer. Changes are lost with the next update.",
            "[Unit]", "Description=coreX Manager", "", "[Install]", "WantedBy=multi-user.target", ""])
        stale = [unit for unit in self.installed() if unit not in units]
        for unit in stale:
            quiet("systemctl", "disable", "--now", unit)
            os.unlink(os.path.join(SYSTEMD_DIR, unit))
        for unit, text in units.items():
            write_if_changed(os.path.join(SYSTEMD_DIR, unit), text, 0o644)
        checked("systemctl", "daemon-reload")
        checked("systemctl", "enable", *sorted(units))

    @staticmethod
    def installed():
        found = [name for name in os.listdir(SYSTEMD_DIR) if re.match(r"corex(-[a-z0-9-]+\.service|\.target)$", name)]
        return [name for name in found
                if host_file(os.path.join(SYSTEMD_DIR, name)).startswith("# Written by the coreX installer")]

    def start_all(self):
        checked("systemctl", "start", "--no-block", "corex.target")

    def restart(self, name):
        checked("systemctl", "restart", self.unit(name))

    def remove(self):
        units = self.installed()
        if units:
            # Angie first, so that visitors are not sent to services that are gone.
            checked("systemctl", "stop", *sorted(units))
            quiet("systemctl", "disable", *sorted(units))
            for unit in units:
                os.unlink(os.path.join(SYSTEMD_DIR, unit))
            checked("systemctl", "daemon-reload")
            quiet("systemctl", "reset-failed", "corex-*")


class OpenRC:
    name = "OpenRC"

    @staticmethod
    def present():
        return os.path.exists("/run/openrc/softlevel") and shutil.which("rc-service") is not None

    @staticmethod
    def unit(name):
        return "corex-%s" % name

    def install(self, host, services):
        wanted = [self.unit(service[0]) for service in services]
        for script in self.installed():
            if script not in wanted:
                quiet("rc-service", script, "stop")
                quiet("rc-update", "del", script, "default")
                os.unlink(os.path.join(OPENRC_DIR, script))
        for name, title, after, stop_timeout, start in services:
            needs = " ".join(self.unit(other) for other in after)
            wait = " ".join(shlex.quote(word) for word in own_command(host, "wait", name))
            text = "\n".join([
                "#!/sbin/openrc-run",
                "# Written by the coreX installer. Changes are lost with the next update.",
                "description=%s" % shlex.quote("coreX " + title),
                "supervisor=supervise-daemon",
                "command=%s" % shlex.quote(start[0]),
                "command_args=%s" % shlex.quote(" ".join(shlex.quote(word) for word in start[1:])),
                "respawn_delay=2",
                "respawn_max=0",
                "retry=TERM/%d/KILL/5" % stop_timeout,
                "rc_cgroup_cleanup=YES",
                "error_log=%s/%s.start.log" % (LOG_DIR, name),
                "",
                "depend() {",
                "\tuse net",
                "\tafter firewall %s" % needs,
                "\twant %s" % needs if needs else "\t:",
                "}",
                "",
                "start_pre() {",
                "\tmkdir -p -m 750 %s" % LOG_DIR,
                "}",
                "",
            ] + ([] if name == HOSTD else ["start_post() {", "\t%s || true" % wait, "}", ""]))
            write_if_changed(os.path.join(OPENRC_DIR, self.unit(name)), text, 0o755)
            checked("rc-update", "add", self.unit(name), "default")

    @staticmethod
    def installed():
        found = [name for name in os.listdir(OPENRC_DIR) if re.match(r"corex-[a-z0-9-]+$", name)]
        return [name for name in found
                if "# Written by the coreX installer" in host_file(os.path.join(OPENRC_DIR, name))]

    def start_all(self):
        pass  # `up` starts them one by one.

    def restart(self, name):
        checked("rc-service", self.unit(name), "restart")

    def remove(self):
        scripts = self.installed()
        for script in sorted(scripts):
            if quiet("rc-service", script, "status") == 0:
                checked("rc-service", script, "stop")
        for script in scripts:
            quiet("rc-update", "del", script, "default")
            os.unlink(os.path.join(OPENRC_DIR, script))


def init_system():
    for kind in (Systemd, OpenRC):
        if kind.present():
            return kind()
    raise HostError("this host runs neither systemd nor OpenRC, and coreX needs one of them to start its services")


def install_services(host):
    services = [(HOSTD, "control service", [], 10, own_command(host, "serve"))]
    services += [(s.name, s.title, s.after, s.stop_timeout + 10, own_command(host, "run", s.name))
                 for s in host.services.values()]
    init = init_system()
    init.install(host, services)
    return init


# ---------------------------------------------------------------------------
# up, down, status
# ---------------------------------------------------------------------------

def port_owner(inode):
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            for fd in os.listdir("/proc/%s/fd" % pid):
                if os.readlink("/proc/%s/fd/%s" % (pid, fd)) == "socket:[%s]" % inode:
                    return "%s (pid %s)" % (host_file("/proc/%s/comm" % pid).strip(), pid)
        except OSError:
            continue
    return "another program"


def check_ports(host):
    """Refuse to start where another program has a port that coreX needs."""
    used = {}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in host_file(path).splitlines()[1:]:
            fields = line.split()
            if fields[3] == "0A":  # LISTEN
                used[int(fields[1].rpartition(":")[2], 16)] = fields[9]
    if any(running_pid(name) for name in host.services):
        return  # An update: the ports are in use by coreX itself.
    ports = dict(PORTS)
    ports.update(ANGIE_PORTS)
    taken = ["  port %d (%s) is used by %s" % (port, ports[port], port_owner(used[port]))
             for port in sorted(ports) if port in used]
    if taken:
        raise HostError("coreX needs ports that other programs on this host use:\n%s\nStop them, or use the compose or "
                        "podman target, and run the installer again." % "\n".join(taken))


def last_lines(name, count):
    try:
        with open("%s/%s.log" % (LOG_DIR, name), "rb") as text:
            text.seek(0, os.SEEK_END)
            text.seek(max(0, text.tell() - 65536))
            return "\n".join(text.read().decode("utf-8", "replace").splitlines()[-count:])
    except OSError:
        return ""


def up(host):
    """Start what does not run, and restart what changed."""
    make_run_dirs()
    os.makedirs(host.values.get("DATA_DIR") or host.root + "/data", exist_ok=True)
    init = install_services(host)
    init.restart(HOSTD)
    started = []
    for name in host.services:
        state = read_state(name)
        if running_pid(name) and state.get("fingerprint") == host.fingerprint(name):
            log("  %-15s unchanged" % name)
            continue
        log("  %-15s %s" % (name, "restarting" if running_pid(name) else "starting"))
        init.restart(name)
        started.append(name)
    init.start_all()

    # A service that cannot start ends soon, and is started again and again.
    before = {name: running_pid(name) for name in started}
    if started:
        time.sleep(5)
    bad = [name for name in started if not running_pid(name) or running_pid(name) != before[name]]
    for name in bad:
        warn("%s does not stay up. The end of %s/%s.log:\n%s" % (name, LOG_DIR, name, last_lines(name, 15)))
    if bad:
        raise HostError("not running: " + ", ".join(bad))


def down(root):
    if running_pid("xdp-guard"):
        # Its program would stay on the network card until the next boot.
        code, output = run_self(Host(root), "exec", "xdp-guard", "--", "xdp-guard", "detach", "--purge", limit=20)
        if code:
            warn("the XDP program is still attached to the network card; a reboot removes it: " + output.strip())
    init_system().remove()
    for path in (RUN_DIR, LOG_DIR):
        shutil.rmtree(path, ignore_errors=True)


def show_status(host):
    stopped = False
    for name in host.services:
        pid = running_pid(name)
        state = read_state(name)
        if pid:
            seconds = max(0, int(time.time()) - state["since"])
            log("  %-15s running   pid %-7d up %s" % (name, pid, datetime.timedelta(seconds=seconds)))
        else:
            stopped = True
            log("  %-15s STOPPED   see %s/%s.log" % (name, LOG_DIR, name))
    return 1 if stopped else 0


# ---------------------------------------------------------------------------
# The control service for the API
# ---------------------------------------------------------------------------

class LogFile:
    """The log of a service. Its lines have no time of their own, so this notes
    how long the file is every half second."""

    MAX_READ = 32 << 20

    def __init__(self, name):
        self.path = "%s/%s.log" % (LOG_DIR, name)
        self.lock = threading.Lock()
        self.marks = []  # (time, length), both ascending
        try:
            info = os.stat(self.path)
            self.marks.append((info.st_mtime, info.st_size))
        except OSError:
            pass

    def note(self):
        with self.lock:
            try:
                size = os.stat(self.path).st_size
            except OSError:
                return
            if self.marks and size < self.marks[-1][1]:
                self.marks = []  # The file was rotated.
            if not self.marks or size > self.marks[-1][1]:
                self.marks.append((time.time(), size))
            if len(self.marks) > 200000:
                del self.marks[:100000]

    def read(self, tail=None, since=None, timestamps=False):
        self.note()
        with self.lock:
            marks = list(self.marks)
        if not marks:
            return ""
        end = marks[-1][1]
        begin = 0
        if since is not None:
            begin = max([length for when, length in marks if when < since] or [0])
        begin = max(begin, end - self.MAX_READ)
        with open(self.path, "rb") as text:
            if tail is not None and tail >= 0:
                begin = self._tail_start(text, begin, end, tail)
            text.seek(begin)
            data = text.read(end - begin)
        if begin and since is None and tail is None:
            data = data.partition(b"\n")[2]
        lines, position, index = [], begin, 0
        for line in data.splitlines(True):
            position += len(line)
            while index < len(marks) - 1 and marks[index][1] < position:
                index += 1
            when = datetime.datetime.fromtimestamp(marks[index][0], datetime.timezone.utc)
            prefix = when.strftime("%Y-%m-%dT%H:%M:%S.%fZ ") if timestamps else ""
            lines.append(prefix + line.decode("utf-8", "replace").rstrip("\n"))
        return "\n".join(lines[-tail:] if tail else [] if tail == 0 else lines)

    @staticmethod
    def _tail_start(text, begin, end, tail):
        """Where the last lines start, or somewhere before that."""
        start, found = end, 0
        while start > begin and found <= tail:
            step = max(begin, start - 65536)
            text.seek(step)
            found += text.read(start - step).count(b"\n")
            start = step
        if start > begin:
            text.seek(start)
            start += len(text.readline())
        return start


def rotate_logs():
    """Keep three files of each log. Copies and empties it, because the service
    has it open."""
    for entry in os.listdir(LOG_DIR):
        if not entry.endswith(".log"):
            continue
        path = os.path.join(LOG_DIR, entry)
        limit = (100 if entry in ("angie.log", "dataplane.log") else 20) << 20
        if os.path.getsize(path) < limit:
            continue
        if os.path.exists(path + ".1"):
            os.rename(path + ".1", path + ".2")
        with open(path, "rb") as source, open(path + ".1", "wb") as target:
            os.chmod(path + ".1", 0o640)
            shutil.copyfileobj(source, target, 1 << 20)
            os.truncate(path, 0)


class Control(socketserver.StreamRequestHandler):
    """One JSON request in one line, one JSON answer."""

    timeout = 10
    EXEC = ("dataplane", "angie", "vector")
    SIGNALS = {"dataplane": ("HUP", "USR2"), "angie": ("HUP", "USR2"), "policy-agent": ("HUP", "USR1")}
    RESTART = ("dataplane", "angie", "vector", "policy-agent", "valkey", "mcp-gateway-rs", "mcp-server", "cap", "xdp-guard")

    def handle(self):
        try:
            request = json.loads(self.rfile.readline(1 << 20).decode())
            answer = self.answer(request)
        except HostError as error:
            answer = {"error": str(error)}
        except Exception as error:
            traceback.print_exc()
            answer = {"error": "%s: %s" % (type(error).__name__, error)}
        self.wfile.write(json.dumps(answer).encode())

    def answer(self, request):
        host = Host(self.server.root)
        operation, name = request.get("op"), request.get("service")
        if name in ("angie", "haproxy"):
            name = "dataplane"

        def allow(names):
            if name not in names:
                raise HostError("%s is not possible for %r" % (operation, name))
            host.service(name)

        if operation == "status":
            host.service(name)
            return {"running": running_pid(name) is not None}
        if operation == "exec":
            allow(self.EXEC)
            argv = request["argv"]
            if not argv or not isinstance(argv, list) or not all(isinstance(word, str) for word in argv):
                raise HostError("argv must be a list of strings")
            if not running_pid(name):
                raise HostError("%s is not running" % name)
            code, output = run_self(host, "exec", name, "--", *argv, limit=min(float(request.get("limit") or 60), 300))
            return {"code": code, "output": output}
        if operation == "signal":
            allow(self.SIGNALS)
            if request.get("signal") not in self.SIGNALS[name]:
                raise HostError("signal %r is not possible for %s" % (request.get("signal"), name))
            pid = running_pid(name)
            if not pid:
                raise HostError("%s is not running" % name)
            os.kill(pid, getattr(signal, "SIG" + request["signal"]))
            return {}
        if operation == "restart":
            allow(self.RESTART)
            init_system().restart(name)
            return {}
        if operation == "logs":
            allow(("dataplane", "angie"))
            return {"output": self.server.angie_log.read(
                request.get("tail"), request.get("since"), bool(request.get("timestamps")))}
        raise HostError("unknown operation %r" % operation)


class ControlServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(host):
    make_run_dirs()
    if os.path.exists(CONTROL_SOCKET):
        os.unlink(CONTROL_SOCKET)
    server = ControlServer(CONTROL_SOCKET, Control)
    os.chmod(CONTROL_SOCKET, 0o600)
    server.root, server.angie_log = host.root, LogFile("dataplane")
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ticks = 0
    while True:
        time.sleep(0.5)
        server.angie_log.note()
        ticks += 1
        if ticks % 60 == 0:
            try:
                rotate_logs()
            except OSError:
                traceback.print_exc()


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def follow_log(name, count):
    path = "%s/%s.log" % (LOG_DIR, name)
    os.execvp("tail", ["tail", "-n", str(count), "-F", path])


def main():
    parser = argparse.ArgumentParser(description="Run coreX services on this host without containers.")
    parser.add_argument("--root", required=True, help="installation root")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    commands.required = True

    def add(name, text):
        return commands.add_parser(name, help=text, description=text)

    add("status", "show which services run")
    for name, text in (("logs", "show the log of a service"), ("restart", "restart a service"),
                       ("exec", "run a command in the file system of a running service"),
                       ("run", "run a service in the foreground (for systemd and OpenRC)"),
                       ("wait", "wait until a service is ready")):
        command = add(name, text)
        command.add_argument("service")
        if name == "logs":
            command.add_argument("-n", type=int, default=100, metavar="LINES")
            command.add_argument("-f", action="store_true", help="keep showing new lines")
        if name == "exec":
            command.add_argument("argv", nargs=argparse.REMAINDER, metavar="-- COMMAND")
    command = add("pull", "download and unpack the images of a release")
    command.add_argument("--release", required=True)
    command = add("prune", "delete images that no longer belong to a release")
    command.add_argument("--keep", action="append", default=[], metavar="RELEASE")
    add("check", "check that this host can run coreX")
    add("up", "start all services, and restart those that changed")
    add("down", "stop and remove all services; keeps the data")
    add("serve", "answer the requests of the API (for systemd and OpenRC)")
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise HostError("run this as root")
    if args.command == "down":
        return down(args.root)
    host = Host(args.root)
    if args.command == "check":
        init_system()
        host_architecture()
        return check_ports(host)
    if args.command == "pull":
        return pull(host, args.release)
    if args.command == "prune":
        return prune(host, args.keep)
    if args.command == "up":
        return up(host)
    if args.command == "serve":
        return serve(host)
    if args.command == "status":
        return show_status(host)

    host.service(args.service)
    if args.command == "logs":
        if args.f:
            follow_log(args.service, args.n)
        return log(last_lines(args.service, args.n))
    if args.command == "restart":
        return init_system().restart(args.service)
    if args.command == "run":
        return run_service(host, args.service)
    if args.command == "wait":
        # Not an error for systemd: what comes next tries again by itself.
        return 0 if wait_healthy(host, args.service, 180) else 1
    argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    if not argv:
        raise HostError("exec needs a command")
    return enter_running(host, args.service, argv)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except HostError as error:
        PROGRESS.clear()
        print("Error: %s" % error, file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
