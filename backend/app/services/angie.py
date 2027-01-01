"""Angie configuration generation and lifecycle.

coreX plat port of services/haproxy.py. The public surface mirrors the
HAProxy module (generate_config/write_config/validate/reload/snapshots)
so routers and services can be swapped with minimal churn — but the
emitted artifacts are angie.conf + the policy-agent bundle, not
haproxy.cfg + coraza.cfg.

Layout of the generated config:

    load_module …                    # dynamic modules (xngin first)
    user/worker_processes/events     # from global options
    http {
        log_format corex_json …      # JSON access log → Vector/syslog
        resolver …                   # from settings (upstreams + ACME)
        geoip2 …                     # MaxMind dbs → $geoip2_* vars
        map …                        # host→backend routing vars
        acme_client …                # native ACME (DNS-01 via acme_hook)
        upstream <be> { server … }   # backends + servers + LB params
        xngin_agent_group policy { server unix:… }
        server { listen … }          # listeners (ssl/h2/quic/pp/force-https),
                                     # a block for each group of hosts
        server { listen 8404 }       # status api + prometheus + healthz
    }

Phase map (docs/parity.md owns the full checklist):
    done: module loads, core, upstreams, server blocks, xngin wiring,
          status api, JSON log format, write/apply lifecycle
    next: maps for full BackendRule matrix, error pages, redirects,
          headers, rate-limit zones, proxy_cache, fastcgi, stream{},
          acme clients, ciphers, transforms
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import html
import ipaddress
import itertools
import json
import logging
import math
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Iterable
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import parse_qsl

from sqlalchemy.orm import Session, object_session

from app.core.config import get_settings
from app.models.cache import CacheConfig
from app.models.proxy import Backend, BackendRule, Listener, Server
from app.services import angie_tuning
from app.services.cache_rules import active_rules
from app.services.cipher_validation import validate_openssl_cipher_list
from app.services.emit_helpers import _matches_listener, _safe_token, hostport
from app.services.fcgi import path_info_regex
from app.services.haproxy_expr import fill_redirect_target, fill_rewrite_target
from app.services.header_rules import (
    Check,
    Group,
    compile_condition,
    cookie_problem,
    header_variable,
    in_order,
    name_problem,
)
from app.services.listener_validation import (
    force_https_source_port,
    inferred_legacy_target_port,
    is_canonical_force_https,
    is_legacy_force_https,
    is_tcp_listener,
    legacy_redirect_listeners,
    normalize_bind_address,
    redirect_target,
    shares_wildcard_socket,
    unbindable,
    validate_listeners_in_db,
    wildcard_ports,
)
from app.services.sticky_affinity import sticky_mode, token_list, validate_sticky_affinity
from app.services.waf_directives import INSPECTED_BODY_MAX, allows_large_bodies, waf_profile_for_listener
from app.services.waf_directives import rules_for_listener as waf_rules_for_listener

logger = logging.getLogger(__name__)

settings = get_settings()

# ------------------------------------------------------------------
# Module load list — order matters (xngin first: other modules' filters
# may wrap its body capture).
# ------------------------------------------------------------------

_DYNAMIC_MODULES = [
    "ngx_http_xngin_module.so",
    "ngx_http_geoip2_module.so",
    "ngx_http_headers_more_filter_module.so",
    "ngx_http_dynamic_limit_req_module.so",
    "ngx_http_cache_purge_module.so",
]
# zstd, brotli, WebP and the bytes that these and gzip save. Only for a config
# that has one of its directives or variables, also in a raw option: an HA node
# that still has an older image lacks it, and would refuse the whole config.
_RECODE_MODULE = "ngx_http_recode_module.so"
_RECODE_USED = re.compile(
    r"^\s*(?:zstd|brotli|webp|compress)(?:_\w+)?\s"
    r"|\$\{?(?:compress_(?:ratio|in|out|saved)|gzip_saved|webp_(?:status|saved))\b", re.M)

_MODULES_DIR = "/usr/lib/angie/modules"

_CONFIG_LOCK_PATH = ".config_write.lock"


# ------------------------------------------------------------------
# Small helpers (ported from haproxy.py where the need is identical)
# ------------------------------------------------------------------

def _safe_name(name: str) -> str:
    """HAProxy allowed most printable chars in names; Angie upstream/map
    names must be identifier-safe."""
    out = re.sub(r"[^A-Za-z0-9_.-]", "_", name or "")
    if not out or out[0].isdigit():
        out = f"_{out}"
    return out


# Names of the built-in http{} upstreams. Angie refuses the whole config when
# two upstreams share a name (compared case-insensitively). `_safe_name` never
# returns a name that starts with a digit, so no user backend can take these.
_MCP_GATEWAY_UPSTREAM = "0cx_mcp_gateway"
_MCP_REPLICAS_UPSTREAM_PREFIX = "0cx_mcp_up_"
_CAP_API_UPSTREAM = "0cx_cap_api_proxy"
_CAP_SERVICE_UPSTREAM = "0cx_cap_service_proxy"


def _read_file(path: str) -> str:
    try:
        return Path(path).read_text()
    except OSError:
        return ""


def _indent(lines: str, width: int = 4) -> str:
    pad = " " * width
    return "\n".join((pad + ln if ln.strip() else "") for ln in lines.splitlines())


def _block(title: str, body: str) -> str:
    return f"{title} {{\n{_indent(body)}\n}}"


def _nginx_string(value: str) -> str:
    """Quote a value for use inside an nginx directive argument."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _nameservers() -> list[str]:
    """The DNS servers of this container."""
    found = re.findall(r"^nameserver\s+([^\s%]+)", _read_file("/etc/resolv.conf"), re.MULTILINE)
    return [f"[{address}]" if ":" in address else address for address in found]


def _resolver_directive() -> str:
    """Resolver directive for runtime upstream DNS + ACME lookups.

    HAPROXY_RESOLVER_NAMESERVER predates the Angie port (the HAProxy
    resolver section name is unused — Angie resolvers are not named),
    but its address carries over directly. Whitespace/comma-separated
    entries are valid nginx resolver arguments; strip characters that
    could terminate or inject a directive. If it is empty, Angie asks the
    servers of this container: on Kubernetes both are in the same pod.
    """
    raw = str(settings.HAPROXY_RESOLVER_NAMESERVER or " ".join(_nameservers()) or "127.0.0.11:53")
    servers = []
    for part in raw.replace(",", " ").split():
        token = _safe_token(part)
        # Resolver addresses are IPs/hostnames with an optional port;
        # unlike a general HAProxy token, braces are never legitimate here.
        token = re.sub(r"[^A-Za-z0-9_.\-:\[\]]", "", token)
        if token:
            servers.append(token)
    return f"resolver  {' '.join(servers) or '127.0.0.11'} valid=30s ipv6=off;"


_DOCKER_DNS = "127.0.0.11"


def _on_docker_dns() -> bool:
    """Whether this container asks Docker's DNS, as Angie's then does too."""
    return f"nameserver {_DOCKER_DNS}" in _read_file("/etc/resolv.conf")


def _own_service_lines(address: str) -> list[str]:
    """`server` line of an upstream for a container of coreX itself.

    Angie looks a name up only when it loads the config. An update gives the
    container a new address, so without `resolve` Angie would ask the old one
    until the next reload. But it has no server at all while its resolver does
    not answer or does not know the name, so only container names on Docker get
    that (`tasks.<service>` on Swarm: all containers of the service). Podman has
    its DNS elsewhere. Other installations use 127.0.0.1.

    There is no other server to go to, so none is taken out after an error
    (`max_fails=0`). It would also stay "unavailable" in Angie's status until
    the next request, however long that takes.
    """
    host = address.rpartition(":")[0]
    if not re.fullmatch(r"(tasks\.)?[A-Za-z0-9_-]+", host) or not _on_docker_dns():
        return [f"server  {address} max_fails=0;"]
    return [f"server  {address} max_fails=0 resolve;", f"resolver  {_DOCKER_DNS} valid=5s ipv6=off;"]


def _syslog_target() -> str:
    """`VECTOR_SYSLOG_TARGET` (host:port) for `access_log syslog:server=`.

    Helm points it at the same-pod sidecar (127.0.0.1:601); compose uses
    the `vector` service name. Anything that could end the parameter
    (`,` starts the next syslog option) or the directive is stripped."""
    from app.services.vector_pipeline import vector_syslog_target

    target = re.sub(r"[^A-Za-z0-9_.\-:\[\]]", "", str(vector_syslog_target() or ""))
    return target or "vector:601"


def _status_listen() -> str:
    """`ANGIE_STATS_LISTEN` for the status server, without anything that could
    end the directive."""
    return re.sub(r"[^A-Za-z0-9_.\-:\[\]]", "", str(settings.ANGIE_STATS_LISTEN or "")) or "8404"


def _is_ip_literal(address: str) -> bool:
    try:
        ipaddress.ip_address(str(address).strip("[]"))
        return True
    except ValueError:
        return False


def _sticky_sid(server_name: str) -> str:
    """Angie `sid` token mirroring HAProxy's per-server cookie value.

    Angie caps sid at 32 bytes; hash longer names rather than truncate
    into a collision.
    """
    sid = _safe_name(server_name or "server")
    if len(sid) > 32:
        sid = hashlib.sha256(sid.encode()).hexdigest()[:32]
    return sid


def _nginx_regex(value: str) -> str:
    """Safely embed a user regex — nginx needs no escaping beyond quoting."""
    return _nginx_string(value)


# ------------------------------------------------------------------
# Global options → main/events/http core
# ------------------------------------------------------------------

def _truthy(v: Any) -> bool:
    return str(v).lower() in ("true", "1", "yes")


def _get_setting(db: Session | None, key: str, default: Any = None) -> Any:
    if db is None:
        return default
    try:
        from app.services.settings import get_setting
        return get_setting(db, key, default)
    except Exception:
        return default


def _capture_on(db: Session | None, key: str) -> bool:
    """Fingerprint capture toggle (`ja4h_enabled`, ...) with its config default."""
    from app.services.security_rules import fingerprint_toggle_default

    return _truthy(_get_setting(db, key, fingerprint_toggle_default(key)))


def generate_main_section(db: Session | None = None, http: str = "") -> str:
    """`http` is the section that the modules are for."""
    connections = angie_tuning.worker_connections(db)
    lines = [
        f"user  angie;",
        f"worker_processes  {angie_tuning.worker_processes(db)};",
        "pid  /run/angie.pid;",
        "error_log  /dev/stderr warn;",
    ]
    nofile = angie_tuning.worker_rlimit_nofile(db, connections)
    if nofile:
        lines.append(f"worker_rlimit_nofile  {nofile};")
    lines += angie_tuning.render_knobs(db, angie_tuning.MAIN_KNOBS)
    if angie_tuning.setting_flag(db, "angie_quic_bpf"):
        # Keeps all packets of one QUIC connection on the same worker
        # (connection migration + reload survival). Needs capabilities that
        # the container does not have by default (preflight_quic_bpf), hence
        # opt-in. angie/entrypoint.sh turns it off on a node without them.
        lines.append("quic_bpf  on;")
    lines += ["", "# dynamic modules"]
    modules = [*_DYNAMIC_MODULES, *([_RECODE_MODULE] if _RECODE_USED.search(http) else [])]
    lines += [f"load_module  {_MODULES_DIR}/{m};" for m in modules]
    lines.append("")
    lines.append(_block("events", "\n".join([
        f"worker_connections  {connections};",
        "use  epoll;",
        # Not `multi_accept on`: a worker that wakes up would take all waiting
        # connections. The busiest of 8 workers had almost 5 times its share.
    ])))
    return "\n".join(lines)


# ------------------------------------------------------------------
# JSON access log — same field set the Vector pipeline parses today.
# HAProxy capture names map onto nginx vars; xngin vars carry the rest.
# ------------------------------------------------------------------

# What the WAF said: of the response if it refused that, else of the request.
# The agent names the two apart, as Angie keeps the first of two equal names.
_WAF_LOG_FIELDS = ("waf_action", "waf_anomaly_score", "waf_rule_id", "waf_rules")


def _waf_log_maps() -> list[str]:
    return [
        _block(f"map $xngin_res_{name} $cx_{name}", f'default  $xngin_res_{name};\n""  $xngin_{name};')
        for name in _WAF_LOG_FIELDS
    ]


def _json_log_fields(db: Session | None = None) -> dict:
    ja4 = _truthy(_get_setting(db, "ja4_enabled", True))
    fields = {
        "ts": "$time_iso8601",
        "request_id": "$request_id",
        # HAProxy-format id minted by the agent (unique_id.rs) — the
        # Vector remap splits it into unique_id_* decoded fields.
        "unique_id": "$xngin_unique_id",
        "client_ip": "$remote_addr",
        "client_port": "$remote_port",
        "method": "$request_method",
        "host": "$host",
        "uri": "$request_uri",
        "status": "$status",
        "bytes": "$body_bytes_sent",
        "request_time": "$request_time",
        "upstream": "$upstream_addr",
        "upstream_status": "$upstream_status",
        "upstream_time": "$upstream_response_time",
        "referer": "$http_referer",
        "user_agent": "$http_user_agent",
        "tls_version": "$ssl_protocol",
        "tls_cipher": "$ssl_cipher",
        "sni": "$ssl_server_name",
        # Not $xngin_listener_name, which only a verdict of the agent sets.
        "listener": "$cx_listener",
        "status_source": "$xngin_status_source",
    }
    if ja4:
        fields.update({
            "ja4": "$xngin_ja4",
            "ja4l": "$xngin_ja4l",
        })
    if _capture_on(db, "ja4h_enabled"):
        fields["ja4h"] = "$xngin_ja4h"
    if _capture_on(db, "ja4t_enabled"):
        fields["ja4t"] = "$xngin_ja4t"
    if _capture_on(db, "h2fp_enabled"):
        fields.update({
            "h2fp": "$xngin_h2fp",
            "h3fp": "$xngin_h3fp",
        })
    fields.update({
        **{name: f"$cx_{name}" for name in _WAF_LOG_FIELDS},
        "risk_score": "$xngin_risk_score",
        "risk_rules_hit": "$xngin_risk_rules_hit",
        "risk_rules_hit_count": "$xngin_risk_rules_hit_count",
        "risk_hit_density": "$xngin_risk_hit_density",
        "req_fp": "$xngin_req_fp",
        "csp_report": "$xngin_csp_report",
        "asset_beacon": "$xngin_asset_beacon",
        "cxid": "$xngin_cxid",
        "beacon_trusted": "$xngin_beacon_trusted",
        "bot_verified": "$xngin_bot_verified",
        "bot_slug": "$xngin_bot_slug",
        "bot_method": "$xngin_bot_method",
        "bot_key_id": "$xngin_bot_key_id",
    })
    if _governance_logging(db):
        fields.update({
            "principal_id": "$xngin_principal_id",
            "principal_team": "$xngin_principal_team",
            "principal_kind": "$xngin_principal_kind",
            "principal_key_id": "$xngin_principal_key_id",
            "principal_root": "$xngin_principal_root",
            "principal_chain": "$xngin_principal_chain",
            "gov_decision": "$xngin_gov_decision",
            "gov_scope": "$xngin_gov_scope",
            "gov_approval_id": "$xngin_gov_approval_id",
        })
    return fields


def _governance_logging(db: Session | None) -> bool:
    if db is None:
        return False
    try:
        from app.services.agent_governance import governance_enabled

        return governance_enabled(db)
    except Exception:
        logger.warning("Failed to read agent governance flag for log format", exc_info=True)
        return False


def generate_log_formats(db: Session | None = None) -> str:
    fields = _json_log_fields(db)
    body = ", ".join(f'"{k}":"{v}"' for k, v in fields.items())
    # Only suppress CSP/beacon stdout when Vector writes them to
    # page_protect_events.jsonl. Otherwise the sampler reads dataplane stdout.
    try:
        from app.services.vector_pipeline import page_protect_events_via_vector

        pp_sidechannel = page_protect_events_via_vector(db)
    except Exception:
        pp_sidechannel = False
    stdout_if = "$cx_log_stdout" if pp_sidechannel else "$cx_log_write"
    # Opt-in write buffering for the stdout copy only (the syslog copy is
    # unbuffered/datagram). Buffered lines lag by up to `flush`, so it is
    # off unless `angie_access_log_buffer` is set (e.g. "64k").
    buf = angie_tuning.knob_value(db, angie_tuning.ACCESS_LOG_BUFFER)
    stdout_opts = ""
    if buf:
        flush = angie_tuning.knob_value(db, angie_tuning.ACCESS_LOG_FLUSH) or "1s"
        stdout_opts = f" buffer={buf} flush={flush}"
    # escape=none would emit raw bytes (faster, matches HAProxy's opaque
    # log strings) — use escape=json so binary/greased values stay valid.
    return (
        "log_format  corex_json  escape=json\n"
        f'    \'{{ {body} }}\';\n'
        # Vector keeps ingesting via syslog on :601 — same transport today.
        # `if=` gates on the $xngin_* suppression vars — the hasher's
        # `set-log-level silent` parity plus `no_log` rule suppression.
        f"access_log  syslog:server={_syslog_target()},severity=info corex_json if=$cx_log_write;\n"
        f"access_log  /dev/stdout corex_json{stdout_opts} if={stdout_if};"
    )


# ------------------------------------------------------------------
# Backends → upstream{}
# ------------------------------------------------------------------

_LB_MAP = {
    "roundrobin": None,            # default
    "leastconn": "least_conn",
    "source": "ip_hash",
    "uri": 'hash $request_uri consistent',
    "static-rr": None,             # weighted RR is the nginx default
    "rdp-cookie": None,
    "hdr": None,
    "random": 'random two least_conn',
    "least_time": "least_time header",
}

# Directives that choose the balancing method, and the `server` parameters each
# one refuses. Angie then refuses the whole config.
_LB_REFUSES: dict[str, frozenset[str]] = {
    "least_conn": frozenset(),
    "ip_hash": frozenset({"backup", "slow_start"}),
    "hash": frozenset({"backup", "slow_start"}),
    "random": frozenset({"backup", "slow_start"}),
    "least_time": frozenset({"weight", "slow_start"}),
}

# Directives of the commercial nginx, which the UI used to suggest. Angie does
# not know them, and one is enough for it to refuse the whole config.
# And those of modules that the image had before ngx_http_recode_module.
UNKNOWN_DIRECTIVES = frozenset({
    "ntlm", "queue", "state",
    "zstd_dict_file", "image_filter", "image_filter_buffer", "image_filter_interlace", "image_filter_jpeg_quality",
    "image_filter_sharpen", "image_filter_transparency", "image_filter_webp_quality",
})


def _render_angie_options(options: list[dict] | None) -> tuple[list[str], list[str]]:
    """`haproxy_options` escape hatch → (extra listen opts, section lines).

    `target: "bind"` items append to the listener's `listen` line; the
    rest drop into the enclosing block as raw directives. `$vars` pass
    through — they're the point — but newlines/`;`/braces are stripped
    so one option can't inject a second directive.
    """
    bind_opts: list[str] = []
    section_lines: list[str] = []
    for opt in options or []:
        if not isinstance(opt, dict) or not opt.get("enabled", True):
            continue
        directive = re.sub(r"[\r\n;{}]", "", str(opt.get("directive", ""))).strip()
        value = re.sub(r"[\r\n;{}]", "", str(opt.get("value", ""))).strip()
        if not directive:
            continue
        line = f"{directive} {value}".rstrip()
        if opt.get("target") == "bind":
            bind_opts.append(line)
        elif _directive(line) in UNKNOWN_DIRECTIVES:
            section_lines.append(f"# left out, Angie has no such directive: {line}")
        else:
            section_lines.append(line + ";")
    return bind_opts, section_lines


def _directive(line: str) -> str:
    """Name of the directive in a rendered config line."""
    tokens = line.rstrip(";").split()
    return tokens[0] if tokens else ""


_HEALTH_CACHE = {"ts": 0.0, "down": set()}


def _agent_health_snapshot() -> dict | None:
    """Live `/debug/health` payload, or None when the agent is unreachable."""
    try:
        from app.services.stick_tables import _agent_get

        snap = _agent_get("/debug/health")
    except Exception:
        return None
    return snap if isinstance(snap, dict) else None


def _down_servers_from_snapshot(snap: dict) -> set[str]:
    return {
        key for key, value in snap.items()
        if isinstance(value, dict) and value.get("up") is False
    }


def _agent_down_servers() -> set[str]:
    """`backend/server` keys the agent prober currently reports DOWN.

    OSS Angie has no runtime mark-up/down for upstreams — the agent's
    active-check state is applied at regen+reload (the HAProxy managed
    `set server state` parity). Memoized 2s so a whole config write
    shares one /debug/health fetch.
    """
    now = time.time()
    if now - _HEALTH_CACHE["ts"] < 2:
        return _HEALTH_CACHE["down"]
    snap = _agent_health_snapshot()
    down = _down_servers_from_snapshot(snap) if snap is not None else set()
    _HEALTH_CACHE.update(ts=now, down=down)
    return down


def upstream_allows_peer_control(backend: Backend) -> bool:
    """True when `generate_upstreams` emits an http{} upstream for `backend`
    that satisfies xngin `upstream_control` (shared zone, >=1 server, and no
    SRV `service=` server)."""
    if (backend.protocol or "http") == "tcp":
        return False
    if not backend.servers:
        return False
    for line in _render_angie_options(backend.haproxy_options)[1]:
        tokens = line.rstrip(";").split()
        if tokens and tokens[0] == "server" and any(t.startswith("service=") for t in tokens[1:]):
            return False
    return True


def peer_control_upstreams(db: Session) -> list[str]:
    """Sorted http{} upstream names eligible for xngin `upstream_control`."""
    return sorted({
        _safe_name(b.name)
        for b in db.query(Backend).all()
        if upstream_allows_peer_control(b)
    })


def _agent_checks(backend: Backend, srv: Server) -> bool:
    """Whether the policy agent takes this server out while its health check
    fails (policy_agent._health_checks sends it the same servers). With
    `resolve` the name can stand for many addresses, and the agent does not
    check each of them."""
    return bool(backend.health_check_enabled and srv.check and not srv.resolve)


def _weights(servers: list[Server]) -> list[int]:
    """HAProxy's weights: 0 to 256, and 100 if there is none."""
    return [100 if srv.weight is None else max(0, min(256, srv.weight)) for srv in servers]


def _weight_params(servers: list[Server], lb: str | None) -> dict[int, str]:
    """Position in `servers` -> its `weight=` or `drain` parameter.

    Angie's weights are relative, so the ones of the backend are only divided
    by what they have in common. That matters for `hash … consistent`, which
    keeps 160 points per unit of weight.
    """
    weights = _weights(servers)
    if not any(weights):
        return {}  # nobody would serve the site
    # 0 means no new visitors. Like in HAProxy, sticky ones keep their server.
    # Angie has `drain` in stream{} as well.
    out = {i: "drain" for i, weight in enumerate(weights) if not weight}
    positive = {weight for weight in weights if weight}
    if len(positive) > 1 and "weight" not in _LB_REFUSES.get(_directive(lb or ""), ()):
        unit = math.gcd(*positive)
        out |= {i: f"weight={weight // unit}" for i, weight in enumerate(weights) if weight}
    return out


def _server_lines(backend: Backend, lb: str | None, *, stream: bool) -> list[str]:
    """`server` lines of a backend's upstream{} with the balancing method `lb`."""
    servers = list(backend.servers)
    if not servers:
        return ["# no servers configured"]
    refuses = _LB_REFUSES.get(_directive(lb or ""), frozenset())
    standby = [srv for srv in servers if srv.backup] if "backup" in refuses else []
    if len(standby) == len(servers):
        standby = []  # there is nothing they could stand in for
    lines = [
        # As an ordinary server it would get visitors all the time.
        f"# left out, \"{_directive(lb or '')}\" balancing has no backup servers: "
        f"{hostport(srv.address, srv.port)}"
        for srv in standby
    ]
    servers = [srv for srv in servers if srv not in standby]
    weights = _weight_params(servers, lb)
    for i, srv in enumerate(servers):
        lines.append(f"server {_server_params(srv, backend, weight=weights.get(i, ''), refuses=refuses, stream=stream)};")
    return lines


def _server_params(
    srv: Server,
    backend: Backend,
    *,
    weight: str = "",
    refuses: frozenset[str] = frozenset(),
    stream: bool = False,
) -> str:
    parts = [hostport(srv.address, srv.port)]
    if weight:
        parts.append(weight)
    if srv.maxconn:
        parts.append(f"max_conns={srv.maxconn}")
    if stream:
        # Only a failed connection counts here.
        if srv.check:
            parts.append(f"max_fails={srv.fall or 3} fail_timeout=30s")
    elif _agent_checks(backend, srv):
        # Only the health check takes the server out. Angie also counts slow
        # and failed responses (see proxy_next_upstream), so that visitors of
        # one broken page could take every server out.
        parts.append("max_fails=0")
    else:
        # A dead server has to be noticed here. _next_upstream_lines keeps
        # error responses out of this count.
        parts.append(f"max_fails={srv.fall or 3} fail_timeout=10s")
    if srv.backup and "backup" not in refuses:
        parts.append("backup")
    if (srv.slowstart or 0) > 0 and "slow_start" not in refuses:
        parts.append(f"slow_start={srv.slowstart}s")
    if srv.resolve:
        # OSS-Angie runtime DNS. The required shared zone is emitted in
        # every upstream; http{} always has a resolver and stream{} gets
        # one when any referenced TCP server asks for dynamic DNS. IP
        # literals simply parse statically even if this flag is set.
        parts.append("resolve")
    if backend.sticky_sessions and not stream:
        parts.append(f"sid={_sticky_sid(srv.name)}")
    # `maxqueue`, `agent_check`, `track`, `init_addr` have no OSS-Angie
    # equivalent — without `resolve`, the address still resolves at
    # config load, matching HAProxy's init-addr behavior.
    # http{} upstreams use xngin `peer-down`/`peer-up` at runtime (a static
    # `down` in config would prevent `peer-up` from lifting it); only the
    # others write probe-driven `down` flags into config. Not for a server that
    # is no longer checked: the agent reports its old state until it has the new
    # config, and health_sync would never take the flag away.
    if (stream or not upstream_allows_peer_control(backend)) \
            and backend.health_check_enabled and srv.check \
            and f"{backend.name}/{srv.name}" in _agent_down_servers():
        parts.append("down")
    return " ".join(parts)


def _balancing(backend: Backend, raw: list[str], *, stream: bool) -> tuple[str | None, list[str]]:
    """The backend's balancing method, and its raw options without theirs.

    A raw method replaces the one of the algorithm. As a second one, at the end
    of the block, it would switch off sticky sessions and connection reuse.
    """
    own = [line.rstrip(";") for line in raw if _directive(line) in _LB_REFUSES]
    if own:
        lb = own[-1]
        if _directive(lb) == "least_time":
            lb = _least_time(lb.split()[1:], stream=stream)
        return lb, [line for line in raw if _directive(line) not in _LB_REFUSES]
    lb = (_STREAM_LB_MAP if stream else _LB_MAP).get(backend.algorithm or "roundrobin")
    if lb == "random two least_conn" and len({w for w in _weights(backend.servers) if w}) > 1:
        # Of two idle servers it takes the second one it drew, which is mostly
        # the one with the smaller weight.
        lb = "random"
    return lb, raw


def _least_time(args: list[str], *, stream: bool) -> str:
    """`least_time` with only those arguments that Angie knows. The UI used to
    suggest `inflight`, which exists in the commercial nginx only."""
    metrics = ("first_byte", "last_byte", "connect") if stream else ("header", "last_byte")
    metric = next((arg for arg in args if arg in metrics), metrics[0])
    return " ".join(["least_time", metric, *(arg for arg in args if arg.startswith(("factor=", "account=")))])


def _next_upstream_lines(backend: Backend, ctx: _GenCtx) -> list[str]:
    """Retry conditions of a backend that has servers without a health check.

    Every HTTP code listed in `proxy_next_upstream` also counts towards
    `max_fails`, which is what notices a dead server there. One page that
    always fails would take healthy servers out, so the codes are dropped.
    """
    servers = list(backend.servers)
    if not any(_directive(line) == "server" for line in _render_angie_options(backend.haproxy_options)[1]):
        if all(_agent_checks(backend, srv) for srv in servers):
            return []
        if len(servers) == 1 and _is_ip_literal(servers[0].address):
            return []  # Angie never takes the only server out
    return _without_status_retries(ctx.next_upstream)


def _next_upstream(db: Session) -> str:
    """`proxy_next_upstream` at http{} level, "" if Angie's own default applies."""
    raw = raw_global_directives(db).get("proxy_next_upstream")
    if raw is not None:
        return raw
    return angie_tuning.knob_value(db, angie_tuning.KNOBS_BY_KEY["angie_proxy_next_upstream"]) or ""


def _without_status_retries(next_upstream: str) -> list[str]:
    """`proxy_next_upstream` without the codes that count as a failure, or
    nothing if there are none."""
    conditions = next_upstream.split()
    kept = [c for c in conditions if not re.fullmatch(r"http_(5\d\d|429)", c)]
    return [] if kept == conditions else [f"proxy_next_upstream  {' '.join(kept) or 'off'};"]


def _sticky_upstream_lines(backend: Backend) -> list[str]:
    """Render the backend's sticky affinity mode inside an HTTP upstream.

    Values originate in backend.options JSON. Service-layer validation rejects
    invalid new writes; this renderer also validates so pre-existing/legacy rows
    fail closed into a comment rather than emitting malformed Angie syntax.
    """
    opts = backend.options or {}
    try:
        validate_sticky_affinity(
            enabled=True,
            protocol=backend.protocol,
            cookie_name=backend.cookie_name,
            options=opts,
        )
    except ValueError as exc:
        return [f"# sticky affinity ignored: {_safe_token(str(exc))}"]

    mode = sticky_mode(opts) or "cookie"
    lines: list[str] = []

    if mode == "cookie":
        cookie = _safe_name(backend.cookie_name or "SERVERID")
        attrs: list[str] = []
        path = str(opts.get("sticky_cookie_path") or "").strip()
        domain = str(opts.get("sticky_cookie_domain") or "").strip()
        max_age = opts.get("sticky_cookie_max_age")
        samesite = str(opts.get("sticky_cookie_samesite") or "").strip().lower()
        if path:
            attrs.append(f"path={path}")
        if domain:
            attrs.append(f"domain={domain}")
        if max_age not in (None, ""):
            attrs.append(f"max-age={int(max_age)}")
        if samesite:
            attrs.append(f"samesite={samesite}")
        if _truthy(opts.get("sticky_cookie_httponly")):
            attrs.append("httponly")
        if _truthy(opts.get("sticky_cookie_secure")):
            attrs.append("secure")
        suffix = " " + " ".join(attrs) if attrs else ""
        lines.append(f"sticky cookie {cookie}{suffix};")

    elif mode == "route":
        sources = token_list(opts.get("sticky_route_sources"))
        lines.append("sticky route " + " ".join(sources) + ";")

    elif mode == "learn":
        zone = f"0cx_sticky_{_safe_name(backend.name)}"
        zone_size = str(opts.get("sticky_learn_zone_size") or "1m").strip()
        create = token_list(opts.get("sticky_learn_create"))
        lookup = token_list(opts.get("sticky_learn_lookup"))
        parts = [f"zone={zone}:{zone_size}"]
        parts += [f"create={token}" for token in create]
        parts += [f"lookup={token}" for token in lookup]
        if _truthy(opts.get("sticky_learn_header")):
            parts.append("header")
        if _truthy(opts.get("sticky_learn_norefresh")):
            parts.append("norefresh")
        timeout = str(opts.get("sticky_learn_timeout") or "").strip()
        if timeout:
            parts.append(f"timeout={timeout}")
        lines.append("sticky learn " + " ".join(parts) + ";")

    if _truthy(opts.get("sticky_strict")):
        lines.append("sticky_strict on;")
    secret = str(opts.get("sticky_secret") or "").strip()
    if secret:
        lines.append(f"sticky_secret {secret};")
    return lines


def _upstream_attempt_limit(backend: Backend) -> int:
    """Total upstream attempts represented by HAProxy's post-failure retries.

    HAProxy `retries=N` permits N retries after the initial attempt; Angie's
    `*_next_upstream_tries` caps total upstream tries including the first one.
    Invalid legacy values fail closed to one attempt rather than emitting an
    invalid directive.
    """
    try:
        retries = int(backend.retries if backend.retries is not None else 3)
    except (TypeError, ValueError):
        retries = 0
    return max(0, retries) + 1


def _backlog_opts(
    ctx: _GenCtx, addr: str, port: int | str, existing: list[str] | None = None,
) -> list[str]:
    """`backlog=N` for the first `listen` on an address:port, else nothing.

    The kernel clamps N to net.core.somaxconn, so the default (4096) is safe
    on hosts that never raised it; docker-compose raises somaxconn to 65535
    and nginx-family servers otherwise listen with backlog=511 regardless.
    """
    key = f"{addr}:{port}"
    if shares_wildcard_socket(addr, port, ctx.wildcard_ports):
        return []
    if any(o.split("=", 1)[0] == "backlog" for o in (existing or [])):
        ctx.listen_bound.add(key)
        return []
    if ctx.listen_backlog <= 0 or key in ctx.listen_bound:
        return []
    ctx.listen_bound.add(key)
    return [f"backlog={ctx.listen_backlog}"]


def _keepalive_connections(backend: Backend) -> int:
    """Idle connections that each worker keeps open to the backend.

    What does not fit is closed after every request, and each closed connection
    blocks a local port for a minute. With 32, busy sites ran out of ports.
    Together the workers keep no more than Max Connections allows, unless that
    leaves a worker with less than it always had. A node with more cores than
    this one runs more workers, and keeps more.
    """
    if backend.http_reuse == "never":
        return 0
    least, size = (128, 1024) if backend.http_reuse == "aggressive" else (32, 256)
    if backend.fcgi_app_id:
        return least  # an idle connection keeps a PHP process busy
    limits = [srv.maxconn for srv in backend.servers]
    if limits and all(limits):
        share = sum(limits) // angie_tuning.worker_count(object_session(backend))
        size = min(size, max(least, share), sum(limits))
    return size


def generate_upstream(backend: Backend) -> str:
    name = _safe_name(backend.name)
    lines: list[str] = []
    lb, raw = _balancing(backend, _render_angie_options(backend.haproxy_options)[1], stream=False)
    if lb:
        lines.append(f"{lb};")
    if backend.sticky_sessions:
        # HAProxy `cookie <name> insert` + per-server `cookie <srv>` parity,
        # extended to Angie's cookie/route/learn affinity modes. `sticky` must
        # follow the balancing-method directive.
        lines += _sticky_upstream_lines(backend)
    # Shared zone — required for the upstream to appear under
    # /status/http/upstreams (peer state, responses, health timers).
    lines.append(f"zone {name} 1m;")
    keepalive = _keepalive_connections(backend)
    if keepalive and not any(_directive(line) == "keepalive" for line in raw):
        lines.append(f"keepalive {keepalive};")
    lines += _server_lines(backend, lb, stream=False)
    lines += raw
    return _block(f"upstream {name}", "\n".join(lines))


def _http_listeners(db: Session) -> list[Listener]:
    """Enabled listeners that get an http{} server block. Protocol `tcp` wins
    over mode `http`: with both blocks, Angie cannot bind the port twice."""
    rows = db.query(Listener).filter(Listener.enabled.is_(True), Listener.mode == "http").all()
    left_out = unbindable(db)
    return [l for l in rows if not is_tcp_listener(l) and (l.id, False) not in left_out]


def _http_routed_backend_ids(db: Session) -> set[int]:
    """Backends that the http{} server blocks can send traffic to."""
    listeners = _http_listeners(db)
    rules = db.query(BackendRule).filter(BackendRule.enabled.is_(True)).all()
    listener_ids = {l.id for l in listeners}
    return ({l.default_backend_id for l in listeners}
            | {r.backend_id for r in rules if r.listener_id in listener_ids})


def generate_upstreams(db: Session) -> str:
    # http{} upstreams. A TCP-protocol backend normally lives in stream{} only
    # (see generate_stream_section), but an HTTP listener may use it too.
    routed = _http_routed_backend_ids(db)
    backends = [b for b in db.query(Backend).all() if (b.protocol or "http") != "tcp" or b.id in routed]
    return "\n\n".join(generate_upstream(b) for b in backends)


def generate_mcp_upstreams(db: Session) -> str:
    """Multi-replica MCP servers → one upstream{} per namespace + an
    internal listener on MCP_UPSTREAM_PORT (the mcp_upstreams frontend).

    `stick on req.hdr(Mcp-Session-Id)` → `hash $http_mcp_session_id
    consistent` (session affinity while the pool is stable — the old
    stick-table also tracked expiry, a documented difference).

    One location serves the whole pool, so these are per pool, not per URL:
    - Scheme: https as soon as one URL is https. An http endpoint cannot
      answer a TLS handshake, so it is left out of the pool.
    - verify_tls: on as soon as one https URL has it on.
    - Verified name: the host of the first https URL (the server's own, then
      its replicas'). Every endpoint needs a certificate valid for that name.
      Angie matches DNS names only, never IP SANs, so a pool to be verified
      needs a hostname there; replicas may still be addressed by IP.
    """
    from app.models.mcp import McpServerReplica
    from app.services.mcp_config import get_multi_replica_servers
    from app.services.mcp_url import mcp_pool

    multi = get_multi_replica_servers(db)
    if not multi:
        return ""

    out: list[str] = []
    locations: list[str] = []
    for server in multi:
        replicas = (
            db.query(McpServerReplica)
            .filter(McpServerReplica.server_id == server.id,
                    McpServerReplica.enabled.is_(True))
            .order_by(McpServerReplica.id)
            .all()
        )
        pool = mcp_pool(server, replicas)
        if not pool:
            if server.url:  # a stdio server has none, and needs no pool
                logger.warning("MCP server %s: replicas not used, invalid namespace or URLs", server.id)
            continue
        ns = _safe_name(server.namespace)
        up_lines = ["hash  $http_mcp_session_id  consistent;"]
        for m in pool:
            if not m.endpoint:  # never write the URL itself
                logger.warning("MCP server %s: %s left out, invalid URL", server.id, m.label)
                up_lines.append(f"# left out, invalid URL: {m.label}")
        endpoints = [(m.endpoint, m.verify_tls) for m in pool if m.endpoint]
        https_endpoints = [(e, v) for e, v in endpoints if e.scheme == "https"]
        scheme = "https" if https_endpoints else "http"
        for e, _ in endpoints:
            left_out = "" if e.scheme == scheme else "# left out, http URL in an https pool: "
            up_lines.append(f"{left_out}server {e.host}:{e.port};")
        upstream = f"{_MCP_REPLICAS_UPSTREAM_PREFIX}{ns}"
        out.append(_block(f"upstream {upstream}", "\n".join(up_lines)))
        verify = ""
        if any(v for _, v in https_endpoints):
            verify = "\n".join([
                "proxy_ssl_server_name  on;",
                f"proxy_ssl_name  {https_endpoints[0][0].host};",
                "proxy_ssl_verify  on;",
                # the default of 1 rejects chains with two intermediates
                "proxy_ssl_verify_depth  4;",
                f"proxy_ssl_trusted_certificate  {_nginx_string(settings.MCP_UPSTREAM_CA_FILE)};",
            ])
        # Without this line Host is the upstream's name. Replicas may
        # allow-list the one they have always received, so keep sending it.
        host = f"proxy_set_header  Host  mcp_up_{ns};\n"
        # Nothing checks the replicas, so error responses must not count.
        host += "".join(f"{line}\n" for line in _without_status_retries(_next_upstream(db)))
        locations += [
            _block(f"location = /mcp-up/{server.namespace}",
                   "rewrite  ^  /  break;\n"
                   f"proxy_pass  {scheme}://{upstream};\n" + host + verify),
            _block(f"location /mcp-up/{server.namespace}/",
                   f"rewrite  ^/mcp-up/{re.escape(server.namespace)}(/.*)$  $1  break;\n"
                   f"proxy_pass  {scheme}://{upstream};\n"
                   "proxy_read_timeout  300s;\n" + host + verify),
        ]

    listener = _block(
        "server",
        "\n".join([
            f"listen  {settings.MCP_UPSTREAM_PORT};",
            "# internal MCP-replica upstreams — container-network only",
            "location  /  { return 404; }",
        ] + locations))
    out.append(listener)
    return "\n\n".join(out)


def _mcp_gateway_enabled(db: Session) -> bool:
    """mcp_gateway_enabled setting — gates the upstream + /mcp routing emit."""
    return str(
        _get_setting(db, "mcp_gateway_enabled", str(settings.MCP_GATEWAY_ENABLED))
    ).lower() in ("true", "1", "yes")


def generate_mcp_gateway_upstream(db: Session) -> str:
    """`backend mcp_gateway` parity — the built-in mcp-gateway-rs target.

    Emitted whenever the feature flag is on (the old emit did the same —
    an unreferenced upstream is harmless) so protocol=mcp listeners and
    mcp_route_enabled opt-ins always have a valid proxy_pass target.
    """
    if not _mcp_gateway_enabled(db):
        return ""
    return _block(f"upstream {_MCP_GATEWAY_UPSTREAM}", "\n".join([
        *_own_service_lines(f"{settings.MCP_GATEWAY_RS_INTERNAL_HOST}:{settings.MCP_GATEWAY_RS_INTERNAL_PORT}"),
        f"zone  {_MCP_GATEWAY_UPSTREAM} 1m;",
        "keepalive  32;",
    ]))


def _mcp_gateway_proxy_body(ctx: _GenCtx) -> str:
    """Location body for /mcp + OAuth discovery → mcp-gateway-rs.

    Streamable-HTTP + SSE need HTTP/1.1, no response buffering, and a
    long read timeout. Host/X-Forwarded-Proto feed the gateway's OAuth
    protected-resource metadata (it builds the resource URL from them).
    The gateway believes X-Forwarded-* from here, so none of them may be the
    client's own: it checks Web Bot Auth signatures against the host.

    It sets no `xngin_var` of its own, so Angie hands it the server's list.
    """
    return "\n".join([
        f"proxy_pass  http://{_MCP_GATEWAY_UPSTREAM};",
        "proxy_http_version  1.1;",
        'proxy_set_header  Connection  "";',
        "proxy_set_header  Host  $host;",
        "proxy_set_header  X-Forwarded-Host  $host;",
        "proxy_set_header  X-Real-IP  $remote_addr;",
        "proxy_set_header  X-Forwarded-For  $proxy_add_x_forwarded_for;",
        "proxy_set_header  X-Forwarded-Proto  $cx_scheme;",
        "proxy_buffering  off;",
        "proxy_read_timeout  300s;",
        "proxy_send_timeout  300s;",
    ] + ctx.location_real_ip + ctx.mcp_vars)


# ------------------------------------------------------------------
# Backend rules → priority-ordered rewrite-phase routing
# ------------------------------------------------------------------

_RULE_CI_TYPES = {"path", "host", "hdr", "cookie", "url_param"}


def _if_regex(pattern: str) -> str:
    """Quote a regex for Angie's rewrite `if`; quoted regexes may contain
    whitespace, semicolons and braces. Newlines are rejected rather than
    allowed to alter the config shape."""
    if re.search(r"[\r\n]", pattern):
        raise ValueError("backend-rule regex must not contain newlines")
    return _nginx_string(pattern)


def _rule_condition_dicts(rule: BackendRule) -> list[dict]:
    """Primary + additional conditions as dicts, validated fail-closed."""
    from app.services.backends import validate_backend_rule_data

    data = {
        "condition_type": rule.condition_type,
        "condition_name": rule.condition_name,
        "operator": rule.operator,
        "value": rule.value,
        "conditions": rule.conditions or [],
    }
    try:
        validate_backend_rule_data(data)
    except ValueError as exc:
        raise ValueError(f"backend rule {rule.id} ({rule.name or 'unnamed'}): {exc}") from None
    primary = {k: data[k] for k in ("condition_type", "condition_name", "operator", "value")}
    return [primary] + [dict(c) for c in (rule.conditions or [])]


def _operator_regex(cond: dict) -> str | None:
    """Compile one non-found operator to an unanchored nginx regex."""
    op = cond.get("operator") or "beg"
    raw = str(cond.get("value") or "")
    lit = re.escape(raw)
    if op == "beg":
        return "^" + lit
    if op == "end":
        return lit + "$"
    if op == "sub":
        return lit
    if op == "eq":
        return "^" + lit + "$"
    if op == "dir":
        # HAProxy subdir matching: a slash-delimited component sequence may
        # occur anywhere in the sample. Users commonly include the boundary
        # slashes in the value; they are match delimiters here, not literals.
        component = raw.strip("/")
        if not component:
            raise ValueError("dir requires a non-empty path component value")
        lit = re.escape(component)
        return f"(^|/){lit}(/|$)"
    if op == "reg":
        return raw
    if op == "len":
        return "^.{" + str(int(raw)) + "}$"
    if op == "found":
        return None
    raise ValueError(f"unsupported backend-rule operator '{op}'")


def _source_network(cond: dict) -> str | None:
    """The network that a `src` condition names, None if it is about the text of
    the address or another type."""
    op = cond.get("operator") or "beg"
    value = str(cond.get("value") or "").strip()
    if cond.get("condition_type") != "src" or op in {"found", "len", "reg"} or (op != "eq" and "/" not in value):
        return None
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None


def _source_network_var(network: str) -> str:
    return "$cx_src_" + re.sub(r"[^0-9a-f]", "_", network)


def _emit_source_networks(conds: list[dict]) -> list[str]:
    """http-level `geo` blocks for the networks that backend rules name."""
    return [
        _block(f"geo {_source_network_var(network)}", f"default  0;\n{network}  1;")
        for network in filter(None, map(_source_network, conds))
    ]


def _set_if_positive(lines: list[str], var: str, pattern: str, bit_var: str,
                     case_insensitive: bool) -> None:
    op = "~*" if case_insensitive else "~"
    lines.append(_block(
        f"if ({var} {op} {_if_regex(pattern)})",
        f"set  {bit_var} 1;",
    ))


def _emit_condition_bit(cond: dict, bit_var: str, value_var: str,
                        presence_var: str) -> list[str]:
    """Emit rewrite-phase instructions that reduce one condition to 0/1."""
    ctype = cond.get("condition_type") or "path"
    op = cond.get("operator") or "beg"
    ci = ctype in _RULE_CI_TYPES
    lines = [f"set  {bit_var} 0;"]

    if network := _source_network(cond):
        lines.append(_block(f"if ({_source_network_var(network)})", f"set  {bit_var} 1;"))
        return lines
    if ctype in {"cookie", "url_param"}:
        name = re.escape(str(cond.get("condition_name") or ""))
        if ctype == "cookie":
            source = "$http_cookie"
            extract = rf"(?:^|;\s*){name}(?:=([^;]*)|(?=;|$))"
        else:
            source = "$args"
            # HAProxy urlp accepts both '&' and ';' separators; a bare key is
            # a present parameter whose value is the empty string.
            extract = rf"(?:^|[&;]){name}(?:=([^&;]*)|(?=[&;]|$))"
        lines.append(f"set  {presence_var} 0;")
        lines.append(f'set  {value_var} "";')
        lines.append(_block(
            f"if ({source} ~ {_if_regex(extract)})",
            f"set  {presence_var} 1;\nset  {value_var} $1;",
        ))
        if op == "found":
            lines.append(_block(
                f"if ({presence_var} = 1)",
                f"set  {bit_var} 1;",
            ))
            return lines
        sample = value_var
    else:
        sample = {
            "path": "$uri",
            # The host that picked the server block and that the policy agent
            # sees: lowercase, without a port. The Host header can name another
            # one when the request line has a full URL.
            "host": "$http_host" if _needs_host_header(cond) else "$host",
            "src": "$remote_addr",
        }.get(ctype)
        if sample is None:  # hdr
            hdr = str(cond.get("condition_name") or "").lower().replace("-", "_")
            hdr = re.sub(r"[^a-z0-9_]", "_", hdr)
            sample = "$http_" + hdr
        if op == "found":
            if ctype in {"path", "src"}:
                # These samples exist for every HTTP request Angie routes.
                lines.append(f"set  {bit_var} 1;")
            else:
                # nginx collapses absent and empty headers before the rewrite
                # module can inspect them. Match non-empty exactly and document
                # the residual empty-present edge in the parity contract.
                _set_if_positive(lines, sample, "^.", bit_var, False)
            return lines

    pattern = _operator_regex(cond)
    if pattern is None:
        raise ValueError(f"unsupported backend-rule operator '{op}'")
    _set_if_positive(lines, sample, pattern, bit_var, ci)
    return lines


def _truth_table_regex(joins: list[str], count: int, prefix: str = "") -> str:
    """Fixed-width bit assignments satisfying HAProxy condition precedence.

    HAProxy treats juxtaposition/AND as binding tighter than OR. The UI stores
    joins between adjacent atoms, so A and B or C means (A and B) or C.
    """
    matches: list[str] = []
    for bits in itertools.product("01", repeat=count):
        values = [bit == "1" for bit in bits]
        terms = [values[0]]
        for join, value in zip(joins, values[1:]):
            if join == "or":
                terms.append(value)
            else:
                terms[-1] = terms[-1] and value
        if any(terms):
            matches.append("".join(bits))
    return "^(?:" + "|".join(prefix + bits for bits in matches) + ")$"


# Angie finds the server block of a host in a hash, but checks the backend rules
# of that block one by one on every request. So each host that a rule or a
# certificate names gets a block with only the rules that can still match there.

_HOST_NAME_RE = re.compile(r"(?=.{1,253}$)[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9_-]+)*")
_HOST_PORT_RE = re.compile(r":\d+$")

# Every such block repeats the rules without a host. An `if` or a `location`
# takes about 15 KB of memory in Angie and a server block three times that, so
# the blocks of a listener may use 150 MB, and 240 KB more for each host.
_SERVER_COST = 3
_SITES_COST = 10_000
_SITES_COST_PER_HOST = 16


class _Route(NamedTuple):
    """A backend rule in one server block."""

    rule: BackendRule
    # What is left to check on each request. Nothing: the rule takes them all.
    conds: list[dict]


class _Site(NamedTuple):
    """One server block of a listener."""

    names: list[str]  # hosts, and `*.suffix` for the hosts below it
    cert_group: int
    routes: list[_Route]
    whole_host_rules: dict[int, BackendRule]


def _host_operand(cond: dict) -> tuple[str, str] | None:
    """(operator, lowercase value) of a `host` condition, None for other types."""
    if (cond.get("condition_type") or "path") != "host":
        return None
    return cond.get("operator") or "beg", str(cond.get("value") or "").lower()


def _needs_host_header(cond: dict) -> bool:
    """Whether a `host` condition is about the port or the header itself."""
    op, value = _host_operand(cond) or ("", "")
    return op == "found" or ":" in value.replace("(?:", "")


def _condition_names(cond: dict) -> list[str]:
    """Server names for the hosts that a condition names."""
    op, value = _host_operand(cond) or ("", "")
    if op == "eq":
        names = [_HOST_PORT_RE.sub("", value)]
    elif op == "end":
        names = ["*" + value] if value.startswith(".") else [value, "*." + value]
    else:
        names = []
    return [n for n in names if _HOST_NAME_RE.fullmatch(n.removeprefix("*."))]


def _host_condition(cond: dict, name: str, names: dict[str, int], any_depth: bool) -> bool | None:
    """Whether a condition holds for every host in the server block of `name`.

    `name` is a host, `*.suffix`, or "" for the default block, which gets the
    hosts that no other block has. None: it depends on the request.
    """
    op, value = _host_operand(cond) or ("", "")
    if op == "found":
        return True if name else None
    if op == "eq":
        host = _HOST_PORT_RE.sub("", value)
        if host not in names:
            return None
        return False if host != name else True if host == value else None
    if op not in {"beg", "end", "sub", "dir", "len"} or ":" in value:
        return None
    if name and not name.startswith("*."):
        return {
            "beg": name.startswith(value),
            "end": name.endswith(value),
            "sub": value in name,
            "dir": name == value.strip("/"),
            "len": str(len(name)) == value,
        }[op]
    suffix = name[1:]
    if suffix and op in {"end", "sub"} and (suffix.endswith(value) if op == "end" else value in suffix):
        return True
    if op == "end" and suffix and not value.endswith(suffix):
        return False
    # Hosts with a longer suffix go to the block of that suffix.
    return False if op == "end" and any_depth and "*" + value in names else None


def _rule_parts(conds: list[dict]) -> list[list[dict]]:
    """Conditions of a backend rule, split at each "or" ("and" binds tighter)."""
    parts: list[list[dict]] = [[]]
    for idx, cond in enumerate(conds):
        if idx and cond.get("join") == "or":
            parts.append([])
        parts[-1].append(cond)
    return parts


def _site_routes(
    rules: list[tuple[BackendRule, list[list[dict]]]], name: str, names: dict[str, int], any_depth: bool,
) -> list[_Route]:
    """The backend rules that can match in the server block of `name`."""
    routes: list[_Route] = []
    for rule, parts in rules:
        left: list[dict] = []
        for part in parts:
            known = [_host_condition(cond, name, names, any_depth) for cond in part]
            if False in known:
                continue
            unknown = [cond for cond, value in zip(part, known) if value is None]
            if not unknown:
                return [*routes, _Route(rule, [])]
            left += [{**cond, "join": "and" if idx else "or"} for idx, cond in enumerate(unknown)]
        if left:
            routes.append(_Route(rule, left))
    return routes


def _listener_sites(
    rules: list[tuple[BackendRule, list[dict]]],
    cert_groups: list[tuple[list[str], list[tuple[str, str]]]],
    default_backend_id: int | None,
    shared_cost: int,
) -> list[_Site]:
    """The server blocks of a listener, the default one first.

    Hosts that need the same certificate and the same rules share a block.
    `shared_cost` is the number of `if` and `location` blocks that every
    server block repeats besides its rules.
    """
    # A wildcard name stands for one label in a certificate, but for any number
    # in a rule. A listener with several certificates only has the first kind.
    any_depth = len(cert_groups) <= 1
    names = {san: idx for idx, (sans, _) in enumerate(cert_groups) for san in sans}
    for _, conds in rules:
        for name in (name for cond in conds for name in _condition_names(cond)):
            if name not in names and (any_depth or not name.startswith("*.")):
                names[name] = next((
                    idx for idx, (sans, _) in enumerate(cert_groups)
                    if any(_sni_name_covers(san, name) for san in sans)
                ), 0)

    # A rule that needs one of a few hosts only matters in their blocks.
    relevant: dict[str, list[tuple[BackendRule, list[list[dict]]]]] = {"": [], **{name: [] for name in names}}
    for rule, conds in rules:
        parts = _rule_parts(conds)
        needed = [
            next((
                host for cond in part if (_host_operand(cond) or ("",))[0] == "eq"
                for host in _condition_names(cond)
            ), None)
            for part in parts
        ]
        for name in relevant if None in needed else dict.fromkeys(needed):
            relevant[name].append((rule, parts))

    sites: dict[tuple, _Site] = {}
    for name in relevant:
        cert_group = names.get(name, 0)
        routes = _site_routes(relevant[name], name, names, any_depth)
        last = routes[-1].rule if routes and not routes[-1].conds else None
        checks = [(route.rule.backend_id, repr(route.conds)) for route in routes if route.conds]
        key = (cert_group, repr(checks), last.backend_id if last else default_backend_id)
        site = sites.setdefault(key, _Site([], cert_group, routes, {}))
        if name:
            site.names.append(name)
        if last:
            site.whole_host_rules[last.id] = last

    def cost(blocks: list[_Site]) -> int:
        return sum(
            _SERVER_COST + shared_cost + sum(len(route.conds) + 2 for route in site.routes)
            for site in blocks
        )

    result = list(sites.values())
    if cost(result) > _SITES_COST + _SITES_COST_PER_HOST * len(names):
        # Check all rules in one block for each certificate instead.
        every = [_Route(rule, conds) for rule, conds in rules]
        fewer = [
            _Site(list(sans), idx, every, {})
            for idx, (sans, _) in enumerate(cert_groups or [([], [])])
        ]
        if cost(fewer) < cost(result):
            return fewer
    return result


def _site_of_host(host: str, sites: list[_Site], any_depth: bool) -> _Site:
    """The server block that gets the requests for one host."""
    by_name = {name: site for site in sites for name in site.names}
    labels = host.split(".")
    parents = ["*." + ".".join(labels[idx:]) for idx in range(1, len(labels))]
    for name in [host, *(parents if any_depth else parents[:1])]:
        if name in by_name:
            return by_name[name]
    return sites[0]


def _backend_rule_comment(rule: BackendRule) -> str:
    return f"# backend rule {int(rule.id)}: {_safe_token(rule.name or 'unnamed')}"


def _emit_backend_rule_route(route: _Route, internal_guard: bool = False) -> list[str]:
    """Server rewrite-phase lines for one first-match-wins backend rule."""
    conds = route.conds
    rid = int(route.rule.id)
    lines: list[str] = [_backend_rule_comment(route.rule)]
    bit_vars: list[str] = []
    for idx, cond in enumerate(conds):
        bit = f"$cx_br{rid}_c{idx}"
        val = f"$cx_br{rid}_v{idx}"
        present = f"$cx_br{rid}_p{idx}"
        lines += _emit_condition_bit(cond, bit, val, present)
        bit_vars.append(bit)
    concat = "".join("${" + var[1:] + "}" for var in bit_vars)
    if internal_guard:
        # Leading zero means this is not one of the proxy's own endpoints
        # (ACME/CAPTCHA/Page Protect/MCP). Those endpoints retain their
        # HAProxy ordering and fall through to normal location selection.
        concat = "${cx_internal_path}" + concat
    bits = f"$cx_br{rid}_bits"
    lines.append(f'set  {bits}  "{concat}";')
    joins = [str(c.get("join") or "and") for c in conds[1:]]
    pattern = _truth_table_regex(joins, len(conds), prefix="0" if internal_guard else "")
    lines.append(_block(
        f"if ({bits} ~ {_if_regex(pattern)})",
        f"goto  @cx_br_{rid};",
    ))
    return lines


def _routing_has_src_condition(rules: list[BackendRule]) -> bool:
    for rule in rules:
        if (rule.condition_type or "path") == "src":
            return True
        if any((c or {}).get("condition_type") == "src" for c in (rule.conditions or [])):
            return True
    return False


def _emit_server_real_ip(
    listener: Listener,
    rules: list[BackendRule],
    ctx: _GenCtx,
    db: Session,
) -> list[str]:
    """What the server blocks say about the address of the visitor.

    The PROXY protocol gives it for all requests. But Angie looks for it only
    once: where a backend restores it from a header, only the locations of the
    others can use the PROXY protocol.

    One uniform restore_client_ip config moves here when src routing depends on
    it. Mixed per-backend settings cannot be represented before route selection
    and are rejected rather than silently wrong."""
    ctx.server_realip_active = False
    ctx.location_real_ip = []
    backend_ids = {r.backend_id for r in rules if r.backend_id}
    if listener.default_backend_id:
        backend_ids.add(listener.default_backend_id)
    backends = [ctx.backends[bid] for bid in backend_ids if bid in ctx.backends]
    restoring = [b for b in backends if getattr(b, "restore_client_ip", False)]
    if listener.proxy_protocol:
        real_ip = ["real_ip_header  proxy_protocol;", *_emit_proxy_protocol_sources(db)]
        if not restoring:
            return real_ip
        ctx.location_real_ip = real_ip
    if not restoring or not _routing_has_src_condition(rules):
        return []
    if len(restoring) != len(backends):
        raise ValueError(
            f"listener '{listener.name}': src routing rules cannot be combined with mixed "
            "restore_client_ip backends because Angie applies real_ip before backend selection"
        )
    headers = {(b.client_ip_header or "X-Forwarded-For").lower() for b in restoring}
    if len(headers) != 1:
        raise ValueError(
            f"listener '{listener.name}': src routing rules require all restore_client_ip "
            "backends to use the same client_ip_header"
        )
    ctx.server_realip_active = True
    return ["# restore_client_ip must precede rewrite-phase src routing"] + _emit_real_ip(restoring[0], db)


def _emit_upstream_tls_profile(backend: Backend, db: Session, context: str) -> list[str]:
    """Backend-canonical upstream TLS → proxy_ssl_* directives.

    context is "http" or "stream". HTTP selects TLS through the https://
    proxy_pass scheme; stream needs the explicit proxy_ssl directive.
    """
    from app.models.proxy import Certificate
    from app.services.upstream_tls import (
        normalize_alpn,
        upstream_client_certificate_paths,
        validate_upstream_tls_profile,
    )

    validate_upstream_tls_profile(db, backend)
    if not backend.upstream_tls_enabled:
        return []

    lines: list[str] = []
    if context == "stream":
        lines.append("proxy_ssl  on;")
    sni = _safe_token((backend.upstream_tls_sni or "").strip())
    if not sni and context == "http":
        # Without a name, a server with several sites shows the certificate of
        # another one, or refuses. Angie leaves a port out, and sends no name
        # for an address.
        sni = _map_quote(backend.host_header) if backend.host_header else "$host"
    if sni:
        lines.append("proxy_ssl_server_name  on;")
        lines.append(f"proxy_ssl_name  {sni};")
    if (backend.upstream_tls_verify or "none") == "required":
        ca = db.get(Certificate, backend.upstream_tls_ca_certificate_id)
        lines.append("proxy_ssl_verify  on;")
        lines.append(f"proxy_ssl_trusted_certificate  {ca.cert_path};")
    if backend.upstream_tls_ciphers:
        ciphers = validate_openssl_cipher_list(backend.upstream_tls_ciphers)
        lines.append(f'proxy_ssl_ciphers  "{ciphers}";')
    if backend.upstream_tls_client_certificate_id:
        client = db.get(Certificate, backend.upstream_tls_client_certificate_id)
        cert_path, key_path = upstream_client_certificate_paths(client)
        lines.append(f"proxy_ssl_certificate  {cert_path};")
        lines.append(f"proxy_ssl_certificate_key  {key_path};")
    alpn = normalize_alpn(backend.upstream_tls_alpn)
    if alpn and context == "stream":
        lines.append(f"proxy_ssl_alpn  {alpn};")
    return lines


# A WebSocket starts as a GET that asks to upgrade its connection. Only this
# protocol is passed on: after another one, such as h2c, more requests could
# follow that nobody checks. For all other requests both are empty, so neither
# header is sent and the connection to the backend is used again.
_WEBSOCKET_MAPS = """map "$server_protocol $http_upgrade" $cx_upgrade {
    "HTTP/1.1 websocket"  websocket;
}
map $cx_upgrade $cx_connection {
    websocket  upgrade;
}"""


def _proxy_module(backend: Backend) -> str:
    """The Angie module that talks to the backend: how its directives start."""
    if backend.fcgi_app:
        return "fastcgi"
    return "grpc" if backend.protocol == "grpc" else "proxy"


def _in_module(line: str, module: str) -> str:
    """A `proxy_…` line of a location body as the backend's module has it."""
    if module == "fastcgi" and line.startswith("proxy_set_header"):
        # FastCGI servers get the request headers as params. This one replaces
        # the header that the visitor sent. As elsewhere, none is sent if it is
        # empty, which the variable of a rule with a condition can be.
        _, name, value = line.split(None, 2)
        return f"fastcgi_param  HTTP_{name.upper().replace('-', '_')}  {value.removesuffix(';')} if_not_empty;"
    return re.sub(r"^proxy_", f"{module}_", line)


def _upstream_pass_body(backend: Backend, ctx: _GenCtx, db: Session) -> str:
    """Upstream pass body of a proxy location.

    Includes the pass itself, TLS profile, request headers, real-IP, and
    listener vars. For FastCGI and gRPC, `_location_proxy_body` still has to put
    the lines through `_in_module`.
    """
    module = _proxy_module(backend)
    # Upstream TLS is backend-canonical. `proxy_ssl` doesn't exist in
    # the http module; https:// on proxy_pass selects it and proxy_ssl_*
    # directives tune the upstream handshake.
    scheme = ("grpc" if module == "grpc" else "http") + ("s" if backend.upstream_tls_enabled else "")
    if module == "fastcgi":
        lines = _fcgi_location_body(backend, backend.fcgi_app)
    else:
        lines = [
            f"proxy_pass  {scheme}://{_safe_name(backend.name)};",
            *(["proxy_http_version  1.1;"] if module == "proxy" else []),
            f"proxy_next_upstream_tries  {_upstream_attempt_limit(backend)};",
            *_next_upstream_lines(backend, ctx),
            *_emit_upstream_tls_profile(backend, db, "http"),
        ]
    lines += _silence_lines(backend, module, db)
    if backend.host_header:
        lines.append(f'proxy_set_header  Host  {_map_quote(backend.host_header)};')
    elif module != "fastcgi":  # which gets it unchanged, with the port
        lines.append('proxy_set_header  Host  $host;')
    if module == "proxy":
        lines += [
            "proxy_set_header  Upgrade  $cx_upgrade;",
            "proxy_set_header  Connection  $cx_connection;",
        ]
    lines += [
        'proxy_set_header  X-Real-IP  $remote_addr;',
        'proxy_set_header  X-Forwarded-For  $proxy_add_x_forwarded_for;',
        'proxy_set_header  X-Forwarded-Proto  $cx_scheme;',
        # backend attribution for the agent (resp transforms, profile
        # rates) — surfaces in every NOTIFY's vars KVL.
        f'xngin_var  backend_id  "{backend.id}";',
    ] + ctx.cur_listener_vars
    if not ctx.server_realip_active:
        lines += _emit_real_ip(backend, db) or ctx.location_real_ip
    return "\n".join(lines)


def _location_proxy_body(backend: Backend, ctx: _GenCtx, db: Session) -> str:
    module = _proxy_module(backend)
    lines = _site_location_lines(backend, ctx) + _upstream_pass_body(backend, ctx, db).splitlines()
    if module == "proxy":
        lines += _emit_cache_location(backend, ctx)
        lines += _emit_webp_location(backend)
    if module != "grpc":
        lines += _emit_compression_location(backend)
    if any(_directive(line) == "metric" for line in lines):
        lines += ctx.raw_metrics
    lines = _with_request_header_rules(lines, backend, db, ctx)
    if module != "proxy":
        lines = [_in_module(line, module) for line in lines]
    return _with_server_add_headers("\n".join(lines), ctx)


def _with_server_add_headers(body: str, ctx: _GenCtx) -> str:
    """add_header inherits all-or-nothing: a location with any add_header
    of its own drops every server-level one (response-header rules,
    Server-Timing), so those are repeated in that location."""
    lines = body.splitlines()
    if not ctx.server_add_headers or not any(l.startswith("add_header") for l in lines):
        return body
    return "\n".join(lines + [h for h in ctx.server_add_headers if h not in lines])


def _angie_time(ms: int) -> str:
    for size, unit in ((3_600_000, "h"), (60_000, "m"), (1000, "s")):
        if ms % size == 0:
            return f"{ms // size}{unit}"
    return f"{ms}ms"


def _silence_lines(backend: Backend, module: str, db: Session) -> list[str]:
    """How long a backend may say nothing, where the usual times are too short:
    for gRPC, and where `timeout_tunnel` allows more.

    That is meant for WebSockets, streams of events and slow answers. Angie
    cannot tell them from pages here, so it counts for the whole backend, and
    only if it is longer. A short one from HAProxy never applied to pages.
    """
    own = backend.timeout_tunnel or 0
    lines, names = [], ("proxy_read_timeout", "proxy_send_timeout")
    if module == "grpc":
        # A call can stay open and silent for as long as its server wants. Its
        # client may be silent for longer than usual only if the backend says
        # so: with calls that never end, anyone could use up the connections of
        # all sites.
        lines = [f"{name}  {_angie_time(max(own, 3_600_000))};" for name in names]
        names = ("client_body_timeout",)
    if own <= 0:
        return lines
    raw = raw_global_directives(db)
    for name in names:
        usual = raw.get(name) or angie_tuning.knob_value(db, angie_tuning.KNOBS_BY_KEY[f"angie_{name}"]) or "60s"
        if own > angie_tuning.duration_ms(usual):
            lines.append(f"{name}  {_angie_time(own)};")
    return lines


def _fcgi_location_body(backend: Backend, app) -> list[str]:
    """fcgi-app → fastcgi_pass + fastcgi_param block.

    HAProxy's fcgi-app carries docroot/index/path-info/set-param —
    nginx maps: DOCUMENT_ROOT + SCRIPT_FILENAME, fastcgi_index,
    fastcgi_split_path_info for PATH_INFO, then user params.
    keep_conn → fastcgi_keep_conn; mpxs/max_reqs have no nginx
    equivalent and are not emitted."""
    lines = [
        f"fastcgi_pass  {_safe_name(backend.name)};",
        f"fastcgi_next_upstream_tries  {_upstream_attempt_limit(backend)};",
        "include       /etc/angie/fastcgi_params;",
        "fastcgi_param  SCRIPT_FILENAME  $document_root$fastcgi_script_name;",
        # Again, and the last one counts: Angie's own say how the load balancer
        # connects, and PHP builds its links from them.
        "fastcgi_param  REQUEST_SCHEME  $cx_scheme;",
        "fastcgi_param  HTTPS  $cx_https if_not_empty;",
    ]
    if app.docroot:
        # $document_root, also in Angie's own fastcgi_params
        lines.append(f"root  {_map_quote(app.docroot)};")
    if app.index:
        lines.append(f"fastcgi_index  {_safe_token(app.index)};")
    if app.path_info:
        # The regex splits the URI into the script and the path-info.
        split = path_info_regex(app.path_info)
        if split:
            lines.append(f"fastcgi_split_path_info  {_nginx_string(split)};")
            lines.append('fastcgi_param  PATH_INFO  $fastcgi_path_info;')
            lines.append('fastcgi_param  PATH_TRANSLATED  $document_root$fastcgi_path_info;')
        else:
            lines.append("# Path Info Regex left out: it needs two groups, for the script and the path-info")
    if app.keep_conn:
        lines.append("fastcgi_keep_conn  on;")
    for p in app.params or []:
        if not p.get("enabled", True):
            continue
        name = _safe_token(p.get("name") or "").upper()
        value = _safe_regex(p.get("value") or "")
        if name:
            lines.append(f"fastcgi_param  {name}  {_map_quote(value)};")
    return lines


# Where a load balancer in front of coreX usually has its address.
_PRIVATE_NETWORKS = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128",
)


def _trusted_networks(db: Session) -> tuple[list[str], list[str]]:
    """What the `restore_client_ip_trusted_network_list` Security Lists contain,
    and a comment for each list that cannot be read."""
    networks: list[str] = []
    comments: list[str] = []
    try:
        from app.models.security import NetworkList
        from app.services.security_lists import safe_filename

        raw = _get_setting(db, "restore_client_ip_trusted_network_list")
        for name in [n.strip() for n in str(raw or "").split(",") if n.strip()]:
            if not db.query(NetworkList).filter(NetworkList.name == name).first():
                continue
            path = os.path.abspath(
                os.path.join(settings.SECURITY_LISTS_DIR, "network",
                             safe_filename(name) + ".lst"))
            try:
                for cidr in Path(path).read_text().splitlines():
                    cidr = cidr.split("#", 1)[0].strip()
                    if cidr:
                        networks.append(cidr)
            except OSError:
                comments.append(f"# trusted list file missing: {path}")
    except Exception:
        comments.append("# trusted lists unreadable")
    return list(dict.fromkeys(networks)), comments


def _proxy_networks(db: Session) -> list[str]:
    """Who may say where a visitor comes from in a PROXY protocol header, and
    with which scheme in X-Forwarded-Proto. Without lists that is a private
    network, never everybody: anyone can send these."""
    return _trusted_networks(db)[0] or list(_PRIVATE_NETWORKS)


def _emit_proxy_protocol_sources(db: Session) -> list[str]:
    return [f"set_real_ip_from  {network};" for network in _proxy_networks(db)]


def _emit_visitor_scheme(db: Session) -> str:
    """$cx_scheme: http or https, as the visitor sees it. That is not $scheme
    behind a load balancer that ends TLS."""
    networks = "\n".join(f"{network}  1;" for network in _proxy_networks(db))
    return "\n".join([
        _block("geo $realip_remote_addr $cx_from_proxy", f"default  0;\n{networks}"),
        _block('map "$cx_from_proxy $http_x_forwarded_proto" $cx_scheme',
               'default    $scheme;\n"1 https"  https;\n"1 http"   http;'),
        # As $https: empty without TLS.
        _block("map $cx_scheme $cx_https", "https  on;"),
    ])


def _emit_real_ip(backend: Backend, db: Session, header: str | None = None) -> list[str]:
    """CDN restore_client_ip → real_ip module.

    HAProxy read the FIRST XFF entry (req.hdr_ip(hdr,1)); nginx's
    `real_ip_recursive on` takes the last UNTRUSTED entry — equivalent
    once the trusted lists cover the CDN edges (the only sane config
    for either). Trusted networks come from the same
    ``restore_client_ip_trusted_network_list`` Security Lists the
    HAProxy ACL read; ungated (no lists) → wildcard trusted sources,
    matching the ungated set-src exposure documented in the UI."""
    if not getattr(backend, "restore_client_ip", False):
        return []
    hdr = _safe_token(header or getattr(backend, "client_ip_header", None) or "X-Forwarded-For")
    networks, comments = _trusted_networks(db)
    out = [
        f"real_ip_header  {hdr};",
        "real_ip_recursive  on;",
        *(f"set_real_ip_from  {network};" for network in networks),
        *comments,
    ]
    if not networks:
        # nginx's real_ip module changes nothing until at least one trusted
        # source exists. HAProxy's ungated set-src trusted every sender, so
        # preserve that explicit compatibility contract instead of silently
        # disabling restoration when no trusted network list is configured.
        out += [
            "# no trusted network list configured — matching HAProxy's ungated set-src",
            "set_real_ip_from  0.0.0.0/0;",
            "set_real_ip_from  ::/0;",
        ]
    return out


# ------------------------------------------------------------------
# Per-generation flags — DB settings resolved once in generate_config
# ------------------------------------------------------------------

class _GenCtx:
    """Feature toggles + precomputed lookup tables for one generation."""

    def __init__(self, db: Session):
        self.backends = {b.id: b for b in db.query(Backend).all()}
        # A backend switched to TCP keeps its cache config, but has no cache.
        self.cache_configs = {
            cc.backend_id: cc
            for cc in db.query(CacheConfig).all()
            if (be := self.backends.get(cc.backend_id)) and be.protocol != "tcp"
        }
        self.cache_zones: set[str] = set()
        for cc in self.cache_configs.values():
            be = self.backends.get(cc.backend_id)
            if be and (cc.haproxy_enabled or cc.disk_cache_enabled):
                self.cache_zones.add(_cache_zone(be.name))
        # http-context `map` blocks collected while server blocks
        # generate (rewrite guards, conditional header values) —
        # emitted in generate_http_section before the servers.
        self.http_maps: list[str] = []
        self.err_codes: set[tuple[int, int]] = set()
        # Server-Timing: metrics flag + beacon-trust (cxid) — same
        # sources haproxy.py resolved.
        self.server_timing_metrics = _truthy(
            _get_setting(db, "server_timing_metrics_enabled",
                         settings.SERVER_TIMING_METRICS_ENABLED))
        # `xngin_var` follows nginx merge semantics — a location that
        # sets ANY xngin_var replaces the server-level list wholesale.
        # Every proxy location therefore re-emits this list (filled
        # per listener by generate_server_block) alongside backend_id.
        self.cur_listener_vars: list[str] = []
        # The same list for the MCP route, if that must not inherit it: a raw
        # option adds variables to the server that no location has had so far.
        self.mcp_vars: list[str] = []
        # Response pages of the listener being generated: the name of each file
        # without its suffix, and its content type.
        self.cur_pages: dict[str, str] = {}
        # Server-level add_header lines of the listener being generated;
        # see _with_server_add_headers.
        self.server_add_headers: list[str] = []
        # The same for `metric`, which only raw options have there.
        self.raw_metrics: list[str] = []
        # When restore_client_ip is uniform across every backend reachable
        # from a listener that has src rules, it is emitted once at server
        # level so it runs before rewrite-phase routing. Location bodies then
        # suppress their per-backend duplicate.
        self.server_realip_active = False
        # For the locations that do not restore it from a header; see
        # _emit_server_real_ip.
        self.location_real_ip: list[str] = []
        # Whether the headers of the server block being generated depend on the
        # backend: each proxy location then sets $cx_site.
        self.cur_site_mixed = False
        # Response headers that are taken away in the locations of a backend.
        self.location_clears: dict[int, list[str]] = {}
        # What `_map_var` has made: its content → the variable, and how often
        # each name was wanted.
        self.map_vars: dict[tuple[str, str, str], str] = {}
        self.map_names: dict[str, int] = {}
        # Whether the listener being generated can rewrite URLs. Its caches
        # then need both the URL of the visitor and the rewritten one.
        self.cur_listener_rewrites = False
        self.next_upstream = _next_upstream(db)
        # Most server names that one listener has, for Angie's hash of them.
        self.most_server_names = 0
        # `listen ... backlog=N` is a per-socket option and nginx rejects it
        # ("duplicate listen options") when two servers on the same
        # address:port both carry it — track which sockets already have it.
        self.listen_backlog = angie_tuning.setting_int(
            db, "angie_listen_backlog", settings.ANGIE_LISTEN_BACKLOG,
            lo=0, hi=1_048_576)
        self.listen_bound: set[str] = set()
        self.wildcard_ports = wildcard_ports(db)
        # Cache-location extras (revalidate / lock timeout / min_uses) and
        # the opt-in threaded file I/O for cache reads, resolved once.
        self.cache_tuning = angie_tuning.render_knobs(db, angie_tuning.CACHE_KNOBS)
        if angie_tuning.setting_flag(db, "angie_aio_threads"):
            self.cache_tuning.append("aio  threads;")
        self.beacon_trust = False
        try:
            from app.services.page_protect import get_beacon_settings, is_page_protect_enabled
            self.beacon_trust = bool(
                is_page_protect_enabled(db)
                and get_beacon_settings(db).get("trust_enabled"))
        except Exception:
            pass
        try:
            from app.services.waf_directives import waf_rule_index

            self.waf_index = waf_rule_index(db)
        except Exception:
            self.waf_index = None
        self._xngin_tap_ids: set[int] = set()
        self._xngin_governed_ids: set[int] = set()
        self._xngin_user_rule_ids: set[int] = set()
        self._xngin_tap_body_max: str = "4k"
        # Leak-watch scope: None when off, empty set for every listener.
        self._xngin_leak_ids: set[int] | None = None
        self._xngin_waf_skip_ids: set[int] = set()
        # listener id → what its response rules read of the request
        self._xngin_response_vars: dict[int, set[tuple[str, str]]] = {}
        self._xngin_leak_max: int = 0
        # backend id → the largest body a response transform changes there
        self._xngin_transform_max: dict[int, int] = {}
        self._xngin_backends: dict[int, set[int]] = {}
        self._xngin_gates = self._build_xngin_gates(db)

    def _build_xngin_gates(self, db: Session) -> tuple[set[int], set[int]]:
        """Precompute per-listener xngin_body_inspect / xngin_response needs."""
        from app.models.proxy import BackendRule
        from app.models.routing import RateLimit, ResponseTransform
        from app.models.security import SecurityRule
        from app.services.page_protect import get_beacon_settings, is_page_protect_enabled
        from app.services.resp_transform import HELD_BODY_MAX, _matches_backend, makes_tokens
        from app.services.security_rules import (
            WAF_SKIPPING_ACTIONS,
            expression_ast_checks_user,
            expression_ast_is_response,
            response_vars,
        )
        from app.services.waf_directives import has_waf_for_listener

        body_ids: set[int] = set()
        resp_ids: set[int] = set()
        tap_ids: set[int] = set()

        listener_backends = self._xngin_backends
        for listener in db.query(Listener).filter(Listener.enabled.is_(True)).all():
            bids: set[int] = set()
            if listener.default_backend_id:
                bids.add(listener.default_backend_id)
            listener_backends[listener.id] = bids
        for br in db.query(BackendRule).filter(BackendRule.enabled.is_(True)).all():
            if br.listener_id in listener_backends:
                listener_backends[br.listener_id].add(br.backend_id)

        from app.services.api_discovery import (
            get_discovery_settings,
            listener_wants_discovery_response,
        )

        waf_ix = self.waf_index
        api_armor_on = _truthy(
            _get_setting(db, "api_armor_enabled", str(settings.API_ARMOR_ENABLED)),
        )
        req_fp_on = _truthy(_get_setting(db, "req_fp_enabled", str(settings.REQ_FP_ENABLED)))
        req_fp_parse = _truthy(_get_setting(db, "req_fp_parse_body", str(settings.REQ_FP_PARSE_BODY)))
        resp_tx_on = _truthy(
            _get_setting(db, "resp_transform_enabled", str(settings.RESP_TRANSFORM_ENABLED)),
        )

        try:
            disc_cfg = get_discovery_settings(db)
            if disc_cfg.get("pii_response"):
                self._xngin_tap_body_max = str(int(disc_cfg.get("pii_max_bytes", 65536)))
            else:
                self._xngin_tap_body_max = "4k"
        except Exception:
            logger.warning("Failed to read API discovery tap settings", exc_info=True)
            self._xngin_tap_body_max = "4k"

        from app.services.policy_agent import leak_watch_section

        leak = leak_watch_section(db)
        leak_lids: set[int] | None = None
        if leak["enabled"]:
            leak_lids = set(leak["listener_ids"])
            self._xngin_leak_ids = leak_lids
            self._xngin_leak_max = int(leak["max_decoded"])
            # The tap cap counts wire bytes; a coded body decodes to at
            # least as many, so max_decoded on the wire covers the scan.
            cur = self._xngin_tap_body_max
            cur_n = 4096 if cur == "4k" else int(cur)
            self._xngin_tap_body_max = str(max(cur_n, int(leak["max_decoded"])))

        def discovery_resp(listener) -> bool:
            try:
                return listener_wants_discovery_response(db, listener, api_armor_on)
            except Exception:
                logger.warning(
                    "Failed to evaluate API discovery response gate for listener %s",
                    getattr(listener, "id", None),
                    exc_info=True,
                )
                return False

        mask_backends: set[int] = set()
        resp_tx_backends: set[int] = set()
        query_detok = False
        if resp_tx_on:
            transforms = db.query(ResponseTransform).filter(ResponseTransform.enabled.is_(True)).all()
            backends = list(self.backends.values())
            for t in transforms:
                for backend in backends:
                    if _matches_backend(t, backend):
                        resp_tx_backends.add(backend.id)
                        size = min(t.max_body_size or 0, HELD_BODY_MAX)
                        self._xngin_transform_max[backend.id] = max(size, self._xngin_transform_max.get(backend.id, 0))
                        if makes_tokens(t):
                            mask_backends.add(backend.id)
                            if t.detokenize_query:
                                query_detok = True

        sec_rules = db.query(SecurityRule).filter(SecurityRule.enabled.is_(True)).all()
        user_rules = [rule for rule in sec_rules if expression_ast_checks_user(rule.expression_ast)]
        for rule in sec_rules:
            if rule.action in WAF_SKIPPING_ACTIONS and not expression_ast_is_response(rule.expression_ast):
                self._xngin_waf_skip_ids.update(rule.listener_ids or listener_backends)
        resp_sec_by_listener: dict[int, bool] = {}
        for rule in sec_rules:
            if not expression_ast_is_response(rule.expression_ast):
                continue
            lids = list(rule.listener_ids or [])
            targets = db.query(Listener).filter(Listener.enabled.is_(True)).all() if not lids else [
                l for l in db.query(Listener).filter(Listener.enabled.is_(True)).all() if l.id in lids
            ]
            for listener in targets:
                resp_sec_by_listener[listener.id] = True
                self._xngin_response_vars.setdefault(listener.id, set()).update(response_vars(rule.expression_ast))

        rate_limits = db.query(RateLimit).filter(RateLimit.enabled.is_(True)).all()
        try:
            from app.services.agent_governance import http_gates

            gov = http_gates(db)
        except Exception:
            logger.warning("Failed to read agent governance gates", exc_info=True)
            gov = {"listener_ids": set(), "backend_ids": set(), "response": False}
        from app.services.business_logic import Gates, rule_covers

        logic = Gates(db)
        pp_enabled = False
        pp_policies = False
        try:
            from app.models.page_protect import PageProtectPolicy

            pp_enabled = is_page_protect_enabled(db)
            pp_policies = (
                db.query(PageProtectPolicy.id)
                .filter(PageProtectPolicy.enabled.is_(True))
                .first()
                is not None
            )
        except Exception:
            pass

        # The beacon script tag is an inject rule of the agent's transform
        # pipeline, not a ResponseTransform row: it needs the held response
        # too. Without Page Protect there is no location to serve the script.
        if resp_tx_on and pp_enabled:
            beacon = get_beacon_settings(db)
            if beacon["enabled"] or beacon["trust_enabled"]:
                scope = set(beacon.get("backend_ids") or [])
                resp_tx_backends |= {bid for bid in self.backends if not scope or bid in scope}

        for listener in db.query(Listener).filter(Listener.enabled.is_(True)).all():
            if (listener.mode or "http") != "http":
                continue
            lid = listener.id
            bids = listener_backends.get(lid, set())

            if has_waf_for_listener(db, lid, index=waf_ix):
                body_ids.add(lid)
                resp_ids.add(lid)

            # Armor backend/path scopes do not require per-listener opt-in;
            # any HTTP listener may route an in-scope request, so bodies
            # must be available whenever Armor is enabled for those scopes.
            if api_armor_on:
                armor_scope = str(
                    _get_setting(db, "api_armor_scope", str(settings.API_ARMOR_SCOPE))
                ).lower()
                if armor_scope in ("backend", "path") or (listener.options or {}).get("api_armor"):
                    body_ids.add(lid)

            if req_fp_on and req_fp_parse:
                body_ids.add(lid)

            # API discovery is passive telemetry: use an async response tap
            # (`xngin_response async`) rather than `xngin_response on` unless
            # another consumer already holds the response, avoiding client
            # buffering latency and CRS phases 3+4 replay cost.
            if discovery_resp(listener):
                tap_ids.add(lid)

            # Leak-watch scans held responses inline (and can deny there);
            # elsewhere a passive tap streams the body to the agent.
            if leak_lids is not None and (not leak_lids or lid in leak_lids):
                tap_ids.add(lid)

            if resp_tx_on and (bids & mask_backends or query_detok):
                body_ids.add(lid)

            if pp_enabled:
                body_ids.add(lid)

            # Business-logic rules: identifiers and usernames in the body,
            # and whether a login or an earlier step worked.
            if logic.request_body(lid, bids):
                body_ids.add(lid)
            if logic.response(lid, bids):
                resp_ids.add(lid)
            # A rule that only logs keeps nobody out.
            if any(r.action != "log" and rule_covers(r, lid, bids) for r in logic.rules) \
                    or any(not r.listener_ids or lid in r.listener_ids for r in user_rules):
                self._xngin_user_rule_ids.add(lid)

            if resp_sec_by_listener.get(lid):
                resp_ids.add(lid)

            for rl in rate_limits:
                if not _matches_listener(rl, listener):
                    continue
                if (rl.limit_type or "") == "response_code":
                    resp_ids.add(lid)
                    break

            if resp_tx_on and bids & resp_tx_backends:
                resp_ids.add(lid)

            if pp_enabled and pp_policies:
                resp_ids.add(lid)

            # Governed agent routes: approvals bind to the body digest and
            # HTTP budgets settle from the held response.
            if lid in gov["listener_ids"] or bids & gov["backend_ids"]:
                self._xngin_governed_ids.add(lid)
                body_ids.add(lid)
                if gov["response"]:
                    resp_ids.add(lid)

        self._xngin_tap_ids = tap_ids - resp_ids
        return body_ids, resp_ids

    def listener_needs_body_inspect(self, listener: Listener) -> bool:
        body_ids, _ = self._xngin_gates
        return listener.id in body_ids

    def listener_is_governed(self, listener: Listener) -> bool:
        """Whether it can route a request that needs an agent credential."""
        return listener.id in self._xngin_governed_ids

    def listener_may_skip_waf(self, listener: Listener) -> bool:
        """Whether a security rule can let requests past the WAF there."""
        return listener.id in self._xngin_waf_skip_ids

    def listener_response_vars(self, listener: Listener) -> list[tuple[str, str]]:
        """Names and values that its response rules need of the request."""
        return sorted(self._xngin_response_vars.get(listener.id, ()))

    def listener_has_user_rules(self, listener: Listener) -> bool:
        """Whether business-logic or security rules decide there what a user
        may open."""
        return listener.id in self._xngin_user_rule_ids

    def listener_needs_response_hook(self, listener: Listener) -> bool:
        _, resp_ids = self._xngin_gates
        return listener.id in resp_ids

    def listener_needs_response_tap(self, listener: Listener) -> bool:
        return listener.id in self._xngin_tap_ids

    def held_response_body_max(self, listener: Listener) -> str:
        """Wire-byte cap for a held response (`xngin_response on`). A
        response whose declared length exceeds it never reaches the
        agent, so leak-watch listeners raise it to the decoded scan limit
        (a coded body is no larger on the wire than decoded), and response
        transforms to the largest body that one of them changes."""
        base = 1024 * 1024
        largest = max((self._xngin_transform_max.get(b, 0) for b in self._xngin_backends.get(listener.id, ())), default=0)
        ids = self._xngin_leak_ids
        if ids is not None and (not ids or listener.id in ids):
            largest = max(largest, self._xngin_leak_max)
        return str(largest) if largest > base else "1m"


# Every backend's http{} upstream has a shared memory zone called
# `_safe_name(backend.name)`, and Angie refuses the whole config when another
# kind of zone has that name. `_safe_name` never returns a leading digit, so
# zones named here start with `0cx_`: no backend can take them. Zones Angie or
# xngin name themselves are refused as backend names (services/backend_names.py).

def _cache_id(backend_name: str) -> str:
    """Disk directory and `/_purge/<id>` path of a backend's cache."""
    return "cache_" + _safe_name(backend_name)


def cache_purge_key() -> str:
    """What a PURGE request must send as `X-Corex-Purge-Key`. The status port
    is often published, and its password is optional."""
    return hmac.new(settings.SECRET_KEY.encode(), b"corex cache purge", "sha256").hexdigest()


def _cache_purge_key_hash() -> str:
    """The key's hash for `secure_link`. Every user can read the config, so it
    must not contain the key. The module only knows MD5, which is enough for a
    random 256-bit key: it cannot be guessed from the hash."""
    digest = hashlib.md5(cache_purge_key().encode(), usedforsecurity=False).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _cache_zone(backend_name: str) -> str:
    """Shared memory zone (`keys_zone`) of a backend's cache."""
    return "0cx_" + _cache_id(backend_name)


def _cache_var(backend: Backend, kind: str) -> str:
    """Map variable of a backend's cache rules. Uses the id: a variable name
    ends at the first `-` or `.`, which `_safe_name` keeps."""
    return f"$cache_{backend.id}_{kind}"


# ------------------------------------------------------------------
# Caching — proxy_cache zones + rule maps + purge locations
#
# HAProxy's two tiers (native memory cache + Varnish disk) collapse into
# one proxy_cache zone per backend: keys live in the shared keys_zone
# (the "memory" tier) and bodies in files (the "disk" tier). Rule
# first-match-wins semantics map onto ordered `map` regex entries.
# ------------------------------------------------------------------

_REQUEST_MATCH_TYPES = ("path", "filename", "extension", "method", "query_string")
_RESPONSE_MATCH_TYPES = ("content_type", "status_code")


def _cache_req_regex(rule) -> str | None:
    """CacheRule → regex evaluated against "$request_method $uri$is_args$args".

    Returns (pattern, case_insensitive) via a leading "~*" marker style —
    extension rules were `path_end -i` (case-insensitive), the rest exact.
    """
    p = rule.pattern
    esc = re.escape(p)
    t = rule.match_type
    if t == "path":
        return f"^[A-Z]+ {esc}"
    if t == "filename":
        # last path segment == pattern ("/x.iso" must not match "not-x.iso")
        return rf" [^ ?]*/{esc}(\?|$)"
    if t == "extension":
        return rf"\.{esc}(\?|$)"
    if t == "method":
        return f"^{esc} "
    if t == "query_string":
        if p == "*":
            return r"\?[^ ]*$"
        if "=" in p:
            k, v = p.split("=", 1)
            return rf"[?&]{re.escape(k)}={re.escape(v)}(&|$)"
        return rf"[?&]{esc}(=|&|$)"
    return None


def _cache_resp_regex(rule) -> str | None:
    """Response-phase rule → regex on "<verdict on the request>|$upstream_http_content_type|$upstream_status"."""
    p = rule.pattern
    if rule.match_type == "content_type":
        kind = p[:-1] if p.endswith("/*") else p
        return rf"^[^|]*\|{re.escape(kind)}"
    if rule.match_type == "status_code":
        alts = []
        for c in p.split(","):
            c = c.strip()
            alts.append(f"{c[0]}.." if c.endswith("xx") else re.escape(c))
        # Angie lists the status of every try ("502, 200", "415 : 200").
        # Only the last one belongs to this response.
        return rf"\|(?:.*\s)?({'|'.join(alts)})$"
    return None


# Only these are kept as long as the cache config says. An error often comes
# from the request that caused it, or passes soon, but a stored one is shown to
# everybody. Missing files stay for a moment: they are requested all the time,
# and what is not stored is fetched for one visitor after the other
# (`proxy_cache_lock`).
_CACHE_GOOD_STATUS = frozenset({200, 203, 204, 300, 301, 302, 307, 308})
_CACHE_MISSING_SECONDS = 10


def _cached_by_response(cc: CacheConfig) -> bool:
    """Whether a rule on the type or status decides what is stored. Then every
    page is looked up, although most of them never get into the cache."""
    return any(r.action == "cache" and r.match_type in _RESPONSE_MATCH_TYPES for r in active_rules(cc))


def _cache_valid_lines(cc: CacheConfig, ttl: int) -> list[str]:
    """`proxy_cache_valid` lines: how long a cached response stays."""
    keep = set(_CACHE_GOOD_STATUS)
    for rule in cc.rules or []:
        if rule.enabled and rule.match_type == "status_code" and rule.action == "cache":
            for code in rule.pattern.split(","):
                code = code.strip()
                keep |= set(range(int(code[0]) * 100, int(code[0]) * 100 + 100)) \
                    if code.endswith("xx") else {int(code)}
    codes = " ".join(str(code) for code in sorted(keep) if 200 <= code <= 599)
    return [
        f"proxy_cache_valid  {codes} {ttl}s;",
        f"proxy_cache_valid  404 410 {min(ttl, _CACHE_MISSING_SECONDS)}s;",
    ]


def generate_cache_http(db: Session, ctx: _GenCtx) -> list[str]:
    """http{}-level cache emit: proxy_cache_path zones, ordered rule maps,
    and RFC7234 bypass maps."""
    lines: list[str] = []
    backends = ctx.backends
    any_rfc7234 = False

    for cc in ctx.cache_configs.values():
        backend = backends.get(cc.backend_id)
        if not backend or backend.protocol == "tcp":
            continue
        mem_on = bool(cc.haproxy_enabled)
        disk_on = bool(cc.disk_cache_enabled)
        if not (mem_on or disk_on):
            continue

        zone = _cache_zone(backend.name)
        keys_mb = max(1, min(4095, int(cc.haproxy_total_max_size or 100)))
        # no disk-size field on the model — the file tier gets a 1g floor.
        max_mb = keys_mb if not disk_on else max(keys_mb, 1024)
        inactive_s = int(cc.disk_cache_grace or 600) if disk_on else max(
            60, int(cc.haproxy_max_age or 300))
        lines.append(
            f"proxy_cache_path /var/cache/angie/{_cache_id(backend.name)} levels=1:2 "
            f"keys_zone={zone}:{keys_mb}m max_size={max_mb}m "
            f"inactive={inactive_s}s use_temp_path=off;")

        rules = active_rules(cc)
        req_rules = [r for r in rules if r.match_type in _REQUEST_MATCH_TYPES]
        resp_rules = [r for r in rules if r.match_type in _RESPONSE_MATCH_TYPES]

        # First-match-wins: ordered regex entries, value 1 = bypass/no-store.
        # Where no rule matches the request, a rule on the response can still
        # allow to store it. So it is looked up: an empty value is not a 1.
        body = ['default  "";' if _cached_by_response(cc) else "default  1;"]
        for r in req_rules:
            pat = _cache_req_regex(r)
            if not pat:
                continue
            # Quoted as a whole: most patterns have a space, for the method.
            op = "~*" if r.match_type == "extension" else "~"
            body.append(f"{_map_quote(op + pat)}  {1 if r.action == 'bypass' else 0};")
        lines.append(_block(
            f'map "$request_method $uri$is_args$args" {_cache_var(backend, "bypass")}',
            "\n".join(body)))

        if resp_rules:
            rbody = ["default  1;"]
            for r in resp_rules:
                pat = _cache_resp_regex(r)
                if not pat:
                    continue
                rbody.append(f"{_map_quote('~' + pat)}  {1 if r.action == 'bypass' else 0};")
            # No rule on the response matches: a rule on the request decides.
            rbody.append(f"{_map_quote('~' + r'^0\|')}  0;")
            lines.append(_block(
                f'map "{_cache_var(backend, "bypass")}|$upstream_http_content_type|$upstream_status" '
                f'{_cache_var(backend, "nostore")}',
                "\n".join(rbody)))

        if cc.haproxy_rfc7234_compliance:
            any_rfc7234 = True

    if any_rfc7234:
        # RFC 7234 request directives: no-cache + pragma bypass the shared
        # cache (off by default → CDN-style, matching the HAProxy emit).
        lines.append(_block('map $http_pragma $pragma_bypass',
                            'default 0;\n~*no-cache 1;'))
        lines.append(_block('map $http_cache_control $cc_bypass',
                            'default 0;\n~*no-cache 1;\n~*max-age=0 1;'))
    return lines


def _emit_cache_location(backend: Backend, ctx: _GenCtx) -> list[str]:
    cc = ctx.cache_configs.get(backend.id)
    if not cc:
        return []
    mem_on = bool(cc.haproxy_enabled)
    disk_on = bool(cc.disk_cache_enabled)
    if not (mem_on or disk_on):
        return []
    zone = _cache_zone(backend.name)
    ttl = int(cc.disk_cache_ttl or 120) if disk_on else int(cc.haproxy_max_age or 300)
    bypass = _cache_var(backend, "bypass")
    if cc.haproxy_rfc7234_compliance:
        bypass += " $pragma_bypass $cc_bypass"
    nostore = f" {_cache_var(backend, 'nostore')}" if any(
        r.enabled and r.match_type in _RESPONSE_MATCH_TYPES for r in (cc.rules or [])
    ) else ""
    # process-vary parity: Accept joins the key so variants don't collide.
    variant = " $http_accept" if cc.haproxy_process_vary else ""
    # The URL as the backend gets it. In the decoded $uri, /a%3Fb=1 looks like
    # /a?b=1, and its response would be stored for the other page. The scheme
    # is part of it because of backends that redirect HTTP to HTTPS.
    rewritten = " $uri$is_args$args" if ctx.cur_listener_rewrites else ""
    return [
        f"proxy_cache  {zone};",
        f'proxy_cache_key  "$cx_scheme://$host$request_uri{rewritten}{variant}";',
        *_cache_valid_lines(cc, ttl),
        # A response to a login or token belongs to that visitor only.
        # A WebSocket must get its backend, not the page stored for that URL.
        f"proxy_cache_bypass  {bypass} $http_authorization $cx_upgrade;",
        f"proxy_no_cache  {bypass}{nostore} $http_authorization $cx_upgrade;",
        # stale-while-revalidate parity with disk_cache_grace.
        "proxy_cache_use_stale  error timeout updating http_500 http_502 http_503 http_504;",
        "proxy_cache_background_update  on;",
        # One visitor fetches the page, the others wait for the stored copy. It
        # would be in vain for all the pages that no rule allows to store.
        f"proxy_cache_lock  {'off' if _cached_by_response(cc) else 'on'};",
        # The http-level cache also keeps cached responses open, so a purged
        # one would still be served until open_file_cache_valid runs out.
        "open_file_cache  off;",
        *ctx.cache_tuning,
        'add_header  X-Cache-Status  $upstream_cache_status  always;',
    ]


def generate_purge_locations(db: Session, ctx: _GenCtx) -> list[str]:
    """`PURGE /_purge/<cache id>` locations in the status server, for requests
    with the key only — the cache_purge zone/key form needs no proxy_pass."""
    locs: list[str] = []
    for cc in ctx.cache_configs.values():
        backend = db.get(Backend, cc.backend_id)
        if not backend:
            continue
        if _cache_zone(backend.name) not in ctx.cache_zones:
            continue
        zone = _cache_zone(backend.name)
        body = "\n".join([
            # `proxy_cache_purge` purges on any method, even GET, and
            # `limit_except` does not know PURGE.
            "if ($request_method != PURGE) { return 405; }",
            # $secure_link is 1 if the header's hash is the one given here
            f'secure_link  "{_cache_purge_key_hash()}";',
            "secure_link_md5  $http_x_corex_purge_key;",
            "if ($secure_link != 1) { return 403; }",
            # partial-key "*" purges every entry in the zone
            f'proxy_cache_purge  {zone}  "*";',
        ])
        locs.append(_block(f"location = /_purge/{_cache_id(backend.name)}", body))
    return locs


# ------------------------------------------------------------------
# Compression — filter compression + lua.compress parity
# ------------------------------------------------------------------

# Content types that get smaller. Angie knows whole types only, no prefixes.
# Not here: text/html, which is always compressed, and streams of events, which
# would arrive late.
_COMPRESSIBLE_TYPES = (
    "text/css", "text/plain", "text/javascript", "text/xml", "text/csv", "text/markdown",
    "text/calendar", "text/vcard", "text/vtt", "text/x-component", "text/cache-manifest",
    "application/javascript", "application/x-javascript", "application/json", "application/ld+json",
    "application/manifest+json", "application/geo+json", "application/problem+json",
    "application/vnd.api+json", "application/graphql-response+json", "application/hal+json",
    "application/xml", "application/xhtml+xml", "application/rss+xml", "application/atom+xml",
    "application/soap+xml", "application/problem+xml", "application/wasm",
    "application/vnd.ms-fontobject", "font/ttf", "font/otf",
    "image/svg+xml", "image/x-icon", "image/vnd.microsoft.icon", "image/bmp",
)
_CONTENT_TYPE_RE = re.compile(r"[a-z0-9][a-z0-9.+-]*/[a-z0-9.+-]*")


def _compressed_types(prefixes: str) -> str:
    """The content types that a comma-separated list of prefixes stands for."""
    wanted = [p.split(";")[0].strip().lower().removesuffix("*") for p in prefixes.split(",")]
    wanted = [p for p in wanted if _CONTENT_TYPE_RE.fullmatch(p)]
    if not wanted and not prefixes.strip(" ,*/"):
        return " ".join(_COMPRESSIBLE_TYPES)
    types = [t for t in _COMPRESSIBLE_TYPES if t.startswith(tuple(wanted))]
    # Whatever is named in full is compressed, too.
    types += [p for p in wanted if not p.endswith("/") and p not in types and p != "text/html"]
    return " ".join(dict.fromkeys(types))


# Adds up what each backend saves, for `stats.get_bytes_saved`. Reloads keep it.
SAVED_ZONE = "0cx_saved"


def _count_saved(backend: Backend, how: str) -> str:
    """The variable is empty, and counts as 0, if a response was not made
    smaller that way."""
    return f"metric  {SAVED_ZONE}  {backend.id}.{how}=${how}_saved;"


# The levels of zstd, brotli and gzip. For a script of 1 MB, "smallest" saves 8 %
# more than "balanced" with three times the CPU time. Higher ones hardly save any
# more, but zstd 19 takes thirty times as long, and brotli 9 takes 40 MB of memory
# for each long response.
_COMPRESSION_EFFORTS = {"fast": (1, 1, 1), "balanced": (3, 4, 5), "smallest": (9, 6, 6)}


def _emit_compression_location(backend: Backend) -> list[str]:
    """The chosen algorithm, and the next best ones for browsers without it:
    Angie prefers zstd to brotli and brotli to gzip.

    The form only offers all of them, with an effort, which is enough to have them
    on. Backends from before that, and the API, can have one algorithm and its level."""
    opts = backend.options or {}
    algorithm = _safe_token(str(opts.get("compression_algorithm") or "")).lower()
    levels = _COMPRESSION_EFFORTS.get(str(opts.get("compression_effort")))
    if levels and algorithm != "none":
        algorithm = "zstd"
    if algorithm in ("", "none"):
        return []

    types = _compressed_types(str(opts.get("compression_content_types") or ""))
    quality = int(opts.get("compression_quality", 5) or 5)
    level = int(opts.get("compression_level", 3) or 3)
    window = int(opts.get("compression_window", 22) or 22)

    settings_of: dict[str, list[str]] = {}
    if algorithm == "zstd":
        levels = levels or (max(1, min(19, level)), *_COMPRESSION_EFFORTS["balanced"][1:])
        settings_of = {name: [f"{name}_comp_level  {n};"] for name, n in zip(("zstd", "brotli", "gzip"), levels)}
    elif algorithm == "brotli":
        # HAProxy window was lgwin bits (10-24); nginx wants a size.
        settings_of["brotli"] = [
            f"brotli_comp_level  {max(0, min(11, quality))};",
            f"brotli_window  {1 << (max(10, min(24, window)) - 10)}k;",
        ]
        settings_of["gzip"] = ["gzip_comp_level  5;"]
    elif algorithm in ("gzip", "deflate", "raw-deflate"):
        # gzip on does gzip format; deflate/raw-deflate fold into it
        # (nginx has no raw-deflate output filter — semantic note).
        settings_of["gzip"] = [f"gzip_comp_level  {max(1, min(9, level))};"]

    lines: list[str] = []
    for name, own in settings_of.items():
        lines += [f"{name}  on;", *own, f"{name}_min_length  256;"]
        if types:
            lines.append(f"{name}_types  {types};")
    if settings_of:
        # Also for requests that come through another proxy. And caches on the
        # way have to know that the answer depends on Accept-Encoding: this
        # directive does that for all three.
        lines += ["gzip_proxied  any;", "gzip_vary  on;"]
        if len(settings_of) > 1:
            lines.append(_count_saved(backend, "compress"))
        lines.append(_count_saved(backend, "gzip"))
    if opts.get("compression_offload"):
        # `compression offload` parity — upstream never sees the client's
        # Accept-Encoding so it can't pre-compress the response.
        lines.append('proxy_set_header  Accept-Encoding  "";')
    return lines


# ------------------------------------------------------------------
# Image→WebP — ngx_http_recode_module (https://github.com/ne4u/nginx-recode)
# ------------------------------------------------------------------

# The module looks at what the backend sends, and at the Accept header of the
# visitor. It sets `Vary: Accept` for images itself. What it cannot convert
# goes out as it came. The proxy cache only has the originals: the module keeps
# the converted images, by their content.
_WEBP_LARGEST = 1 << 30  # The module takes no larger `webp_max_length`.


def _webp_enabled(backend: Backend) -> bool:
    return bool((backend.options or {}).get("img_2_webp_enabled")) and _proxy_module(backend) == "proxy"


def _emit_webp_location(backend: Backend) -> list[str]:
    if not _webp_enabled(backend):
        return []
    opts = backend.options or {}
    quality = opts.get("img_2_webp_quality")
    quality = settings.IMG_2_WEBP_DEFAULT_QUALITY if quality in (None, "") else int(quality)
    max_size = int(opts.get("img_2_webp_max_size") or settings.IMG_2_WEBP_MAX_FILE_SIZE)
    return [
        "webp  on;",
        f"webp_quality  {max(0, min(100, quality))};",
        f"webp_max_length  {max(1, min(_WEBP_LARGEST, max_size))};",
        _count_saved(backend, "webp"),
    ]


# ------------------------------------------------------------------
# Edge features — redirects / rewrites / headers / error pages
# (parity with haproxy.py's per-frontend emit)
# ------------------------------------------------------------------

def _safe_regex(value: str) -> str:
    """A user's regex, redirect target or parameter value as one line. All
    other characters are safe where it goes, in quotes (`_map_quote`), and
    mean something: ``\\d{3}``, ``$1``, ``/page#part``."""
    return re.sub(r"[\r\n\0]", "", str(value or ""))


# error_page codes emitted so far this generation, keyed
# (listener_id, code) — duplicate `error_page N` would be a last-wins
# conflict between two pages of a listener.


def _map_quote(s: str) -> str:
    """Map result values may contain spaces → quote + escape."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _map_unquote(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s[1:-1]) if s.startswith('"') else s


def _map_regex(pat: str) -> str:
    """A regex as the first value in a line of a map block. The quote has to
    come before the ``~``: in ``~"..."`` it would be part of the regex, and
    without quotes a blank or brace ends the value."""
    return _map_quote("~" + re.sub(r"[\r\n]", " ", pat))


# -- Header rules --------------------------------------------------------------
# Several rules for one header go one after the other (`in_order`), so that the
# visitor or backend gets what the last one leaves, and not one line for each.

# Angie or the browser takes only one of these, and Angie writes some of them itself.
_SINGLE_RESPONSE_HEADERS = frozenset({"server", "content-type", "location", "date", "last-modified"})


def _literal(value: str | None, ctx: _GenCtx) -> str:
    """A header value where Angie would look for variables. `lua.ja4_fp` is from
    HAProxy, and there is nothing in its place."""
    value = re.sub(r"[\x00-\x1f\x7f]", "", (value or "").replace("lua.ja4_fp", ""))
    if "$" in value:
        ctx.http_maps.append(_block("geo $cx_dollar", 'default  "$";'))
    return value.replace("$", "${cx_dollar}")


def _map_var(ctx: _GenCtx, name: str, source: str, body: str, directive: str = "map") -> str:
    """The variable of a `map` or `geo`. The same one again if nothing differs,
    else with a number after its name."""
    key = (directive, source, body)
    if key not in ctx.map_vars:
        ctx.map_names[name] = number = ctx.map_names.get(name, 0) + 1
        ctx.map_vars[key] = var = name if number == 1 else f"{name}_v{number}"
        ctx.http_maps.append(_block(f"{directive} {source} {var}", body))
    return ctx.map_vars[key]


def _condition_var(node: Check | Group, ctx: _GenCtx) -> str:
    """A variable that is 1 if the condition of a header rule is met, else 0."""
    yes, no = ("0", "1") if node.negated else ("1", "0")
    if isinstance(node, Check):
        keys = node.keys if node.networks else map(_map_quote, node.keys)
        body = "\n".join([f"default {no};", *(f"{key} {yes};" for key in keys)])
        source, directive = node.source, "geo" if node.networks else "map"
    else:
        bits = [_condition_var(part, ctx) for part in node.parts]
        source, directive = f'"{"".join(bits)}"', "map"
        met, other = ("0", yes) if node.any else ("1", no)
        body = f"default {other};\n{met * len(bits)} {no if node.any else yes};"
    return _map_var(ctx, f"$cx_if_{len(ctx.map_vars) + 1}", source, body, directive)


def _header_rule_skipped(kind: str, rule, problem: str) -> str:
    return f"# {kind}-header '{_safe_token(rule.name)}': " + re.sub(r"[\r\n]+", " ", problem) + " — header skipped"


def _angie_server_header(listener: Listener, db: Session) -> str:
    """Server value Angie itself writes for this listener (server_tokens:
    listener raw option, then global raw option, then http{}'s `off`)."""
    listener_opts = [o for o in (listener.haproxy_options or []) if isinstance(o, dict)]
    tokens = (_raw_directives(listener_opts).get("server_tokens")
              or raw_global_directives(db).get("server_tokens") or "off")
    return "Angie" if tokens.strip().lower() == "off" else "Angie/$angie_version"


def _emit_response_headers(
    rules: list, sites: set[int], listener: Listener, db: Session, ctx: _GenCtx,
) -> list[str]:
    """The ResponseHeader `rules` for one server block, at server level: they
    are for every response, also redirects and errors.

    `sites` are the backends that the block can route to, 0 for none. A rule
    for only some of them looks at $cx_site, see `_emit_site_routing`.

    What the backend sent is taken away by headers_more and what the rule sends
    comes from add_header. In between is the policy agent, which replaces the
    headers that it sets: a CSP of a rule has to stay next to the one of Page
    Protect, and browsers then follow both."""
    out: list[str] = []
    names: dict[str, str] = {}
    sent: dict[str, str] = {}
    added: dict[str, list[str]] = {}
    for h in rules:
        only: Check | None = None
        if h.backend_ids:
            here = sites & set(h.backend_ids)
            if not here:
                continue
            if here != sites:
                only = Check("$cx_site", tuple(str(i) for i in sorted(here)))
        name, key = h.header, (h.header or "").lower()
        problem = name_problem(name, response=True) or cookie_problem(name, h.action, h.condition, response=True)
        try:
            condition = compile_condition(h.condition, response=True)
        except ValueError as exc:
            problem = problem or str(exc)
        if problem:
            out.append(_header_rule_skipped("response", h, problem))
            continue
        if only and condition:
            condition = Group((only, condition))
        ctx.cur_site_mixed |= only is not None
        test = _condition_var(condition or only, ctx) if condition or only else None
        value = _literal(h.value, ctx)
        names[key] = name
        var = f"$cx_rh_{h.id}"
        default = header_variable(name, response=True)

        def result(met: str, otherwise: str, suffix: str = "") -> str:
            if not test or met == otherwise:
                return met
            return _map_var(ctx, var + suffix, test, f"1 {_map_quote(met)};\ndefault {_map_quote(otherwise)};")

        if key in _SINGLE_RESPONSE_HEADERS:
            if key == "server":
                # The proxy hides the one of the backend, and headers_more clears
                # a header without a value: also the one that Angie would write.
                default = _map_var(
                    ctx, f"{var}_keep", default,
                    f'"" {_map_quote(_angie_server_header(listener, db))};\ndefault {default};',
                ) if test and key not in sent else default
            sent[key] = result("" if h.action == "del" else value, sent.get(key, default))
            continue
        if h.action != "add":
            if key == "set-cookie" and only:
                # All cookies in one variable would be a single one for browsers.
                for backend_id in here:
                    ctx.location_clears.setdefault(backend_id, []).append(name)
            else:
                sent[key] = result("", sent.get(key, default), "_keep")
            added[key] = [
                left for i, before in enumerate(added.get(key, [])) if (left := result("", before, f"_a{i}"))
            ]
        if h.action != "del":
            added.setdefault(key, []).append(result(value, ""))
    for key, name in names.items():
        if key in sent:
            out.append(
                f"more_set_headers  {_map_quote(f'{name}: {sent[key]}')};" if sent[key]
                else f"more_clear_headers  {name};"
            )
        out += [f"add_header  {name} {_map_quote(value)} always;" for value in added.get(key, []) if value]
    return out


def _with_request_header_rules(
    lines: list[str], backend: Backend, db: Session, ctx: _GenCtx,
) -> list[str]:
    """The location body `lines` with the backend's RequestHeader rules, as
    proxy_set_header over map vars.

    ``proxy_set_header X ""`` drops the header — the idiomatic nginx
    del. ``add`` appends via the HTTP comma-fold idiom
    (``$http_x, <v>``) since neither core nor headers-more can emit a
    true duplicate field.

    Angie sends a header as often as it is set. So a rule takes the place of
    our own line for that header, or of an earlier rule's, and starts from the
    value it had there."""
    from app.models.routing import RequestHeader

    values: dict[str, str] = {}
    for line in lines:
        if _directive(line) == "proxy_set_header":
            _, name, value = line.rstrip(";").split(None, 2)
            values[name.lower()] = _map_unquote(value)
    comments: list[str] = []
    changed: dict[str, str] = {}
    for h in in_order(db.query(RequestHeader).all()):
        if not _matches_backend(h, backend):
            continue
        name, key = h.header, (h.header or "").lower()
        problem = name_problem(name, response=False)
        try:
            condition = compile_condition(h.condition, response=False)
        except ValueError as exc:
            problem = problem or str(exc)
        if problem:
            comments.append(_header_rule_skipped("request", h, problem))
            continue
        value = _literal(h.value, ctx)
        visitors = header_variable(name, response=False)
        before = values.get(key, visitors)
        # Backends share a rule's map as long as it is the same for them.
        var = f"$cx_rqh_{h.id}" + ("" if before == visitors else f"_{backend.id}")
        if h.action == "del":
            after = ""
        elif h.action != "add" or not before:
            after = value
        elif before == visitors or before.startswith("$cx_rqh_"):
            after = _map_var(ctx, f"{var}_add", before, f'"" {_map_quote(value)};\ndefault {_map_quote(f"{before}, {value}")};')
        else:
            after = f"{before}, {value}"
        if condition:
            test = _condition_var(condition, ctx)
            after = _map_var(ctx, var, test, f"1 {_map_quote(after)};\ndefault {_map_quote(before)};")
        values[key] = after
        changed[key] = f"proxy_set_header  {name}  {after if condition else _map_quote(after)};"
    kept = [line for line in lines
            if _directive(line) != "proxy_set_header" or line.split()[1].lower() not in changed]
    return [*kept, *comments, *changed.values()]


def _emit_server_timing(listener: Listener, db: Session, ctx: _GenCtx) -> list[str]:
    """Server-Timing response header — cxid (beacon trust, HTML only)
    and/or total/connect/response timings on every response.

    nginx upstream timers are seconds with ms precision ("0.123") —
    the spec wants integer ms, so named-capture maps splice
    "0.123" → "0123". Responses with no upstream leg (local returns,
    static files) leave the upstream timers empty; those report dur=0.
    cxid comes from the agent's verdict vars (`$xngin_cxid`); empty
    until Page Protect's trust stage lands."""
    if not (ctx.beacon_trust or ctx.server_timing_metrics):
        return []
    if ctx.server_timing_metrics:
        # $upstream_response_time is only set once the body finishes, after
        # headers are sent; $upstream_header_time is HAProxy's %Tr.
        for src, tag in (("$request_time", "tt"), ("$upstream_connect_time", "tc"),
                         ("$upstream_header_time", "tr")):
            # \d\d\d not \d{3} — the config lexer rejects "{" inside map
            # patterns (angie -t: unexpected "{").
            ctx.http_maps.append(_block(
                f"map {src} $cx_st_{tag}",
                '~^(?<s>\\d+)\\.(?<ms>\\d\\d\\d) "${s}${ms}";\ndefault "0";'))
        timing = 'total;dur=$cx_st_tt, connect;dur=$cx_st_tc, response;dur=$cx_st_tr'
    out: list[str] = []
    if ctx.beacon_trust and ctx.server_timing_metrics:
        cxid = 'cxid;desc="$xngin_cxid", '
        ctx.http_maps.append(_block(
            'map $sent_http_content_type $cx_st',
            f'~^text/html {_map_quote(cxid + timing)};\n'
            f'default {_map_quote(timing)};'))
        out.append("add_header  Server-Timing  $cx_st  always;")
    elif ctx.beacon_trust:
        ctx.http_maps.append(_block(
            'map $sent_http_content_type $cx_st',
            f'~^text/html {_map_quote("cxid;desc=\"" + "$xngin_cxid" + "\"")};\ndefault "";'))
        out.append("add_header  Server-Timing  $cx_st  always;")
    else:
        out.append(f'add_header  Server-Timing  {_map_quote(timing)}  always;')
    return out


# -- Redirects -----------------------------------------------------
# HAProxy ran redirects in the request phase before use_backend —
# server-level `if ($uri ~ ...) { set …; goto … }` reproduces that
# ordering exactly. For a response page, `rewrite ... last` goes to a
# location of the rule that returns its status with its own page; the
# agent sees the request on its way to that page.
#
# Not `return N` in the `if`: Angie runs that before it asks the policy agent,
# so a redirect got past every rate limit and security rule. `try_files` comes
# after the agent. It ends in a status of our own, which `error_page` makes a
# redirect of; no visitor sees it, and no application can send it there.
_REDIRECT_STATUS = 590
_TO_HTTPS, _BY_RULE = "https", "rule"  # `redirected` in policy-agent/src/modules/rules.rs


def _checked_redirect_body(kind: str, answer: list[str], ctx: _GenCtx) -> str:
    """Location that redirects whoever the policy agent does not stop."""
    return "\n".join([
        # No application gets the request. So a redirect works without the
        # agent as well, and nobody has to wait for a body to be checked.
        "xngin_fail  open;",
        "xngin_body_inspect  off;",
        *ctx.cur_listener_vars,
        f'xngin_var     redirect     "{kind}";',
        *answer,
    ])


def _redirect_with_status(code: int, target: str, error_pages: list[str]) -> list[str]:
    """For an address with its scheme: `error_page` takes others for a path of ours."""
    return [
        *error_pages,  # one `error_page` here ends those of the server
        f"error_page  {_REDIRECT_STATUS}  ={code}  {target};",
        f"try_files  /.cx-redirect  ={_REDIRECT_STATUS};",
    ]


def _first_real_ip(backends: Iterable[Backend | None], db: Session) -> list[str]:
    """How the first of these backends that restores the address of the visitor
    does it. No backend gets a redirected request, but the visitors of a CDN
    must not share one rate limit."""
    return next(filter(None, (_emit_real_ip(b, db) for b in backends if b)), [])


def _real_ip_of_sites(listeners: list[Listener], ctx: _GenCtx, db: Session) -> list[str]:
    """How a listener that only leads to these ones restores the address of the
    visitor. It must not believe more than their sites do, as rules and limits
    go by that address."""
    from app.models.proxy import BackendRule

    ids = {listener.id for listener in listeners}
    backend_ids = {listener.default_backend_id for listener in listeners} | {
        rule.backend_id for rule in db.query(BackendRule).filter(
            BackendRule.listener_id.in_(ids), BackendRule.enabled.is_(True))}
    backends = [ctx.backends[i] for i in sorted(backend_ids - {None}) if i in ctx.backends]
    restoring = [b for b in backends if b.restore_client_ip]
    # Without a list of trusted networks, a backend that restores it believes everybody.
    if not restoring or (len(restoring) < len(backends) and not _trusted_networks(db)[0]):
        return []
    # Only one header can be used here. CDNs add the visitor to X-Forwarded-For,
    # but may pass on what a visitor writes in the header of another CDN.
    names = {(b.client_ip_header or "X-Forwarded-For").lower() for b in restoring}
    return _emit_real_ip(restoring[0], db, None if len(names) == 1 else "X-Forwarded-For")


def _emit_redirect_locations(
    used: set[tuple[int, bool]], error_pages: list[str], real_ip: list[str], ctx: _GenCtx,
) -> list[str]:
    """Where `_emit_redirects` sends a request that a redirect is for."""
    out: list[str] = []
    for code, absolute in sorted(used):
        name = _redirect_name(code, absolute)
        if absolute:
            answer = _redirect_with_status(code, "$cx_redirect_to", error_pages)
        else:
            # Angie completes a path with the scheme, host and port, but only here.
            answer = [f"try_files  /.cx-redirect  {name}_send;"]
            out.append(_block(f"location {name}_send", f"return  {code} $cx_redirect_to;"))
        out.append(_block(f"location {name}", _checked_redirect_body(_BY_RULE, [*answer, *real_ip], ctx)))
    return out


def _redirect_name(code: int, absolute: bool) -> str:
    return f"@cx_redirect_{code}" + ("" if absolute else "_path")

# Angie copies variables as they are. In a header or query string, a line break
# from the decoded path would start a new line of the message.
_NO_LINE_BREAKS = f'if ($uri ~ {_map_quote(r"[\r\n]")}) {{ return 400; }}'


def _has_decoded_path(target: str, pattern: str) -> bool:
    """Whether a variable in the target is the decoded path, or a part of it
    that the pattern gave a name. (Angie encodes `$1` where it is needed.)"""
    groups = re.findall(r"\(\?P?[<'](\w+)[>']", pattern)
    names = re.findall(r"\$\{?([A-Za-z_]\w*)", target)
    return not {"uri", "document_uri", *groups}.isdisjoint(names)


_AND_ARGS_MAP = """map $is_args $cx_and {
    ""  "";
    default  "&";
}"""


# The path as the visitor sent it; `$uri` is decoded. Not a map: Angie would run
# its regex while it fills in a target, and lose the `$1` of the rule. And not
# `set` with `$1`: Angie would encode the path a second time.
_SET_RAW_PATH = 'if ($request_uri ~ "^(?<cx_raw_path>[^?]*)") { }'
_RAW_PATH = "${cx_raw_path}"


def _redirect_action(r: Redirect, target: str, ctx: _GenCtx, used: set[tuple[int, bool]]) -> str:
    """What the `if` of a redirect does when the path matches its pattern."""
    if r.preserve_query:
        # After the target's own query string, and before its #part.
        url, hash_, part = target.partition("#")
        joint = "$is_args"
        if "?" in url:
            joint = "$cx_and"
            if _AND_ARGS_MAP not in ctx.http_maps:
                ctx.http_maps.append(_AND_ARGS_MAP)
        target = f"{url}{joint}$args{hash_}{part}"
    code = r.code if r.code in (301, 302, 303, 307, 308) else 302
    absolute = bool(re.match(r"https?://", target, re.I))
    used.add((code, absolute))
    # `$1` is a part of the decoded path: as it is, "a%3Fb" would lead to
    # another page. `set` encodes it again, which `return` does not.
    return f"set $cx_redirect_to {_map_quote(target)}; goto {_redirect_name(code, absolute)};"


def _emit_redirects(listener: Listener, db: Session, ctx: _GenCtx) -> tuple[list[str], set[tuple[int, bool]]]:
    """The lines for the server, and what `_emit_redirect_locations` has to add."""
    from app.models.routing import Redirect

    out: list[str] = []
    used: set[tuple[int, bool]] = set()
    for r in db.query(Redirect).order_by(Redirect.priority, Redirect.id).all():
        if not _matches_listener(r, listener):
            continue
        src = _safe_regex(r.source)
        if not src:
            continue
        # non-regex types matched path_beg — a ^-anchored regex is the
        # same test (regex locations aren't needed at all this way).
        pat = src if r.type == "regex" else f"^{re.escape(src)}"
        if r.error_page_id:
            from app.models.logging import CustomErrorPage

            ep = db.get(CustomErrorPage, r.error_page_id)
            if not ep:
                continue
            prefix = f"r{r.id}_"
            uri = _write_error_page(listener, ep, ctx, prefix, _page_values(r.error_page_query))
            # An `error_page` for the whole server would show the page of this
            # rule for every other response with that status, too.
            gate = f"{_EP_PATH}{_safe_name(listener.name)}/r{r.id}"
            # Only errors have pages, so a page for 200 starts as one, too.
            error, sent = (ep.code, "") if _is_error_code(ep.code) else (418, f"={ep.code}  ")
            out.append(f"if ($uri ~ {_map_quote(pat)}) {{ rewrite ^ {gate} last; }}")
            out.append(_block(f"location = {gate}", f"internal;\nerror_page  {error}  {sent}{uri};\nreturn  {error};"))
            continue
        target, _ = fill_redirect_target(_safe_regex(r.target))
        if not target:
            continue
        if _RAW_PATH in target and _SET_RAW_PATH not in out:
            out.append(_SET_RAW_PATH)
        if _has_decoded_path(target, src) and _NO_LINE_BREAKS not in out:
            out.append(_NO_LINE_BREAKS)
        out.append(f"if ($uri ~ {_map_quote(pat)}) {{ {_redirect_action(r, target, ctx, used)} }}")
    return out, used


# -- Rewrites ------------------------------------------------------
# path/both: the target replaces the whole path where the pattern matches,
# also if it matches only a part of it. That is what `rewrite` does.
# query/both: the target replaces the query string where the pattern matches
# both the path and the query string: a `$args` map, applied under a path
# guard. The host guard and the path test fold into one map var since `if`
# can't nest.

def _emit_rewrites(listener: Listener, db: Session, ctx: _GenCtx) -> list[tuple[str, str]]:
    """(host, config line) of each rewrite; no host: it applies to all of them."""
    from app.models.routing import Rewrite

    out: list[tuple[str, str]] = []
    for rw in db.query(Rewrite).order_by(Rewrite.priority, Rewrite.id).all():
        if not _matches_listener(rw, listener):
            continue
        src = _safe_regex(rw.source_regex)
        # HAProxy wrote `\1` for `$1`.
        target = re.sub(r"\\(\d)", r"$\1", _safe_regex(rw.target))
        if not src or not target:
            continue
        new_path = fill_rewrite_target(target, "path")[0] if rw.type in ("path", "both") else ""
        new_query = fill_rewrite_target(target, "query")[0] if rw.type in ("query", "both") else ""
        rid = f"cx_rw_{rw.id}"
        host = ""
        guard = f'if ($uri ~ {_map_quote(src)})'
        if rw.host_match:
            # An `if` tests one variable, so this one is the path for that
            # host and empty for others, where the pattern must not match.
            host = _HOST_PORT_RE.sub("", _safe_token(rw.host_match).lower())
            ctx.http_maps.append(_block(
                f"map $host ${rid}", f'{_map_quote(host)} $uri;\ndefault "";'))
            guard = f'if (${rid} ~ {_map_quote(f"(?!^$)(?:{src})")})'
        # What ends up in the query string, where Angie does not encode it.
        new_args = new_path.partition("?")[2] + new_query
        if _RAW_PATH in new_args and ("", _SET_RAW_PATH) not in out:
            out.append(("", _SET_RAW_PATH))
        if _has_decoded_path(new_args, src) and ("", _NO_LINE_BREAKS) not in out:
            out.append(("", _NO_LINE_BREAKS))
        # The query string first: its guard is about the path before the rewrite.
        if rw.type in ("query", "both"):
            qvar = f"cx_rwq_{rw.id}"
            ctx.http_maps.append(_block(
                f'map $args ${qvar}',
                f'{_map_regex(src)} {_map_quote(new_query)};\ndefault $args;'))
            out.append((host, f'{guard} {{ set $args ${qvar}; }}'))
        if rw.type in ("path", "both"):
            # No `break` here: at server scope it terminates all later
            # rewrite-phase directives, which would skip backend-rule bit
            # evaluation. HAProxy ordering is rewrite first, then route.
            change = f"rewrite {_map_quote(src)} {_map_quote(new_path)};"
            out.append((host, f"if (${rid}) {{ {change} }}" if host else change))
    return out


# -- Custom error pages --------------------------------------------
# Two delivery paths, matching haproxy.py's errorfiles semantics:
#   1. Native nginx/upstream errors → `error_page <code> <uri>` +
#      internal location serving the rendered .html via SSI
#      (`{{var}}` → `<!--# echo -->`).
#   2. Agent verdict denies → the bundle carries the same pages and the
#      policy-agent renders them into the verdict body (covers WAF /
#      rule / rate-limit denies that never reach nginx's error_page).

_EP_SSI_VARS = {
    "request_id": "request_id",
    "waf_unique_id": "xngin_unique_id",
    "unique_id": "xngin_unique_id",
    "client_ip": "remote_addr",
    "client_port": "remote_port",
    "frontend_ip": "server_addr",
    "frontend_port": "server_port",
    "method": "cx_page_method",
    "uri": "request_uri",
    "path": "cx_page_path",
    "query": "cx_page_query",
    "host": "http_host",
    "user_agent": "http_user_agent",
    "referer": "http_referer",
    "timestamp": "time_iso8601",
    "haproxy_server": "upstream_addr",
    "backend_name": "upstream_addr",
    # timeout / rate_limit_* have no native var — they only appear on
    # agent-rendered deny pages (bundle path), where they're filled
    # from the verdict vars.
}

# On its way to a page, Angie turns the request into a GET for the page, without
# a query. So these come from what the client sent.
_EP_REQUEST_MAPS = {
    "cx_page_method": r"""map $request $cx_page_method {
    "~^(\S+)"  $1;
}""",
    "cx_page_path": r"""map $request_uri $cx_page_path {
    "~^([^?#]*)"  $1;
}""",
    "cx_page_query": r"""map $request_uri $cx_page_query {
    "~\?(.*)$"  $1;
}""",
}

_EP_TEMPLATE_RE = re.compile(r"\{\{\s*(\w+)\s*\}\}")


def _errorfiles_dir(listener: Listener) -> Path:
    return (_config_dir() / "errorfiles" / _safe_name(listener.name)).resolve()


# Angie workers drop to `angie` after the master reads the config as root.
# Files they serve have to be world-readable, and the directories on the
# way have to be traversable. mkdir and write_text honour umask, and
# write_text keeps an existing mode: a 0600 page is served as Angie's 403.
# Workers open a known alias path, so directories only need execute.
# Adding group/other read would make /app/data listable.
_ANGIE_FILE_MODE = 0o644
_ANGIE_DIR_TRAVERSE = 0o011


def _angie_chmod(path: Path, mode: int) -> None:
    """chmod a real file or directory. Never follow a symlink."""
    if path.is_symlink():
        return
    try:
        os.chmod(path, mode, follow_symlinks=False)
    except NotImplementedError:
        os.chmod(path, mode)


def _angie_readable_file(path: Path) -> None:
    _angie_chmod(path, _ANGIE_FILE_MODE)


def _angie_traversable_dir(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        return
    mode = path.stat(follow_symlinks=False).st_mode & 0o777
    _angie_chmod(path, mode | _ANGIE_DIR_TRAVERSE | 0o700)


def _ensure_angie_dir(path: Path) -> None:
    """Create `path` and make it and its errorfiles parents traversable."""
    path.mkdir(parents=True, exist_ok=True)
    root = (_config_dir() / "errorfiles").resolve()
    current = path.resolve()
    try:
        current.relative_to(root)
    except ValueError:
        return
    while True:
        if current.is_dir():
            _angie_traversable_dir(current)
        if current == root:
            break
        current = current.parent


def repair_angie_readable_files() -> None:
    """Make files Angie workers serve readable, including ones an older
    writer left 0600. Does not rewrite content, so pending changes stay
    unapplied."""
    beacon = Path(settings.PAGE_PROTECT_BEACON_JS_PATH)
    try:
        if not beacon.parent.is_symlink() and beacon.parent.is_dir():
            _angie_traversable_dir(beacon.parent)
        if (
            not beacon.parent.is_symlink()
            and not beacon.is_symlink()
            and beacon.is_file()
        ):
            _angie_readable_file(beacon)
    except OSError as e:
        logger.warning("Could not make the beacon script readable: %s", e)

    root = _config_dir() / "errorfiles"
    if root.is_symlink() or not root.is_dir():
        return
    try:
        for parent, dirs, files in os.walk(root, followlinks=False):
            folder = Path(parent)
            if folder.is_symlink():
                dirs[:] = []
                continue
            _angie_traversable_dir(folder)
            dirs[:] = [name for name in dirs if not (folder / name).is_symlink()]
            for name in files:
                path = folder / name
                if not path.is_symlink():
                    _angie_readable_file(path)
    except OSError as e:
        logger.warning("Could not make error pages readable: %s", e)


# Internal locations of the pages, and of the rules that show one.
_EP_PATH = "/_cx_ep/"


def _ep_uri(listener: Listener, ep, prefix: str = "") -> str:
    return f"{_EP_PATH}{_safe_name(listener.name)}/{prefix}{ep.code}-{ep.id}.html"


def _page_values(query: str | None) -> dict[str, str]:
    """What a rule fills into its response page: ``{{message}}`` for the
    parameter ``message``, and ``{{query}}`` for all of them."""
    query = str(query or "").strip().lstrip("?")
    return {"query": query, **dict(parse_qsl(query, keep_blank_values=True))} if query else {}


def _write_error_page(listener: Listener, ep, ctx: _GenCtx, prefix: str = "",
                      values: dict[str, str] | None = None) -> str:
    """Render `{{var}}` → SSI echo, or its value if it is one of ``values``,
    and write the page file. Returns its internal address.

    Old files stay. A preview comes through here as well, and so does a config
    that Angie rejects: the running one may still show them."""
    content = (ep.content or "").replace("\r", "")
    lname = _safe_name(listener.name)

    def sub(m: re.Match) -> str:
        name = m.group(1)
        if values and name in values:
            # Escaped like the values that Angie fills in.
            return html.escape(values[name])
        if name == "frontend_name":
            return lname
        var = _EP_SSI_VARS.get(name)
        extra = _EP_REQUEST_MAPS.get(var or "")
        if extra and extra not in ctx.http_maps:
            ctx.http_maps.append(extra)
        return f'<!--# echo var="{var}" -->' if var else ""

    content = _EP_TEMPLATE_RE.sub(sub, content)
    d = _errorfiles_dir(listener) / "_cx_ep"
    _ensure_angie_dir(d)
    uri = _ep_uri(listener, ep, prefix)
    dest = d / uri.rsplit("/", 1)[-1]
    dest.write_text(content)
    _angie_readable_file(dest)
    ctx.cur_pages[dest.stem] = _safe_token(ep.content_type) or "text/html"
    return uri


# Angie takes no more than 4096 characters for the address of a location.
_PAGES_PER_LOCATION = 100


def _error_page_locations(listener: Listener, pages: dict[str, str]) -> list[str]:
    """The location for the folder with the pages of a listener. It only knows
    the current ones, by content type: a file of an old config is a 404, also
    for a backend that asks for it with `X-Accel-Redirect`.

    Those inside are regexes. `^~` keeps them ahead of any other location, and a
    variable keeps the name, as a `map` with a regex can replace `$1`."""
    if not pages:
        return []
    folder = f"{_EP_PATH}{_safe_name(listener.name)}/"
    names: dict[str, list[str]] = {}
    for name, content_type in pages.items():
        names.setdefault(content_type, []).append(re.escape(name))
    return [_block(f"location ^~ {folder}", "\n".join([
        "internal;",
        "ssi  on;",
        # empty types{} + default_type forces the stored content_type over
        # the .html mime lookup
        "types  { }",
        "return  404;",
        *(
            _block(f"location ~ ^{re.escape(folder)}(?<cx_page_file>{'|'.join(some)})\\.html$", "\n".join([
                f"alias  {_errorfiles_dir(listener)}/_cx_ep/$cx_page_file.html;",
                f"default_type  {content_type};",
            ]))
            for content_type, same in names.items() for some in itertools.batched(same, _PAGES_PER_LOCATION)
        ),
    ]))]


def _is_error_code(code: int) -> bool:
    """Whether Angie takes the status in `error_page`. With another one it
    rejects the whole configuration."""
    return 300 <= code <= 599 and code != 499


def _emit_error_pages(listener: Listener, db: Session, ctx: _GenCtx) -> list[str]:
    """The page for each status: one for this listener rather than one for all
    of them, and then the newest. The policy agent chooses the same one for the
    requests that it blocks (`_error_pages` there)."""
    from app.models.logging import CustomErrorPage

    out: list[str] = []
    pages = db.query(CustomErrorPage).order_by(CustomErrorPage.id.desc()).all()
    for ep in sorted(pages, key=lambda ep: not (ep.listener_ids or ep.listener_id)):
        if not _matches_listener(ep, listener) or not _is_error_code(ep.code):
            continue
        if (listener.id, ep.code) in ctx.err_codes:
            continue
        ctx.err_codes.add((listener.id, ep.code))
        out.append(f"error_page  {ep.code}  {_write_error_page(listener, ep, ctx)};")
    return out


def _matches_backend(entity, backend: Backend) -> bool:
    """Mirror of haproxy._matches_backend — backend_ids list binding or
    legacy single backend_id; unbound entities match all backends."""
    ids = getattr(entity, "backend_ids", None)
    if ids:
        return backend.id in ids
    bid = getattr(entity, "backend_id", None)
    return bid is None or bid == backend.id


# ------------------------------------------------------------------
# Listeners → server{}
# ------------------------------------------------------------------

CIPHER_BASELINES = {
    "fips": "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256",
    "fedramp": "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
    "pci": "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-GCM-SHA384",
    "modern": "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305",
}

QUANTUM_SAFE_CURVES = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384"

# OpenSSL curve names → AWS-LC names (ssl_ecdh_curve rejects the
# OpenSSL spellings on this build — verified against angie -t).
_CURVE_ALIASES = {
    "secp256r1": "P-256", "prime256v1": "P-256",
    "secp384r1": "P-384", "secp521r1": "P-521",
    "secp256k1": "P-224",  # AWS-LC has no secp256k1 for TLS — nearest
}


def _quantum_safe_curves() -> str:
    return ":".join(_CURVE_ALIASES.get(c, c) for c in QUANTUM_SAFE_CURVES.split(":"))



_TLS_MIN_TO_PROTOCOLS = {
    "TLSv1.0": "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3",
    "TLSv1": "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3",
    "TLSv1.1": "TLSv1.1 TLSv1.2 TLSv1.3",
    "TLSv1.2": "TLSv1.2 TLSv1.3",
    "TLSv1.3": "TLSv1.3",
}


def _resolve_listener_cipher_suite(listener: Listener, db: Session):
    """Resolve a listener cipher suite by immutable id, with legacy name fallback."""
    from app.models.proxy import CipherSuite

    opts = listener.options or {}
    legacy_name = str(opts.get("cipher_suite") or "").strip()
    cipher = db.get(CipherSuite, listener.cipher_suite_id) if listener.cipher_suite_id else None
    if cipher:
        return cipher, None
    if listener.cipher_suite_id:
        return None, f"# cipher_suite id {listener.cipher_suite_id} not found"
    if not legacy_name:
        return None, None
    cipher = db.query(CipherSuite).filter(CipherSuite.name == legacy_name).first()
    if not cipher:
        return None, f"# cipher_suite '{legacy_name}' not found"
    return cipher, None


def _backend_hsts_value(backend: Backend | None) -> str | None:
    """Strict-Transport-Security value for one site, or None when disabled."""
    if backend is None or not getattr(backend, "hsts_enabled", False):
        return None
    if "tcp" in (backend.mode, backend.protocol):
        return None  # not a site: the HSTS settings do not list it
    max_age = 31536000 if backend.hsts_max_age is None else backend.hsts_max_age
    sts = f"max-age={max_age}"
    if backend.hsts_include_subdomains:
        sts += "; includeSubDomains"
    if backend.hsts_preload:
        sts += "; preload"
    return sts


def _site_location_lines(backend: Backend, ctx: _GenCtx) -> list[str]:
    """What the headers at server level need to know about the backend, and
    those that can only be taken away in its own location."""
    return [
        *([f'set  $cx_site  "{backend.id}";'] if ctx.cur_site_mixed else []),
        *(f"more_clear_headers  {name};" for name in dict.fromkeys(ctx.location_clears.get(backend.id, []))),
    ]


def _emit_site_routing(
    default_id: int, routes: list[_Route], ctx: _GenCtx, answers: bool, pages: bool,
) -> list[str]:
    """$cx_site: the backend (its id, 0 for none) whose header rules and HSTS
    policy a response gets, for a server block where that makes a difference.

    The location of a backend sets it. With `answers`, redirects or coreX's own
    paths answer before a request gets there, so its backend is looked up here,
    from the same first-match rules: in reverse, so that the first match wins,
    and also for internal paths, which still follow host routing. Angie goes
    through this again on the way to a response page (`pages`), whose path says
    nothing about the backend."""
    if not ctx.cur_site_mixed:
        return []
    lines = [f"if ($uri ~ {_if_regex(f'^{_EP_PATH}')}) {{ break; }}"] if pages else []
    lines.append(f'set  $cx_site  "{default_id}";')
    for rule, conds in reversed(routes) if answers else ():
        rid = int(rule.id)
        lines.append(f"# site of backend rule {rid}: {_safe_token(rule.name or 'unnamed')}")
        bit_vars: list[str] = []
        for idx, cond in enumerate(conds):
            bit = f"$cx_site_br{rid}_c{idx}"
            lines += _emit_condition_bit(cond, bit, f"$cx_site_br{rid}_v{idx}", f"$cx_site_br{rid}_p{idx}")
            bit_vars.append(bit)
        concat = "".join("${" + var[1:] + "}" for var in bit_vars)
        bits = f"$cx_site_br{rid}_bits"
        lines.append(f'set  {bits}  "{concat}";')
        joins = [str(c.get("join") or "and") for c in conds[1:]]
        pattern = _truth_table_regex(joins, len(conds))
        lines.append(_block(
            f"if ({bits} ~ {_if_regex(pattern)})",
            f'set  $cx_site  "{int(rule.backend_id)}";',
        ))
    return lines


def _emit_site_hsts(sites: set[int], ctx: _GenCtx) -> list[str]:
    """Strict-Transport-Security for one server block of a TLS listener, which
    can route to the backends in `sites`.

    headers_more, not add_header: it takes the place of the header of a
    backend, and a response header rule can change it. TCP backends count too,
    so that they do not inherit the policy of a site. A backend without a
    policy keeps the header that it sends itself.
    """
    values = [_backend_hsts_value(ctx.backends.get(i)) for i in sites]
    if not any(values):
        return []
    if len(set(values)) == 1:
        return [f'more_set_headers  {_nginx_string(f"Strict-Transport-Security: {values[0]}")};']
    ctx.cur_site_mixed = True
    policies = [
        f"{i} {_nginx_string(value)};" for i, backend in sorted(ctx.backends.items())
        if (value := _backend_hsts_value(backend))
    ]
    ctx.http_maps.append(_block(
        "map $cx_site $cx_hsts", "\n".join([*policies, "default $sent_http_strict_transport_security;"])))
    return ['more_set_headers  "Strict-Transport-Security: $cx_hsts";']


class TlsProfile(NamedTuple):
    """What a listener's cipher suite says. Empty: the proxy's own default."""

    ciphers: str = ""  # for TLS 1.2 and below
    curves: str = ""
    protocols: str = ""  # as in `ssl_protocols`
    notes: tuple[str, ...] = ()  # comments: what was left out, and why


def listener_tls_profile(listener: Listener, db: Session) -> TlsProfile:
    """CipherSuite → ciphers, curves and versions, for both proxies.

    TLS 1.2-and-below ciphers are configurable on this AWS-LC build; TLS 1.3
    suite names remain informational comments because ssl_conf_command is
    unsupported.
    """
    cipher, warning = _resolve_listener_cipher_suite(listener, db)
    if warning:
        return TlsProfile(notes=(warning,))
    if not cipher:
        # Mozilla Intermediate AEAD suites with forward secrecy, plus ML-KEM
        # hybrid groups. TLS 1.2 and 1.3 stay enabled by the caller. That is
        # the combination SSL Labs currently grades as A, and it keeps
        # quantum-safe key exchange on.
        return TlsProfile(CIPHER_BASELINES["modern"], _quantum_safe_curves())
    raw = cipher.ciphers or CIPHER_BASELINES.get(cipher.baseline, "")
    try:
        raw = validate_openssl_cipher_list(raw) or ""
    except ValueError:
        return TlsProfile(notes=(f"# cipher_suite '{cipher.name}' ignored: invalid or unsupported cipher list",))
    suites = [c for c in raw.split(":") if c.strip()]
    v13 = [s for s in suites if s.startswith("TLS_")]
    return TlsProfile(
        ":".join(s for s in suites if not s.startswith("TLS_")),
        _quantum_safe_curves() if cipher.quantum_safe else "",
        _TLS_MIN_TO_PROTOCOLS.get(cipher.min_tls_version or "", ""),
        ("# TLS1.3 ciphersuites not configurable on AWS-LC "
         f"(ssl_conf_command unsupported): {':'.join(v13)}",) if v13 else (),
    )


def _emit_cipher_directives(listener: Listener, db: Session, include_hsts: bool = True) -> list[str]:
    """CipherSuite → ssl_* directives. include_hsts is accepted for call-site
    compatibility and ignored: HSTS is a per-site header policy, not a
    cipher-suite setting."""
    profile = listener_tls_profile(listener, db)
    return [
        *([f'ssl_ciphers  "{profile.ciphers}";'] if profile.ciphers else []),
        *profile.notes,
        *([f'ssl_ecdh_curve  "{profile.curves}";'] if profile.curves else []),
        *([f"ssl_protocols  {profile.protocols};"] if profile.protocols else []),
    ]


_SNI_HOST_RE = re.compile(
    r"^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def _listener_cert_records(listener: Listener, db: Session) -> list[tuple[Any, str, str]]:
    """Resolved (Certificate, cert_path, key_path) tuples on disk, in order."""
    cert_ids = list(listener.certificate_ids or [])
    if listener.certificate_id and listener.certificate_id not in cert_ids:
        cert_ids.insert(0, listener.certificate_id)
    if not cert_ids:
        return []
    from app.models.proxy import Certificate

    seen: set[int] = set()
    records: list[tuple[Any, str, str]] = []
    for cid in cert_ids:
        if cid in seen:
            continue
        seen.add(cid)
        cert = db.get(Certificate, cid)
        # HAProxy wanted a combined haproxy.pem; nginx takes the split
        # fullchain/key pair directly — both already on disk under CERT_DIR.
        if cert and cert.cert_path and os.path.exists(cert.cert_path):
            key = cert.key_path if cert.key_path and os.path.exists(cert.key_path) else cert.cert_path
            records.append((cert, cert.cert_path, key))
    return records


def _cert_paths(listener: Listener, db: Session) -> list[tuple[str, str]]:
    """(cert, key) pairs for ssl_certificate lines."""
    return [(pem, key) for _, pem, key in _listener_cert_records(listener, db)]


def _cert_sni_names(cert: Any) -> list[str]:
    """DNS names from the certificate's signed subjectAltName extension.

    Clients validate hostnames against SANs only, so the configured domain,
    wildcard flag and subject CN are deliberately not consulted.
    """
    names: list[str] = []
    for raw in str(getattr(cert, "sans", None) or "").split(","):
        name = raw.strip().lower().rstrip(".")
        if not name or len(name) > 253 or not _SNI_HOST_RE.match(name):
            continue
        if name.startswith("*.") and "." not in name[2:]:
            continue
        if name not in names:
            names.append(name)
    return names


def _sni_server_name_token(name: str) -> str:
    """Render one certificate SAN as an Angie server_name token.

    Angie wildcards match one or more DNS labels, while TLS wildcards cover
    exactly one. Emit an anchored single-label regex so ``*.example.com``
    cannot steal ``app.team.example.com``.
    """
    if name.startswith("*."):
        # server_name regexes start with "~" ( "~*" is a location modifier).
        # Host/SNI names are matched in lowercase, so a lowercase pattern is enough.
        return "~^[^.]+\\." + re.escape(name[2:]) + "$"
    return name


def _server_name_tokens(names: list[str], any_depth: bool) -> list[str]:
    """The `server_name` tokens of a block, a plain name first.

    For a request without a usable Host header, `$host` is the first one, and
    that goes into the logs, into redirects and to the backend. So it must not
    be a pattern. A block with only wildcards gets a name that they match.
    """
    names = sorted(names, key=lambda name: name.startswith("*."))
    if names[0].startswith("*."):
        names.insert(0, "_" + names[0][1:])
    return names if any_depth else [_sni_server_name_token(name) for name in names]


def _default_server_names(
    label: str,
    names: list[str],
    primary_sans: list[str],
    taken: set[str],
) -> list[str]:
    """server_name list for the default server block of a listener.

    It gets every host that no other block has, so names only matter where a
    wildcard of another block would match them. The listener's label is there
    for people. It must not claim a host that is `taken`, because Angie keeps
    the first registration on a socket.
    """
    sans = [name for name in names if name in primary_sans]
    rest = [name for name in names if name not in primary_sans]
    if label.lower() not in taken:
        sans.append(label)
    return [*sans, *rest] or ["_"]


def _sni_name_covers(pattern: str, candidate: str) -> bool:
    """True when SAN *pattern* covers *candidate* (exact or single-label wildcard)."""
    if pattern == candidate:
        return True
    if pattern.startswith("*.") and not candidate.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        if candidate.endswith(suffix):
            label = candidate[: -len(suffix)]
            return bool(label) and "." not in label
    return False


def _naive_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def _cert_is_usable(cert: Any, now: datetime) -> bool:
    """True when the certificate is inside its validity window, or undated."""
    not_before = _naive_utc(getattr(cert, "not_before", None))
    not_after = _naive_utc(getattr(cert, "not_after", None))
    if not_before is not None and not_before > now:
        return False
    if not_after is not None and not_after <= now:
        return False
    return True


def _cert_selection_rank(cert: Any, now: datetime, attachment_index: int) -> tuple[int, datetime, int]:
    usable = 1 if _cert_is_usable(cert, now) else 0
    not_after = _naive_utc(getattr(cert, "not_after", None)) or datetime.max
    return (usable, not_after, attachment_index)


def _key_algorithm_from_key_type(cert: Any) -> str | None:
    key_type = str(getattr(cert, "key_type", None) or "").lower()
    if key_type.startswith("rsa"):
        return "rsa"
    if key_type.startswith("ecdsa") or key_type.startswith("ec"):
        return "ecdsa"
    if "ed25519" in key_type:
        return "ed25519"
    if "ed448" in key_type:
        return "ed448"
    return None


def _pem_leaf_key_algorithm(path: str) -> str | None:
    """Return rsa/ecdsa/ed25519/ed448 from a PEM certificate or key file."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError:
        return None

    key = None
    try:
        key = x509.load_pem_x509_certificate(data).public_key()
    except ValueError:
        try:
            key = load_pem_private_key(data, password=None)
        except (ValueError, TypeError):
            return None
    if isinstance(key, rsa.RSAPublicKey) or isinstance(key, rsa.RSAPrivateKey):
        return "rsa"
    if isinstance(key, ec.EllipticCurvePublicKey) or isinstance(key, ec.EllipticCurvePrivateKey):
        return "ecdsa"
    if isinstance(key, ed25519.Ed25519PublicKey) or isinstance(key, ed25519.Ed25519PrivateKey):
        return "ed25519"
    if isinstance(key, ed448.Ed448PublicKey) or isinstance(key, ed448.Ed448PrivateKey):
        return "ed448"
    return None


def _leaf_key_algorithm(cert: Any, pem_path: str, key_path: str) -> str:
    """Leaf key algorithm Angie uses to pick among certificates on one server."""
    return (
        _pem_leaf_key_algorithm(pem_path)
        or _pem_leaf_key_algorithm(key_path)
        or _key_algorithm_from_key_type(cert)
        or f"unknown:{getattr(cert, 'id', id(cert))}"
    )


def _select_group_certificates(
    records: list[tuple[Any, str, str]],
    now: datetime | None = None,
) -> list[tuple[str, str]]:
    """Keep at most one certificate per leaf key algorithm in a SAN group.

    A later certificate of the same algorithm replaces the earlier one, so an
    expired duplicate would otherwise displace a working certificate. Prefer a
    currently usable certificate, then the later expiry, then the later
    attachment.
    """
    if now is None:
        now = datetime.now(UTC).replace(tzinfo=None)
    chosen: dict[str, tuple[tuple[int, datetime, int], str, str]] = {}
    order: list[str] = []
    for idx, (cert, pem, key) in enumerate(records):
        algo = _leaf_key_algorithm(cert, pem, key)
        rank = _cert_selection_rank(cert, now, idx)
        previous = chosen.get(algo)
        if previous is None:
            chosen[algo] = (rank, pem, key)
            order.append(algo)
        elif rank > previous[0]:
            chosen[algo] = (rank, pem, key)
    return [(chosen[algo][1], chosen[algo][2]) for algo in order]


def _listener_cert_groups(listener: Listener, db: Session) -> list[tuple[list[str], list[tuple[str, str]]]]:
    """Attached certificates grouped into one server{} block per name set.

    One server{} block loads several static certificates only to pick by key
    algorithm (RSA + ECDSA for the same names); a second certificate of the
    same algorithm replaces the first. Certificates for different names are
    therefore split into SNI-selected server blocks. Usable certificates claim
    hostnames ahead of expired ones so an earlier expired certificate never
    shadows a valid certificate attached later.
    """
    certs = _cert_paths(listener, db)
    if len(certs) <= 1:
        return [([], certs)] if certs else []
    records = _listener_cert_records(listener, db)
    if [(pem, key) for _, pem, key in records] != certs:
        return [([], certs)]

    now = datetime.now(UTC).replace(tzinfo=None)
    sanless_records: list[tuple[Any, str, str]] = []
    groups: list[tuple[frozenset[str], list[str], list[tuple[Any, str, str]]]] = []
    for cert, pem, key in records:
        names = _cert_sni_names(cert)
        if not names:
            sanless_records.append((cert, pem, key))
            continue
        group_key = frozenset(names)
        target = next((g for g in groups if g[0] == group_key), None)
        if target is None:
            target = (group_key, names, [])
            groups.append(target)
        target[2].append((cert, pem, key))

    if not groups:
        return [([], _select_group_certificates(sanless_records, now=now))]

    evaluated = [
        (
            names,
            group_records,
            any(_cert_is_usable(cert, now) for cert, _, _ in group_records),
        )
        for _, names, group_records in groups
    ]
    usable_claimed: list[str] = []
    claimed: set[str] = set()
    usable_surviving: list[tuple[list[str], list[tuple[Any, str, str]]]] = []
    for names, group_records, usable in evaluated:
        if not usable:
            continue
        own = [n for n in names if n not in claimed]
        if not own:
            continue
        claimed.update(own)
        usable_claimed.extend(own)
        usable_surviving.append((own, group_records))

    unusable_surviving: list[tuple[list[str], list[tuple[Any, str, str]]]] = []
    for names, group_records, usable in evaluated:
        if usable:
            continue
        own = [
            n for n in names
            if n not in claimed and not any(_sni_name_covers(u, n) for u in usable_claimed)
        ]
        if not own:
            continue
        claimed.update(own)
        unusable_surviving.append((own, group_records))

    surviving_records = [*usable_surviving, *unusable_surviving]
    if sanless_records:
        sanless_usable = [r for r in sanless_records if _cert_is_usable(r[0], now)]
        extra_default = sanless_usable if usable_surviving else sanless_records
        if extra_default:
            # If the first attached cert had no SANs and is usable, keep it as
            # the fallback default server; otherwise merge into default group.
            first_had_no_sans = not _cert_sni_names(records[0][0])
            if first_had_no_sans and (sanless_usable or not usable_surviving):
                surviving_records = [([], extra_default), *surviving_records]
            else:
                d_names, d_recs = surviving_records[0]
                surviving_records[0] = (d_names, [*d_recs, *extra_default])

    surviving = [
        (own, _select_group_certificates(group_records, now=now))
        for own, group_records in surviving_records
    ]
    if len(surviving) == 1:
        return [([], surviving[0][1])]
    return surviving


def _static_cert_lines(pairs: list[tuple[str, str]]) -> list[str]:
    out: list[str] = []
    for pem, key in pairs:
        out.append(f"ssl_certificate      {pem};")
        out.append(f"ssl_certificate_key  {key};")
    return out


def _listener_allow_0rtt(listener: Listener) -> bool:
    return bool((listener.options or {}).get("allow_0rtt"))


def _emit_early_data_guard(listener: Listener) -> list[str]:
    """Reject replayable non-idempotent HTTP requests carried in TLS early data."""
    if not _listener_allow_0rtt(listener):
        return []
    return [
        "# TLS early data: reject replayable non-idempotent requests (425 Too Early)",
        "set  $cx_early_unsafe  0;",
        'if ($ssl_early_data = "1") { set  $cx_early_unsafe  1; }',
        "if ($request_method ~ ^(GET|HEAD)$) { set  $cx_early_unsafe  0; }",
        "if ($cx_early_unsafe = 1) { return  425; }",
    ]


def _emit_alt_svc(listener: Listener, ctx: _GenCtx, has_tls: bool) -> list[str]:
    """Advertise QUIC to non-HTTP/3 clients through a conditional Alt-Svc header.
    A response header rule for it comes later, and takes its place."""
    if not (listener.quic and has_tls):
        return []
    opts = listener.options or {}
    alt_svc = str(opts.get("alt_svc") or f'h3=":{listener.bind_port}"; ma=86400')
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in alt_svc):
        raise ValueError(f"listener '{listener.name}': options.alt_svc must not contain control characters")

    var = f"$cx_alt_svc_{listener.id}"
    ctx.http_maps.append(
        _block(
            f"map $http3 {var}",
            f"default {_map_quote(alt_svc)};\nh3 \"\";",
        )
    )
    return [f'more_set_headers  {_nginx_string("Alt-Svc: " + var)};']


# ------------------------------------------------------------------
# Proxy-owned endpoint guard for rewrite-phase backend routing
# ------------------------------------------------------------------

def _regex_alternation_exact(values: list[str]) -> str:
    return "^(?:" + "|".join(re.escape(v) for v in sorted(set(values))) + ")$"


def _page_protect_endpoint_paths(db: Session) -> list[str]:
    """Exact paths answered by Page Protect locations (empty when disabled)."""
    from app.models.page_protect import PageProtectPolicy
    from app.services.page_protect import (
        get_beacon_settings,
        get_client_hash_settings,
        get_report_path,
        is_page_protect_enabled,
    )

    if not is_page_protect_enabled(db):
        return []
    paths = {get_report_path(db)}
    paths.update(
        p for (p,) in db.query(PageProtectPolicy.report_path).distinct()
        if p
    )
    out = [_safe_token(p) for p in sorted(paths)]
    beacon = get_beacon_settings(db)
    if beacon.get("enabled") or beacon.get("trust_enabled"):
        out += [
            _safe_token(beacon["beacon_path"]),
            _safe_token(beacon["beacon_script_path"]),
        ]
    client_hash = get_client_hash_settings(db)
    if client_hash["active"]:
        out += [
            _safe_token(client_hash["query_path"]),
            _safe_token(client_hash["upload_path"]),
        ]
    return out


def _internal_route_patterns(listener: Listener, db: Session) -> list[str]:
    """Regexes for endpoints that must beat user backend rules.

    HAProxy emitted ACME, CAPTCHA, MCP, and inline Page Protect handling before
    listener `use_backend` rules. rewrite-phase `goto` otherwise runs before
    nginx location selection, so these paths need an explicit guard bit.
    """
    patterns = _own_path_patterns(listener, db)
    if (listener.protocol or "http") != "mcp" \
            and (listener.options or {}).get("mcp_route_enabled") \
            and _mcp_gateway_enabled(db):
        patterns.append("^/mcp")
        patterns.append("^" + re.escape("/.well-known/oauth-protected-resource"))
    return patterns


def _own_path_patterns(listener: Listener, db: Session) -> list[str]:
    """Regexes for the paths that coreX answers itself, whatever the site does."""
    patterns: list[str] = []
    if not listener.ssl_enabled:
        patterns.append(r"^/\.well-known/acme-challenge/")
    if _listener_has_challenge_action(db, listener):
        cap = re.escape(_captcha_proxy_path())
        # The exact challenge/verify endpoints and the service proxy all live
        # below this trailing-slash prefix (`path_beg <cap>/` parity).
        patterns.append(f"^{cap}/")
    pp_paths = _page_protect_endpoint_paths(db)
    if pp_paths:
        patterns.append(_regex_alternation_exact(pp_paths))
    return patterns


def _emit_own_paths_guard(listener: Listener, db: Session, pages: bool) -> list[str]:
    """Goes before the redirects and rewrites of the server. A rule for all
    paths would else answer for coreX's own, or send them to a backend: no
    certificate could be issued, and no CAPTCHA solved. Angie goes through the
    rules again on the way to a response page (``pages``)."""
    patterns = [*([f"^{_EP_PATH}"] if pages else []), *_own_path_patterns(listener, db)]
    return [f"if ($uri ~ {_if_regex(pattern)}) {{ break; }}" for pattern in patterns]


def _emit_internal_path_guard(patterns: list[str]) -> list[str]:
    if not patterns:
        return []
    lines = ["set  $cx_internal_path 0;"]
    for pattern in patterns:
        lines.append(_block(
            f"if ($uri ~ {_if_regex(pattern)})",
            "set  $cx_internal_path 1;",
        ))
    return lines


# ------------------------------------------------------------------
# CAPTCHA data-plane routing — cap_api_proxy / cap_service_proxy parity
# ------------------------------------------------------------------

def _captcha_proxy_path() -> str:
    """Sanitized CAPTCHA_PROXY_PATH (no trailing slash). Braces/whitespace
    would break nginx location syntax; a URL path never needs them here."""
    raw = str(settings.CAPTCHA_PROXY_PATH or "/_cap").rstrip("/") or "/_cap"
    return re.sub(r"[^A-Za-z0-9/_.\-]", "", raw)


def _captcha_service_hostport() -> tuple[str, bool]:
    """Parse CAPTCHA_SERVICE_URL → (host:port, https?)."""
    from urllib.parse import urlparse

    p = urlparse(str(settings.CAPTCHA_SERVICE_URL or "http://cap:3000"))
    https = p.scheme == "https"
    host = _safe_token(p.hostname or "cap")
    port = p.port or (443 if https else 3000)
    return f"{host}:{port}", https


def _listener_has_challenge_action(db: Session, listener: Listener) -> bool:
    """True when any enabled rule scoped to this listener uses a challenge
    action (WAF rule/rate, security rule, rate limit, API Armor auth policy,
    business-logic rule).

    force_https plain-HTTP listeners redirect everything to HTTPS — the
    challenge must fire on the TLS listener after the redirect. The agent
    leaves it out for requests that `_TO_HTTPS` marks."""
    if listener.force_https and not listener.ssl_enabled:
        return False
    # WAF rules — action or rate-limited action.
    try:
        for rule in waf_rules_for_listener(db, listener.id):
            if (rule.action or "") == "challenge":
                return True
            if rule.rate_enabled and (rule.rate_action or "") == "challenge":
                return True
    except Exception:
        pass
    # Security rules.
    try:
        from app.services.security_rules import rules_for_listener as sec_rules_for_listener
        for rule in sec_rules_for_listener(db, listener.id):
            if (rule.action or "") == "challenge":
                return True
    except Exception:
        pass
    # Rate limits.
    try:
        from app.models.routing import RateLimit
        for rl in db.query(RateLimit).filter(RateLimit.enabled.is_(True)).all():
            if _matches_listener(rl, listener) and (rl.action or "") == "challenge":
                return True
    except Exception:
        pass
    # API Armor auth policies — on_failure=challenge.
    try:
        from app.models.api_armor import AuthPolicy
        for p in db.query(AuthPolicy).filter(AuthPolicy.enabled.is_(True)).all():
            if p.on_failure != "challenge":
                continue
            lids = p.listener_ids or []
            if not lids or listener.id in lids:
                return True
    except Exception:
        pass
    # Business-logic rules.
    from app.services.business_logic import enabled_rules, rule_covers

    return any(r.action == "challenge" and rule_covers(r, listener.id) for r in enabled_rules(db))


def _any_listener_has_challenge(db: Session) -> bool:
    """True when any enabled HTTP listener carries a challenge-action rule —
    gates the cap upstream blocks (the old emit's `_any_listener_has_challenge`)."""
    for listener in db.query(Listener).filter(Listener.enabled.is_(True)).all():
        if (listener.mode or "http") == "http" and _listener_has_challenge_action(db, listener):
            return True
    return False


def _captcha_provider(db: Session) -> str:
    return str(_get_setting(db, "captcha_provider", "cap") or "cap")


def _listener_has_pow_challenge(db: Session, listener: Listener) -> bool:
    """True when a security rule on the listener issues invisible-PoW challenges
    — those always solve against Cap, whatever the active provider is."""
    try:
        from app.services.security_rules import rules_for_listener as sec_rules_for_listener
        return any(
            (r.action or "") == "challenge" and getattr(r, "challenge_mode", None) == "pow"
            for r in sec_rules_for_listener(db, listener.id)
        )
    except Exception:
        return False


def _needs_cap_service(db: Session, listener: Listener | None = None) -> bool:
    """Cap service proxy is needed when Cap is the active provider or (for the
    given listener, or any enabled HTTP listener) a PoW challenge rule exists."""
    if _captcha_provider(db) == "cap":
        return True
    if listener is not None:
        return _listener_has_pow_challenge(db, listener)
    return any(
        (lst.mode or "http") == "http" and _listener_has_pow_challenge(db, lst)
        for lst in db.query(Listener).filter(Listener.enabled.is_(True)).all()
    )


def _captcha_api_proxy_body(db: Session, ctx: _GenCtx, target_path: str) -> str:
    """Shared body of the challenge/verify exact-match locations.

    xngin_enable off is the `http-request allow if is_cap_proxy` parity —
    the challenge page must never be re-challenged or WAF-blocked (redirect
    loop), and xngin's response hold mode keys off the same flag. The API
    is HTTPS-only on the internal network (self-signed cert), matching the
    old `server api … ssl verify none`. Host/X-Forwarded-* feed the verify
    endpoint's same-origin redirect check and client-binding hash; the JA4
    header is the agent-side binding's third component (only forwarded when
    the fingerprint engine is enabled, exactly like the old frontend emit —
    otherwise the two hash sides disagree)."""
    lines = [
        "xngin_enable  off;",
        f"rewrite  ^  {target_path}  break;",
        f"proxy_pass  https://{_CAP_API_UPSTREAM};",
        "proxy_ssl_verify  off;",
        "proxy_http_version  1.1;",
        'proxy_set_header  Connection  "";',
        "proxy_set_header  Host  $host;",
        "proxy_set_header  X-Real-IP  $remote_addr;",
        "proxy_set_header  X-Forwarded-For  $proxy_add_x_forwarded_for;",
        "proxy_set_header  X-Forwarded-Proto  $cx_scheme;",
        *ctx.location_real_ip,
    ]
    if _truthy(_get_setting(db, "ja4_enabled", True)):
        lines.append("proxy_set_header  X-JA4-Fingerprint  $xngin_ja4;")
    return "\n".join(lines)


def _emit_captcha_locations(listener: Listener, db: Session, ctx: _GenCtx) -> list[str]:
    """`use_backend cap_api_proxy/cap_service_proxy` parity.

    `/_cap/challenge` + `/_cap/verify` are exact matches → the backend
    API's challenge page + verify endpoint; everything else under the
    prefix (Cap widget API calls `/{siteKey}/challenge|redeem`, self-hosted
    widget assets) strips the prefix and proxies to the Cap service — only
    when the active provider is cap or the listener has invisible-PoW rules
    (reCAPTCHA/Turnstile talk directly to Google/Cloudflare)."""
    if not _listener_has_challenge_action(db, listener):
        return []
    cap = _captcha_proxy_path()
    out = [
        _block(f"location = {cap}/challenge",
               _captcha_api_proxy_body(db, ctx, "/api/v1/waf/captcha")),
        _block(f"location = {cap}/verify",
               _captcha_api_proxy_body(db, ctx, "/api/v1/waf/verify-captcha")),
    ]
    if _needs_cap_service(db, listener):
        _, https = _captcha_service_hostport()
        scheme = "https" if https else "http"
        out.append(_block(
            f"location ^~ {cap}/",
            "\n".join([
                "xngin_enable  off;",
                # trailing-slash proxy_pass swaps the location prefix for
                # `/` — `set-path %[path,regsub(^{cap_path},)]` parity.
                f"proxy_pass  {scheme}://{_CAP_SERVICE_UPSTREAM}/;",
                "proxy_ssl_verify  off;",
                "proxy_http_version  1.1;",
                'proxy_set_header  Connection  "";',
                "proxy_set_header  Host  $host;",
                "proxy_set_header  X-Real-IP  $remote_addr;",
                "proxy_set_header  X-Forwarded-For  $proxy_add_x_forwarded_for;",
                "proxy_set_header  X-Forwarded-Proto  $cx_scheme;",
                *ctx.location_real_ip,
            ])))
    return out


def generate_captcha_upstreams(db: Session) -> str:
    """`backend cap_api_proxy` / `cap_service_proxy` parity — emitted only
    when at least one enabled listener carries a challenge-action rule."""
    if not _any_listener_has_challenge(db):
        return ""
    api_host = _safe_token(str(settings.CAPTCHA_API_BACKEND_HOST or "api"))
    api_port = int(settings.CAPTCHA_API_BACKEND_PORT or 8000)
    parts = [_block(f"upstream {_CAP_API_UPSTREAM}", "\n".join([
        *_own_service_lines(f"{api_host}:{api_port}"),
        f"zone  {_CAP_API_UPSTREAM} 1m;",
        "keepalive  8;",
    ]))]
    if _needs_cap_service(db):
        hostport, _ = _captcha_service_hostport()
        parts.append(_block(f"upstream {_CAP_SERVICE_UPSTREAM}", "\n".join([
            *_own_service_lines(hostport),
            f"zone  {_CAP_SERVICE_UPSTREAM} 1m;",
            "keepalive  8;",
        ])))
    return "\n\n".join(parts)


def _pp_sink_lines(body_max: int) -> str:
    """Answer a Page Protect POST from the loopback sink.

    A rewrite-phase `return` answers before the access phase, so the
    agent would never see the request; proxying to the sink lets the
    agent inspect the full body (and add `res-hdr-set` headers) first.
    The body itself is not forwarded to the sink.
    """
    return "\n".join([
        f"client_max_body_size  {body_max};",
        "xngin_body_inspect  on;",
        f"xngin_body_max  {body_max};",
        f"proxy_pass  http://{settings.PAGE_PROTECT_SINK_SOCKET}:/;",
        "proxy_set_header  Host  cx-pp-sink;",
        "proxy_pass_request_body  off;",
        'proxy_set_header  Content-Length  "";',
    ])


def generate_page_protect_sink_server(db: Session) -> str:
    """Loopback 204 sink for the Page Protect POST endpoints."""
    from app.services.page_protect import is_page_protect_enabled

    if not is_page_protect_enabled(db):
        return ""
    return _block("server", "\n".join([
        f"listen  {settings.PAGE_PROTECT_SINK_SOCKET};",
        "server_name  cx-pp-sink;",
        "access_log  off;",
        _block("location /", "return  204;"),
    ]))


def _emit_page_protect_locations(listener: Listener, db: Session, ctx: _GenCtx) -> list[str]:
    """Page Protect endpoints — paths HAProxy answered inline.
    CSP-report, beacon-POST and client-hash endpoints proxy to the
    loopback sink's 204 so the agent inspects them first (it captures
    their bodies into $xngin_csp_report / $xngin_asset_beacon for the
    JSON log); the beacon script aliases the JS on the shared data
    volume (lf-file parity)."""
    from app.services.page_protect import (
        CLIENT_UPLOAD_MAX_BYTES_CAP,
        get_beacon_settings,
        get_client_hash_settings,
        is_page_protect_enabled,
    )

    if not is_page_protect_enabled(db):
        return []
    # each policy may carry its own report_path — cover all + default.
    endpoint_paths = _page_protect_endpoint_paths(db)
    beacon = get_beacon_settings(db)
    client_hash = get_client_hash_settings(db)
    beacon_paths = {
        _safe_token(beacon["beacon_path"]),
        _safe_token(beacon["beacon_script_path"]),
    } if beacon.get("enabled") or beacon.get("trust_enabled") else set()
    if client_hash["active"]:
        beacon_paths |= {
            _safe_token(client_hash["query_path"]),
            _safe_token(client_hash["upload_path"]),
        }
    # Cap body to PAGE_PROTECT_REPORT_BODY_MAX_BYTES so unauthenticated
    # callers cannot dump 100m bodies into access logs.
    body_max = int(getattr(settings, "PAGE_PROTECT_REPORT_BODY_MAX_BYTES", 16384) or 16384)
    report_paths = [p for p in endpoint_paths if p not in beacon_paths]
    out = [_block(f"location = {p}",
                  "limit_except  POST  { deny all; }\n" + _pp_sink_lines(body_max))
           for p in report_paths]
    if client_hash["active"]:
        out.append(_block(
            f"location = {_safe_token(client_hash['query_path'])}",
            _with_server_add_headers(
                "limit_except  POST  { deny all; }\n"
                + _pp_sink_lines(body_max)
                + '\nadd_header  Cache-Control  "no-store"  always;', ctx)))
        upload_max = min(int(client_hash["upload_max_bytes"]), CLIENT_UPLOAD_MAX_BYTES_CAP)
        if upload_max > 0:
            out.append(_block(
                f"location = {_safe_token(client_hash['upload_path'])}",
                "limit_except  POST  { deny all; }\n"
                + _pp_sink_lines(upload_max)))
    if beacon.get("enabled") or beacon.get("trust_enabled"):
        out.append(_block(
            f"location = {_safe_token(beacon['beacon_path'])}",
            "limit_except  POST  { deny all; }\n" + _pp_sink_lines(body_max)))
        out.append(_block(
            f"location = {_safe_token(beacon['beacon_script_path'])}",
            _with_server_add_headers(
                f"alias  {settings.PAGE_PROTECT_BEACON_JS_PATH};\n"
                # Everybody gets the same public file, and browsers need it to
                # earn beacon trust. So no policy may answer for it: the agent
                # is only asked for the risk score in the log and lets it
                # through, no cached deny counts, and the WAF and response
                # rules do not see the response. (`xngin_mode async` would not
                # wait, but the file is sent, and logged, before the answer.)
                "xngin_fail  open;\n"
                "xngin_timeout  50ms;\n"
                'xngin_cache_key  "";\n'
                "xngin_head_uninspectable  pass;\n"
                "xngin_body_inspect  off;\n"
                "xngin_response  off;\n"
                "types { }\n"
                "default_type  application/javascript;\n"
                'add_header  Cache-Control "public,max-age=300,must-revalidate" always;', ctx)))
    return out


def _fingerprint_inspect_lines(db: Session, has_tls: bool, listen_line: str) -> list[str]:
    """xngin fingerprint capture — one inspect directive per capture toggle.

    TLS and h2-over-TLS capture act only through the `listen` address's
    default server; listener validation keeps one listener per addr:port,
    so each listener block is that default server.
    """
    out: list[str] = []
    if has_tls and _capture_on(db, "ja4_enabled"):
        out.append("xngin_tls_inspect  on;")
    if _capture_on(db, "h2fp_enabled"):
        out.append("xngin_h2_inspect  on;")
    # MPTCP listeners take no TCP_SAVE_SYN.
    if _capture_on(db, "ja4t_enabled") and " multipath" not in listen_line:
        out.append("xngin_tcp_inspect  on;")
    if _capture_on(db, "ja4h_enabled"):
        out.append("xngin_ja4h_inspect  on;")
    return out


def _site_listener_options(lines: list[str]) -> list[str]:
    """Raw listener options for the server blocks after the default one.

    Of a raw `listen` they keep what every block on a socket may repeat:
    Angie refuses options of the socket itself (backlog, reuseport, …) twice.
    """
    out: list[str] = []
    for line in lines:
        if _directive(line) == "listen":
            directive, address, *opts = line.rstrip(";").split()
            opts = [opt for opt in opts if opt in {"ssl", "quic", "http2", "proxy_protocol"}]
            line = " ".join([directive, address, *opts]) + ";"
        out.append(line)
    return out


def generate_server_block(listener: Listener, db: Session, ctx: _GenCtx) -> str:
    """The server blocks of one listener: the default one, then one for each
    group of hosts that has a certificate or backend rules of its own."""
    ctx.server_realip_active = False
    ctx.location_real_ip = []
    ctx.server_add_headers = []
    ctx.cur_site_mixed = False
    ctx.location_clears = {}
    ctx.cur_listener_rewrites = False
    ctx.cur_pages = {}
    if not listener.enabled:
        return ""
    name = _safe_name(listener.name)
    addr = normalize_bind_address(listener.bind_address)
    port = listener.bind_port
    bind = hostport(addr, port)

    cert_groups = _listener_cert_groups(listener, db) if listener.ssl_enabled else []
    tls_cert_lines = _static_cert_lines(cert_groups[0][1]) if cert_groups else []
    has_tls = listener.ssl_enabled and bool(tls_cert_lines)

    listen_opts: list[str] = []
    # Angie rejects `listen ... ssl` unless ssl_certificate is present.
    # ssl_enabled alone is not enough when no certificate files are on disk.
    if has_tls:
        listen_opts.append("ssl")
    if listener.proxy_protocol:
        listen_opts.append("proxy_protocol")
    listen_bind_opts, listener_section_opts = _render_angie_options(
        listener.haproxy_options)
    ctx.raw_metrics = next(filter(None, (
        [line for line in lines if _directive(line) == "metric"]
        for lines in (listener_section_opts, _render_angie_options(_global_raw_options(db))[1]))), [])
    listen_opts += listen_bind_opts
    listen_opts += _backlog_opts(ctx, addr, port, listen_bind_opts)
    listen_line = (
        f"listen  {bind}"
        + (" " + " ".join(listen_opts) if listen_opts else "")
        + ";"
    )
    # QUIC/HTTP3 rides UDP on the same port; it hard-requires a
    # certificate in the server block, so gate on TLS actually being
    # configured (ssl_enabled alone isn't enough with no cert files).
    quic_listen = f"listen  {bind} quic reuseport;" if listener.quic and has_tls else None

    default_listen = [listen_line]
    if listener.ssl_enabled and not has_tls:
        default_listen.append("# ssl_enabled but no certificate files — plaintext HTTP")
    if quic_listen:
        default_listen.append(quic_listen)
    # Socket options (backlog, reuseport, raw bind options) may only appear
    # once for each address:port, so they stay on the default block.
    site_listen = [
        f"listen  {bind}" + (" ssl" if has_tls else "")
        + (" proxy_protocol" if listener.proxy_protocol else "") + ";",
        *([f"listen  {bind} quic;"] if quic_listen else []),
    ]

    # `lines` goes into every block, before the certificate and then after it.
    lines: list[str] = []
    # `listen ... http2` is deprecated in Angie ≥1.11 — `http2` is its
    # own directive now.
    # gRPC does not work without it.
    if listener.http2 or listener.protocol == "grpc":
        lines.append("http2  on;")
    # status_zone makes this vhost show up under /status/http/server_zones
    # (per-listener request/response/traffic counters — replaces the HAProxy
    # stats socket per-frontend rows).
    lines.append(f"status_zone  {name};")
    # For the access log. Before any redirect, which would skip it.
    lines.append(f'set  $cx_listener  "{name}";')

    # xngin: one agent group serves all vhosts; the listener ships its id
    # so the agent scopes rules exactly like today's per-frontend emit.
    ctx.cur_listener_vars = [
        'xngin_var     listener_id  "' + str(listener.id) + '";',
        'xngin_var     listener_name "' + name + '";',
        'xngin_var     waf_profile  "'
        + waf_profile_for_listener(listener.id, db, index=ctx.waf_index)
        + '";',
        # Each proxy counts its request ids from its own start, so proxies
        # that share an agent (Swarm HA) send the same ones: the agent tells
        # them apart by this name. In a container it is the container's ID.
        'xngin_var     proxy        "$hostname";',
        # Empty in the request NOTIFY; the response NOTIFY brings back the
        # ID that the agent gave the request, however late it comes.
        'xngin_var     unique_id    "$xngin_unique_id";',
        # The agent only sees the connection, but signatures and the way back
        # from a captcha are about the URL that the visitor sees.
        'xngin_var     visitor_scheme "$cx_scheme";',
    ]
    # API Armor per-listener opt-in — the agent's scope=listener gate
    # reads vars.api_armor from the NOTIFY (is_api_armor ACL parity).
    # cur_listener_vars is re-emitted by every proxy location, which
    # replaces the server-level xngin_var list (merge semantics).
    if (listener.options or {}).get("api_armor"):
        ctx.cur_listener_vars.append('xngin_var     api_armor    "1";')
    for var, value in ctx.listener_response_vars(listener):
        ctx.cur_listener_vars.append(f'xngin_var     {var}  "{value}";')
    lines += [
        "xngin_enable  on;",
        "xngin_group   policy;",
        *_fail_open_lines(listener, db, ctx),
        # Verdicts are kept per client and listener. The agent only marks
        # denies of rate limits that count everything a client does on this
        # listener (Verdict.cache_ttl): they must not hold on another one.
        f'xngin_cache_key  "$binary_remote_addr:{listener.id}";',
    ]
    lines += _fingerprint_inspect_lines(db, has_tls, listen_line)
    if not any(_directive(line) == "xngin_timeout" for line in listener_section_opts) and (
        _tarpit_rate_limits_enabled(db, listener.id)
        or ctx.listener_is_governed(listener)
        or ctx.listener_needs_body_inspect(listener)
        or ctx.listener_needs_response_hook(listener)
    ):
        # xngin's 50ms default would fail the stream long before the
        # policy agent's 5s tarpit hold finishes, while it verifies an
        # agent credential (bcrypt ~200ms, a JWKS fetch up to 5s) or checks
        # a large body (~100ms per MB, and that may have to wait its turn).
        # Only opt into the longer agent wait where one of them can happen.
        # The agent gives up on that a second before, else Angie would ask it
        # again: PATIENCE in modules/heavy.rs.
        lines.append("xngin_timeout  6s;")
    lines += list(ctx.cur_listener_vars)
    # Gate body/response XNAP hooks — unconditional on forces a second
    # agent RTT + response buffering even when the listener has no
    # response-phase consumer / body inspector.
    if ctx.listener_needs_body_inspect(listener):
        lines.append("xngin_body_inspect  on;")
        # Raise capture caps so streamed req-body replacements (mask
        # detokenize) and held response transforms fit; SDK body_stream
        # still chunks the XNAP frames. Defaults are 64k.
        lines.append(f"xngin_body_max  {INSPECTED_BODY_MAX // 1024**2}m;")
        waf_rules = waf_rules_for_listener(db, listener.id, index=ctx.waf_index)
        if allows_large_bodies(waf_rules) or (waf_rules and ctx.listener_may_skip_waf(listener)):
            # The agent decides on the start of a longer body; the default is
            # to answer 413 without asking it. It does so itself unless the
            # WAF rule allows them, or a security rule skips the WAF.
            lines.append("xngin_body_uninspectable  pass;")
    if ctx.listener_needs_response_hook(listener):
        lines.append("xngin_response  on;")
        lines.append(f"xngin_res_body_max  {ctx.held_response_body_max(listener)};")
    elif ctx.listener_needs_response_tap(listener):
        # Passive async tap for API discovery and leak-watch: does not hold
        # client responses or replay WAF response phases; the agent stops
        # the body copy at NOTIFY unless a PII sample or leak scan wants it
        # (decoded per Content-Encoding as it streams).
        lines.append("xngin_response  async;")
        lines.append(f"xngin_res_body_max  {ctx._xngin_tap_body_max};")

    # TLS
    before_certs, lines = lines, []
    if listener.ssl_enabled:
        # One ssl_protocols line — the directive is a bitmask (repeated
        # lines union, never override), so precedence is resolved here:
        # CipherSuite.min_tls_version > listener option > default.
        cipher_lines = _emit_cipher_directives(listener, db)
        cipher_protos = next(
            (l for l in cipher_lines if l.startswith("ssl_protocols")), None)
        if cipher_protos:
            lines.append(cipher_protos)
            cipher_lines = [l for l in cipher_lines if l != cipher_protos]
        else:
            proto = listener.options.get("ssl_protocols") if listener.options else None
            lines.append(f"ssl_protocols  {proto or 'TLSv1.2 TLSv1.3'};")
        lines += cipher_lines
        allow_0rtt = _listener_allow_0rtt(listener)
        lines.append(f"ssl_session_tickets  {'on' if allow_0rtt else 'off'};")
        if allow_0rtt:
            lines.append("ssl_early_data  on;")
        # NOTIFY carries no cipher field — ship the nginx var so rules
        # evaluating http.request.tls.cipher resolve it.
        lines.append('xngin_var     ssl_cipher   "$ssl_cipher";')
        ctx.cur_listener_vars.append('xngin_var     ssl_cipher   "$ssl_cipher";')
    raw_vars = {"xngin_var", "include"}.intersection(map(_directive, listener_section_opts))
    ctx.mcp_vars = ctx.cur_listener_vars if raw_vars else []

    # Error pages: `error_page` at server level catches nginx/upstream
    # errors; agent verdict denies get the same pages from the bundle.
    lines += _emit_error_pages(listener, db, ctx)

    rows = (
        db.query(BackendRule)
        .filter(BackendRule.listener_id == listener.id, BackendRule.enabled.is_(True))
        .order_by(BackendRule.priority, BackendRule.id)
        .all()
    )
    backend_ids = {listener.default_backend_id, *(rule.backend_id for rule in rows)}
    modules = {_proxy_module(ctx.backends[i]) for i in backend_ids if i in ctx.backends}

    lines += _other_modules_tuning(listener, modules, db)

    from app.models.routing import ResponseHeader

    header_rules = [h for h in in_order(db.query(ResponseHeader).all()) if _matches_listener(h, listener)]
    own_headers = _emit_alt_svc(listener, ctx, has_tls)
    timing = _emit_server_timing(listener, db, ctx)

    def headers(site_ids: set[int]) -> list[str]:
        """Those at server level, of a block that can route to these backends.
        Also sets what its locations have to do about them."""
        ctx.cur_site_mixed = False
        ctx.location_clears = {}
        out = [
            *(_emit_site_hsts(site_ids, ctx) if listener.ssl_enabled else []),
            *own_headers,
            *_emit_response_headers(header_rules, site_ids, listener, db, ctx),
            *timing,
        ]
        ctx.server_add_headers = [line for line in out if line.startswith("add_header")]
        return out

    error_pages = [line for line in [*lines, *listener_section_opts] if _directive(line) == "error_page"] or [
        line for line in _render_angie_options(_global_raw_options(db))[1] if _directive(line) == "error_page"]

    # Legacy ownership model: plaintext force-HTTPS rows are redirect-only.
    # They never proxy their default backend or evaluate routing rules; ACME
    # remains available so HTTP-01 validation can complete over plaintext.
    if is_legacy_force_https(listener):
        all_listeners = db.query(Listener).filter(Listener.enabled.is_(True)).all()
        target = redirect_target("$host", inferred_legacy_target_port(listener, all_listeners))
        real_ip = _first_real_ip([ctx.backends.get(listener.default_backend_id)], db)
        if not real_ip and listener.proxy_protocol:
            real_ip = ["real_ip_header  proxy_protocol;", *_emit_proxy_protocol_sources(db)]
        return _block("server", "\n".join([
            *default_listen,
            f"server_name  {name};",
            *before_certs,
            *lines,
            *_error_page_locations(listener, ctx.cur_pages),
            *headers({listener.default_backend_id or 0}),
            # It often has no backend: those of the sites that it leads to know.
            *(real_ip or _real_ip_of_sites(legacy_redirect_listeners(listener, all_listeners), ctx, db)),
            *_emit_acme_locations(),
            _block("location /", _checked_redirect_body(
                _TO_HTTPS, _redirect_with_status(301, target, error_pages), ctx)),
            *listener_section_opts,
        ]))
    after_certs = lines

    # Validate before consulting the target so malformed direct-DB rows fail
    # closed even when their backend reference is also stale.
    rules = [(rule, _rule_condition_dicts(rule)) for rule in rows]
    rules = [(rule, conds) for rule, conds in rules if rule.backend_id in ctx.backends]
    for _, conds in rules:
        ctx.http_maps += _emit_source_networks(conds)

    # Redirects + rewrites run in server context before location
    # selection — the same ordering HAProxy's request-phase emit had
    # (redirect → rewrite → route).
    real_ip = _emit_server_real_ip(listener, rows, ctx, db)
    redirects, redirect_kinds = _emit_redirects(listener, db, ctx)
    rewrites = _emit_rewrites(listener, db, ctx)
    pages = bool(ctx.cur_pages)
    page_locations = _error_page_locations(listener, ctx.cur_pages)
    if redirects or rewrites:
        redirects = [*_emit_own_paths_guard(listener, db, pages), *redirects]
    redirects = [*_emit_early_data_guard(listener), *redirects]
    ctx.cur_listener_rewrites = bool(rewrites)
    internal_patterns = _internal_route_patterns(listener, db) if rules else []

    # Page Protect endpoints — exact-match locations win over the
    # backend prefixes regardless of order, but emit them first for
    # readability (they're the proxy's own paths). Some repeat the headers of
    # their server block.
    page_protect: dict[tuple[str, ...], list[str]] = {}

    def page_protect_locations() -> list[str]:
        key = tuple(ctx.server_add_headers)
        if key not in page_protect:
            page_protect[key] = _emit_page_protect_locations(listener, db, ctx)
        return page_protect[key]

    # CAPTCHA challenge/verify/service proxy — same internal-path class
    # as page protect; exact matches win over user regex locations and
    # `^~` keeps the service prefix ahead of them (use_backend ordering
    # parity).
    endpoints = _emit_captcha_locations(listener, db, ctx)
    # ACME HTTP-01 — plain-HTTP listeners only (parity: SSL listeners
    # never served the challenge; the :80 companion server covers
    # force-https listeners).
    acme = [] if listener.ssl_enabled else _emit_acme_locations()
    mcp_on = _mcp_gateway_enabled(db)
    # protocol=mcp listener → `default_backend mcp_gateway` parity: the whole
    # server proxies to mcp-gateway-rs.
    to_mcp = mcp_on and (listener.protocol or "http") == "mcp"
    # Shared-listener opt-in — `use_backend mcp_gateway if { path_beg /mcp }`
    # parity. `^~` makes the prefix win over regex locations like HAProxy's
    # use_backend ordering did.
    if mcp_on and not to_mcp and (listener.options or {}).get("mcp_route_enabled"):
        body = _mcp_gateway_proxy_body(ctx)
        endpoints.append(_block("location ^~ /mcp", body))
        endpoints.append(_block("location ^~ /.well-known/oauth-protected-resource", body))

    default_backend = ctx.backends.get(listener.default_backend_id)
    repeated = [
        *before_certs, *after_certs, *page_locations, *redirects, *page_protect_locations(), *endpoints, *acme,
        *(line for host, line in rewrites if not host),
    ]
    sites = _listener_sites(
        rules,
        cert_groups,
        default_backend.id if default_backend and not to_mcp else None,
        sum(line.startswith(("if ", "location ")) for line in repeated)
        + sum(block.count("\n    location ") for block in page_locations),
    )
    any_depth = len(cert_groups) <= 1
    rewrite_sites = {host: _site_of_host(host, sites, any_depth) for host, _ in rewrites if host}
    taken = {host for site in sites for host in site.names}
    # The listener's own name, and one for each block that has only wildcards.
    added = 1 + sum(all(host.startswith("*.") for host in site.names) for site in sites[1:])
    ctx.most_server_names = max(ctx.most_server_names, len(taken) + added)
    # A raw `server_name` must not claim a host for all blocks either.
    raw_names = [
        host for line in listener_section_opts if _directive(line) == "server_name"
        for host in line.rstrip(";").split()[1:] if host.lower() not in taken
    ]
    listener_section_opts = [
        line for line in listener_section_opts if _directive(line) != "server_name"
    ]
    proxied: dict[tuple, str] = {}

    def proxy(backend: Backend) -> str:
        """Location body of a backend, for any block."""
        key = (backend.id, *_site_location_lines(backend, ctx), *ctx.server_add_headers)
        if key not in proxied:
            proxied[key] = _location_proxy_body(backend, ctx, db)
        return proxied[key]

    blocks: list[str] = []
    for site in sites:
        is_default = site is sites[0]
        checked = [route for route in site.routes if route.conds]
        # A rule with nothing left to check takes what the ones before it
        # leave over, as the default backend does elsewhere.
        whole = next((route.rule for route in site.routes if not route.conds), None)
        backend = ctx.backends[whole.backend_id] if whole else default_backend

        default_id = backend.id if backend else 0
        # Before the location bodies, which depend on them.
        header_lines = headers({default_id, *(route.rule.backend_id for route in checked)})
        own_locations = [*page_protect_locations(), *endpoints]
        redirect_real_ip = [] if ctx.server_realip_active else _first_real_ip(
            [backend, *(ctx.backends[route.rule.backend_id] for route in checked)], db) or ctx.location_real_ip

        guard = _emit_internal_path_guard(internal_patterns) if checked else []
        routing: list[str] = []
        locations: list[str] = []
        for route in checked:
            # First match wins. `goto` does not alter $uri, so the named
            # target preserves normal proxy behavior.
            routing += _emit_backend_rule_route(route, bool(guard))
            locations.append(_block(
                f"location @cx_br_{int(route.rule.id)}", proxy(ctx.backends[route.rule.backend_id])))
        if to_mcp and not whole:
            body = _mcp_gateway_proxy_body(ctx)
        elif backend:
            body = proxy(backend)
        else:
            # Not `return`: Angie runs that before it asks the policy agent, so
            # a request that a security rule blocks would get the 503 as well.
            # The file does not exist.
            body = "try_files  /.cx-no-backend  =503;"
        locations += [_backend_rule_comment(rule) for rule in site.whole_host_rules.values()]
        locations.append(_block("location /", body))

        names = site.names
        if is_default:
            names = _default_server_names(name, names, cert_groups[0][0] if cert_groups else [], taken)
        tokens = _server_name_tokens(names, any_depth)
        blocks.append(_block("server", "\n".join([
            *(default_listen if is_default else site_listen),
            f"server_name  {' '.join([*tokens, *(raw_names if is_default else [])])};",
            *before_certs,
            *(_static_cert_lines(cert_groups[site.cert_group][1]) if cert_groups else []),
            *after_certs,
            *page_locations,
            *header_lines,
            *real_ip,
            *_emit_site_routing(default_id, checked, ctx, bool(redirects or own_locations), pages),
            *redirects,
            *_emit_redirect_locations(redirect_kinds, error_pages, redirect_real_ip, ctx),
            *(line for host, line in rewrites if not host or rewrite_sites[host] is site),
            *guard,
            *routing,
            *own_locations,
            *acme,
            *locations,
            *(listener_section_opts if is_default else _site_listener_options(listener_section_opts)),
        ])))

    # force_https: companion :80 redirect server is emitted once per
    # ssl listener by generate_config (server-name matched).
    return "\n\n".join(blocks)


# A literal `proxy_pass http://api:80` stops Angie from loading the config
# when a user backend is also called `api` (`upstream "api" may not have port
# 80`), so the fallback has an upstream of its own. `_safe_name` never returns
# a name that starts with a digit, so no backend can take this one.
_ACME_UPSTREAM = "0cx_acme_challenge"


def _acme_hostport() -> str:
    host = _safe_token(settings.ACME_CHALLENGE_BACKEND_HOST)
    return f"{host}:{int(settings.ACME_CHALLENGE_BACKEND_PORT)}"


def generate_acme_upstream() -> str:
    """Target of `@acme_fallback`. No `zone`: it stays out of the stats."""
    return _block(f"upstream {_ACME_UPSTREAM}", f"server  {_acme_hostport()};")


def _emit_acme_locations() -> list[str]:
    """ACME HTTP-01 — the shared webroot + API fallback, nginx-native.

    HAProxy parity: `is_acme_challenge` exact-token ACL → Lua file read
    → `use_backend acme_challenge` on miss. nginx serves files natively:
    `try_files` hits the shared volume first, then proxies to the api
    container's challenge endpoint (old --standalone renewals). The
    exact-token regex guard replaces HAProxy's deny-unless ACL — no
    prefix access to the webroot or the fallback."""
    webroot = settings.ACME_WEBROOT_PATH
    return [
        # Regex locations evaluate in order — the exact-token match wins;
        # anything else under the prefix falls to the 403 sibling
        # (deny-unless parity — no prefix access to webroot or fallback).
        _block(
            "location ~ ^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$",
            f"root  {webroot};\n"
            "default_type  application/octet-stream;\n"
            "try_files  $uri @acme_fallback;",
        ),
        _block(
            "location ~ ^/\\.well-known/acme-challenge/",
            "return  403;",
        ),
        _block(
            "location @acme_fallback",
            f"proxy_pass  http://{_ACME_UPSTREAM};\n"
            f"proxy_set_header  Host  {_acme_hostport()};",
        ),
    ]


def _force_https_redirect_locations(target: str) -> list[str]:
    """ACME-exempt redirect locations of canonical companions."""
    return _emit_acme_locations() + [
        _block("location /", f"return  301 {target};")
    ]


def generate_force_https_servers(db: Session, ctx: _GenCtx | None = None) -> str:
    """Canonical plaintext companions for TLS listeners with force_https.

    Legacy plaintext force-HTTPS rows render themselves redirect-only in
    generate_server_block. When such a row already occupies the companion's
    source bind, suppress the canonical companion rather than emitting two
    competing catch-all servers on the same socket.
    """
    listeners = (
        db.query(Listener)
        .filter(Listener.enabled.is_(True), Listener.force_https.is_(True))
        .all()
    )
    legacy_binds = {
        (normalize_bind_address(l.bind_address), int(l.bind_port))
        for l in listeners if is_legacy_force_https(l)
    }
    out: list[str] = []
    left_out = unbindable(db)
    for lsn in listeners:
        if not is_canonical_force_https(lsn):
            continue
        if (lsn.id, False) in left_out or (lsn.id, True) in left_out:
            continue
        addr = normalize_bind_address(lsn.bind_address)
        port = force_https_source_port(lsn)
        if (addr, port) in legacy_binds:
            continue
        target = redirect_target("$host", int(lsn.bind_port))
        backlog = _backlog_opts(ctx, addr, port) if ctx is not None else []
        body = "\n".join([
            f"listen  {hostport(addr, port)}" + "".join(f" {o}" for o in backlog) + ";",
            "server_name  _;",
            f'set  $cx_listener  "{_safe_name(lsn.name)}";',
            *_force_https_redirect_locations(target),
        ])
        out.append(_block("server", body))
    return "\n\n".join(out)

# ------------------------------------------------------------------
# xngin agent group + status api server
# ------------------------------------------------------------------

def _fail_open_lines(listener: Listener, db: Session, ctx: _GenCtx) -> list[str]:
    """`xngin_fail open`: keep serving the listener without the policy agent.

    That skips every check of the agent, not only the WAF. As in HAProxy, the
    first WAF rule that covers the listener decides.
    """
    if listener_fails_open(listener, db, ctx):
        return ["xngin_fail    open;"]
    if _wants_fail_open(listener, db, ctx):
        return ["# WAF Fail Open left out: only the policy agent checks logins, tokens, API keys or user rights here"]
    return []


def _wants_fail_open(listener: Listener, db: Session, ctx: _GenCtx) -> bool:
    rules = waf_rules_for_listener(db, listener.id, index=ctx.waf_index)
    return bool(rules and rules[0].fail_open)


def listener_fails_open(listener: Listener, db: Session, ctx: _GenCtx) -> bool:
    """Whether the listener is served unchecked while the policy agent is down.
    For both proxies."""
    return _wants_fail_open(listener, db, ctx) and not _agent_checks_users(listener, db, ctx)


def _agent_checks_users(listener: Listener, db: Session, ctx: _GenCtx) -> bool:
    """Whether some requests on the listener need a login, token or API key
    that only the policy agent checks, or only it knows whether that user may
    open what they ask for."""
    if ctx.listener_is_governed(listener) or ctx.listener_has_user_rules(listener):
        return True
    if not _truthy(_get_setting(db, "api_armor_enabled", str(settings.API_ARMOR_ENABLED))):
        return False
    from app.models.api_armor import AuthPolicy

    return any(
        policy.on_failure != "log_only" and (not policy.listener_ids or listener.id in policy.listener_ids)
        for policy in db.query(AuthPolicy).filter(AuthPolicy.enabled.is_(True)).all()
    )


def _tarpit_rate_limits_enabled(db: Session, listener_id: int) -> bool:
    """Whether this listener can hit an enabled tarpit rate limit."""
    try:
        from app.models.routing import RateLimit
        return db.query(RateLimit.id).filter(
            RateLimit.enabled.is_(True),
            RateLimit.action == "tarpit",
            (RateLimit.listener_id.is_(None)) | (RateLimit.listener_id == listener_id),
        ).first() is not None
    except Exception:
        return False


def generate_xngin_group(db: Session | None = None) -> str:
    sock = getattr(settings, "POLICY_AGENT_SOCKET", "unix:/run/xngin/policy.sock")
    # `server` takes `unix:/path` or bare `host:port` — a `tcp:` prefix
    # (the agent's own --listen syntax) must be stripped.
    target = sock.removeprefix("tcp:")
    lines = [
        f"server  {target};",
        "keepalive  32;",
    ]
    if db is not None:
        for upstream in peer_control_upstreams(db):
            lines.append(f"upstream_control  {upstream};")
    return _block("xngin_agent_group policy", "\n".join(lines))


def generate_xngin_http() -> str:
    """http-context xngin globals: verdict cache + shared ban stores.

    `xngin_cache_zone` is required for agent `cache-ttl` verdicts to stick.
    Its keys are set per listener.
    Shared ban zones keep CONTROL bans coherent across workers (Compose HA).
    """
    return "\n".join([
        "xngin_cache_zone  0cx_policy_verdicts:8m;",
        "xngin_ip_bans     shared:0cx_xngin_bans:1m;",
        "xngin_ja4_bans    shared:0cx_xngin_bans:1m;",
    ])


def generate_status_server(ctx: _GenCtx, db: Session) -> str:
    """Status/api endpoint on :8404 — parity with the HAProxy stats
    listener + prometheus exporter. The /_purge/<cache id> locations serve
    the cache_purge module (PURGE method and `cache_purge_key()` only)."""
    # With stats credentials, the entrypoint writes /etc/angie/.htpasswd at
    # every start. /healthz stays open for probes, and a purge has its own key.
    auth = [
        'auth_basic  "status";',
        "auth_basic_user_file  /etc/angie/.htpasswd;",
    ] if getattr(settings, "ANGIE_STATS_USER", "") and getattr(settings, "ANGIE_STATS_PASS", "") else []
    # Monitoring polls (backend health/stats, Prometheus scrapes, probes)
    # would otherwise inherit the http-level access_log and flood Live Logs.
    # Purge locations keep logging: they are rare, operator-initiated writes.
    return _block("server", "\n".join([
        f"listen  {_status_listen()};",
        "server_name  _;",
        "status_zone  corex_status;",
        _block("location /status/", "\n".join(["access_log  off;", *auth, "api /status/;"])),
        _block("location /prometheus", "\n".join(["access_log  off;", *auth, "prometheus all;"])),
        _block("location /healthz", 'access_log  off;\nreturn 200 "angie OK\\n";'),
        *generate_purge_locations(db, ctx),
    ]))


# ------------------------------------------------------------------
# TCP listeners → stream{}
# ------------------------------------------------------------------

_STREAM_LB_MAP = {
    "roundrobin": None,
    "leastconn": "least_conn",
    "source": "hash $remote_addr consistent",
    "static-rr": None,
    "random": "random two least_conn",
    "least_time": "least_time first_byte",
}

# Raw options of a backend that only an http{} upstream can have.
_HTTP_UPSTREAM_ONLY = frozenset({
    "ip_hash", "keepalive", "keepalive_requests", "keepalive_time", "keepalive_timeout",
})


def _stream_upstream(backend: Backend) -> str:
    name = _safe_name(backend.name)
    lines: list[str] = []
    raw = [line if _directive(line) not in _HTTP_UPSTREAM_ONLY else f"# left out, only for HTTP: {line}"
           for line in _render_angie_options(backend.haproxy_options)[1]]
    lb, raw = _balancing(backend, raw, stream=True)
    if backend.sticky_sessions:
        # TCP stickiness is by client IP (no cookies at L4).
        lb = "hash $remote_addr consistent"
    if lb:
        lines.append(f"{lb};")
    # http{} and stream{} share one list of zones, and a TCP listener may use a
    # backend that also has an http{} upstream. Only the zone gets another
    # name: stats and health sync look the upstream up by its own.
    lines.append(f"zone 0cx_stream_{name} 1m;")
    lines += _server_lines(backend, lb, stream=True)
    lines += raw
    return _block(f"upstream {name}", "\n".join(lines))


def _stream_server_block(listener: Listener, db: Session, ctx: _GenCtx) -> str:
    name = _safe_name(listener.name)
    addr = normalize_bind_address(listener.bind_address)
    opts: list[str] = []
    certs = _cert_paths(listener, db) if listener.ssl_enabled else []
    if certs:
        opts.append("ssl")
    if listener.proxy_protocol:
        opts.append("proxy_protocol")
    opts += _backlog_opts(ctx, addr, listener.bind_port)
    lines = [f"listen  {hostport(addr, listener.bind_port)}" + (" " + " ".join(opts) if opts else "") + ";",
             f"status_zone  {name};"]
    if listener.proxy_protocol:
        lines += _emit_proxy_protocol_sources(db)
    if certs:
        for pem, key in certs:
            lines.append(f"ssl_certificate      {pem};")
            lines.append(f"ssl_certificate_key  {key};")
        cipher_lines = _emit_cipher_directives(listener, db)
        cipher_protos = next(
            (l for l in cipher_lines if l.startswith("ssl_protocols")), None)
        if cipher_protos:
            lines.append(cipher_protos)
            cipher_lines = [l for l in cipher_lines if l is not cipher_protos]
        else:
            proto = (listener.options or {}).get("ssl_protocols")
            lines.append(f"ssl_protocols  {proto or 'TLSv1.2 TLSv1.3'};")
        lines += cipher_lines
        allow_0rtt = bool((listener.options or {}).get("allow_0rtt"))
        lines.append(f"ssl_session_tickets  {'on' if allow_0rtt else 'off'};")
        if listener.alpn:
            from app.services.upstream_tls import normalize_alpn

            alpn = normalize_alpn(listener.alpn)
            if alpn:
                lines.append(f"ssl_alpn  {alpn};")
        if allow_0rtt:
            lines.append("ssl_early_data  on;")
    elif listener.ssl_enabled:
        lines.append("# ssl_enabled but no cert files — plain TCP")
    be = ctx.backends.get(listener.default_backend_id or -1)
    if not be:
        lines.append('return  "no backend configured\\n";')
        return _block("server", "\n".join(lines))
    lines.append(f"proxy_pass  {_safe_name(be.name)};")
    lines.append(f"proxy_next_upstream_tries  {_upstream_attempt_limit(be)};")
    if (be.timeout_tunnel or 0) > 0:
        lines.append(f"proxy_timeout  {_angie_time(be.timeout_tunnel)};")
    # send-proxy → stream proxy_protocol. Angie applies the version at
    # the proxying server context rather than per upstream server, so
    # any v2-capable server upgrades the pool-wide header to v2 — the
    # same pool collapse the emit already made for mixed v1/v2 rows.
    # HTTP upstreams have no proxy_protocol directive at all (send-proxy
    # there stays a documented gap).
    if any(s.send_proxy or s.send_proxy_v2 for s in be.servers):
        lines.append("proxy_protocol  on;")
        if any(s.send_proxy_v2 for s in be.servers):
            lines.append("proxy_protocol_version  2;")
    lines += _emit_upstream_tls_profile(be, db, "stream")
    lines.append(f"access_log  syslog:server={_syslog_target()},severity=info corex_tcp;")
    return _block("server", "\n".join(lines))


def generate_stream_section(db: Session) -> str:
    """HAProxy `mode tcp` frontends+backends → a top-level stream{}."""
    left_out = unbindable(db)
    listeners = [l for l in db.query(Listener).filter(Listener.enabled.is_(True)).all()
                 if is_tcp_listener(l) and (l.id, False) not in left_out]
    if not listeners:
        return ""
    ctx = _GenCtx(db)
    # upstreams only for tcp backends actually referenced
    wanted = {l.default_backend_id for l in listeners if l.default_backend_id}
    upstreams = [_stream_upstream(b) for bid in wanted
                 if (b := ctx.backends.get(bid)) is not None]
    needs_resolver = any(
        srv.resolve and not _is_ip_literal(srv.address)
        for bid in wanted
        if (b := ctx.backends.get(bid)) is not None
        for srv in b.servers
    )
    resolver = _resolver_directive() if needs_resolver else ""
    log_fmt = (
        'log_format corex_tcp '
        'escape=json \'{ "ts":"$time_iso8601", "client_ip":"$remote_addr", '
        '"listener_addr":"$server_addr", "listener_port":"$server_port", '
        '"upstream":"$upstream_addr", "status":"$status", '
        '"bytes_in":"$bytes_received", "bytes_out":"$bytes_sent", '
        '"session_time":"$session_time" }\';')
    stream_tuning = angie_tuning.render_knobs(db, angie_tuning.STREAM_KNOBS)
    parts = [log_fmt, "", *stream_tuning, "", resolver, "", *upstreams, "",
             *(_stream_server_block(l, db, ctx) for l in listeners)]
    return _block("stream", "\n".join(p for p in parts if p))


# ------------------------------------------------------------------
# http{} assembly + full generate_config
# ------------------------------------------------------------------

def _global_raw_options(db: Session) -> list[dict]:
    """Parsed `haproxy_global_options` escape-hatch items ([] on bad JSON)."""
    try:
        raw = _get_setting(db, "haproxy_global_options", "[]")
        gopts = json.loads(raw) if isinstance(raw, str) else (raw or [])
    except Exception:
        return []
    return [o for o in gopts if isinstance(o, dict)] if isinstance(gopts, list) else []


def _raw_directives(options: list[dict]) -> dict[str, str]:
    """Directive name -> value for section items an operator already sets
    via raw options. The tuning emit skips those names so Angie doesn't see
    a duplicate directive, and buffer validation uses their values."""
    out: dict[str, str] = {}
    for opt in options:
        if not opt.get("enabled", True) or opt.get("target") == "bind":
            continue
        directive = re.sub(r"[\r\n;{}]", "", str(opt.get("directive", ""))).strip()
        value = re.sub(r"[\r\n;{}]", "", str(opt.get("value", ""))).strip()
        tokens = f"{directive} {value}".split()
        if tokens:
            out[tokens[0]] = " ".join(tokens[1:])
    return out


def raw_global_directives(db: Session) -> dict[str, str]:
    """`haproxy_global_options` section items as directive name -> value."""
    return _raw_directives(_global_raw_options(db))


def _other_modules_tuning(listener: Listener, modules: set[str], db: Session) -> list[str]:
    """What the `angie_proxy_…` settings say, for this listener's FastCGI and
    gRPC backends. Their modules do not know the directives of the proxy one.

    Raw options win. The buffers depend on each other, so one of them there
    leaves out all of ours.
    """
    raw = raw_global_directives(db)
    taken = raw.keys() | _raw_directives(
        [o for o in (listener.haproxy_options or []) if isinstance(o, dict)]).keys()
    lines: list[str] = []
    for module, names in (("fastcgi", ("connect", "read", "send")), ("grpc", ("connect",))):
        if module not in modules:
            continue
        for name in names:
            value = raw.get(f"proxy_{name}_timeout") or angie_tuning.knob_value(
                db, angie_tuning.KNOBS_BY_KEY[f"angie_proxy_{name}_timeout"])
            if value and f"{module}_{name}_timeout" not in taken:
                lines.append(f"{module}_{name}_timeout  {value};")
    if "fastcgi" in modules and not any(re.match(r"fastcgi_(busy_)?buffer", name) for name in taken):
        # Angie's own 4k is too little for the headers of a PHP page that sets
        # a few cookies, and the visitor would get a 502.
        lines += [_in_module(line, "fastcgi") for line in angie_tuning.proxy_buffer_lines(db, {})]
        # Only a chosen value: with our own default, a slow visitor with a
        # large download would block one of the few PHP processes.
        if (angie_tuning.is_set(db, angie_tuning.PROXY_MAX_TEMP_FILE_SIZE)
                and "fastcgi_max_temp_file_size" not in taken):
            lines += [_in_module(line, "fastcgi") for line in angie_tuning.proxy_temp_file_lines(db)]
    return lines


def generate_http_tuning(db: Session, raw: dict[str, str] | None = None) -> list[str]:
    """http{}-scope timeouts/retries/buffers/client limits (see angie_tuning).

    Emitted once at http scope so every proxy location inherits them,
    including the backend-rule named locations. Raises
    angie_tuning.BufferGroupError when the effective proxy buffer settings
    would make Angie reject the config.
    """
    raw = raw or {}
    skip = set(raw)
    lines = angie_tuning.render_knobs(db, angie_tuning.HTTP_PROXY_KNOBS, skip=skip)
    lines += angie_tuning.proxy_buffer_lines(db, raw)
    lines += angie_tuning.proxy_temp_file_lines(db, raw)
    lines += angie_tuning.render_knobs(db, angie_tuning.HTTP_CLIENT_KNOBS, skip=skip)
    lines += angie_tuning.render_knobs(db, angie_tuning.STATIC_FILE_KNOBS, skip=skip)
    lines += angie_tuning.render_knobs(db, angie_tuning.HTTP3_KNOBS, skip=skip)
    if "quic_gso" not in skip and angie_tuning.setting_flag(db, "angie_quic_gso"):
        # UDP generic segmentation offload for QUIC sends; needs kernel
        # + NIC support, so it is opt-in.
        lines.append("quic_gso  on;")
    if "quic_retry" not in skip and angie_tuning.setting_flag(db, "angie_quic_retry"):
        # Visitors first have to prove their address, which protects against
        # floods with forged ones. It takes one more round trip: at 80 ms, a
        # new HTTP/3 connection was ready after 166 instead of 83 ms.
        lines.append("quic_retry  on;")
    return lines


class _Shareable(NamedTuple):
    """Directives that Angie hands down from `http{}`."""

    used: str  # the generated line that is there wherever these count
    names: tuple[str, ...]
    blocked_by: frozenset[str]  # raw options that make them count elsewhere, too


_SHAREABLE = (
    _Shareable(
        "ssl_session_tickets",
        # The one that marks the TLS servers is the last one to go.
        ("ssl_protocols", "ssl_ciphers", "ssl_ecdh_curve", "ssl_session_tickets"),
        # A listener without TLS here can have it from raw options.
        frozenset({"ssl_certificate", "ssl_reject_handshake"}),
    ),
    *(_Shareable(
        name,
        (f"{name}_comp_level", f"{name}_min_length", f"{name}_types"),
        frozenset({name}),
    ) for name in ("zstd", "brotli", "gzip")),
)
# Angie's own values, for a server that has none where the others share one.
# The `*_types` are not here: Angie warns about its own, text/html.
_ANGIE_DEFAULTS = {"ssl_ciphers": "HIGH:!aNULL:!MD5", "ssl_ecdh_curve": "auto"}


def _share_settings(blocks: list[str], raw: set[str]) -> tuple[list[str], list[str]]:
    """What most server blocks or locations set alike, for `http{}`, and the
    blocks of the listeners without it. With many sites that is most of the file.

    Whoever has another value keeps it, and whoever has none gets Angie's own.
    A directive in a raw option (`raw`: those of `http{}` and all listeners)
    stays where it is: Angie refuses most of them twice in one place, adds up
    `ssl_protocols`, and a raw one must not get to where ours has been so far.
    Nobody knows what is in an `include`.
    """
    shared: list[str] = []
    if "include" in raw:
        return shared, blocks
    for used, names, blocked_by in _SHAREABLE:
        if raw & blocked_by:
            continue
        user = re.compile(rf"^( *){used}  .*\n", re.M)
        users = sum(len(user.findall(block)) for block in blocks)
        if not users:
            continue
        for name in names:
            setting = re.compile(rf"^ *({name}  .*)\n", re.M)
            found = Counter(line for block in blocks for line in setting.findall(block))
            if not found or name in raw:
                continue
            line, count = found.most_common(1)[0]
            without = users - found.total()
            default = _ANGIE_DEFAULTS.get(name)
            if count - 1 <= without or (without and not default):
                continue
            shared.append(line)
            if without:
                own = rf"\g<0>\g<1>{name}  {default};\n"
                blocks = [block if setting.search(block) else user.sub(own, block) for block in blocks]
            same = re.compile(rf"^ *{re.escape(line)}\n", re.M)
            blocks = [same.sub("", block) for block in blocks]
    return shared, blocks


# Angie takes these only before the first `map`, and its Prometheus templates
# have some.
_BEFORE_MAPS = ("map_hash_max_size", "map_hash_bucket_size")


def generate_http_section(db: Session) -> str:
    ctx = _GenCtx(db)
    # Global raw-directive escape hatch (`haproxy_global_options` setting,
    # section-target items only — there is no bind target at http scope).
    gopts = _global_raw_options(db)
    raw = _raw_directives(gopts)
    raw_lines = _render_angie_options(gopts)[1]

    def unless_raw(*lines: str) -> list[str]:
        """Our directives, without those that a raw option sets: Angie refuses
        a configuration that has one twice."""
        return [line for line in lines if _directive(line) not in raw]

    parts: list[str] = [
        *(line for line in raw_lines if _directive(line) in _BEFORE_MAPS),
        "include       /etc/angie/mime.types;",
        "include       /etc/angie/prometheus_all.conf;",
        *unless_raw(
            "default_type  application/octet-stream;",
            "sendfile        on;",
            "tcp_nopush      on;",
            "server_tokens   off;",
            "keepalive_timeout  65;",
            "client_max_body_size  100m;",
        ),
        *generate_http_tuning(db, raw),
        # Server-side TLS session cache — tickets stay off per-listener for
        # forward secrecy; returning clients still resume via this cache.
        *unless_raw(
            "ssl_session_cache   shared:0cx_ssl:50m;",
            "ssl_session_timeout 1h;",
        ),
        "",
        generate_log_formats(db),
        "",
        *unless_raw(_resolver_directive()),
        "",
        generate_xngin_group(db),
        generate_xngin_http(),
        _WEBSOCKET_MAPS,
        _emit_visitor_scheme(db),
        "",
        generate_upstreams(db),
        "",
        generate_mcp_upstreams(db),
        generate_mcp_gateway_upstream(db),
        generate_captcha_upstreams(db),
        "",
        *generate_cache_http(db, ctx),
        "",
        # Here, because a raw `access_log` may name one of our log formats.
        *(line for line in raw_lines if _directive(line) not in _BEFORE_MAPS),
    ]
    listeners = _http_listeners(db)
    # `access_log if=$cx_log_write` — hasher `set-log-level silent` +
    # `no_log` rule/rate-limit parity: any "1" in the composite kills
    # the log line. Emitted unconditionally; unset vars → default 1.
    ctx.http_maps.append(_block(
        'map "${xngin_log_silent}|${xngin_no_log}" $cx_log_write',
        "default  1;\n~1  0;"))
    # Each listener sets it. This is for a request that fails before that, and
    # for a config without listeners, where the log format still names it.
    ctx.http_maps.append(_block('map "" $cx_listener', 'default  "";'))
    ctx.http_maps += _waf_log_maps()
    # Page Protect stdout suppression maps are only useful when Vector is
    # writing the dedicated events file; otherwise the sampler still reads
    # dataplane stdout.
    try:
        from app.services.vector_pipeline import page_protect_events_via_vector

        emit_pp_stdout_gate = page_protect_events_via_vector(db)
    except Exception:
        emit_pp_stdout_gate = False
    if emit_pp_stdout_gate:
        # Empty / "-" (Angie unset markers) → ok for stdout; any other payload
        # means CSP/beacon content and should only go via Vector's side channel.
        ctx.http_maps.append(_block(
            'map "${xngin_csp_report}|${xngin_asset_beacon}" $cx_pp_sidechannel',
            'default  0;\n'
            '""  1;\n'
            '"|"  1;\n'
            '"-|-"  1;\n'
            '"-|"  1;\n'
            '"|-"  1;'))
        ctx.http_maps.append(_block(
            'map "${cx_log_write}${cx_pp_sidechannel}" $cx_log_stdout',
            'default  0;\n'
            '"11"  1;'))
    listener_blocks = [generate_server_block(l, db, ctx) for l in listeners]
    fh = generate_force_https_servers(db, ctx)
    # Only when a server uses it: Angie resolves the host at load time.
    if any(_ACME_UPSTREAM in block for block in [*listener_blocks, fh]):
        parts.append(generate_acme_upstream())
    # Angie refuses names longer than 46 characters with its default bucket
    # size, and many names need a larger table to stay quick to find.
    parts += unless_raw(
        "server_names_hash_bucket_size  512;",
        f"server_names_hash_max_size  {max(512, 4 * ctx.most_server_names)};",
    )
    if any("webp  on;" in block for block in listener_blocks):
        parts += unless_raw(f"webp_cache  {settings.IMG_2_WEBP_CACHE_SIZE};")
    if any(SAVED_ZONE in block for block in listener_blocks):
        parts.append(f"metric_zone  {SAVED_ZONE}:1m  gauge;")
    raw_names = set(raw).union(*(
        _raw_directives([o for o in (l.haproxy_options or []) if isinstance(o, dict)]) for l in listeners))
    shared, listener_blocks = _share_settings(listener_blocks, raw_names)
    if shared:
        parts += ["# For every server and location below that does not say otherwise", *shared]
    # Maps collected during server generation must precede the servers.
    if ctx.http_maps:
        # A rewrite or header rule adds the same map for each of its listeners.
        parts.append("\n\n".join(dict.fromkeys(ctx.http_maps)))
    parts += listener_blocks
    if fh:
        parts.append(fh)
    parts.append(generate_status_server(ctx, db))
    parts.append(generate_page_protect_sink_server(db))
    return _block("http", "\n".join(p for p in parts if p))


def _tls_listeners_missing_certificates(db: Session) -> list[str]:
    """Enabled TLS listeners that have no certificate files on disk."""
    missing: list[str] = []
    listeners = (
        db.query(Listener)
        .filter(Listener.enabled.is_(True), Listener.ssl_enabled.is_(True))
        .order_by(Listener.id)
        .all()
    )
    for listener in listeners:
        if not _cert_paths(listener, db):
            missing.append(listener.name)
    return missing


def left_out_listeners(db: Session) -> list[str]:
    """One line for each listener (or its redirect) that is not in the config
    because Angie could not bind its port. The rest of the config still works."""
    return [" ".join(reason.split()) for reason in unbindable(db).values()]


def generate_config(db: Session) -> str:
    validate_listeners_in_db(db)
    http = generate_http_section(db)
    return "\n\n".join([
        *(f"# Left out: {notice}" for notice in left_out_listeners(db)),
        generate_main_section(db, http),
        http,
        generate_stream_section(db),
        "",
    ])


# ------------------------------------------------------------------
# write/apply lifecycle — same artifact + lock model as haproxy.py
# ------------------------------------------------------------------

def _config_dir() -> Path:
    return Path(settings.ANGIE_CONFIG_PATH).parent


def _config_write_lock(name: str = _CONFIG_LOCK_PATH):
    lock_path = _config_dir() / name
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+")
    fcntl.flock(fh, fcntl.LOCK_EX)
    return fh


@contextmanager
def _config_write_locked(name: str = _CONFIG_LOCK_PATH):
    fh = _config_write_lock(name)
    try:
        yield fh
    finally:
        fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()


def apply_locked():
    """For everything that replaces the bundle: one at a time, until it is known
    whether the config is accepted. Or an apply gets the verdict on the bundle of
    another one, and goes back to files that are refused later. Not reentrant."""
    return _config_write_locked(".config_apply.lock")


def _replace_file(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, path)


class AppliedConfig(NamedTuple):
    files: dict[Path, str | None]  # None: there was no such file
    bundle_version: int
    applied_at: str | None
    beacon_js: str | None


def applied_config(db: Session) -> AppliedConfig:
    """The state that an apply replaces."""
    from . import policy_agent, snapshots

    main = [Path(settings.ANGIE_CONFIG_PATH), Path(settings.POLICY_AGENT_CONFIG_PATH)]
    paths = [*main, *(Path(f"{path}.applied") for path in main), Path(snapshots._snapshot_path())]
    beacon_js = Path(settings.PAGE_PROTECT_BEACON_JS_PATH)
    return AppliedConfig(
        {path: path.read_text() if path.exists() else None for path in paths},
        policy_agent.current_bundle_version(db),
        _get_setting(db, "last_applied_at"),
        beacon_js.read_text() if beacon_js.exists() else None,
    )


def apply_config(db: Session, *, before: AppliedConfig | None = None, **kwargs: Any) -> dict[str, Any]:
    """`write_config` + reload of the policy agent and Angie. If one of them
    rejects the config, everything goes back to the one that still runs: a
    restart then brings that one up, "Revert to applied" restores it, and the
    changes show as not applied."""
    with apply_locked():
        return _apply_config(db, before, **kwargs)


def _apply_config(db: Session, before: AppliedConfig | None, **kwargs: Any) -> dict[str, Any]:
    from . import policy_agent

    before = before or applied_config(db)
    written: dict[str, Any] = {}
    write_config(db, written=written, **kwargs)
    refusal = notice = None
    # The agents of remote nodes cannot be asked from here.
    if not getattr(settings, "SWARM_MODE", False):
        # Before Angie, which then does not have to go back if the agent refuses.
        refusal, notice = policy_agent.reload_and_wait()
    if refusal:
        result = {"status": "error", "rejected": True, "message": (
            "The policy agent rejected the new configuration, so Angie was not reloaded. "
            f"Both still run the previous one: {refusal}.")}
        logger.error("%s", result["message"])
    else:
        result = reload_angie(reload_agent=False)
        if notice:
            result["notice"] = " ".join(filter(None, [notice, result.get("notice")]))
    # A node that refused the new config reloads its old one without an error.
    refused = {n: r for n, r in written.get("nodes", {}).items() if r.get("status") == "error"}
    if refused:
        result = _nodes_result({**result.get("nodes", {}), **refused})
    if result.get("rejected"):
        try:
            undo_apply(db, before, written)
        except Exception:
            logger.exception("Could not put back the config that still runs")
            result["message"] += (" The files of the previous configuration could not be put back, so do not "
                                  "restart Angie or the policy agent before the next successful Apply.")
    elif result.get("status") == "ok" and not getattr(settings, "SWARM_MODE", False):
        # In Swarm mode write_config has sent it. Here only once it is accepted.
        from . import node_sync

        errors = node_sync.sync_nodes(db, in_apply=True)
        if errors:
            result["notice"] = " ".join(filter(None, [result.get("notice"), *(
                f"Node {name} does not have the new configuration yet: {error.rstrip('.')}. coreX keeps trying."
                for name, error in errors.items())]))
    return result


def undo_apply(db: Session, before: AppliedConfig, written: dict[str, Any]) -> None:
    from . import policy_agent, snapshots
    from .config import invalidate_config_status
    from .settings import set_setting

    with _config_write_locked():
        db.expire_all()
        if policy_agent.current_bundle_version(db) != written.get("bundle_version"):
            return  # nothing was written, or something else was applied since
        for path, text in before.files.items():
            if text is None:
                path.unlink(missing_ok=True)
            else:
                _replace_file(path, text)
        if before.beacon_js is not None:
            policy_agent.write_beacon_js(before.beacon_js)
        policy_agent.set_bundle_version(db, before.bundle_version)
        snapshots.discard_config_snapshot(db, written.get("snapshot_id"))
        set_setting(db, "last_applied_at", before.applied_at)
        invalidate_config_status()

        # The policy agent has loaded or refused the new bundle already.
        if getattr(settings, "SWARM_MODE", False):
            from . import ha as ha_service

            if bundle := before.files[Path(settings.POLICY_AGENT_CONFIG_PATH)]:
                ha_service.push_bundle_to_all_instances(db, bundle)
        else:
            from .runtime import get_runtime

            get_runtime().reload_agent()


def write_config(
    db: Session,
    created_by: str | None = None,
    previous_config: str | None = None,
    comment: str | None = None,
    written: dict[str, Any] | None = None,
) -> str:
    """Generate angie.conf + the policy-agent bundle, validate, install
    atomically under a cross-process flock, snapshot, and return the config
    text — same contract as the old haproxy.write_config.

    `written` receives what `undo_apply` needs, and the answers of the nodes.
    Use `apply_config` to also reload Angie."""
    from app.services import page_protect, policy_agent

    with _config_write_locked():
        # .lst files feed generation (the real_ip emit reads them) AND the
        # config-status comparison — refresh from the DB before generating
        # so both sides agree (the haproxy flow wrote them at this point).
        try:
            from .security_lists import write_security_list_files

            write_security_list_files(db)
        except Exception as e:
            logger.warning("Failed to write security list files: %s", e)

        missing_certs = _tls_listeners_missing_certificates(db)
        if missing_certs:
            names = ", ".join(f"'{name}'" for name in missing_certs)
            raise ValueError(
                f"TLS is enabled on listener {names} but no certificate files are available. "
                "Attach an issued certificate before applying."
            )
        config_text = generate_config(db)
        for notice in left_out_listeners(db):
            logger.warning("Left out of the Angie config: %s", notice)
        if angie_tuning.setting_flag(db, "angie_quic_bpf"):
            preflight_quic_bpf()
        bundle_version = policy_agent.current_bundle_version(db) + 1
        bundle_text = policy_agent.generate_bundle(db, version=bundle_version)

        cfg_path = Path(settings.ANGIE_CONFIG_PATH)
        bundle_path = Path(settings.POLICY_AGENT_CONFIG_PATH)
        cfg_path.parent.mkdir(parents=True, exist_ok=True)

        ok, out = validate_config_text(config_text)
        if not ok:
            from .backend_names import explain_name_conflicts

            raise ValueError(
                f"Generated Angie configuration failed validation:\n{explain_name_conflicts(db)}{out}")

        # Side-artifacts that config_status compares — written alongside the
        # two main artifacts just like the haproxy flow did.
        try:
            from .resp_transform import write_resp_transform_files

            write_resp_transform_files(db)
        except Exception as e:
            logger.warning("Failed to write resp-transform files: %s", e)

        try:
            from .mcp_config import write_applied_mcp_bundle, write_config_bundle
            from .settings import get_setting as _get_setting

            mcp_on = _get_setting(db, "mcp_gateway_enabled", str(settings.MCP_GATEWAY_ENABLED)).lower() in (
                "true", "1", "yes",
            )
            if mcp_on:
                write_config_bundle(db)
                write_applied_mcp_bundle(db)
        except Exception as e:
            logger.warning("Failed to write MCP config bundle: %s", e)

        try:
            from .vector_pipeline import write_vector_config

            write_vector_config(db)
        except Exception as e:
            logger.warning("Failed to write vector.toml: %s", e)

        # API Armor is embedded in the policy-agent bundle. The legacy
        # writer dropped plaintext API keys into a world-writable directory
        # and is no longer invoked from config generation.

        # Capture previous applied texts for the snapshot diff.
        previous: dict[str, str] = {}
        for label, path in (("angie.conf", cfg_path), ("policy-agent.json", bundle_path)):
            applied = Path(f"{path}.applied")
            previous[label] = previous_config if previous_config is not None else (
                applied.read_text() if applied.exists() else ""
            )

        # Before the bundle, which has its hash in the URL.
        policy_agent.write_beacon_js(page_protect.beacon_js_for(db))

        # atomic-ish writes: tmp + rename inside the flock
        for path, text in ((cfg_path, config_text), (bundle_path, bundle_text)):
            _replace_file(path, text)
            Path(f"{path}.applied").write_text(text)

        # Persist the bumped bundle version only after the artifacts are on
        # disk — a failed apply leaves the stored version matching .applied.
        policy_agent.set_bundle_version(db, bundle_version)
        written = {} if written is None else written
        written["bundle_version"] = bundle_version

        # Swarm/HA: the local write only lands on this node's volume —
        # push both artifacts to every instance's receiver so each
        # dataplane writes them to its own /app/data (the receiver's
        # /config also validates + reloads; /bundle is picked up by the
        # agent's mtime watcher).
        if getattr(settings, "SWARM_MODE", False):
            from . import ha as ha_service
            from . import node_sync

            # First what the two refer to.
            failed = written["files_failed"] = node_sync.send_files(db)
            written["nodes"] = ha_service.push_config_to_all_instances(db, config_text, failed)
            for name, res in written["nodes"].items():
                if res.get("status") == "error":
                    logger.warning("config push to %s failed: %s", name, res.get("message"))
                    # Its bundle stays too: the two belong together.
                    failed = failed | {name: res.get("message") or "refused the config"}
            for name, res in ha_service.push_bundle_to_all_instances(db, bundle_text, failed).items():
                if res.get("status") == "error":
                    logger.warning("bundle push to %s failed: %s", name, res.get("message"))

        snapshot = save_config_snapshot(
            db,
            {"angie.conf": config_text, "policy-agent.json": bundle_text},
            previous_artifacts=previous,
            created_by=created_by,
            comment=comment,
        )
        written["snapshot_id"] = getattr(snapshot, "id", None)

        # Invalidate the cached /config/status flag — applied files were just
        # rewritten, so a stale cached "unapplied" would linger until the TTL.
        try:
            from .config import mark_config_applied

            mark_config_applied(db)
        except Exception:
            pass
        return config_text


def save_config_snapshot(
    db: Session,
    artifacts: dict[str, str],
    previous_artifacts: dict[str, str] | None = None,
    created_by: str | None = None,
    comment: str | None = None,
) -> Any:
    """Persist a JSON snapshot of all configuration tables (delegates to
    services.snapshots — artifact set is now angie.conf + policy-agent.json)."""
    from . import snapshots

    return snapshots.save_config_snapshot(
        db, artifacts, previous_artifacts=previous_artifacts,
        created_by=created_by, comment=comment,
    )


def revert_to_applied_config(db: Session, created_by: str | None = None) -> dict[str, Any]:
    """Restore the database to the last applied configuration and reload Angie."""
    from . import snapshots

    snapshots.load_config_snapshot(db)
    return apply_config(db, created_by=created_by)


def rollback_to_snapshot(db: Session, snapshot_id: int, created_by: str | None = None) -> dict[str, Any]:
    """Restore the database to a named ConfigSnapshot and reload Angie."""
    from ..models.models import ConfigSnapshot
    from . import snapshots

    snap = db.get(ConfigSnapshot, snapshot_id)
    if not snap:
        raise ValueError(f"Snapshot {snapshot_id} not found")
    if not snap.snapshot_path:
        raise ValueError(f"Snapshot {snapshot_id} is only kept as a history entry. Its configuration is gone, "
                         "because there were more than the maximum number of snapshots, or because the "
                         "history came from a backup without secrets.")
    snapshots.load_config_snapshot(db, snap.snapshot_path)
    return apply_config(db, created_by=created_by, comment=f"Rollback to snapshot {snapshot_id}")


# ------------------------------------------------------------------
# validation + reload
# ------------------------------------------------------------------

def _angie_check_docker(config_path: str) -> tuple[bool, str]:
    """Run ``angie -t`` in the dataplane container via the runtime backend."""
    from .runtime import get_runtime

    return get_runtime().validate_dataplane_config(config_path)


# Sets of capabilities that each let Angie load the quic_bpf program, tried in
# the Angie image: with BPF alone, or BPF and PERFMON alone, it does not start.
_QUIC_BPF_CAPABILITIES = ({"NET_ADMIN": 12, "PERFMON": 38, "BPF": 39}, {"SYS_ADMIN": 21})


def preflight_quic_bpf() -> None:
    """Fail the apply unless the dataplane can load the quic_bpf program.

    `angie -t` skips BPF initialisation and a reload only logs the failure,
    but a cold start treats it as fatal — so a config that validates and
    reloads fine would stop Angie from starting after its next restart.
    """
    from .runtime import get_runtime

    hint = ("Grant them to the Angie container (`cap_add: [NET_ADMIN, PERFMON, BPF]` in "
            "docker-compose, or SYS_ADMIN where the seccomp profile requires it; without "
            "containers, ANGIE_EXTRA_CAPS=NET_ADMIN,PERFMON,BPF in .env) or turn off "
            "QUIC connection steering (angie_quic_bpf).")
    ec, out = get_runtime().dataplane_exec(["cat", "/proc/1/status"])
    if ec != 0:
        raise ValueError(
            "QUIC connection steering (angie_quic_bpf) is enabled, but the Angie container "
            f"could not be checked for BPF support: {out or f'exit code {ec}'}. {hint}")
    m = re.search(r"^CapEff:\s*([0-9a-fA-F]+)\s*$", out, re.MULTILINE)
    if not m:
        raise ValueError(
            "QUIC connection steering (angie_quic_bpf) is enabled, but the Angie container's "
            f"capabilities could not be read. {hint}")
    caps = int(m.group(1), 16)
    missing = [
        [name for name, bit in needed.items() if not caps >> bit & 1]
        for needed in _QUIC_BPF_CAPABILITIES
    ]
    if all(missing):
        raise ValueError(
            "QUIC connection steering (angie_quic_bpf) needs the capabilities NET_ADMIN, PERFMON "
            f"and BPF in the Angie container, which lacks {' and '.join(missing[0])}. Angie would "
            f"accept this config now but refuse to start after its next restart. {hint}")


def _angie_check_local(config_path: str) -> tuple[bool, str]:
    binary = getattr(settings, "ANGIE_BINARY_PATH", "angie")
    try:
        res = subprocess.run(
            [binary, "-t", "-c", config_path],
            capture_output=True, text=True, timeout=60,
        )
        return res.returncode == 0, (res.stdout + res.stderr).strip()
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return False, str(e)


def _stage_and_check(config_text: str, check) -> tuple[bool, str]:
    cfg_path = Path(settings.ANGIE_CONFIG_PATH)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=cfg_path.parent, prefix=".angie-check-", suffix=".conf")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(config_text)
        ok, out = check(tmp)
        return ok, out
    finally:
        Path(tmp).unlink(missing_ok=True)


def validate_config_text(config_text: str) -> tuple[bool, str]:
    if getattr(settings, "SWARM_MODE", False):
        # There is no Angie to ask from here. Every node runs `angie -t` itself
        # before it takes a config, and keeps the old one if that fails.
        return True, ""
    return _stage_and_check(config_text, _angie_check_docker)


def validate_config_text_local(config_text: str) -> tuple[bool, str]:
    return _stage_and_check(config_text, _angie_check_local)


# How long Angie gets to take over a config before the reload counts as
# rejected. It normally takes 0.2 s, and Angie retries a port it cannot bind for
# 2.5 s. The rest is for loading the config, for which `angie -t` has 15 s too.
_RELOAD_TIMEOUT_SECONDS = 15.0
_reload_lock = threading.Lock()


def _config_in_use() -> tuple[Any, Any] | None:
    """Changes with every reload Angie accepts and with every start. None if
    the status API does not tell."""
    from .stats import _fetch_status

    info = _fetch_status("angie")
    if "generation" not in info or "load_time" not in info:
        return None
    return info["generation"], info["load_time"]


def _rejection_reason(runtime: Any, since: datetime) -> str | None:
    """Why Angie gave up on a config since then, from its log. None if it did not."""
    errors = []
    for line in runtime.dataplane_logs(since=int(since.timestamp()), timestamps=True).splitlines():
        # Only Angie's own lines: the access log contains text from visitors.
        m = re.match(r"(\d{4}-\d\d-\d\dT[\d:]{8})\S* [\d/]{10} [\d:]{8} \[emerg\] \d+#\d+: (.+)", line)
        if m and datetime.fromisoformat(m[1]).replace(tzinfo=UTC) >= since.replace(microsecond=0):
            errors.append(m[2].strip())
    # Angie retries a failed bind() and may succeed. "still could not bind()"
    # and any other error is final.
    return errors[0] if any(not e.startswith("bind()") for e in errors) else None


def _await_reload(runtime: Any, before: tuple[Any, Any] | None, since: datetime) -> tuple[bool | None, str | None]:
    """Wait until Angie uses another config than `before`, or gives up on it.
    → (whether it does, None if that is unknown; the reason if not)."""
    delay = 0.1
    start = asked = time.monotonic()
    unchanged = None  # when the status API last showed the old config
    next_log_check = start + 1
    # Without the status API only the log can tell, and only about a rejection.
    timeout = _RELOAD_TIMEOUT_SECONDS if before else min(_RELOAD_TIMEOUT_SECONDS, 4.0)
    while time.monotonic() < start + timeout:
        time.sleep(delay)
        delay = min(delay * 1.5, 0.5)
        if before:
            asked = time.monotonic()
            now = _config_in_use()
            if now and now != before:
                return True, None
            unchanged = asked if now else unchanged
        if time.monotonic() >= next_log_check:
            next_log_check += 1
            if reason := _rejection_reason(runtime, since):
                return False, reason
    # A missed answer or two do not hide a rejection. But a longer silence can
    # also mean that the new config has another password for the status API.
    return (False if unchanged is not None and asked - unchanged < 3 else None), None


def reload_angie(*, reload_agent: bool = True) -> dict[str, Any]:
    """Graceful reload via SIGHUP through the runtime backend — replaces the
    dataplane-API reload + master-CLI socket path. Also signals the
    policy-agent to reload its freshly written bundle.

    Angie can reject a config that passed `angie -t`. It then keeps the old one
    (status "error" and `rejected`). `notice` says what could not be checked.
    """
    # One at a time, or a reload could pass for the success of another.
    with _reload_lock:
        result = _reload_angie(reload_agent)
    # Without `reload_agent` the config changed, which node_sync sees.
    if reload_agent and result["status"] == "ok" and not getattr(settings, "SWARM_MODE", False):
        from . import node_sync

        try:
            node_sync.request_reload()
        except Exception:
            logger.exception("Could not ask the other nodes to reload")
    return result


def _nodes_result(nodes: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """One result for the answers of all remote nodes."""
    errors = {n: r.get("message") for n, r in nodes.items() if r.get("status") == "error"}
    if errors and len(errors) == len(nodes):
        result = {"status": "error", "message": f"all remote reloads failed: {errors}"}
        if any(r.get("rejected") for r in nodes.values()):
            result["rejected"] = True
        return result
    result = {"status": "ok", "message": f"remote reloads: {nodes}", "errors": errors or None, "nodes": nodes}
    notices = errors | {n: r["notice"] for n, r in nodes.items() if r.get("notice")}
    if notices:
        result["notice"] = " ".join(f"{name}: {text}" for name, text in notices.items())
    return result


def _reload_angie(reload_agent: bool) -> dict[str, Any]:
    if getattr(settings, "SWARM_MODE", False):
        # No shared pid namespace — each node's receiver reloads its own
        # dataplane (config/bundle pushes in write_config already did
        # this, but an explicit /reload keeps parity for revert flows).
        from . import ha as ha_service

        return _nodes_result(ha_service.reload_all_instances(None))

    logger.info("reload_angie: runtime.reload_dataplane")
    from .runtime import get_runtime

    runtime = get_runtime()
    before = _config_in_use()
    since = datetime.now(UTC)
    if not runtime.reload_dataplane():
        return {"status": "error", "message": "angie reload failed (SIGHUP not delivered)"}
    # best-effort: agent picks up its fresh bundle
    if reload_agent:
        try:
            runtime.reload_agent()
        except Exception as e:
            logger.warning("policy-agent reload signal failed: %s", e)
    taken_over, reason = _await_reload(runtime, before, since)
    if taken_over is None:
        return {"status": "ok", "message": "Angie was told to reload", "notice": (
            "Its status API did not answer, so it is not known whether Angie uses the new configuration. "
            "Check ANGIE_API_URL, ANGIE_STATS_USER and ANGIE_STATS_PASS.")}
    if not taken_over:
        message = "Angie rejected the new configuration and still runs the previous one"
        message += f": {reason}." if reason else ". The Angie log has the reason."
        # Angie opens the new address before it closes the old one, and cannot
        # have a port open on one address and on all addresses.
        if port := re.match(r"bind\(\) to \S*:(\d+) failed \(98:", reason or ""):
            message += (f" If you added a listener on port {port[1]} or changed its address, disable all listeners "
                        "on that port and Apply, then enable them and Apply again.")
        logger.error("%s", message)
        return {"status": "error", "rejected": True, "message": message}
    return {"status": "ok", "message": "Angie reloaded"}
