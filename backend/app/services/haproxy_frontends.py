"""The `frontend` sections of haproxy.cfg, and the backends of coreX itself that
they lead to: the ACME helper, the CAPTCHA, and the MCP gateway.

services/angie.py is the reference: an option means the same with either proxy.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.proxy import Backend, BackendRule, Listener
from app.services.emit_helpers import _safe_token, hostport
from app.services.haproxy_backends import (
    DNS,
    _is_name,
    _safe_name,
    mode_of,
    raw_options,
    section_name,
    silence_ms,
)
from app.services.haproxy_rules import (
    OWN,
    Frontend,
    emit_redirects,
    emit_request_conditions,
    emit_response_headers,
    emit_rewrites,
    emit_routing,
    error_page_lines,
    reachable,
)
from app.services.haproxy_syntax import arg, literal, payload

if TYPE_CHECKING:
    from app.services.angie import _GenCtx

logger = logging.getLogger(__name__)
settings = get_settings()

HEAD_TIMEOUT = "10s"

# Sections of coreX itself. No name of a listener or backend has a colon.
AGENT = "cx:policy"
ACME = "cx:acme"
CAP_API = "cx:cap_api"
CAP_SERVICE = "cx:cap_service"
MCP_GATEWAY = "cx:mcp_gateway"
MCP_REPLICAS = "cx:mcp_up"

_ACME_PREFIX = "/.well-known/acme-challenge/"
_ACME_TOKEN = r"^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$"
_MCP_PATHS = ("/mcp", "/.well-known/oauth-protected-resource")


# ---------------------------------------------------------------------------
# Who the visitor is
# ---------------------------------------------------------------------------

def _restore_networks(db: Session) -> list[str]:
    """Trusted proxy networks for restore_client_ip.

    The list files are what Angie reads. Generation can run before those files
    are written, so a named list that is still only in the database is used too.
    """
    import ipaddress

    from app.models.security import NetworkList
    from app.services.angie import _get_setting, _trusted_networks

    networks, _comments = _trusted_networks(db)
    if not networks:
        raw = _get_setting(db, "restore_client_ip_trusted_network_list")
        for name in [n.strip() for n in str(raw or "").split(",") if n.strip()]:
            row = db.query(NetworkList).filter(NetworkList.name == name).first()
            if row is None:
                continue
            networks.extend(entry.value for entry in row.entries if entry.value)
    safe: list[str] = []
    for value in networks:
        try:
            safe.append(str(ipaddress.ip_network(value, strict=False)))
        except ValueError:
            logger.warning("ignoring trusted proxy network %r", value)
    return list(dict.fromkeys(safe))


def _network_acl(name: str, fetch: str, networks: list[str]) -> list[str]:
    """Lines with the same name are one ACL. HAProxy takes 64 words per line."""
    return [f"    acl {name} {fetch} {' '.join(networks[i:i + 50])}" for i in range(0, len(networks), 50)]


# So many proxies in front of coreX can add themselves to X-Forwarded-For.
_MAX_PROXIES = 5


def _restore_client_ip_lines(backends: list[Backend], networks: list[str], proxy_protocol: bool) -> list[str]:
    """`restore_client_ip` of the backends that a listener routes to.

    As Angie's real_ip_recursive: from the end of the header, the first address
    that is not a trusted proxy. What stands before it is only a claim of the
    visitor. Without trusted networks everybody is trusted, and the first
    address counts.
    """
    lines: list[str] = []
    restoring = [b for b in backends if b.restore_client_ip]
    headers = {_safe_token(b.client_ip_header or "X-Forwarded-For").lower() for b in restoring}
    for header in sorted(headers):
        ids = [str(b.id) for b in restoring if _safe_token(b.client_ip_header or "X-Forwarded-For").lower() == header]
        only = "" if len(ids) == len(backends) else f"{{ var(txn.backend_id) -m str {' '.join(ids)} }} "
        if proxy_protocol:
            # Like Angie, which looks for the address only once: here, the
            # header counts and not the PROXY protocol.
            lines.append(f"    tcp-request content set-src var(sess.cx_peer) if {only}{{ hdr({header}) -m found }}")
        if not networks:
            lines += [
                f"    tcp-request content set-src hdr_ip({header},{n}) if {only}{{ hdr_ip({header},{n}) -m found }}"
                for n in (-1, 1)
            ]
            continue
        found = ""
        for n in range(1, _MAX_PROXIES + 1):
            found += f" {{ hdr_ip({header},-{n}) -m found }}"
            lines.append(f"    tcp-request content set-src hdr_ip({header},-{n}) if {only}cx_src_trusted{found}")
    if lines and networks:
        lines = [*_network_acl("cx_src_trusted", "src", networks), *lines]
    return lines


def _peer_lines(listener: Listener, db: Session) -> list[str]:
    """ACL `cx_from_lb`: the connection comes from a load balancer in front of
    coreX, which may say who the visitor is. Everybody can send a PROXY
    protocol header, so from others it does not count."""
    from app.services.angie import _PRIVATE_NETWORKS

    networks = _restore_networks(db) or list(_PRIVATE_NETWORKS)
    if not listener.proxy_protocol:
        return _network_acl("cx_from_lb", "fc_src", networks)
    return [
        # Before HAProxy reads the PROXY protocol header.
        "    tcp-request connection set-var(sess.cx_peer) src",
        *_network_acl("cx_from_lb", "var(sess.cx_peer) -m ip", networks),
        "    tcp-request session set-src var(sess.cx_peer) unless cx_from_lb",
    ]


def _emit_visitor(front: Frontend, db: Session) -> None:
    """What the policy agent and the rules have to know about a request."""
    scheme = "https" if front.listener.ssl_enabled else "http"
    front.early += [*_peer_lines(front.listener, db), f"    tcp-request inspect-delay {HEAD_TIMEOUT}"]
    front.decide(f"set-var(txn.scheme) str({scheme})")
    for said in ("https", "http"):
        front.decide(f"set-var(txn.scheme) str({said})", "cx_from_lb", f"{{ req.hdr(X-Forwarded-Proto) -m str {said} }}")
    # For the log, too, which cannot read the request any more.
    front.decide("set-var(txn.cx_method) method")
    front.decide("set-var(txn.cx_uri) pathq")
    front.decide("set-var(txn.cx_host) req.hdr(host),host_only,lower")
    front.decide("set-var(txn.host) req.hdr(host)")
    front.decide("set-var(txn.cx_agent) req.fhdr(User-Agent)")
    front.decide("set-var(txn.cx_referer) req.fhdr(Referer)")
    # As it is if its encoding is broken.
    front.decide("set-var(txn.cx_path) path")
    front.decide("set-var(txn.cx_path) path,url_dec")
    front.decide("set-var(txn.cx_path) var(txn.cx_path),regsub(/+,/,g)", "{ var(txn.cx_path) -m sub // }")


def _emit_routing_and_address(front: Frontend, default: Backend | None, rules: list[Any], db: Session) -> None:
    from app.services.angie import _routing_has_src_condition

    restore = _restore_client_ip_lines(front.backends, _restore_networks(db), front.listener.proxy_protocol)
    before = bool(restore) and _routing_has_src_condition([rule for rule, _ in rules])
    if before:
        # Here the address of the visitor decides about the backend.
        ways = {(b.restore_client_ip, (b.client_ip_header or "X-Forwarded-For").lower()) for b in front.backends}
        if len(ways) > 1:
            raise ValueError(
                f"listener '{front.listener.name}': src routing rules require the same restore_client_ip and "
                "client_ip_header for all its backends, because HAProxy needs the address before it chooses one"
            )
        front.early += restore
    emit_routing(front, default, rules)
    if not before:
        front.early += restore


def _forwarded_header_lines() -> list[str]:
    """What the backend learns about the visitor. X-Forwarded-For becomes one
    line, with the address at its end that HAProxy itself has seen: some
    applications only read the first line, which could be the visitor's own."""
    lines = [
        "    http-request set-header X-Real-IP %[src]",
        '    http-request set-var-fmt(txn.xff) "%[src]"',
    ]
    for n in range(1, _MAX_PROXIES):
        line = f"req.fhdr(X-Forwarded-For,-{n})"
        lines.append(f'    http-request set-var-fmt(txn.xff) "%[{line}], %[var(txn.xff)]" if {{ {line} -m found }}')
    return [
        *lines,
        "    http-request set-header X-Forwarded-For %[var(txn.xff)]",
        "    http-request set-header X-Forwarded-Proto %[var(txn.scheme)]",
        # Only WebSockets are passed on. After another protocol, such as h2c,
        # more requests could follow that nobody checks.
        "    http-request del-header Upgrade unless { req.hdr(Upgrade) -m str -i websocket }",
    ]


# ---------------------------------------------------------------------------
# The policy agent
# ---------------------------------------------------------------------------

# Angie's variables that rules for responses need of the request.
_AGENT_VARIABLES = {
    "$scheme": "ssl_fc,iif(https,http)",
    "$ssl_protocol": "ssl_fc_protocol",
    "$ssl_alpn_protocol": "ssl_fc_alpn",
}


def _body_options(listener: Listener, db: Session, ctx: _GenCtx) -> list[str]:
    """What the agent gets of the bodies. It only waits for them where something
    looks at them: else uploads and downloads of any size go straight through."""
    from app.services.angie import allows_large_bodies, waf_rules_for_listener
    from app.services.waf_directives import INSPECTED_BODY_MAX

    options: list[str] = []
    reports = _report_limits(db)
    if ctx.listener_needs_body_inspect(listener):
        rules = waf_rules_for_listener(db, listener.id, index=ctx.waf_index)
        larger = "pass" if allows_large_bodies(rules) or (rules and ctx.listener_may_skip_waf(listener)) else "deny"
        options += ["request-body", "hold", "request-body-max", str(max(INSPECTED_BODY_MAX, *reports.values(), 0)),
                    "request-oversize", larger]
    elif reports:
        options += ["request-body", "hold", "request-body-max", str(max(reports.values())), "request-oversize", "pass"]
    if ctx.listener_needs_response_hook(listener):
        options += ["response", "hold", "response-body-max", ctx.held_response_body_max(listener), "response-oversize", "pass"]
    elif ctx.listener_needs_response_tap(listener):
        options += ["response", "tap", "response-body-max", ctx._xngin_tap_body_max, "response-oversize", "pass"]
    return options


def _xngin_filter(front: Frontend, db: Session, ctx: _GenCtx) -> str:
    from app.services.angie import _capture_on, listener_fails_open
    from app.services.waf_directives import waf_profile_for_listener

    listener = front.listener
    peers = [
        _safe_name(b.name)
        for b in db.query(Backend).order_by(Backend.id).all()
        if mode_of(b) == "http" and b.servers and b.health_check_enabled
    ]
    # xngin takes peers on the agent argument, not as a separate keyword.
    agent = AGENT + (",peers=" + "+".join(peers) if peers else "")
    flags = ["agent", agent, "timeout", "6s"]
    if listener.ssl_enabled and _capture_on(db, "ja4_enabled"):
        flags.append("tls-inspect")
    if _capture_on(db, "ja4t_enabled"):
        flags.append("tcp-inspect")
    if _capture_on(db, "ja4h_enabled"):
        flags += ["ja4h-inspect", "ja4h-h3-host"]
    if _capture_on(db, "h2fp_enabled"):
        flags.append("h2-inspect")
    flags += _body_options(listener, db, ctx)
    flags += ["fail", "open" if listener_fails_open(listener, db, ctx) else "close"]
    # Verdicts are kept per client and listener. The agent only marks denies of
    # rate limits that count everything a client does here.
    flags += ["cache-key", '"%[var(txn.cx_verdict)]"']
    variables = [
        ("listener_id", str(listener.id)),
        ("listener_name", _safe_name(listener.name)),
        ("waf_profile", str(waf_profile_for_listener(listener.id, db, index=ctx.waf_index))),
        ("proxy", "%[hostname]"),
        ("unique_id", "%[var(txn.xngin.unique_id)]"),
        ("visitor_scheme", "%[var(txn.scheme)]"),
        ("backend_id", "%[var(txn.backend_id)]"),
        # Whether HAProxy sends the visitor elsewhere, unless the agent stops them.
        ("redirect", "%[var(txn.cx_redirected)]"),
    ]
    # The filter only tells the agent about them. The log, and the check of the
    # CAPTCHA, take what comes back.
    if {"tls-inspect", "tcp-inspect", "ja4h-inspect", "h2-inspect"} & set(flags):
        variables.append(("fingerprints", "1"))
    # API Armor only looks at the listeners that say so.
    if (listener.options or {}).get("api_armor"):
        variables.append(("api_armor", "1"))
    if listener.ssl_enabled:
        variables.append(("ssl_cipher", "%[ssl_fc_cipher]"))
    if _captcha_paths(listener, db):
        variables.append(("own", "%[var(txn.cx_own)]"))
    variables += [(name, f"%[var(txn.cx_{name})]") for name in sorted(front.policies)]
    for name, value in ctx.listener_response_vars(listener):
        expression = _AGENT_VARIABLES.get(value) or (
            f"var(txn.xngin.{value.removeprefix('$xngin_')})" if value.startswith("$xngin_") else None)
        if expression:
            variables.append((name, f"%[{expression}]"))
    return " ".join(["filter xngin", *flags, *(f'var {name} "{value}"' for name, value in variables)])


# ---------------------------------------------------------------------------
# The paths that coreX answers itself
# ---------------------------------------------------------------------------

def _captcha_paths(listener: Listener, db: Session) -> list[str]:
    """Paths of the CAPTCHA page and its check, empty if nothing here asks for one."""
    from app.services.angie import _captcha_proxy_path, _listener_has_challenge_action

    if not _listener_has_challenge_action(db, listener):
        return []
    cap = _captcha_proxy_path()
    return [f"{cap}/challenge", f"{cap}/verify"]


def _report_limits(db: Session) -> dict[str, int]:
    """The paths where browsers send Page Protect reports → the most that they
    may send."""
    from app.services.angie import _page_protect_endpoint_paths
    from app.services.page_protect import (
        CLIENT_UPLOAD_MAX_BYTES_CAP,
        get_beacon_settings,
        get_client_hash_settings,
        is_page_protect_enabled,
    )

    if not is_page_protect_enabled(db):
        return {}
    most = int(getattr(settings, "PAGE_PROTECT_REPORT_BODY_MAX_BYTES", 16384) or 16384)
    limits = dict.fromkeys(_page_protect_endpoint_paths(db), most)
    limits.pop(_safe_token(get_beacon_settings(db)["beacon_script_path"]), None)
    client_hash = get_client_hash_settings(db)
    if client_hash["active"]:
        upload = _safe_token(client_hash["upload_path"])
        limits[upload] = min(int(client_hash["upload_max_bytes"]), CLIENT_UPLOAD_MAX_BYTES_CAP)
        if limits[upload] <= 0:
            del limits[upload]
    return limits


def _emit_own_paths(front: Frontend, db: Session) -> None:
    """Before the redirects and rewrites. A rule for all paths would else answer
    for coreX's own, or send them to a backend: no certificate could be issued,
    and no CAPTCHA solved."""
    from app.services.angie import _captcha_proxy_path, _needs_cap_service
    from app.services.page_protect import (
        beacon_js_for,
        get_beacon_settings,
        get_client_hash_settings,
        is_page_protect_enabled,
    )

    path = "var(txn.cx_path)"
    if not front.listener.ssl_enabled:
        front.decide("set-var(txn.cx_own) str(acme)", front.acl(f"{path} -m beg", [_ACME_PREFIX]))
        # Nothing else of the folder.
        front.act("deny status 403", front.owns("acme"), "!" + front.acl(f"{path} -m reg", [_ACME_TOKEN]))
    if captcha := _captcha_paths(front.listener, db):
        whole = _needs_cap_service(db, front.listener)
        front.decide("set-var(txn.cx_own) str(captcha)", front.acl(
            f"{path} -m {'beg' if whole else 'str'}", [_captcha_proxy_path() + "/"] if whole else captcha))
    if not is_page_protect_enabled(db):
        return
    if limits := _report_limits(db):
        front.decide("set-var(txn.cx_own) str(report)", front.acl(f"{path} -m str", limits))
        report = front.owns("report")
        front.act("deny status 403", report, "!{ method POST }")
        for most in sorted(set(limits.values())):
            paths = front.acl(f"{path} -m str", [p for p, limit in limits.items() if limit == most])
            front.act("deny status 413", report, paths, f"{{ req.body_size -m int gt {most} }}")
        client_hash = get_client_hash_settings(db)
        if client_hash["active"]:
            query = front.acl(f"{path} -m str", [_safe_token(client_hash["query_path"])])
            front.act('return status 204 hdr Cache-Control "no-store"', report, query)
        front.act("return status 204", report)
    beacon = get_beacon_settings(db)
    if beacon.get("enabled") or beacon.get("trust_enabled"):
        front.decide("set-var(txn.cx_own) str(script)", front.acl(
            f"{path} -m str", [_safe_token(beacon["beacon_script_path"])]))
        # As a part of the configuration, other nodes need no file for it.
        front.act(f"return status 200 content-type application/javascript string {payload(beacon_js_for(db))}"
                  ' hdr Cache-Control "public,max-age=300,must-revalidate"', front.owns("script"))


def _mcp_enabled(db: Session) -> bool:
    from app.services.angie import _mcp_gateway_enabled

    return _mcp_gateway_enabled(db)


# ---------------------------------------------------------------------------
# Response headers of coreX
# ---------------------------------------------------------------------------

def _emit_site_headers(front: Frontend, db: Session, ctx: _GenCtx) -> None:
    """HSTS and Alt-Svc. The header rules come later, and can replace them."""
    from app.services.angie import _backend_hsts_value

    listener = front.listener
    if listener.ssl_enabled:
        for backend in front.backends:
            if policy := _backend_hsts_value(backend):
                front.answer(f"set-header Strict-Transport-Security {arg(literal(policy))}",
                             front.acl("var(txn.backend_id) -m str", [backend.id]))
    if listener.quic and listener.ssl_enabled:
        alt_svc = str((listener.options or {}).get("alt_svc") or f'h3=":{listener.bind_port}"; ma=86400')
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in alt_svc):
            raise ValueError(f"listener '{listener.name}': options.alt_svc must not contain control characters")
        front.answer(f"set-header Alt-Svc {arg(literal(alt_svc))}", "!{ fc_http_major 3 }")


def _emit_server_timing(front: Frontend, ctx: _GenCtx) -> None:
    timing = "total;dur=%[date(0,ms),sub(txn.cx_start)], connect;dur=%[bc.timer.connect,add(0)], response;dur=%[res.timer.hdr,add(0)]"
    cxid = 'cxid;desc="%[var(txn.xngin.cxid)]"'
    if ctx.server_timing_metrics:
        front.early.insert(0, "    tcp-request content set-var(txn.cx_start) date(0,ms)")
    page = "{ res.hdr(Content-Type) -m beg text/html }"
    if ctx.beacon_trust:
        both = f"{cxid}, {timing}" if ctx.server_timing_metrics else cxid
        front.answer(f"add-header Server-Timing {arg(both)}", page)
    if ctx.server_timing_metrics:
        front.answer(f"add-header Server-Timing {arg(timing)}", *([f"!{page}"] if ctx.beacon_trust else []))


# ---------------------------------------------------------------------------
# The access log
# ---------------------------------------------------------------------------

def _seconds(timer: str) -> str:
    """Milliseconds as Angie writes them: 0.123"""
    return f"{timer},add(1000000000),regsub('^10*(\\d+)(\\d{{3}})$','\\1.\\2')"


_LOG_FIELDS = {
    "$time_iso8601": "[date,utime('%Y-%m-%dT%H:%M:%S+00:00')]",
    "$request_id": "[unique-id]",
    "$remote_addr": "[src]",
    "$remote_port": "[src_port]",
    "$request_method": "[var(txn.cx_method)]",
    "$host": "[var(txn.cx_host)]",
    "$request_uri": "[var(txn.cx_uri)]",
    "$status": "ST",
    # With the headers. %B has nothing of the answers that HAProxy gives itself.
    "$body_bytes_sent": "[res.bytes_out]",
    "$request_time": f"[{_seconds('txn.timer.total')}]",
    "$upstream_addr": "[var(txn.cx_upstream)]",
    "$upstream_status": "[var(txn.cx_upstream_status)]",
    "$upstream_response_time": "[var(txn.cx_upstream_time)]",
    "$http_referer": "[var(txn.cx_referer)]",
    "$http_user_agent": "[var(txn.cx_agent)]",
    "$ssl_protocol": "[ssl_fc_protocol]",
    "$ssl_cipher": "[ssl_fc_cipher]",
    "$ssl_server_name": "[ssl_fc_sni]",
}


def _log_field(value: str, name: str) -> str | None:
    if value == "$cx_listener":
        return f"[str({name})]"
    if value.startswith("$cx_waf_"):
        # The WAF looks at the request and at the response, and the second counts.
        field = value.removeprefix("$cx_")
        return (f"[str(),concat(,txn.xngin.res_{field},|),concat(,txn.xngin.{field}),"
                r"regsub('^(.+?)\|.*$','\1'),regsub('^\|','')]")
    if value.startswith("$xngin_"):
        return f"[var(txn.xngin.{value.removeprefix('$xngin_')})]"
    return _LOG_FIELDS.get(value)


def _log_format(fields: dict[str, str | None]) -> str:
    # With quotes around numbers, too: so the fields have the type that they
    # have with Angie.
    return "    log-format " + arg("%{+json}o " + " ".join(
        f"%({name}:str){value}" for name, value in fields.items() if value))


def access_log_line(db: Session, name: str) -> str:
    """One line of JSON for each request, with the same fields as Angie's."""
    from app.services.angie import _json_log_fields

    return _log_format({field: _log_field(value, name) for field, value in _json_log_fields(db).items()})


def _emit_log(front: Frontend) -> None:
    front.answer("set-var-fmt(txn.cx_upstream) '%[bc_dst]:%[bc_dst_port]'", "{ bc_dst -m found }")
    # Below 0, there was no answer.
    answered = ("{ bc_dst -m found }", "{ res.timer.hdr -m int ge 0 }")
    front.answer("set-var(txn.cx_upstream_status) status", *answered)
    front.answer(f"set-var(txn.cx_upstream_time) {arg(_seconds('res.timer.hdr'))}", *answered)
    front.answer("set-log-level silent", "{ var(txn.xngin.log_silent) -m sub 1 }", "or", "{ var(txn.xngin.no_log) -m sub 1 }")


# ---------------------------------------------------------------------------
# The sections
# ---------------------------------------------------------------------------

_TLS_VERSIONS = {"TLSv1": "TLSv1.0", "TLSv1.1": "TLSv1.1", "TLSv1.2": "TLSv1.2", "TLSv1.3": "TLSv1.3"}


def _bind_tls_options(listener: Listener, db: Session) -> tuple[str, str]:
    """Ciphers, curves and versions for the TCP and the QUIC `bind` line.

    QUIC always has TLS 1.3, where only the curves can be chosen.
    """
    from app.services.angie import listener_tls_profile

    profile = listener_tls_profile(listener, db)
    for note in profile.notes:
        logger.warning("listener '%s': %s", listener.name, note.lstrip("# "))
    curves = f" curves {arg(profile.curves)}" if profile.curves else ""
    tcp = f" ciphers {arg(profile.ciphers)}" if profile.ciphers else ""
    wanted = (profile.protocols or str((listener.options or {}).get("ssl_protocols") or "")).split()
    versions = [name for old, name in _TLS_VERSIONS.items() if old in wanted] or ["TLSv1.2", "TLSv1.3"]
    return f"{tcp}{curves} ssl-min-ver {versions[0]} ssl-max-ver {versions[-1]}", curves


def _bind_address(address: str, port: int) -> str:
    # `::` would also take the port of 0.0.0.0, where another listener may be.
    return hostport(address, port) + (" v6only" if address == "::" else "")


def _alpn(listener: Listener, tcp: bool) -> str:
    """The protocols that the visitor can choose from. HTTP/3 is not one of
    them here: it has its own `bind` line."""
    from app.services.upstream_tls import normalize_alpn

    wanted = [p for p in (normalize_alpn(listener.alpn) or "").split() if p != "h3"]
    if tcp:
        return f" alpn {','.join(wanted)}" if wanted else ""
    if listener.protocol == "grpc" and "h2" not in wanted:
        wanted.insert(0, "h2")  # gRPC does not work without it
    return f" alpn {','.join(wanted or (['h2', 'http/1.1'] if listener.http2 else ['http/1.1']))}"


def bind_lines(listener: Listener, db: Session, tcp: bool) -> list[str]:
    from app.services import haproxy
    from app.services.angie import _listener_allow_0rtt
    from app.services.listener_validation import normalize_bind_address

    port = max(1, min(65535, int(listener.bind_port or 80)))
    address = normalize_bind_address(listener.bind_address)
    raw = "".join(f" {option}" for option in raw_options(listener.haproxy_options)[0])
    proxy = " accept-proxy" if listener.proxy_protocol else ""
    bind = f"    bind {_bind_address(address, port)}"
    if not listener.ssl_enabled:
        return [bind + proxy + raw]
    certs = haproxy._listener_certs(listener, db)
    if not certs:
        raise ValueError(f"listener '{listener.name}': TLS is enabled but no certificate is available")
    files = " ssl " + " ".join(f"crt {path}" for path in certs)
    tcp_tls, quic_tls = _bind_tls_options(listener, db)
    early = " allow-0rtt" if _listener_allow_0rtt(listener) else ""
    tickets = "" if early else " no-tls-tickets"
    lines = [bind + files + _alpn(listener, tcp) + early + tickets + proxy + raw + tcp_tls]
    if listener.quic and not tcp:
        # HTTP/3 has no PROXY protocol.
        family = "quic6" if ":" in address else "quic4"
        lines.append(f"    bind {family}@{_bind_address(address, port)}{files} alpn h3{early}{quic_tls}")
    return lines


def frontend_names(listeners: list[Listener], backends: list[Backend]) -> dict[int, str]:
    """HAProxy has one list of names for frontends and backends."""
    taken = {_safe_name(backend.name) for backend in backends}
    names: dict[int, str] = {}
    for listener in listeners:
        name = _safe_name(listener.name)
        names[listener.id] = name = f"{name}:{listener.id}" if name in taken else name
        taken.add(name)
    return names


def _generate_tcp(listener: Listener, db: Session, name: str) -> list[str]:
    backend = db.get(Backend, listener.default_backend_id) if listener.default_backend_id else None
    lines = [
        f"frontend {name}", *bind_lines(listener, db, True),
        "    mode tcp",
        # As Angie: databases and the like may be silent for a while.
        f"    timeout client {silence_ms(backend, db, 'tcp') if backend else 600_000}ms",
        "    log global",
        _log_format({
            "ts": _LOG_FIELDS["$time_iso8601"], "client_ip": "[src]", "listener": f"[str({_safe_name(listener.name)})]",
            "listener_addr": "[fc_dst]", "listener_port": "[fc_dst_port]", "upstream": "[var(sess.cx_upstream)]",
            "server": "s", "termination_state": "ts", "bytes_in": "U", "bytes_out": "B",
            "session_time": f"[{_seconds('fc.timer.total')}]",
        }),
    ]
    if listener.proxy_protocol:
        lines += _peer_lines(listener, db)
    if backend:
        lines.append(f"    default_backend {section_name(backend, 'tcp')}")
    return [*lines, *(f"    {line}" for line in raw_options(listener.haproxy_options)[1])]


def generate_frontend(
    listener: Listener, db: Session, ctx: _GenCtx | None = None, name: str | None = None,
) -> str:
    from app.services.angie import _GenCtx, _listener_allow_0rtt, _rule_condition_dicts
    from app.services.haproxy_tuning import effective
    from app.services.listener_validation import is_legacy_force_https, is_tcp_listener

    name = name or _safe_name(listener.name)
    if is_tcp_listener(listener):
        return "\n".join(_generate_tcp(listener, db, name)) + "\n\n"
    ctx = ctx or _GenCtx(db)
    default = db.get(Backend, listener.default_backend_id) if listener.default_backend_id else None
    only_redirects = is_legacy_force_https(listener)
    rows = [] if only_redirects else (
        db.query(BackendRule)
        .filter(BackendRule.listener_id == listener.id, BackendRule.enabled.is_(True))
        .order_by(BackendRule.priority, BackendRule.id)
        .all()
    )
    # Also those whose backend is gone: a rule that cannot be read is an error.
    rules = [(rule, _rule_condition_dicts(rule)) for rule in rows]
    rules = [(rule, conds) for rule, conds in rules if db.get(Backend, rule.backend_id)]
    backends = reachable([default.id if default else None, *(rule.backend_id for rule, _ in rules)], db)
    front = Frontend(listener, backends)
    page_max = max(1024, int(effective(db, "haproxy_tune_bufsize")) - 4096)

    _emit_visitor(front, db)
    if _listener_allow_0rtt(listener) and listener.ssl_enabled:
        # Somebody else could send them again.
        front.act("deny status 425", "{ ssl_fc_has_early }", "!{ method GET HEAD }")
    to_mcp = False
    if only_redirects:
        _emit_https_only(front, default, db)
    else:
        _emit_own_paths(front, db)
        emit_redirects(front, db, page_max)
        emit_rewrites(front, db)
        if _mcp_enabled(db):
            to_mcp = listener.protocol == "mcp"
            if not to_mcp and (listener.options or {}).get("mcp_route_enabled"):
                front.decide("set-var(txn.cx_own) str(mcp)", f"!{OWN}", front.acl("var(txn.cx_path) -m beg", _MCP_PATHS))
        _emit_routing_and_address(front, default, rules, db)
        emit_request_conditions(front, db)
    script = "!" + front.owns("script")
    front.decide(f"set-var-fmt(txn.cx_verdict) '%[src]:{listener.id}'", script)
    front.late += _forwarded_header_lines()
    _emit_site_headers(front, db, ctx)
    emit_response_headers(front, db)
    _emit_server_timing(front, ctx)
    _emit_log(front)
    for backend in backends:
        if silence := silence_ms(backend, db, "http"):
            front.act(f"set-timeout client {silence}", front.acl("var(txn.backend_id) -m str", [backend.id]))

    uses: list[str] = []
    if not listener.ssl_enabled:
        uses.append(f"    use_backend {ACME} if {front.owns('acme')}")
    if not only_redirects:
        if captcha := _captcha_paths(listener, db):
            uses.append(f"    use_backend {CAP_API} if {front.owns('captcha')} {front.acl('var(txn.cx_path) -m str', captcha)}")
            uses.append(f"    use_backend {CAP_SERVICE} if {front.owns('captcha')}")
        if _mcp_enabled(db) and (listener.options or {}).get("mcp_route_enabled") and not to_mcp:
            uses.append(f"    use_backend {MCP_GATEWAY} if {front.owns('mcp')}")
        for backend in reachable([rule.backend_id for rule, _ in rules], db):
            uses.append(f"    use_backend {section_name(backend, 'http')} if "
                        + front.acl("var(txn.backend_id) -m str", [backend.id]))
        if to_mcp:
            uses.append(f"    default_backend {MCP_GATEWAY}")
        elif default:
            uses.append(f"    default_backend {section_name(default, 'http')}")
    return "\n".join([
        f"frontend {name}", *bind_lines(listener, db, False),
        "    mode http",
        "    log global",
        access_log_line(db, _safe_name(listener.name)),
        *front.acl.lines,
        *front.early,
        *error_page_lines(listener, db, page_max),
        "    " + _xngin_filter(front, db, ctx),
        *front.late,
        *front.answers,
        *uses,
        *(f"    {line}" for line in raw_options(listener.haproxy_options)[1]),
    ]) + "\n\n"


def _emit_https_only(front: Frontend, default: Backend | None, db: Session) -> None:
    """A listener without TLS and with Force HTTPS: it only answers for ACME, and
    sends everybody else to HTTPS, whom the agent does not stop."""
    from app.services.listener_validation import inferred_legacy_target_port, legacy_redirect_listeners

    everything = db.query(Listener).filter(Listener.enabled.is_(True)).all()
    path = "var(txn.cx_path)"
    front.decide("set-var(txn.cx_own) str(acme)", front.acl(f"{path} -m beg", [_ACME_PREFIX]))
    front.decide("set-var(txn.cx_redirected) str(https)", f"!{OWN}")
    front.decide(f"set-var(txn.backend_id) str({default.id if default else 0})")
    # It often has no backend: those of the sites that it leads to know how the
    # address of the visitor comes.
    sites = legacy_redirect_listeners(front.listener, everything)
    ids = {listener.default_backend_id for listener in sites} | {
        rule.backend_id for rule in db.query(BackendRule).filter(
            BackendRule.listener_id.in_([listener.id for listener in sites]), BackendRule.enabled.is_(True))}
    networks = _restore_networks(db)
    behind = [default] if default and default.restore_client_ip else reachable(ids, db)
    restoring = [b for b in behind if b.restore_client_ip]
    if restoring and (len(restoring) == len(behind) or networks):
        names = {(b.client_ip_header or "X-Forwarded-For").lower() for b in restoring}
        if len(names) == 1:
            front.early += _restore_client_ip_lines(restoring[:1], networks, front.listener.proxy_protocol)
    front.act("deny status 403", front.owns("acme"), "!" + front.acl(f"{path} -m reg", [_ACME_TOKEN]))
    front.act(_https_redirect(inferred_legacy_target_port(front.listener, everything)), "!" + front.owns("acme"))


def _https_redirect(port: int) -> str:
    suffix = "" if port == 443 else f":{port}"
    return f"redirect location https://%[var(txn.cx_host)]{suffix}%[var(txn.cx_uri)] code 301"


def generate_companions(db: Session, names: dict[int, str]) -> str:
    """The plain HTTP ports of TLS listeners with Force HTTPS."""
    from app.services.listener_validation import (
        force_https_source_port,
        is_canonical_force_https,
        is_legacy_force_https,
        normalize_bind_address,
        unbindable,
    )

    listeners = db.query(Listener).filter(Listener.enabled.is_(True), Listener.force_https.is_(True)).order_by(Listener.id).all()
    taken = {(normalize_bind_address(lst.bind_address), int(lst.bind_port)) for lst in listeners if is_legacy_force_https(lst)}
    left_out = unbindable(db)
    out: list[str] = []
    for listener in listeners:
        if not is_canonical_force_https(listener) or (listener.id, False) in left_out or (listener.id, True) in left_out:
            continue
        address, port = normalize_bind_address(listener.bind_address), force_https_source_port(listener)
        if (address, port) in taken:
            continue
        name = names.get(listener.id) or _safe_name(listener.name)
        out.append("\n".join([
            f"frontend {name}:redirect",
            f"    bind {_bind_address(address, port)}",
            "    mode http",
            "    log global",
            access_log_line(db, _safe_name(listener.name)),
            f"    acl cx_acme path,url_dec -m beg {_ACME_PREFIX}",
            f"    acl cx_acme_token path,url_dec -m reg {arg(_ACME_TOKEN)}",
            f"    tcp-request inspect-delay {HEAD_TIMEOUT}",
            "    tcp-request content set-var(txn.cx_method) method",
            "    tcp-request content set-var(txn.cx_uri) pathq",
            "    tcp-request content set-var(txn.cx_host) req.hdr(host),host_only,lower",
            "    http-request deny status 403 if cx_acme !cx_acme_token",
            f"    http-request {_https_redirect(int(listener.bind_port))} unless cx_acme",
            f"    use_backend {ACME} if cx_acme",
        ]) + "\n\n")
    return "".join(out)


# ---------------------------------------------------------------------------
# Backends of coreX itself
# ---------------------------------------------------------------------------

def own_server(name: str, address: str, options: str = "") -> str:
    """A container of coreX. An update gives it a new address, which HAProxy
    has to notice."""
    host = address.rpartition(":")[0]
    dns = f" resolvers {DNS} init-addr last,libc,none" if _is_name(host) else ""
    return f"    server {name} {address}{dns}{options}"


def generate_agent_backend() -> str:
    sock = getattr(settings, "POLICY_AGENT_SOCKET", "unix:/run/xngin/policy.sock")
    # Swarm sets tcp:host:port. HAProxy wants host:port, or unix@/path.
    target = sock.removeprefix("tcp:")
    if target.startswith("unix:"):
        target = target.removeprefix("unix:")
    if target.startswith("/"):
        server = f"    server a1 unix@{target}"
    elif ":" in target and not target.startswith("unix@"):
        server = own_server("a1", _safe_token(target))
    else:
        server = "    server a1 unix@/run/xngin/policy.sock"
    return "\n".join([f"backend {AGENT}", "    mode tcp", "    timeout server 30s", server]) + "\n\n"


def generate_acme_backend() -> str:
    # The helper has the files of ACME_WEBROOT_PATH, and asks the API for the rest.
    return "\n".join([
        f"backend {ACME}", "    mode http", "    timeout server 10s", "    server local 127.0.0.1:9080",
    ]) + "\n\n"


def _any_captcha(db: Session) -> bool:
    from app.services.angie import _any_listener_has_challenge

    return _any_listener_has_challenge(db)


def generate_captcha_backends(db: Session) -> str:
    if not _any_captcha(db):
        return ""
    from app.services.angie import _captcha_proxy_path, _captcha_service_hostport, _get_setting, _truthy

    cap = _captcha_proxy_path()
    host = _safe_token(str(settings.CAPTCHA_API_BACKEND_HOST or "api"))
    port = int(settings.CAPTCHA_API_BACKEND_PORT or 8000)
    to_host = "    http-request set-header Host %[var(txn.cx_host)] if { var(txn.cx_host) -m len gt 0 }"
    lines = [
        f"backend {CAP_API}", "    mode http", to_host,
        f"    http-request set-path /api/v1/waf/captcha if {{ var(txn.cx_path) -m str {cap}/challenge }}",
        f"    http-request set-path /api/v1/waf/verify-captcha if {{ var(txn.cx_path) -m str {cap}/verify }}",
        # Never the visitor's own.
        "    http-request del-header X-JA4-Fingerprint",
    ]
    if _truthy(_get_setting(db, "ja4_enabled", True)):
        lines.append("    http-request set-header X-JA4-Fingerprint %[var(txn.xngin.ja4)] if { var(txn.xngin.ja4) -m found }")
    # The API has HTTPS with a certificate of its own, on the internal network.
    lines += [own_server("api", f"{host}:{port}", " ssl verify none"), ""]
    # Which listeners need it depends on their rules; without one, nobody gets here.
    service, https = _captcha_service_hostport()
    lines += [
        f"backend {CAP_SERVICE}", "    mode http", to_host,
        f"    http-request set-path '%[path,regsub(^{re.escape(cap)}/,/)]'",
        own_server("cap", service, " ssl verify none" if https else ""),
    ]
    return "\n".join(lines) + "\n\n"


def generate_mcp_gateway(db: Session) -> str:
    if not _mcp_enabled(db):
        return ""
    host = _safe_token(getattr(settings, "MCP_GATEWAY_RS_INTERNAL_HOST", "mcp-gateway-rs") or "mcp-gateway-rs")
    port = int(getattr(settings, "MCP_GATEWAY_RS_INTERNAL_PORT", 8089) or 8089)
    return "\n".join([
        f"backend {MCP_GATEWAY}", "    mode http",
        "    timeout server 300s", "    timeout tunnel 300s",
        # The gateway believes them, so none may be the visitor's own: it checks
        # signatures of bots against the host.
        "    http-request set-header Host %[var(txn.cx_host)]",
        "    http-request set-header X-Forwarded-Host %[var(txn.cx_host)]",
        own_server("gateway", f"{host}:{port}"),
    ]) + "\n\n"


def generate_mcp_pools(db: Session) -> str:
    """MCP servers with replicas: one backend for each, and an internal frontend
    that leads to them. The same choices as angie.generate_mcp_upstreams."""
    from app.models.mcp import McpServerReplica
    from app.services.mcp_config import get_multi_replica_servers
    from app.services.mcp_url import mcp_pool

    front: list[str] = []
    out: list[str] = []
    for server in get_multi_replica_servers(db):
        replicas = (
            db.query(McpServerReplica)
            .filter(McpServerReplica.server_id == server.id, McpServerReplica.enabled.is_(True))
            .order_by(McpServerReplica.id)
            .all()
        )
        pool = mcp_pool(server, replicas)
        if not pool:
            if server.url:  # a stdio server has none, and needs no pool
                logger.warning("MCP server %s: replicas not used, invalid namespace or URLs", server.id)
            continue
        for member in pool:
            if not member.endpoint:  # never write the URL itself
                logger.warning("MCP server %s: %s left out, invalid URL", server.id, member.label)
        endpoints = [(m.endpoint, m.verify_tls) for m in pool if m.endpoint]
        secure = [(e, verify) for e, verify in endpoints if e.scheme == "https"]
        options = ""
        if secure:
            name = secure[0][0].host
            check = f"verify required ca-file {arg(settings.MCP_UPSTREAM_CA_FILE)} verifyhost {name}" \
                if any(verify for _, verify in secure) else "verify none"
            options = f" ssl {check} sni str({name})"
        path = f"/mcp-up/{server.namespace}"
        backend = f"{MCP_REPLICAS}:{server.id}"
        front.append(f"    use_backend {backend} if {{ path {path} }} or {{ path_beg {path}/ }}")
        out.append("\n".join([
            f"backend {backend}", "    mode http",
            # The same session goes to the same replica.
            "    balance hdr(Mcp-Session-Id)", "    hash-type consistent",
            "    timeout server 300s",
            f"    http-request set-header Host mcp_up_{_safe_name(server.namespace)}",
            f"    http-request set-path '%[path,regsub(^{re.escape(path)}/?,/)]'",
            *(own_server(f"r{i}", f"{e.host}:{e.port}", options) for i, (e, _) in enumerate(endpoints, 1)
              if not secure or e.scheme == "https"),
        ]) + "\n\n")
    if not out:
        return ""
    return "\n".join([
        # Only containers of coreX get here.
        f"frontend {MCP_REPLICAS}", f"    bind *:{int(settings.MCP_UPSTREAM_PORT)}", "    mode http",
        "    timeout client 300s", "    no log",
        "    http-request return status 404 unless { path_beg /mcp-up/ }", *front,
    ]) + "\n\n" + "".join(out)
