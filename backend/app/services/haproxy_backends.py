"""The `backend` sections of haproxy.cfg, and what belongs to them: servers,
health checks, sticky sessions, caches, compression and FastCGI.

services/angie.py is the reference: an option means the same with either proxy.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.cache import CacheConfig, CacheRule
from app.models.proxy import Backend, Certificate, FcgiApp, Server
from app.services.cache_rules import RESPONSE_PHASE_TYPES, active_rules
from app.services.cipher_validation import validate_openssl_cipher_list
from app.services.emit_helpers import _safe_token, hostport
from app.services.haproxy_syntax import WORDS_PER_LINE, arg, call, literal

logger = logging.getLogger(__name__)
settings = get_settings()

# No name of a listener or backend has a colon.
DNS = "cx:dns"

_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]")


def _safe_name(name: str) -> str:
    out = _NAME_RE.sub("_", name or "")
    if not out or out[0].isdigit():
        out = f"_{out}"
    return out


def raw_options(options: Any) -> tuple[list[str], list[str]]:
    """Options that somebody has written as HAProxy has them, for the `bind`
    line and for the section. Only a line break could start another one."""
    bind: list[str] = []
    section: list[str] = []
    for opt in options if isinstance(options, list) else []:
        if not isinstance(opt, dict) or not opt.get("enabled", True):
            continue
        directive, value = (re.sub(r"[\r\n\0]", "", str(opt.get(key) or "")).strip() for key in ("directive", "value"))
        if directive:
            (bind if opt.get("target") == "bind" else section).append(f"{directive} {value}".rstrip())
    return bind, section


def mode_of(backend: Backend) -> str:
    return "tcp" if (backend.protocol or backend.mode) == "tcp" else "http"


def section_name(backend: Backend, mode: str) -> str:
    """HAProxy has backends for either HTTP or TCP. One that listeners of the
    other kind use, too, gets a second section."""
    name = _safe_name(backend.name)
    return name if mode == mode_of(backend) else f"{name}:{mode}"


def _is_name(address: str) -> bool:
    from app.services.angie import _is_ip_literal

    return not _is_ip_literal(address)


# ---------------------------------------------------------------------------
# Balancing
# ---------------------------------------------------------------------------

_HASHED = ("source", "uri", "hdr", "url_param")


def balance_lines(backend: Backend, mode: str) -> list[str]:
    algorithm = backend.algorithm or "roundrobin"
    args = str(backend.balance_args or "").strip()
    if mode == "tcp":
        # Only the address tells visitors apart.
        if backend.sticky_sessions:
            algorithm = "source"
        elif algorithm not in ("roundrobin", "static-rr", "leastconn", "first", "source", "random"):
            algorithm = "roundrobin"
        args = ""
    elif algorithm in ("hdr", "url_param") and not re.fullmatch(r"[A-Za-z0-9_-]+", args):
        # They need the name of a header or parameter.
        logger.warning("backend '%s': \"%s\" balancing without a name, so its servers take turns", backend.name, algorithm)
        algorithm, args = "roundrobin", ""
    if algorithm == "hdr":
        method = f"hdr({args})"
    elif algorithm == "random":
        method = f"random({args})" if re.fullmatch(r"[1-9]\d?", args) else "random"
    elif algorithm == "least_time":
        method = "leastconn"
    elif algorithm == "url_param":
        method = f"url_param {args}"
    elif algorithm == "uri" and re.fullmatch(r"(whole|path-only|(len|depth) \d+)( (whole|path-only|(len|depth) \d+))*", args):
        method = f"uri {args}"
    elif algorithm == "rdp-cookie":
        method = f"rdp-cookie({args})" if re.fullmatch(r"[A-Za-z0-9_-]+", args) else "rdp-cookie"
    else:
        method = algorithm
    lines = [f"balance {method}"]
    if algorithm in _HASHED:
        # When a server comes or goes, most visitors keep theirs.
        lines.append("hash-type consistent")
    return lines


# ---------------------------------------------------------------------------
# Servers
# ---------------------------------------------------------------------------

def upstream_tls_options(backend: Backend, db: Session, mode: str) -> list[str]:
    """The backend's upstream TLS profile, as `server` keywords.

    HAProxy sends the Host of the request as the server name by itself, unless
    there is one here. The certificate has to be for that name too.
    """
    from app.services.upstream_tls import normalize_alpn, validate_upstream_tls_profile

    validate_upstream_tls_profile(db, backend)
    if not backend.upstream_tls_enabled:
        return []
    options = ["ssl"]
    sni = (backend.upstream_tls_sni or "").strip()
    if (backend.upstream_tls_verify or "none") == "required":
        ca = db.get(Certificate, backend.upstream_tls_ca_certificate_id)
        # Also for health checks, which send no request with a Host.
        options.append(f"verify required ca-file {arg(ca.cert_path)} verifyhost {_safe_token(sni)}")
    else:
        options.append("verify none")
    if sni:
        options.append(f"sni str({_safe_token(sni)})")
    if backend.upstream_tls_ciphers:
        options.append(f"ciphers {arg(validate_openssl_cipher_list(backend.upstream_tls_ciphers))}")
    if backend.upstream_tls_client_certificate_id:
        options.append(f"crt {arg(_client_certificate(backend, db))}")
    alpn = normalize_alpn(backend.upstream_tls_alpn)
    if mode == "tcp" and alpn:
        options.append(f"alpn {','.join(alpn.split())}")
    elif mode == "http" and backend.protocol == "grpc":
        options.append("alpn h2")
    return options


def _client_certificate(backend: Backend, db: Session) -> str:
    """The certificate that coreX shows the backend's servers, in one file with
    its key. Where those of the listeners are, so it is renewed with them."""
    from app.services import haproxy
    from app.services.upstream_tls import upstream_client_certificate_paths

    cert = db.get(Certificate, backend.upstream_tls_client_certificate_id)
    cert_path, key_path = upstream_client_certificate_paths(cert)
    dest = haproxy.combined_cert_dir() / haproxy._combined_filename(cert)
    try:
        return haproxy._combined_pem(cert_path, key_path, dest)
    except OSError as exc:
        raise ValueError(f"backend '{backend.name}': could not write HAProxy certificate {dest}: {exc}") from exc


def _server_names(backend: Backend) -> dict[int, str]:
    """Position → name. Two servers must not have the same one."""
    names: dict[int, str] = {}
    for i, server in enumerate(backend.servers):
        name = _safe_name(server.name)
        names[i] = name if name not in names.values() else f"{name}_{server.id or i}"
    return names


def _tracked(server: Server, backend: Backend, db: Session) -> str | None:
    """`track` takes the state of another server, which has to have a check."""
    wanted = str(server.track or "").strip()
    if not wanted:
        return None
    other_backend, slash, name = wanted.rpartition("/")
    owner = db.query(Backend).filter(Backend.name == other_backend).first() if slash else backend
    for other in owner.servers if owner else ():
        if name in (other.name, _safe_name(other.name)) and other.check and not other.track and owner.health_check_enabled:
            return f"{_safe_name(owner.name)}/{_safe_name(other.name)}"
    logger.warning("backend '%s': server '%s' tracks '%s', which has no health check", backend.name, server.name, wanted)
    return None


def _check_options(backend: Backend, server: Server, asks: bool) -> list[str]:
    from app.services.policy_agent import _check_tls, _only_connects

    if not backend.health_check_enabled or not server.check:
        return []
    if asks and _only_connects(backend, server):
        # HAProxy would send the request of the others to this one, which
        # cannot answer it. The policy agent checks it, and says so.
        return []
    parts = [f"check inter {max(100, int(server.inter or backend.health_check_interval or 2000))}ms"]
    if server.rise:
        parts.append(f"rise {int(server.rise)}")
    if server.fall:
        parts.append(f"fall {int(server.fall)}")
    if server.check_port:
        parts.append(f"port {int(server.check_port)}")
    tls, name = _check_tls(backend, server)
    if tls:
        parts.append("check-ssl" + ("" if backend.upstream_tls_enabled else " verify none"))
        if name:
            parts.append(f"check-sni {_safe_token(name)}")
    elif backend.upstream_tls_enabled and not _only_connects(backend, server):
        parts.append("no-check-ssl")
    return parts


def _init_addr(value: str) -> str:
    """Without `none`, a name that nobody knows keeps HAProxy from starting."""
    methods = [m.strip() for m in value.split(",") if re.fullmatch(r"(last|libc|none|[0-9a-fA-F.:]+)", m.strip())]
    return ",".join(dict.fromkeys([*methods, "none"]))


def server_lines(backend: Backend, db: Session, mode: str) -> list[str]:
    from app.services.angie import _weights

    names = _server_names(backend)
    # 0 means no new visitors. If all have it, nobody would serve the site.
    weights = _weights(backend.servers)
    weighted = any(weights) and len(set(weights)) > 1
    asks = _asks_http(backend, mode)
    tls = upstream_tls_options(backend, db, mode)
    sticky = _sticky_values(backend) if mode == "http" else {}
    lines: list[str] = []
    for i, server in enumerate(backend.servers):
        address = _safe_token(server.address)
        parts = [f"server {names[i]} {hostport(address, int(server.port or 80))}"]
        if weighted:
            parts.append(f"weight {weights[i]}")
        if server.maxconn:
            parts.append(f"maxconn {int(server.maxconn)}")
        if track := _tracked(server, backend, db):
            parts.append(f"track {track}")
        else:
            parts += _check_options(backend, server, asks)
        if server.maxqueue:
            parts.append(f"maxqueue {int(server.maxqueue)}")
        if server.resolve and _is_name(address):
            parts.append(f"resolvers {DNS}")
        if server.init_addr:
            parts.append(f"init-addr {_init_addr(server.init_addr)}")
        if server.agent_check and server.agent_port:
            parts.append(f"agent-check agent-port {int(server.agent_port)}")
        if server.backup:
            parts.append("backup")
        if (server.slowstart or 0) > 0:
            parts.append(f"slowstart {int(server.slowstart)}s")
        if names[i] in sticky:
            parts.append(f"cookie {sticky[names[i]]}")
        if mode == "http" and backend.fcgi_app:
            parts.append("proto fcgi")
        elif mode == "http" and backend.protocol == "grpc" and not backend.upstream_tls_enabled:
            parts.append("proto h2")
        parts += tls
        if server.send_proxy_v2:
            parts.append("send-proxy-v2")
        elif server.send_proxy:
            parts.append("send-proxy")
        lines.append(" ".join(parts))
    return lines


# ---------------------------------------------------------------------------
# Health checks
# ---------------------------------------------------------------------------

def _asks_http(backend: Backend, mode: str) -> bool:
    """Whether the health check sends a request, and does not only connect."""
    from app.services.policy_agent import _only_connects

    return bool(backend.health_check_enabled) and any(
        server.check and not server.track and not _only_connects(backend, server) for server in backend.servers)


def health_check_lines(backend: Backend, mode: str) -> list[str]:
    """The same request that the policy agent sends, and the same answers."""
    if not _asks_http(backend, mode):
        return []
    from app.services.policy_agent import _check_tls

    server = next(s for s in backend.servers if s.check and not s.track)
    host = _check_tls(backend, server)[1] or server.address
    method = re.sub(r"[^A-Za-z]", "", backend.health_check_method or "") or "GET"
    lines = [
        "option httpchk",
        f"http-check send meth {method} uri {arg(backend.health_check_uri or '/')} ver HTTP/1.1"
        f" hdr Host {arg(literal(host))} hdr User-Agent corex-health hdr Connection close",
    ]
    status = re.sub(r"\s", "", str(backend.health_check_expect_status or "200"))
    match = re.fullmatch(r"(!?)(\d{3}(?:-\d{3})?(?:,\d{3}(?:-\d{3})?)*)", status)
    if match:
        lines.append(f"http-check expect {'! ' if match[1] else ''}status {match[2]}")
    else:
        logger.warning("backend '%s': the expected status '%s' is not one or a range", backend.name, status)
        lines.append("http-check expect status 200")
    if backend.health_check_expect_body:
        lines.append(f"http-check expect string {arg(backend.health_check_expect_body)}")
    return lines


# ---------------------------------------------------------------------------
# Sticky sessions
# ---------------------------------------------------------------------------

_UNITS_MS = {
    "ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000, "w": 604_800_000,
    "M": 2_592_000_000, "y": 31_536_000_000,
}
_LONGEST_MS = 2_000_000_000  # HAProxy's times end at 24 days.


def duration_ms(value: str, otherwise: int) -> int:
    match = re.fullmatch(r"(\d+)(ms|[smhdwMy])?", value.strip())
    return min(_LONGEST_MS, max(1, int(match[1]) * _UNITS_MS[match[2] or "s"])) if match else otherwise


def _sticky_id(backend: Backend, name: str) -> str:
    """What stands for a server in cookies and routes, as in Angie."""
    from app.services.angie import _sticky_sid

    sid = _sticky_sid(name)
    secret = str((backend.options or {}).get("sticky_secret") or "").strip()
    return hashlib.md5(f"{sid}{secret}".encode()).hexdigest() if secret else sid


def _sticky_problem(backend: Backend) -> str | None:
    from app.services.sticky_affinity import validate_sticky_affinity

    try:
        validate_sticky_affinity(
            enabled=True, protocol=backend.protocol, cookie_name=backend.cookie_name, options=backend.options or {})
    except ValueError as exc:
        return str(exc)
    return None


def _sticky_mode(backend: Backend) -> str | None:
    from app.services.sticky_affinity import sticky_mode

    if not backend.sticky_sessions or _sticky_problem(backend):
        return None
    return sticky_mode(backend.options or {})


def _sticky_values(backend: Backend) -> dict[str, str]:
    """Name of the server → the value of its cookie."""
    if _sticky_mode(backend) != "cookie":
        return {}
    return {name: _sticky_id(backend, server.name)
            for (_, name), server in zip(_server_names(backend).items(), backend.servers, strict=True)}


def _token_fetch(token: str) -> str | None:
    """The expression for a token of sticky sessions: one of Angie's variables, or a text."""
    from app.services.haproxy_rules import request_variable

    if not token.startswith("$"):
        return call("str", token)
    name = token[1:]
    for prefix, fetch in (("upstream_cookie_", "res.cook"), ("upstream_http_", "res.fhdr"),
                          ("sent_http_", "res.fhdr")):
        if name.startswith(prefix):
            key = name.removeprefix(prefix)
            return call(fetch, key if fetch == "res.cook" else key.replace("_", "-"))
    return request_variable(name)


def sticky_lines(backend: Backend) -> tuple[list[str], list[str]]:
    """Lines for the section, and rules for its requests."""
    from app.services.angie import _truthy
    from app.services.sticky_affinity import token_list

    if not backend.sticky_sessions:
        return [], []
    if problem := _sticky_problem(backend):
        return [f"# sticky affinity ignored: {_safe_token(problem)}"], []
    opts = backend.options or {}
    mode = _sticky_mode(backend)
    strict = _truthy(opts.get("sticky_strict"))
    section = _safe_name(backend.name)
    names = _server_names(backend)
    lines: list[str] = []
    rules: list[str] = []

    if mode == "cookie":
        cookie = _safe_name(backend.cookie_name or "SERVERID")
        words = [f"cookie {cookie} insert indirect nocache"]
        words += [flag for flag in ("httponly", "secure") if _truthy(opts.get(f"sticky_cookie_{flag}"))]
        if domain := str(opts.get("sticky_cookie_domain") or "").strip():
            words.append(f"domain {arg(domain)}")
        attributes = [
            ("Path", str(opts.get("sticky_cookie_path") or "").strip()),
            ("Max-Age", "" if opts.get("sticky_cookie_max_age") in (None, "") else str(int(opts["sticky_cookie_max_age"]))),
            ("SameSite", str(opts.get("sticky_cookie_samesite") or "").strip().capitalize()),
        ]
        words += [f"attr {arg(f'{name}={value}')}" for name, value in attributes if value]
        if str(opts.get("sticky_cookie_max_age") or "0") != "0":
            # So the cookie is sent again, and does not end during a visit.
            words.append(f"maxidle {int(opts['sticky_cookie_max_age'])}s")
        lines.append(" ".join(words))
        chosen = call("req.cook", cookie)
    elif mode == "route":
        for token in token_list(opts.get("sticky_route_sources")):
            if fetch := _token_fetch(token):
                # The first one that is not empty counts.
                rules.append(f"http-request set-var(txn.cx_route) {arg(fetch)} unless {{ var(txn.cx_route) -m len gt 0 }}")
        chosen = "var(txn.cx_route)"
        lines += [f"use-server {name} if {{ {chosen} -m str {_sticky_id(backend, server.name)} }}"
                  for (_, name), server in zip(names.items(), backend.servers, strict=True)]
    else:
        size = re.fullmatch(r"(\d+)([kKmMgG])", str(opts.get("sticky_learn_zone_size") or "1m").strip())
        zone = int(size[1]) * {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[size[2].lower()] if size else 1 << 20
        expire = duration_ms(str(opts.get("sticky_learn_timeout") or "1h"), 3_600_000)
        # As many sessions as fit into Angie's zone of that size.
        lines.append(f"stick-table type string len 128 size {max(1000, zone // 256)} expire {expire}ms")
        looked_up = [f for f in map(_token_fetch, token_list(opts.get("sticky_learn_lookup"))) if f]
        created = [f for f in map(_token_fetch, token_list(opts.get("sticky_learn_create"))) if f]
        lines += [f"stick match {arg(fetch)}" for fetch in looked_up]
        lines += [f"stick {'store-response' if fetch.startswith('res.') else 'store-request'} {arg(fetch)}"
                  for fetch in created]
        return lines, rules

    if strict:
        # The visitor's server or none.
        rules += [
            f"http-request deny status 502 if {{ {chosen} -m str {_sticky_id(backend, server.name)} }}"
            f" !{{ srv_is_up({section}/{name}) }}"
            for (_, name), server in zip(names.items(), backend.servers, strict=True)
        ]
    return lines, rules


# ---------------------------------------------------------------------------
# Compression and WebP
# ---------------------------------------------------------------------------

def _compression(backend: Backend) -> dict[str, int]:
    """Algorithm → level: the chosen one, and the next best ones for browsers
    without it, as in angie._emit_compression_location."""
    from app.services.angie import _COMPRESSION_EFFORTS

    opts = backend.options or {}
    algorithm = str(opts.get("compression_algorithm") or "").strip().lower()
    levels = _COMPRESSION_EFFORTS.get(str(opts.get("compression_effort")))
    if levels and algorithm != "none":
        algorithm = "zstd"
    level = int(opts.get("compression_level", 3) or 3)
    if algorithm == "zstd":
        levels = levels or (max(1, min(19, level)), *_COMPRESSION_EFFORTS["balanced"][1:])
        return dict(zip(("zstd", "brotli", "gzip"), levels, strict=True))
    if algorithm == "brotli":
        return {"brotli": max(0, min(11, int(opts.get("compression_quality", 5) or 5))), "gzip": 5}
    if algorithm in ("gzip", "deflate", "raw-deflate"):
        return {"gzip": max(1, min(9, level))}
    return {}


def _types(backend: Backend) -> list[str]:
    from app.services.angie import _compressed_types

    return ["text/html", *_compressed_types(str((backend.options or {}).get("compression_content_types") or "")).split()]


def gzip_level(db: Session) -> int:
    """HAProxy has one level for all backends: the highest that one asks for."""
    return max((_compression(b).get("gzip", 0) for b in db.query(Backend).all()), default=0)


def _recode_name(backend: Backend) -> str:
    return f"recode_{backend.id}"


def recode_profile(backend: Backend) -> list[str]:
    from app.services.angie import _WEBP_LARGEST, _webp_enabled

    opts = backend.options or {}
    levels = _compression(backend)
    lines: list[str] = []
    for name in ("zstd", "brotli"):
        if name not in levels:
            continue
        lines += [f"{name} on", f"{name}-comp-level {levels[name]}", f"{name}-min-length 256"]
        if name == "brotli" and "zstd" not in levels:
            window = int(opts.get("compression_window", 22) or 22)
            lines.append(f"brotli-window {1 << (max(10, min(24, window)) - 10)}k")
        # Also those that Angie sends as they are listed.
        lines += [f"{name}-types {' '.join(_types(backend))}"]
    if _webp_enabled(backend):
        quality = opts.get("img_2_webp_quality")
        quality = settings.IMG_2_WEBP_DEFAULT_QUALITY if quality in (None, "") else int(quality)
        largest = int(opts.get("img_2_webp_max_size") or settings.IMG_2_WEBP_MAX_FILE_SIZE)
        lines += [
            "webp on", f"webp-quality {max(0, min(100, quality))}",
            f"webp-max-length {max(1, min(_WEBP_LARGEST, largest))}",
        ]
    return lines


def generate_recode_profiles(db: Session) -> str:
    out: list[str] = []
    for backend in db.query(Backend).order_by(Backend.id).all():
        if lines := recode_profile(backend):
            out.append("\n".join([f"recode-profile {_recode_name(backend)}", *(f"    {line}" for line in lines)]) + "\n\n")
    return "".join(out)


def compression_lines(backend: Backend) -> list[str]:
    """The filters, in the order in which they get a response."""
    lines = [f"filter recode {_recode_name(backend)}"] if recode_profile(backend) else []
    levels = _compression(backend)
    if "gzip" in levels:
        types = _types(backend)
        lines += [
            "filter compression", "compression algo gzip", "compression minsize-res 256",
            *(f"compression type {' '.join(types[i:i + WORDS_PER_LINE])}" for i in range(0, len(types), WORDS_PER_LINE)),
        ]
        if (backend.options or {}).get("compression_offload"):
            # And not `offload` of recode, which would hide from this filter
            # what the visitor accepts.
            lines.append("compression offload")
    return lines


# ---------------------------------------------------------------------------
# Memory cache
# ---------------------------------------------------------------------------

def cache_name(backend: Backend) -> str:
    # HAProxy takes 32 characters at most, and no two may be equal.
    return f"cache_{backend.id}"


def cache_size_mb(cc: CacheConfig) -> int:
    return max(1, min(4095, int(cc.haproxy_total_max_size or 100)))


def generate_cache_sections(db: Session) -> str:
    sections: list[str] = []
    for cc in db.query(CacheConfig).filter(CacheConfig.haproxy_enabled.is_(True)).order_by(CacheConfig.id).all():
        backend = db.get(Backend, cc.backend_id)
        if not backend or mode_of(backend) == "tcp":
            continue
        total = cache_size_mb(cc)
        lines = [
            f"cache {cache_name(backend)}",
            f"    total-max-size {total}",
            # At most half of the cache.
            f"    max-object-size {max(1, min(total << 19, int(cc.haproxy_max_object_size or 1000000)))}",
            f"    max-age {max(1, int(cc.haproxy_max_age or 300))}",
        ]
        if cc.haproxy_process_vary:
            lines.append("    process-vary on")
            if entries := int(cc.haproxy_max_secondary_entries or 10):
                lines.append(f"    max-secondary-entries {max(1, entries)}")
        sections.append("\n".join(lines) + "\n\n")
    return "".join(sections)


def _cache_request_match(rule: CacheRule) -> str:
    """CacheRule → condition on the request. On the decoded path, as on Angie:
    `/%61ccount` is `/account` for the backend, and must be for a bypass rule."""
    pattern = rule.pattern
    if rule.match_type == "path":
        return f"path,url_dec -m beg {arg(pattern)}"
    if rule.match_type == "filename":
        return f"path,url_dec -m end {arg('/' + pattern)}"
    if rule.match_type == "extension":
        return f"path,url_dec -m end -i {arg('.' + pattern)}"
    if rule.match_type == "method":
        return f"method {arg(pattern)}"
    if pattern == "*":
        return "query -m len gt 0"
    name, equals, value = pattern.partition("=")
    regex = f"(^|&){re.escape(name)}" + (f"={re.escape(value)}(&|$)" if equals else "(=|&|$)")
    return f"query -m reg {arg(regex)}"


def _cache_response_match(rule: CacheRule) -> list[str]:
    """CacheRule → conditions on the response, of which one is enough."""
    if rule.match_type == "content_type":
        return [f"res.hdr(Content-Type) -m beg -i {arg(rule.pattern.removesuffix('*'))}"]
    return [
        f"status {code[0]}00:{code[0]}99" if code.endswith("xx") else f"status {code}"
        for code in (part.strip() for part in rule.pattern.split(","))
    ]


def cache_lines(cache: CacheConfig, name: str) -> list[str]:
    """Memory cache of a backend. The first rule that matches decides, a rule on
    the response before one on the request. Nothing else is cached.

    There is no disk cache here. The rules of both kinds count alike, as on Angie.
    """
    rules = active_rules(cache)
    on_response = [r for r in rules if r.match_type in RESPONSE_PHASE_TYPES]
    on_request = [r for r in rules if r.match_type not in RESPONSE_PHASE_TYPES]
    if not any(r.action == "cache" for r in rules):
        return ["# No cache rule: nothing is cached"]
    undecided = "!{ var(txn.cx_cache) -m found }"
    lines = [
        # Before the filters that compress: each visitor gets what their
        # browser takes, and the cache has the original.
        f"filter cache {name}",
        # Paths that a backend may read as another one, which has other rules.
        "http-request set-var(txn.cx_cache) str(bypass) if { path,url_dec -m reg '//|/\\.\\.?(/|$)' }",
        *(f"http-request set-var(txn.cx_cache) str({r.action}) if {undecided} {{ {_cache_request_match(r)} }}"
          for r in on_request),
    ]
    wanted = ["{ var(txn.cx_cache) -m str cache }"]
    stored = [f"{wanted[0]} !{{ var(txn.cx_store) -m str bypass }}"]
    if any(r.action == "cache" for r in on_response):
        wanted.append(undecided)
        stored.append(f"{undecided} {{ var(txn.cx_store) -m str cache }}")
    if not cache.haproxy_rfc7234_compliance:
        lines.append("http-request del-header Cache-Control")
        lines.append("http-request del-header Pragma")
    condition = re.sub(r"[\r\n\0]", " ", str(cache.haproxy_cache_condition or "")).strip()
    extra = f" {{ {condition} }}" if condition else ""
    lines.append(f"http-request cache-use {name} if " + " or ".join(term + extra for term in wanted))
    # HAProxy itself would store these, and hand out the session of one visitor
    # to all others.
    lines.append("http-response set-var(txn.cx_store) str(bypass) if { res.hdr(Set-Cookie) -m found }")
    lines += [
        f"http-response set-var(txn.cx_store) str({r.action}) if !{{ var(txn.cx_store) -m found }} {{ {match} }}"
        for r in on_response for match in _cache_response_match(r)
    ]
    lines.append(f"http-response cache-store {name} if " + " or ".join(stored))
    return lines


# ---------------------------------------------------------------------------
# FastCGI
# ---------------------------------------------------------------------------

def _fcgi_value(value: str, app: FcgiApp) -> str | None:
    """The value of a parameter as a log-format. None: HAProxy lacks a variable."""
    from app.services.haproxy_rules import _VARIABLE_RE, request_variable

    out: list[str] = []
    at = 0
    for match in _VARIABLE_RE.finditer(value):
        out.append(literal(value[at:match.start()]))
        at, name = match.end(), match[1] or match[2] or match[3]
        if name == "document_root":
            out.append(literal(app.docroot or "/"))
        elif expression := request_variable(name):
            out.append(f"%[{expression}]")
        else:
            return None
    return "".join([*out, literal(value[at:])])


def generate_fcgi_app(app: FcgiApp) -> str:
    lines = [f"docroot {arg(app.docroot or '/')}"]
    if app.index:
        lines.append(f"index {arg(app.index)}")
    if app.path_info:
        try:
            groups = re.compile(app.path_info).groups
        except re.error:
            groups = 0
        lines.append(f"path-info {arg(app.path_info)}" if groups in (1, 2) else
                     "# Path Info Regex left out: it needs two groups, for the script and the path-info")
    lines.append("option keep-conn" if app.keep_conn else "no option keep-conn")
    if app.mpxs_conns:
        lines += ["option mpxs-conns", f"option max-reqs {max(1, int(app.max_reqs or 1))}"]
    if app.log_stderr_enabled:
        lines.append("log-stderr global")
    lines += [
        # Else HAProxy keeps it, and PHP cannot check a login.
        "pass-header Authorization",
        "set-param REDIRECT_STATUS 200",
        "set-param DOCUMENT_URI %[path]",
        # How the visitor came, not how the load balancer in front connects:
        # PHP builds its links from them.
        "set-param REQUEST_SCHEME %[var(txn.scheme)]",
        "set-param HTTPS on if { var(txn.scheme) -m str https }",
    ]
    for param in app.params or []:
        name = re.sub(r"[^A-Za-z0-9_]", "", str(param.get("name") or "")).upper()
        if not name or not param.get("enabled", True):
            continue
        value = _fcgi_value(re.sub(r"[\r\n\0]", "", str(param.get("value") or "")), app)
        lines.append(f"set-param {name} {arg(value)}" if value is not None else
                     f"# {name} left out: HAProxy lacks a variable that it needs")
    return "\n".join([f"fcgi-app {_safe_name(app.name)}", *(f"    {line}" for line in lines)]) + "\n\n"


# ---------------------------------------------------------------------------
# The sections
# ---------------------------------------------------------------------------

def silence_ms(backend: Backend, db: Session, mode: str) -> int:
    """How long a backend may say nothing, 0 for the usual time. As in Angie,
    `timeout_tunnel` counts for slow answers and streams of events as well, but
    only if it is longer."""
    from app.services.haproxy_tuning import effective

    own = int(backend.timeout_tunnel or 0)
    if mode == "tcp":
        return own if own > 0 else 600_000
    if backend.protocol == "grpc":
        own = max(own, 3_600_000)  # a call can stay open and silent
    usual = effective(db, "haproxy_timeout_server")
    return own if own > duration_ms(usual if re.search(r"[a-z]", usual) else f"{usual}ms", 50_000) else 0


_REUSE = {"never", "safe", "aggressive", "always"}


def generate_backend(backend: Backend, db: Session, mode: str | None = None) -> str:
    from app.services.haproxy_rules import request_header_lines

    mode = mode or mode_of(backend)
    lines = [f"mode {mode}", *balance_lines(backend, mode)]
    if sum(bool(server.backup) for server in backend.servers) > 1:
        lines.append("option allbackups")
    if silence := silence_ms(backend, db, mode):
        lines += [f"timeout server {silence}ms", f"timeout tunnel {silence}ms"]
    elif backend.timeout_tunnel:
        lines.append(f"timeout tunnel {int(backend.timeout_tunnel)}ms")
    for name in ("queue", "check"):
        if value := getattr(backend, f"timeout_{name}"):
            lines.append(f"timeout {name} {max(1, int(value))}ms")
    if backend.fullconn:
        lines.append(f"fullconn {max(1, int(backend.fullconn))}")
    lines.append(f"retries {max(0, int(3 if backend.retries is None else backend.retries))}")
    lines += health_check_lines(backend, mode)
    if mode == "http":
        lines += _http_lines(backend, db, request_header_lines(backend, db))
    else:
        # For the log of the listener.
        lines.append("tcp-response content set-var-fmt(sess.cx_upstream) '%[bc_dst]:%[bc_dst_port]'")
    # Another server for each new attempt, not only for the last one.
    if not (backend.sticky_sessions and (backend.options or {}).get("sticky_strict")):
        lines.append("option redispatch 1")
    else:
        lines.append("no option redispatch")
    lines += raw_options(backend.haproxy_options)[1]
    lines += server_lines(backend, db, mode)
    return "\n".join([f"backend {section_name(backend, mode)}", *(f"    {line.strip()}" for line in lines)]) + "\n\n"


def _http_lines(backend: Backend, db: Session, header_lines: list[str]) -> list[str]:
    lines: list[str] = []
    if backend.fcgi_app:
        lines.append(f"use-fcgi-app {_safe_name(backend.fcgi_app.name)}")
    if backend.http_reuse in _REUSE:
        lines.append(f"http-reuse {backend.http_reuse}")
    section, rules = sticky_lines(backend)
    # HAProxy wants them behind the rules for requests.
    choices = [line for line in section if line.startswith("use-server ")]
    lines += [line for line in section if line not in choices]
    if backend.stick_table and not any(line.startswith("stick-table ") for line in section):
        kind = {"cookie": "string"}.get(backend.stick_table_type or "ip", backend.stick_table_type or "ip")
        size = _safe_token(backend.stick_table_size or "1m")
        lines.append(f"stick-table type {kind} size {size} expire {_safe_token(backend.stick_table_expire or '30m')}")
        # `stick on` needs a fetch. The table type is not a fetch, so only
        # an IP table can stick on the client address.
        if kind == "ip":
            lines.append("stick on src")
    lines += rules
    cache = backend.cache_config
    if cache and cache.haproxy_enabled and mode_of(backend) != "tcp":
        lines += cache_lines(cache, cache_name(backend))
    lines += compression_lines(backend)
    # Without the port, which is the one of the listener.
    if backend.host_header:
        lines.append(f"http-request set-header Host {arg(literal(backend.host_header))}")
    elif not backend.fcgi_app:
        lines.append("http-request set-header Host %[var(txn.cx_host)] if { var(txn.cx_host) -m len gt 0 }")
    return [*lines, *header_lines, *choices]


def raw_global_options(db: Session) -> list[str]:
    from app.services.haproxy import _get_setting

    try:
        raw = _get_setting(db, "haproxy_global_options", "[]")
        return raw_options(json.loads(raw) if isinstance(raw, str) else (raw or []))[1]
    except Exception:
        return []
