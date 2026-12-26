"""DNS lookups like ``dig``: the same question to several servers, or a trace from the root."""

from __future__ import annotations

import ipaddress
import random
import re
import shlex
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename

MAX_LOOKUPS = 100
_WORKERS = 24
_ATTEMPTS = 2
_ATTEMPT_SECONDS = 2.5
_RESOLVE_SECONDS = 5
_TRACE_SECONDS = 25
_TRACE_STEPS = 12
_MAX_AUTHORITATIVE = 8

SYSTEM = "system"
AUTHORITATIVE = "authoritative"
PUBLIC_RESOLVERS = {
    "cloudflare": ("Cloudflare", "1.1.1.1"),
    "google": ("Google", "8.8.8.8"),
    "quad9": ("Quad9", "9.9.9.9"),
    "opendns": ("OpenDNS", "208.67.222.222"),
    "adguard": ("AdGuard", "94.140.14.140"),
    "dns4eu": ("DNS4EU", "86.54.11.100"),
    "yandex": ("Yandex", "77.88.8.8"),
    "hinet": ("HiNet", "168.95.1.1"),
}
ROOT_SERVERS = {
    "a.root-servers.net": "198.41.0.4",
    "b.root-servers.net": "170.247.170.2",
    "c.root-servers.net": "192.33.4.12",
    "d.root-servers.net": "199.7.91.13",
    "e.root-servers.net": "192.203.230.10",
    "f.root-servers.net": "192.5.5.241",
    "g.root-servers.net": "192.112.36.4",
    "h.root-servers.net": "198.97.190.53",
    "i.root-servers.net": "192.36.148.17",
    "j.root-servers.net": "192.58.128.30",
    "k.root-servers.net": "193.0.14.129",
    "l.root-servers.net": "199.7.83.42",
    "m.root-servers.net": "202.12.27.33",
}


@dataclass(frozen=True)
class Question:
    name: str
    qname: dns.name.Name
    rtype: str
    is_address: bool = False


@dataclass(frozen=True)
class Server:
    id: str
    name: str
    addresses: tuple[str, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class Options:
    dnssec: bool = False
    recurse: bool = True
    tcp: bool = False
    nsid: bool = False


class ServerFailed(Exception):
    """A server gave no usable answer; the message says why."""


# ---------------------------------------------------------------------------
# What to ask
# ---------------------------------------------------------------------------


def _address(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        return None


def _clean(text: str) -> str:
    """The host name or address in what was entered, which can also be a URL or an email address."""
    value = text.strip()
    if "://" in value:
        try:
            value = urlsplit(value).hostname or ""
        except ValueError:
            value = ""
    value = value.split("/", 1)[0].rsplit("@", 1)[-1]
    if re.fullmatch(r"[^:]+:\d+|\[.+\]:\d+", value):
        value = value.rsplit(":", 1)[0]
    return _address(value) or value.removesuffix(".").lower()


def _qname(value: str, entered: str) -> dns.name.Name:
    try:
        name = dns.name.from_unicode(value, idna_codec=dns.name.IDNA_2008_Practical)
    except (dns.exception.DNSException, UnicodeError):
        name = None
    if not value or name is None or not re.fullmatch(r"[\w*.-]+", name.to_text(), re.ASCII):
        raise ValueError(f"“{entered.strip()[:100]}” is not a valid host name or IP address")
    return name


def questions(names: Iterable[str], types: Iterable[str]) -> list[Question]:
    """Every name with every type. An IP address is only looked up in reverse."""
    found: dict[tuple[str, str], Question] = {}
    types = list(types)
    for entered in names:
        value = _clean(entered)
        if _address(value):
            found.setdefault((value, "PTR"), Question(value, dns.reversename.from_address(value), "PTR", True))
            continue
        qname = _qname(value, entered)
        for rtype in types:
            found.setdefault((value, rtype), Question(value, qname, rtype))
    return list(found.values())


# ---------------------------------------------------------------------------
# Whom to ask
# ---------------------------------------------------------------------------


def _usable(address: str) -> bool:
    """False for addresses that lead back to this machine or its cloud provider's internal services."""
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def _resolver() -> dns.resolver.Resolver:
    return dns.resolver.Resolver()


def _resolve(host: str) -> list[str]:
    """Addresses of a name server, IPv4 first because many containers have no IPv6."""
    found: list[str] = []
    for rtype in ("A", "AAAA"):
        try:
            found += [item.address for item in _resolver().resolve(host, rtype, lifetime=_RESOLVE_SECONDS, search=False)]
        except (dns.exception.DNSException, OSError):
            continue
        if found:
            break
    return found


def _named_server(server_id: str, host: str) -> Server:
    addresses = [host] if _address(host) else _resolve(host)
    if not addresses:
        return Server(server_id, host, error="The address of this server was not found")
    usable = tuple(a for a in addresses if _usable(a))
    if not usable:
        return Server(server_id, host, error=f"{addresses[0]} cannot be used as a DNS server here")
    return Server(server_id, host, usable[:1])


def _authoritative(question: Question) -> list[Server]:
    """The name servers of the zone that the name is in."""
    # The DS record of a zone is kept by the zone above it.
    name = question.qname
    if question.rtype == "DS" and len(name.labels) > 2:
        name = name.parent()
    try:
        resolver = _resolver()
        zone = dns.resolver.zone_for_name(name, resolver=resolver, lifetime=_RESOLVE_SECONDS)
        answer = resolver.resolve(zone, "NS", lifetime=_RESOLVE_SECONDS, search=False)
    except (dns.exception.DNSException, OSError):
        return [Server(AUTHORITATIVE, "Authoritative", error="The name servers of this domain were not found")]
    hosts = sorted(item.target.to_text(omit_final_dot=True).lower() for item in answer)[:_MAX_AUTHORITATIVE]
    with ThreadPoolExecutor(len(hosts)) as pool:
        return list(pool.map(lambda host: _named_server(AUTHORITATIVE, host), hosts))


def _system() -> Server:
    try:
        addresses = tuple(str(item) for item in _resolver().nameservers)
    except (dns.exception.DNSException, OSError):
        addresses = ()
    return Server(SYSTEM, "coreX", addresses, None if addresses else "No DNS server is set up on this machine")


def _custom(entered: str) -> Server:
    value = _clean(entered)
    if not _address(value) and "." not in value:
        raise ValueError(f"“{entered.strip()[:100]}” is not a DNS server. Enter an IP address or a host name")
    if not _address(value):
        _qname(value, entered)
    return _named_server(value, value)


def _servers(wanted: list[str], asked: list[Question]) -> list[tuple[Question, Server]]:
    """Every question with every server it goes to, in the order they were given."""
    # The zone only has to be found once per name, except for DS.
    zones = {(q.qname, q.rtype == "DS"): q for q in asked} if AUTHORITATIVE in wanted else {}
    with ThreadPoolExecutor(_WORKERS) as pool:
        authoritative = {key: pool.submit(_authoritative, q) for key, q in zones.items()}
        fixed = {
            item: pool.submit(_custom, item)
            for item in wanted
            if item not in (SYSTEM, AUTHORITATIVE) and item not in PUBLIC_RESOLVERS
        }
        pairs = []
        for question in asked:
            for item in wanted:
                if item == AUTHORITATIVE:
                    servers = authoritative[(question.qname, question.rtype == "DS")].result()
                elif item == SYSTEM:
                    servers = [_system()]
                elif item in PUBLIC_RESOLVERS:
                    name, address = PUBLIC_RESOLVERS[item]
                    servers = [Server(item, name, (address,))]
                else:
                    servers = [fixed[item].result()]
                pairs += [(question, server) for server in servers]
    return pairs


# ---------------------------------------------------------------------------
# Asking
# ---------------------------------------------------------------------------


def _send(query: dns.message.Message, address: str, tcp: bool) -> dns.message.Message:
    if tcp:
        return dns.query.tcp(query, address, timeout=_ATTEMPT_SECONDS)
    return dns.query.udp_with_fallback(query, address, timeout=_ATTEMPT_SECONDS, ignore_unexpected=True)[0]


def _ask(
    question: Question, addresses: tuple[str, ...], options: Options, attempts: int = _ATTEMPTS
) -> tuple[dns.message.Message, str, int]:
    """The answer, the address that gave it and the time it took in milliseconds."""
    query = dns.message.make_query(
        question.qname,
        question.rtype,
        use_edns=0,
        want_dnssec=options.dnssec,
        payload=1232,
        options=[dns.edns.GenericOption(dns.edns.NSID, b"")] if options.nsid else None,
        flags=dns.flags.RD if options.recurse else 0,
    )
    problem = "No answer"
    for address in addresses * attempts:
        started = time.perf_counter()
        try:
            response = _send(query, address, options.tcp)
        except dns.exception.Timeout:
            problem = "No answer in time"
        except ConnectionRefusedError:
            problem = "The server refused the connection"
        except (OSError, EOFError):
            problem = "The server could not be reached"
        except dns.exception.DNSException:
            problem = "The server sent an answer that could not be read"
        else:
            return response, address, round((time.perf_counter() - started) * 1000)
    raise ServerFailed(problem)


# ---------------------------------------------------------------------------
# Showing the answer
# ---------------------------------------------------------------------------


def _follow(rdata: Any) -> str | None:
    """The host or address in a record that can be looked up next."""
    address = getattr(rdata, "address", None)
    if isinstance(address, str):
        return address
    target = getattr(rdata, "target", None) or getattr(rdata, "exchange", None)
    if isinstance(target, dns.name.Name) and target != dns.name.root:
        return target.to_text(omit_final_dot=True)
    return None


def _records(rrsets: Iterable[Any]) -> list[dict[str, Any]]:
    records = []
    for rrset in rrsets:
        for rdata in rrset:
            strings = getattr(rdata, "strings", None)
            # Long texts are split into parts of 255 characters, which belong together.
            value = b"".join(strings).decode("utf-8", "replace") if strings else rdata.to_text()
            records.append(
                {
                    "name": rrset.name.to_text(omit_final_dot=True),
                    "type": dns.rdatatype.to_text(rrset.rdtype),
                    "ttl": rrset.ttl,
                    "value": value,
                    "follow": _follow(rdata),
                }
            )
    return records


def _command(question: Question, server: Server, address: str | None, options: Options) -> str:
    # The resolver of this machine often cannot be reached from elsewhere.
    host = address or (server.name if "." in server.name else None)
    at = f"@{host}" if host and server.id != SYSTEM else None
    what = ["-x", question.name] if question.is_address else [question.qname.to_text(omit_final_dot=True), question.rtype]
    flags = {
        "+dnssec": options.dnssec,
        "+norecurse": not options.recurse,
        "+tcp": options.tcp,
        "+nsid": options.nsid,
    }
    return shlex.join(["dig", *([at] if at else []), *what, *(flag for flag, on in flags.items() if on)])


def _raw(command: str, response: dns.message.Message, address: str, ms: int) -> str:
    """The answer in the layout of ``dig``."""
    sections = {
        "ANSWER": response.answer,
        "AUTHORITY": response.authority,
        "ADDITIONAL": response.additional,
    }
    counts = ", ".join(f"{name}: {sum(len(rrset) for rrset in rrsets)}" for name, rrsets in sections.items())
    lines = [
        f"; {command}",
        f";; ->>HEADER<<- opcode: QUERY, status: {dns.rcode.to_text(response.rcode())}, id: {response.id}",
        f";; flags: {dns.flags.to_text(response.flags).lower()}; QUERY: {len(response.question)}, {counts}",
    ]
    if response.options:
        lines += ["", ";; OPT PSEUDOSECTION:", *(f"; {option.to_text()}" for option in response.options)]
    lines += ["", ";; QUESTION SECTION:", *(f";{rrset.to_text()}" for rrset in response.question)]
    for name, rrsets in sections.items():
        if rrsets:
            lines += ["", f";; {name} SECTION:", *(rrset.to_text() for rrset in rrsets)]
    lines += ["", f";; Query time: {ms} msec", f";; SERVER: {address}#53", f";; MSG SIZE  rcvd: {len(response.wire or b'')}"]
    return "\n".join(lines)


def _nsid(response: dns.message.Message) -> str | None:
    for option in response.options:
        if option.otype == dns.edns.NSID:
            return bytes(option.nsid).decode("ascii", "replace") or None
    return None


def _notes(response: dns.message.Message) -> list[str]:
    """Why a server could not answer, where it says so (extended DNS errors)."""
    return [option.to_text() for option in response.options if option.otype == dns.edns.EDE]


def _lookup_one(question: Question, server: Server, options: Options, raw: bool) -> dict[str, Any]:
    result: dict[str, Any] = {
        "name": question.name,
        "type": question.rtype,
        "server": {"id": server.id, "name": server.name, "address": next(iter(server.addresses), None)},
        "command": _command(question, server, next(iter(server.addresses), None), options),
    }
    if server.error:
        return {**result, "error": server.error}
    try:
        response, address, ms = _ask(question, server.addresses, options)
    except ServerFailed as failure:
        return {**result, "error": str(failure)}
    result["server"]["address"] = address
    result["command"] = _command(question, server, address, options)
    return {
        **result,
        "status": dns.rcode.to_text(response.rcode()),
        "flags": dns.flags.to_text(response.flags).lower().split(),
        "ms": ms,
        "nsid": _nsid(response),
        "notes": _notes(response),
        "records": _records(response.answer),
        "raw": _raw(result["command"], response, address, ms) if raw else None,
    }


def lookup(
    names: list[str], types: list[str], servers: list[str], options: Options | None = None, raw: bool = False
) -> list[dict[str, Any]]:
    """Ask every server for every name and type. Raises ValueError for input that cannot be looked up."""
    options = options or Options()
    asked = questions(names, dict.fromkeys(types))
    wanted = list(dict.fromkeys(item.strip().lower() for item in servers))
    _check_amount(len(asked) * len(wanted))
    pairs = _servers(wanted, asked)
    _check_amount(len(pairs))
    with ThreadPoolExecutor(min(_WORKERS, len(pairs))) as pool:
        return list(pool.map(lambda pair: _lookup_one(*pair, options, raw), pairs))


def _check_amount(count: int) -> None:
    if count > MAX_LOOKUPS:
        raise ValueError(f"This takes {count} lookups, but {MAX_LOOKUPS} is the most at once. Use fewer names, types or servers")


# ---------------------------------------------------------------------------
# Trace
# ---------------------------------------------------------------------------


def _referral(response: dns.message.Message, zone: dns.name.Name, qname: dns.name.Name) -> Any | None:
    """The name servers of a zone further down that the answer points to."""
    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.NS and rrset.name != zone and rrset.name.is_subdomain(zone):
            if qname.is_subdomain(rrset.name):
                return rrset
    return None


def _shuffled(items: Iterable[Any]) -> list[Any]:
    return random.sample(items := list(items), len(items))


def trace(name: str, rtype: str) -> dict[str, Any]:
    """Follow the delegations from a root server down to the server that answers."""
    question = questions([name], [rtype])[0]
    options = Options(recurse=False)
    zone = dns.name.root
    candidates: list[tuple[str, str | None]] = _shuffled(ROOT_SERVERS.items())
    deadline = time.monotonic() + _TRACE_SECONDS
    steps: list[dict[str, Any]] = []
    error = None

    while error is None:
        step: dict[str, Any] = {"zone": zone.to_text(omit_final_dot=zone != dns.name.root), "failed": []}
        response = None
        for host, glue in candidates[:4]:
            if time.monotonic() > deadline:
                break
            server = Server(host, host, (glue,)) if glue and _usable(glue) else _named_server(host, host)
            try:
                if server.error:
                    raise ServerFailed(server.error)
                response, address, ms = _ask(question, server.addresses, options, attempts=1)
                if response.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                    status = dns.rcode.to_text(response.rcode())
                    response = None
                    raise ServerFailed(f"The server answered {status}")
            except ServerFailed as failure:
                step["failed"].append({"server": host, "error": str(failure)})
                continue
            step["server"] = {"id": host, "name": host, "address": address}
            step["ms"] = ms
            break
        steps.append(step)
        if response is None:
            late = time.monotonic() > deadline
            error = "The trace took too long" if late else f"No name server of {step['zone']} gave an answer"
            break

        step["status"] = dns.rcode.to_text(response.rcode())
        step["records"] = _records(response.answer)
        referral = None if response.answer else _referral(response, zone, question.qname)
        if referral is None:
            break
        zone = referral.name
        hosts = [item.target for item in referral]
        step["next_zone"] = zone.to_text(omit_final_dot=True)
        step["nameservers"] = sorted(host.to_text(omit_final_dot=True).lower() for host in hosts)
        glue = {
            rrset.name: rrset[0].address
            for rrset in response.additional
            if rrset.rdtype == dns.rdatatype.A
        }
        candidates = _shuffled((host.to_text(omit_final_dot=True).lower(), glue.get(host)) for host in hosts)
        if len(steps) == _TRACE_STEPS:
            error = "The name was delegated too many times"

    return {"name": question.name, "type": question.rtype, "steps": steps, "error": error}
