"""Verified bots and AI crawlers.

A ``VerifiedBot`` names a bot by User-Agent (and/or Web Bot Auth
``Signature-Agent``) and says how to prove a request really came from it:
published IP-range feeds (threat feed catalog), forward-confirmed reverse
DNS suffixes, or Web Bot Auth key directories. The policy agent performs
the verification per request and exposes the outcome as ``bot.*`` rule
fields; this module owns the core pack, feed wiring, the admin test check
and the bundle section.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import re
import socket
import subprocess
import sys
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from ..models.models import DynamicFeed, NetworkList, VerifiedBot
from .mcp_regex import validate_rust_compatible_regex

logger = logging.getLogger(__name__)

CATEGORIES = ("search", "ai_crawler", "ai_agent", "monitoring", "custom")
CORE_EDITABLE_FIELDS = frozenset({"enabled", "notes"})
# Longer than in the agent, which keeps the answer of a slow name server for the next request. The admin sees only one.
RDNS_TIMEOUT_SECONDS = 2.0
UA_MATCH_TIMEOUT_SECONDS = 1.0

_GOOGLE_RDNS = [".googlebot.com", ".google.com"]

# Core pack — shipped disabled. Definitions are refreshed on every seed so a
# release can fix a pattern; ``enabled`` and ``notes`` belong to the admin.
CORE_BOTS: list[dict[str, Any]] = [
    {"slug": "googlebot", "name": "Googlebot", "category": "search",
     "user_agent_patterns": [r"Googlebot"], "rdns_suffixes": _GOOGLE_RDNS,
     "feed_catalog_ids": ["googlebot"], "signature_agents": []},
    {"slug": "bingbot", "name": "Bingbot", "category": "search",
     "user_agent_patterns": [r"bingbot"], "rdns_suffixes": [".search.msn.com"],
     "feed_catalog_ids": ["bingbot"], "signature_agents": []},
    {"slug": "applebot", "name": "Applebot", "category": "search",
     "user_agent_patterns": [r"Applebot"], "rdns_suffixes": [".applebot.apple.com"],
     "feed_catalog_ids": ["applebot"], "signature_agents": []},
    {"slug": "gptbot", "name": "GPTBot", "category": "ai_crawler",
     "user_agent_patterns": [r"GPTBot"], "rdns_suffixes": [],
     "feed_catalog_ids": ["openai_gptbot"], "signature_agents": []},
    {"slug": "oai-searchbot", "name": "OAI-SearchBot", "category": "ai_crawler",
     "user_agent_patterns": [r"OAI-SearchBot"], "rdns_suffixes": [],
     "feed_catalog_ids": ["openai_searchbot"], "signature_agents": []},
    {"slug": "claudebot", "name": "ClaudeBot", "category": "ai_crawler",
     "user_agent_patterns": [r"ClaudeBot"], "rdns_suffixes": [],
     "feed_catalog_ids": ["anthropic"], "signature_agents": []},
    {"slug": "claude-user", "name": "Claude-User", "category": "ai_crawler",
     "user_agent_patterns": [r"Claude-User"], "rdns_suffixes": [],
     "feed_catalog_ids": ["anthropic"], "signature_agents": []},
    {"slug": "claude-searchbot", "name": "Claude-SearchBot", "category": "ai_crawler",
     "user_agent_patterns": [r"Claude-SearchBot"], "rdns_suffixes": [],
     "feed_catalog_ids": ["anthropic"], "signature_agents": []},
    {"slug": "perplexitybot", "name": "PerplexityBot", "category": "ai_crawler",
     "user_agent_patterns": [r"PerplexityBot"], "rdns_suffixes": [],
     "feed_catalog_ids": ["perplexitybot"], "signature_agents": []},
    {"slug": "youbot", "name": "YouBot", "category": "ai_crawler",
     "user_agent_patterns": [r"YouBot"], "rdns_suffixes": [".search.you.com"],
     "feed_catalog_ids": [], "signature_agents": ["https://you.com"]},
    {"slug": "chatgpt-user", "name": "ChatGPT-User", "category": "ai_agent",
     "user_agent_patterns": [r"ChatGPT-User"], "rdns_suffixes": [],
     "feed_catalog_ids": ["openai_chatgpt_user"], "signature_agents": ["https://chatgpt.com"]},
    {"slug": "chatgpt-agent", "name": "ChatGPT agent", "category": "ai_agent",
     "user_agent_patterns": [], "rdns_suffixes": [],
     "feed_catalog_ids": [], "signature_agents": ["https://chatgpt.com"]},
    {"slug": "google-agent", "name": "Google-Agent", "category": "ai_agent",
     "user_agent_patterns": [r"Google-Agent"], "rdns_suffixes": [],
     "feed_catalog_ids": ["google_user_triggered_agents"], "signature_agents": ["https://agent.bot.goog"]},
]

_DEFINITION_FIELDS = ("name", "category", "user_agent_patterns", "rdns_suffixes", "feed_catalog_ids", "signature_agents")

# Constructs Python ``re`` accepts but the agent's Rust ``regex`` crate rejects.
_RUST_UNSUPPORTED = re.compile(r"\(\?<?[=!]|\\[1-9]|\(\?P=|\(\?>|[*+?}]\+")
_RDNS_SUFFIX_RE = re.compile(r"^\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class VerifiedBotError(ValueError):
    pass


def validate_ua_pattern(pattern: str) -> str:
    if not pattern or len(pattern) > 256:
        raise VerifiedBotError("User-Agent patterns must be 1-256 characters")
    if _RUST_UNSUPPORTED.search(pattern):
        raise VerifiedBotError(f"Pattern {pattern!r} uses lookaround, backreferences or possessive quantifiers")
    err, _ = validate_rust_compatible_regex(pattern)
    if err:
        raise VerifiedBotError(f"Pattern {pattern!r}: {err}")
    return pattern


def _portable(pattern: str) -> bool:
    try:
        validate_ua_pattern(pattern)
    except VerifiedBotError:
        return False
    return True


def validate_rdns_suffix(suffix: str) -> str:
    s = (suffix or "").strip().lower()
    if not s.startswith("."):
        s = "." + s
    if not _RDNS_SUFFIX_RE.match(s):
        raise VerifiedBotError(f"Invalid rDNS suffix {suffix!r} (expected e.g. .googlebot.com)")
    return s


def validate_signature_agent(origin: str) -> str:
    p = urlparse((origin or "").strip())
    if p.scheme != "https" or not p.hostname or p.path not in ("", "/") or p.query or p.fragment or p.username:
        raise VerifiedBotError(f"Signature agents must be bare https origins, got {origin!r}")
    port = f":{p.port}" if p.port else ""
    return f"https://{p.hostname.lower()}{port}"


def validate_feed_ids(ids: list[str]) -> list[str]:
    from .threat_feed_catalog import get_entry

    out = []
    for fid in ids:
        entry = get_entry(fid)
        if not entry or entry["list_type"] != "network":
            raise VerifiedBotError(f"Unknown network feed catalog id {fid!r}")
        out.append(fid)
    return out


def seed_core_pack(db: Session) -> int:
    """Create missing core bots (disabled) and refresh shipped definitions.

    Returns the number of rows created.
    """
    existing = {b.slug: b for b in db.query(VerifiedBot).all()}
    created = 0
    for spec in CORE_BOTS:
        row = existing.get(spec["slug"])
        if row is None:
            db.add(VerifiedBot(slug=spec["slug"], source="core", enabled=False,
                               **{k: _copy(spec[k]) for k in _DEFINITION_FIELDS}))
            created += 1
            continue
        if row.source != "core":
            continue
        for k in _DEFINITION_FIELDS:
            if getattr(row, k) != spec[k]:
                setattr(row, k, _copy(spec[k]))
    db.commit()
    return created


def run_core_pack_seed() -> None:
    from ..core.database import SessionLocal

    try:
        with SessionLocal() as db:
            n = seed_core_pack(db)
            if n:
                logger.info("Seeded %d core verified bot(s)", n)
    except Exception as exc:
        logger.warning("Verified bot core pack seed failed: %s", exc)


def _copy(v: Any) -> Any:
    return list(v) if isinstance(v, list) else v


def ensure_feeds(db: Session, bot: VerifiedBot) -> list[dict[str, Any]]:
    """Subscribe to (or re-enable) every catalog feed the bot verifies against,
    and load those again that have no addresses yet.

    Returns one status dict per feed; failures are reported, not raised, so an
    offline install still enables the bot (its lists just stay empty).
    """
    from .security_list_feeds import refresh_feed
    from .threat_feed_catalog import CatalogError, subscribe

    results = []
    for fid in bot.feed_catalog_ids or []:
        feed = db.query(DynamicFeed).filter(DynamicFeed.catalog_id == fid).first()
        if feed is not None:
            if not feed.enabled:
                feed.enabled = True
                db.commit()
            status = {"catalog_id": fid, "ok": True, "feed_id": feed.id, "created": False}
            if not feed.last_entry_count:
                try:
                    refresh = refresh_feed(db, feed)
                except Exception as exc:
                    logger.warning("Refresh of catalog feed %s failed: %s", fid, exc)
                    db.rollback()
                    refresh = {"ok": False, "error": str(exc)}
                status.update(refresh_ok=bool(refresh.get("ok")), error=refresh.get("error"))
            results.append(status)
            continue
        try:
            out = subscribe(db, fid, starter_rule="none")
            refresh = out.get("refresh") or {}
            results.append({
                "catalog_id": fid, "ok": True, "feed_id": out["feed"].id, "created": True,
                "refresh_ok": bool(refresh.get("ok")), "error": refresh.get("error"),
            })
        except CatalogError as exc:
            db.rollback()
            results.append({"catalog_id": fid, "ok": False, "error": str(exc)})
    return results


def _feed_lists(db: Session, feed_ids: list[str]) -> dict[str, str]:
    """The list of each feed that is on, by catalog id. Without the others, the bot has IP ranges that nobody checks."""
    if not feed_ids:
        return {}
    rows = (
        db.query(DynamicFeed.catalog_id, NetworkList.name)
        .join(NetworkList, NetworkList.id == DynamicFeed.target_list_id)
        .filter(DynamicFeed.catalog_id.in_(feed_ids), DynamicFeed.list_type == "network", DynamicFeed.enabled.is_(True))
    )
    return {fid: name for fid, name in rows}


def _feed_list_names(db: Session, feed_ids: list[str]) -> list[str]:
    return sorted(set(_feed_lists(db, feed_ids).values()))


def bundle_section(db: Session) -> list[dict[str, Any]]:
    """``verified_bots`` bundle entries — enabled bots only, feeds as list names."""
    out = []
    for b in db.query(VerifiedBot).filter(VerifiedBot.enabled.is_(True)).order_by(VerifiedBot.id).all():
        feed_ids = list(b.feed_catalog_ids or [])
        lists = _feed_lists(db, feed_ids)
        out.append({
            "slug": b.slug,
            "name": b.name,
            "category": b.category,
            "ua_patterns": list(b.user_agent_patterns or []),
            "rdns_suffixes": list(b.rdns_suffixes or []),
            "list_names": sorted(set(lists.values())),
            # The agent sees by itself when one of these lists is empty, but not when one is left out.
            "lists_missing": not lists.keys() >= set(feed_ids),
            "signature_agents": list(b.signature_agents or []),
        })
    return out


# --- admin test check ---------------------------------------------------------


def _reverse_lookup(ip: str) -> str | None:
    return socket.gethostbyaddr(ip)[0]


def _forward_lookup(host: str, version: int) -> set[str]:
    """The addresses of one family, like in the agent: with both, a failed query for one of them stays unnoticed."""
    family = socket.AF_INET6 if version == 6 else socket.AF_INET
    return {ai[4][0] for ai in socket.getaddrinfo(host, None, family)}


def _with_timeout(fn, *args):
    # shutdown(wait=False): a hung resolver call must not hold the request past the timeout.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(fn, *args).result(timeout=RDNS_TIMEOUT_SECONDS)
    finally:
        pool.shutdown(wait=False)


def _no_such_name(exc: Exception) -> bool:
    """Whether the name server answered that there is nothing, instead of not answering."""
    if isinstance(exc, socket.herror):
        return exc.errno in (1, 4)  # HOST_NOT_FOUND, NO_DATA
    return isinstance(exc, socket.gaierror) and exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None))


def check_rdns(ip: str, suffixes: list[str]) -> tuple[bool, str | None, bool]:
    """PTR → suffix match → forward-confirm, as (confirmed, host-or-None, answered).

    Without an answer (timeout, broken name server), "not confirmed" proves nothing.
    """
    if not suffixes:
        return False, None, True
    try:
        host = (_with_timeout(_reverse_lookup, ip) or "").rstrip(".").lower()
    except Exception as exc:
        return False, None, _no_such_name(exc)
    if not host or not any(host.endswith(s) for s in suffixes):
        return False, host or None, True
    want = ipaddress.ip_address(ip)
    try:
        addrs = _with_timeout(_forward_lookup, host, want.version)
    except Exception as exc:
        return False, host, _no_such_name(exc)
    return any(_same_ip(a, want) for a in addrs), host, True


def _same_ip(a: str, want) -> bool:
    try:
        return ipaddress.ip_address(a.split("%", 1)[0]) == want
    except ValueError:
        return False


def _ip_in_lists(db: Session, ip, list_names: list[str]) -> tuple[str | None, int]:
    """The list that has the address, and how many of the lists have any entries."""
    filled = 0
    if not list_names:
        return None, filled
    for lst in db.query(NetworkList).filter(NetworkList.name.in_(list_names)).all():
        filled += bool(lst.entries)
        for e in lst.entries:
            try:
                if ip in ipaddress.ip_network(e.value, strict=False):
                    return lst.name, filled
            except ValueError:
                continue
    return None, filled


def select_candidate(bots: list[VerifiedBot], user_agent: str, signature_agent: str) -> VerifiedBot | None:
    """First bot whose UA pattern matches; else a UA-less bot listing one of
    the ``Signature-Agent`` origins (agent parity, including skipping a bot
    whose UA patterns all fail to compile in the agent)."""
    usable: list[tuple[VerifiedBot, list[str]]] = []
    for b in bots:
        patterns = [p for p in (b.user_agent_patterns or []) if _portable(p)]
        if b.user_agent_patterns and not patterns:
            continue
        usable.append((b, patterns))
    idx = _first_ua_match([ps for _, ps in usable], user_agent)
    if idx is not None:
        return usable[idx][0]
    agents = signature_agent_origins(signature_agent)
    for b, patterns in usable:
        if not patterns and any(o in (b.signature_agents or []) for o in agents):
            return b
    return None


_UA_MATCH_SCRIPT = """
import json, re, sys
req = json.load(sys.stdin)
print(next((i for i, ps in enumerate(req["bots"]) if any(re.search(p, req["ua"]) for p in ps)), -1))
"""


def _first_ua_match(pattern_sets: list[list[str]], user_agent: str) -> int | None:
    """Index of the first pattern set matching ``user_agent``.

    Runs in a child process: Python's backtracking matcher can take
    exponential time on ambiguous repetition, and only a process can be
    stopped at the timeout.
    """
    if not user_agent or not any(pattern_sets):
        return None
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-c", _UA_MATCH_SCRIPT],
            input=json.dumps({"ua": user_agent, "bots": pattern_sets}),
            capture_output=True, text=True, timeout=UA_MATCH_TIMEOUT_SECONDS, check=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise VerifiedBotError("User-Agent pattern matching timed out; simplify the bot's patterns") from exc
    except (OSError, subprocess.CalledProcessError) as exc:
        logger.warning("Verified bot UA matching failed: %s", exc)
        raise VerifiedBotError("User-Agent pattern matching failed") from exc
    idx = int(proc.stdout.strip() or "-1")
    return idx if idx >= 0 else None


def _origin_of(raw: str) -> str | None:
    s = raw.strip().strip('"').strip()
    if s[:8].lower() != "https://":
        return None
    authority = re.split(r"[/?#]", s[8:], maxsplit=1)[0]
    if not authority or "@" in authority or any(c.isspace() for c in authority):
        return None
    return f"https://{authority.lower()}"


def signature_agent_origins(raw: str) -> list[str]:
    """Origins named by a ``Signature-Agent`` header — the dictionary form
    (``sig1="https://…"``) and the legacy string form (``"https://…"``)."""
    out: list[str] = []
    for member in (raw or "").split(","):
        label, sep, item = member.partition("=")
        origin = _origin_of(item if sep and '"' not in label else member)
        if origin and origin not in out:
            out.append(origin)
    return out


def check_request(db: Session, user_agent: str, ip: str, headers: dict[str, str], include_disabled: bool) -> dict[str, Any]:
    """What the agent would find out about a request.

    A bot that is off is only looked for when no bot that is on matches, as the
    agent sees only those. ``verdict`` is None without a bot, or

    - ``verified``: the request comes from the bot,
    - ``failed``: it only claims to,
    - ``unknown``: a check could not be made (a list has no addresses yet and
      the bot has no DNS names, the name server did not answer, or only the
      agent can check the signature). If the list is loaded and only the name
      server does not answer, the agent counts the visit as fake, so that
      nobody gets around that with a broken one. Here, the admin should know.
    """
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise VerifiedBotError(f"{ip!r} is not an IP address") from exc
    bots = db.query(VerifiedBot).order_by(VerifiedBot.id).all()
    lower = {k.lower(): v for k, v in (headers or {}).items()}
    agent = lower.get("signature-agent", "")
    bot = select_candidate([b for b in bots if b.enabled], user_agent, agent)
    if bot is None and include_disabled:
        bot = select_candidate([b for b in bots if not b.enabled], user_agent, agent)
    result: dict[str, Any] = {
        "matched": bot is not None, "verified": False, "verdict": None, "method": None,
        "slug": None, "name": None, "category": None, "enabled": None, "checks": {},
    }
    if bot is None:
        return result
    result.update(slug=bot.slug, name=bot.name, category=bot.category, enabled=bool(bot.enabled), verdict="verified")

    feed_ids = list(bot.feed_catalog_ids or [])
    list_names = _feed_list_names(db, feed_ids)
    hit, filled = _ip_in_lists(db, addr, list_names)
    loaded = bool(hit) or filled >= len(set(feed_ids))
    result["checks"]["ip_feed"] = {"lists": list_names, "matched_list": hit, "loaded": loaded}
    if hit:
        result.update(verified=True, method="ip_feed")
        return result

    ok, host, answered = check_rdns(str(addr), list(bot.rdns_suffixes or []))
    result["checks"]["rdns"] = {
        "suffixes": list(bot.rdns_suffixes or []), "host": host, "confirmed": ok, "answered": answered,
    }
    if ok:
        result.update(verified=True, method="rdns")
        return result

    signed = False
    if bot.signature_agents:
        signed = "signature" in lower and "signature-input" in lower
        result["checks"]["web_bot_auth"] = {
            "signature_agents": list(bot.signature_agents),
            "signature_present": signed,
            "note": "Signatures are verified by the policy agent only.",
        }
    # The operator names its crawlers in DNS, so an address without such a name is not in a missing list either.
    settled = answered and (loaded or bool(bot.rdns_suffixes))
    result["verdict"] = "failed" if settled and not signed else "unknown"
    return result
