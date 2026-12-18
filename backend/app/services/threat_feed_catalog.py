"""Curated threat-intel feed catalog for Security Lists.

Each entry describes an upstream (or packaged builtin) feed with the parser
config needed to read it, licensing/attribution, and the recommended way to
use it. Admins opt in per entry: subscribing creates a ``corex_<id>`` list and
a catalog-managed ``DynamicFeed``, plus an optional starter rule. The catalog
ships with coreX releases; ``sync_catalog_feeds`` propagates URL/parser
changes to existing subscriptions on upgrade.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

CATALOG_VERSION = 1

BUILTIN_DIR = Path(__file__).resolve().parent.parent / "threat_intel" / "lists"
_BUILTIN_NAME_RE = re.compile(r"^[a-z0-9_]+$")

CATEGORIES: dict[str, str] = {
    "anonymizers": "Anonymizers (Tor / VPN / proxy)",
    "reputation": "Abuse & reputation",
    "cloud": "Cloud & hosting",
    "trusted": "Trusted infrastructure (allowlists)",
    "ja4": "TLS fingerprints (JA4)",
}

STARTER_ACTIONS = ("none", "score", "challenge", "block", "allow")
_ENFORCE = ("none", "score", "challenge", "block")
_TRUST = ("none", "allow")

def _bot_ranges(
    entry_id: str, name: str, description: str, url: str, terms_url: str, vendor: str
) -> dict[str, Any]:
    """Trusted crawler range feed in the common ``prefixes[].ipv4Prefix`` JSON shape."""
    return {
        "id": entry_id,
        "name": name,
        "category": "trusted",
        "description": description,
        "list_type": "network",
        "source": "url",
        "urls": [url],
        "parser": {"format": "json", "json_paths": ["prefixes[].ipv4Prefix", "prefixes[].ipv6Prefix"]},
        "default_interval_hours": 24,
        "license": f"Public data ({vendor})",
        "terms_url": terms_url,
        "attribution": vendor,
        "recommended_use": "allow",
        "allowed_actions": _TRUST,
        "score_points": 0,
        "caution": None,
        "max_shrink_pct": 100,
        "version": 1,
    }


_OXL = "https://raw.githubusercontent.com/O-X-L/risk-db-lists/refs/heads/main"
_OXL_META = {
    "license": "BSD-3-Clause",
    "terms_url": "https://github.com/O-X-L/risk-db-lists",
    "attribution": "IP address data powered by OXL (risk.oxl.app)",
}
_OXL_CAUTION = (
    "Community-reported data that cannot be verified for false positives. "
    "OXL advises flagging (scoring, captcha, lower rate limits) rather than dropping."
)

CATALOG: list[dict[str, Any]] = [
    # --- Anonymizers --------------------------------------------------------
    {
        "id": "tor_exits",
        "name": "Tor exit nodes",
        "category": "anonymizers",
        "description": "Current Tor exit relay addresses published by the Tor Project.",
        "list_type": "network",
        "source": "url",
        "urls": ["https://check.torproject.org/torbulkexitlist"],
        "parser": None,
        "default_interval_hours": 1,
        "license": "Public data (Tor Project)",
        "terms_url": "https://metrics.torproject.org/",
        "attribution": "The Tor Project",
        "recommended_use": "challenge",
        "allowed_actions": _ENFORCE,
        "score_points": 25,
        "caution": "Tor is used by privacy-conscious legitimate users; prefer challenge or scoring.",
        "version": 1,
    },
    {
        "id": "oxl_tor_ips",
        "name": "OXL Tor IPs",
        "category": "anonymizers",
        "description": "Tor addresses observed by the OXL Risk-Database.",
        "list_type": "network",
        "source": "url",
        "urls": [f"{_OXL}/ip/kind_tor.txt"],
        "parser": None,
        "default_interval_hours": 12,
        **_OXL_META,
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 20,
        "caution": _OXL_CAUTION,
        "version": 1,
    },
    {
        "id": "oxl_vpn_asns",
        "name": "OXL VPN provider ASNs",
        "category": "anonymizers",
        "description": "Autonomous systems classified as commercial VPN providers.",
        "list_type": "asn",
        "source": "url",
        "urls": [f"{_OXL}/asn/kind_vpn.txt"],
        "parser": None,
        "default_interval_hours": 24,
        **_OXL_META,
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 15,
        "caution": _OXL_CAUTION,
        "version": 1,
    },
    {
        "id": "oxl_vpn_networks",
        "name": "OXL VPN networks",
        "category": "anonymizers",
        "description": "Networks (/24, /56 blocks) announced by VPN provider ASNs.",
        "list_type": "network",
        "source": "url",
        "urls": [f"{_OXL}/net/kind_vpn.txt"],
        "parser": None,
        "default_interval_hours": 24,
        **_OXL_META,
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 15,
        "caution": _OXL_CAUTION,
        "version": 1,
    },
    # --- Abuse & reputation -------------------------------------------------
    {
        "id": "spamhaus_drop",
        "name": "Spamhaus DROP (IPv4 + IPv6)",
        "category": "reputation",
        "description": "Don't Route Or Peer: netblocks hijacked or operated by criminal organizations.",
        "list_type": "network",
        "source": "url",
        "urls": [
            "https://www.spamhaus.org/drop/drop_v4.json",
            "https://www.spamhaus.org/drop/drop_v6.json",
        ],
        "parser": {"format": "jsonl", "field": "cidr", "note_fields": ["sblid"]},
        "default_interval_hours": 12,
        "license": "Free for any use (Spamhaus DROP)",
        "terms_url": "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        "attribution": "The Spamhaus Project",
        "recommended_use": "block",
        "allowed_actions": _ENFORCE,
        "score_points": 85,
        "caution": "Do not poll more than once per hour.",
        "version": 1,
    },
    {
        "id": "spamhaus_asndrop",
        "name": "Spamhaus ASN-DROP",
        "category": "reputation",
        "description": "Autonomous systems controlled by spammers or cyber criminals.",
        "list_type": "asn",
        "source": "url",
        "urls": ["https://www.spamhaus.org/drop/asndrop.json"],
        "parser": {"format": "jsonl", "field": "asn", "note_fields": ["asname", "cc"]},
        "default_interval_hours": 12,
        "license": "Free for any use (Spamhaus DROP)",
        "terms_url": "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        "attribution": "The Spamhaus Project",
        "recommended_use": "block",
        "allowed_actions": _ENFORCE,
        "score_points": 85,
        "caution": "Requires the GeoLite2-ASN database for ASN lookups.",
        "version": 1,
    },
    {
        "id": "firehol_level1",
        "name": "FireHOL level 1",
        "category": "reputation",
        "description": "Aggregate of DROP, Feodo, DShield top attackers, and full bogons.",
        "list_type": "network",
        "source": "url",
        "urls": ["https://iplists.firehol.org/files/firehol_level1.netset"],
        "parser": None,
        "default_interval_hours": 12,
        "license": "Aggregate; per-source licenses apply",
        "terms_url": "https://iplists.firehol.org/?ipset=firehol_level1",
        "attribution": "FireHOL IP Lists",
        "recommended_use": "block",
        "allowed_actions": _ENFORCE,
        "score_points": 60,
        "caution": (
            "Includes private and bogon ranges (10.0.0.0/8, 192.168.0.0/16, ...). Do not block on this list "
            "if clients, health checks, or upstream proxies reach coreX from private networks."
        ),
        "version": 1,
    },
    {
        "id": "feodo_c2",
        "name": "abuse.ch Feodo Tracker botnet C2",
        "category": "reputation",
        "description": "Recommended blocklist of active botnet command-and-control servers.",
        "list_type": "network",
        "source": "url",
        "urls": ["https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"],
        "parser": None,
        "default_interval_hours": 6,
        "license": "CC0",
        "terms_url": "https://feodotracker.abuse.ch/blocklist/",
        "attribution": "abuse.ch Feodo Tracker",
        "recommended_use": "block",
        "allowed_actions": _ENFORCE,
        "score_points": 85,
        "caution": None,
        "max_shrink_pct": 100,
        "version": 1,
    },
    {
        "id": "et_compromised",
        "name": "Emerging Threats compromised IPs",
        "category": "reputation",
        "description": "Hosts observed to be compromised and attacking (Proofpoint ET Open).",
        "list_type": "network",
        "source": "url",
        "urls": ["https://rules.emergingthreats.net/blockrules/compromised-ips.txt"],
        "parser": None,
        "default_interval_hours": 12,
        "license": "Proofpoint ET Open terms",
        "terms_url": "https://rules.emergingthreats.net/",
        "attribution": "Proofpoint Emerging Threats",
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 40,
        "caution": "Compromised hosts are often residential and get cleaned up; prefer scoring.",
        "version": 1,
    },
    {
        "id": "oxl_top_networks",
        "name": "OXL most-reported networks (top 1000)",
        "category": "reputation",
        "description": "Networks with the most abuse reports in the OXL Risk-Database.",
        "list_type": "network",
        "source": "url",
        "urls": [f"{_OXL}/net/top_1000.txt"],
        "parser": None,
        "default_interval_hours": 12,
        **_OXL_META,
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 30,
        "caution": _OXL_CAUTION,
        "version": 1,
    },
    {
        "id": "oxl_top_ips",
        "name": "OXL most-reported IPs (top 10000)",
        "category": "reputation",
        "description": "Individual addresses with the most abuse reports in the OXL Risk-Database.",
        "list_type": "network",
        "source": "url",
        "urls": [f"{_OXL}/ip/top_10000.txt"],
        "parser": None,
        "default_interval_hours": 12,
        **_OXL_META,
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 35,
        "caution": _OXL_CAUTION,
        "version": 1,
    },
    # --- Cloud & hosting ----------------------------------------------------
    {
        "id": "cloud_asns",
        "name": "coreX curated cloud provider ASNs",
        "category": "cloud",
        "description": "Major cloud and hosting provider ASNs, maintained by coreX and shipped with releases.",
        "list_type": "asn",
        "source": "builtin",
        "urls": ["builtin:cloud_asns"],
        "parser": None,
        "default_interval_hours": 24,
        "license": "Bundled with coreX",
        "terms_url": None,
        "attribution": "coreX",
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 20,
        "caution": "Legitimate API clients, monitoring, and VPN egress also originate from cloud networks.",
        "max_shrink_pct": 100,
        "version": 1,
    },
    {
        "id": "oxl_hosting_asns",
        "name": "OXL hosting provider ASNs",
        "category": "cloud",
        "description": "About 1,000+ autonomous systems classified as hosting / datacenter providers.",
        "list_type": "asn",
        "source": "url",
        "urls": [f"{_OXL}/asn/kind_hosting.txt"],
        "parser": None,
        "default_interval_hours": 24,
        **_OXL_META,
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 20,
        "caution": _OXL_CAUTION,
        "version": 1,
    },
    {
        "id": "aws_ranges",
        "name": "AWS IP ranges",
        "category": "cloud",
        "description": "All published Amazon Web Services IPv4 and IPv6 prefixes.",
        "list_type": "network",
        "source": "url",
        "urls": ["https://ip-ranges.amazonaws.com/ip-ranges.json"],
        "parser": {
            "format": "json",
            "json_paths": ["prefixes[].ip_prefix", "ipv6_prefixes[].ipv6_prefix"],
            "note_fields": ["service", "region"],
        },
        "default_interval_hours": 24,
        "license": "Public data (Amazon)",
        "terms_url": "https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html",
        "attribution": "Amazon Web Services",
        "recommended_use": "score",
        "allowed_actions": _ENFORCE + ("allow",),
        "score_points": 20,
        "caution": "Includes CloudFront and Route 53 health checkers; scope allow rules carefully.",
        "version": 1,
    },
    {
        "id": "gcp_ranges",
        "name": "Google Cloud IP ranges",
        "category": "cloud",
        "description": "Google Cloud customer-usable external IP ranges.",
        "list_type": "network",
        "source": "url",
        "urls": ["https://www.gstatic.com/ipranges/cloud.json"],
        "parser": {
            "format": "json",
            "json_paths": ["prefixes[].ipv4Prefix", "prefixes[].ipv6Prefix"],
            "note_fields": ["service", "scope"],
        },
        "default_interval_hours": 24,
        "license": "Public data (Google)",
        "terms_url": "https://cloud.google.com/compute/docs/faq#find_ip_range",
        "attribution": "Google",
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 20,
        "caution": None,
        "version": 1,
    },
    {
        "id": "oracle_ranges",
        "name": "Oracle Cloud IP ranges",
        "category": "cloud",
        "description": "Oracle Cloud Infrastructure public IP ranges.",
        "list_type": "network",
        "source": "url",
        "urls": ["https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"],
        "parser": {"format": "json", "json_paths": ["regions[].cidrs[].cidr"], "note_fields": ["tags"]},
        "default_interval_hours": 24,
        "license": "Public data (Oracle)",
        "terms_url": "https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm",
        "attribution": "Oracle",
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 20,
        "caution": None,
        "version": 1,
    },
    {
        "id": "digitalocean_ranges",
        "name": "DigitalOcean IP ranges",
        "category": "cloud",
        "description": "DigitalOcean droplet and service IP ranges (geofeed CSV).",
        "list_type": "network",
        "source": "url",
        "urls": ["https://digitalocean.com/geo/google.csv"],
        "parser": None,
        "default_interval_hours": 24,
        "license": "Public data (DigitalOcean)",
        "terms_url": "https://docs.digitalocean.com/products/networking/",
        "attribution": "DigitalOcean",
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 20,
        "caution": None,
        "version": 1,
    },
    # --- Trusted infrastructure --------------------------------------------
    {
        "id": "cloudflare_ips",
        "name": "Cloudflare edge IPs",
        "category": "trusted",
        "description": "Cloudflare proxy egress ranges. Also suitable as the Restore Client IP trusted network list.",
        "list_type": "network",
        "source": "url",
        "urls": ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"],
        "parser": None,
        "default_interval_hours": 24,
        "license": "Public data (Cloudflare)",
        "terms_url": "https://www.cloudflare.com/ips/",
        "attribution": "Cloudflare",
        "recommended_use": "allow",
        "allowed_actions": _TRUST,
        "score_points": 0,
        "caution": "Anyone can proxy through Cloudflare; allow rules should also verify a shared secret or mTLS.",
        "max_shrink_pct": 100,
        "version": 1,
    },
    {
        "id": "googlebot",
        "name": "Googlebot crawler ranges",
        "category": "trusted",
        "description": "IP ranges used by Google's common crawlers (Googlebot).",
        "list_type": "network",
        "source": "url",
        "urls": ["https://developers.google.com/static/search/apis/ipranges/googlebot.json"],
        "parser": {"format": "json", "json_paths": ["prefixes[].ipv4Prefix", "prefixes[].ipv6Prefix"]},
        "default_interval_hours": 24,
        "license": "Public data (Google)",
        "terms_url": "https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot",
        "attribution": "Google",
        "recommended_use": "allow",
        "allowed_actions": _TRUST,
        "score_points": 0,
        "caution": None,
        "max_shrink_pct": 100,
        "version": 1,
    },
    {
        "id": "bingbot",
        "name": "Bingbot crawler ranges",
        "category": "trusted",
        "description": "IP ranges used by Microsoft Bingbot.",
        "list_type": "network",
        "source": "url",
        "urls": ["https://www.bing.com/toolbox/bingbot.json"],
        "parser": {"format": "json", "json_paths": ["prefixes[].ipv4Prefix", "prefixes[].ipv6Prefix"]},
        "default_interval_hours": 24,
        "license": "Public data (Microsoft)",
        "terms_url": "https://www.bing.com/webmasters/help/how-to-verify-bingbot-3905dc26",
        "attribution": "Microsoft",
        "recommended_use": "allow",
        "allowed_actions": _TRUST,
        "score_points": 0,
        "caution": None,
        "max_shrink_pct": 100,
        "version": 1,
    },
    _bot_ranges(
        "applebot",
        "Applebot crawler ranges",
        "IP ranges used by Apple's Applebot (Siri / Spotlight search).",
        "https://search.developer.apple.com/applebot.json",
        "https://support.apple.com/en-us/119829",
        "Apple",
    ),
    _bot_ranges(
        "openai_gptbot",
        "OpenAI GPTBot ranges",
        "IP ranges used by OpenAI's GPTBot training crawler.",
        "https://openai.com/gptbot.json",
        "https://platform.openai.com/docs/bots",
        "OpenAI",
    ),
    _bot_ranges(
        "openai_searchbot",
        "OpenAI OAI-SearchBot ranges",
        "IP ranges used by OpenAI's OAI-SearchBot (ChatGPT search results).",
        "https://openai.com/searchbot.json",
        "https://platform.openai.com/docs/bots",
        "OpenAI",
    ),
    _bot_ranges(
        "openai_chatgpt_user",
        "OpenAI ChatGPT-User ranges",
        "IP ranges used by ChatGPT-User for fetches a ChatGPT user asked for.",
        "https://openai.com/chatgpt-user.json",
        "https://platform.openai.com/docs/bots",
        "OpenAI",
    ),
    _bot_ranges(
        "anthropic",
        "Anthropic crawler ranges",
        "One shared list for ClaudeBot, Claude-User and Claude-SearchBot.",
        "https://claude.com/crawling/bots.json",
        "https://support.claude.com/en/articles/8896518-does-anthropic-crawl-data-from-the-web-and-how-can-site-owners-block-the-crawler",
        "Anthropic",
    ),
    _bot_ranges(
        "perplexitybot",
        "PerplexityBot ranges",
        "IP ranges used by Perplexity's PerplexityBot search crawler.",
        "https://www.perplexity.com/perplexitybot.json",
        "https://docs.perplexity.ai/guides/bots",
        "Perplexity",
    ),
    _bot_ranges(
        "google_user_triggered_agents",
        "Google user-triggered agent ranges",
        "IP ranges used by Google-Agent for browsing actions a user asked an agent to take.",
        "https://developers.google.com/static/search/apis/ipranges/user-triggered-agents.json",
        "https://developers.google.com/search/docs/crawling-indexing/google-user-triggered-fetchers",
        "Google",
    ),
    # --- JA4 ------------------------------------------------------------------
    {
        "id": "foxio_ja4_malware",
        "name": "FoxIO JA4 malware fingerprints",
        "category": "ja4",
        "description": "Malware / C2 implant JA4 fingerprints from the FoxIO JA4+ mapping file.",
        "list_type": "ja4",
        "source": "url",
        "urls": ["https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv"],
        "parser": {
            "format": "csv",
            "csv_column": "ja4",
            "row_filter": {
                "column": "Application",
                "regex": "(?i)Sliver|Havoc|Cobalt Strike|IcedID|Qakbot|Pikabot|Lumma|Darkgate",
            },
            "note_fields": ["Application", "Notes"],
        },
        "default_interval_hours": 24,
        "license": "JA4: BSD-3-Clause",
        "terms_url": "https://github.com/FoxIO-LLC/ja4",
        "attribution": "FoxIO JA4+",
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 30,
        "caution": (
            "Implants on stock Go / WinHTTP TLS stacks share fingerprints with benign clients on the same "
            "stack. Requires JA4 fingerprinting to be enabled."
        ),
        "max_shrink_pct": 100,
        "version": 1,
    },
    {
        "id": "foxio_ja4t_scanners",
        "name": "FoxIO JA4T scanner fingerprints",
        "category": "ja4",
        "description": (
            "TCP SYN (JA4T) fingerprints of scanning and attack tooling from the FoxIO JA4+ mapping file. "
            "Consumed by the XDP guard (System → Policy Agent → XDP host defense); starter rules do not apply."
        ),
        "list_type": "ja4",
        "source": "url",
        "urls": ["https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv"],
        "parser": {
            "format": "csv",
            "csv_column": "ja4t",
            "row_filter": {
                "column": "Application",
                "regex": "(?i)nmap|masscan|zmap|scanner|shodan|censys|sqlmap|hydra|nikto",
            },
            "note_fields": ["Application", "Notes"],
        },
        "default_interval_hours": 24,
        "license": "JA4T: FoxIO License 1.1",
        "terms_url": "https://github.com/FoxIO-LLC/ja4",
        "attribution": "FoxIO JA4+",
        "recommended_use": "none",
        "allowed_actions": ("none",),
        "score_points": 0,
        "caution": (
            "A JA4T value describes a TCP stack, not a program: unrelated hosts running the same OS or library "
            "share it. Add this list under XDP host defense (monitor first) rather than blocking with a rule."
        ),
        "max_shrink_pct": 100,
        "version": 1,
    },
    {
        "id": "known_bad_ja4",
        "name": "coreX known-bad JA4 snapshot",
        "category": "ja4",
        "description": "Offline snapshot of malware / C2 JA4 fingerprints, shipped with coreX releases.",
        "list_type": "ja4",
        "source": "builtin",
        "urls": ["builtin:known_bad_ja4"],
        "parser": None,
        "default_interval_hours": 24,
        "license": "JA4: BSD-3-Clause (data from FoxIO)",
        "terms_url": "https://github.com/FoxIO-LLC/ja4",
        "attribution": "FoxIO JA4+, curated by coreX",
        "recommended_use": "score",
        "allowed_actions": _ENFORCE,
        "score_points": 30,
        "caution": "Same false-positive caveat as the FoxIO feed. Requires JA4 fingerprinting to be enabled.",
        "max_shrink_pct": 100,
        "version": 1,
    },
]

_BY_ID = {e["id"]: e for e in CATALOG}

_FIELD_BY_TYPE = {
    "network": "ip.src",
    "asn": "ip.geoip.asnum",
    "ja4": "http.request.ja4",
}


def get_entry(entry_id: str) -> dict[str, Any] | None:
    return _BY_ID.get(entry_id)


def list_name_for(entry: dict[str, Any]) -> str:
    return f"corex_{entry['id']}"


def starter_expression(entry: dict[str, Any], list_name: str | None = None) -> str:
    name = list_name or list_name_for(entry)
    return f"{_FIELD_BY_TYPE[entry['list_type']]} in ${entry['list_type']}:{name}"


def read_builtin_list(name: str) -> str:
    """Return the text of a packaged builtin list (``threat_intel/lists/<name>.txt``)."""
    if not _BUILTIN_NAME_RE.match(name or ""):
        raise ValueError(f"Invalid builtin list name: {name!r}")
    path = BUILTIN_DIR / f"{name}.txt"
    if not path.is_file():
        raise ValueError(f"Unknown builtin list: {name}")
    return path.read_text(encoding="utf-8")


def _list_model(list_type: str):
    from ..models.models import AsnList, Ja4List, NetworkList

    return {"network": NetworkList, "asn": AsnList, "ja4": Ja4List}[list_type]


def catalog_with_status(db: Session) -> list[dict[str, Any]]:
    """Return catalog entries annotated with the matching subscription, if any."""
    from ..models.models import DynamicFeed

    subs = {f.catalog_id: f for f in db.query(DynamicFeed).filter(DynamicFeed.catalog_id.isnot(None)).all()}
    out = []
    for entry in CATALOG:
        item = {k: v for k, v in entry.items() if k != "allowed_actions"}
        item["allowed_actions"] = list(entry["allowed_actions"])
        item["list_name"] = list_name_for(entry)
        item["starter_expression"] = starter_expression(entry)
        feed = subs.get(entry["id"])
        item["subscription"] = (
            {
                "feed_id": feed.id,
                "enabled": feed.enabled,
                "target_list_id": feed.target_list_id,
                "last_updated_at": feed.last_updated_at.isoformat() if feed.last_updated_at else None,
                "last_entry_count": feed.last_entry_count,
                "last_error": feed.last_error,
                "outdated": (feed.catalog_version or 0) != entry["version"],
            }
            if feed
            else None
        )
        out.append(item)
    return out


def orphaned_subscriptions(db: Session) -> list[dict[str, Any]]:
    """Feeds subscribed to catalog entries that a later release removed."""
    from ..models.models import DynamicFeed

    return [
        {"feed_id": f.id, "catalog_id": f.catalog_id, "name": f.name}
        for f in db.query(DynamicFeed).filter(DynamicFeed.catalog_id.isnot(None)).all()
        if f.catalog_id not in _BY_ID
    ]


class CatalogError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def _apply_entry_source(feed, entry: dict[str, Any]) -> None:
    feed.url = entry["urls"][0]
    feed.extra_urls = list(entry["urls"][1:]) or None
    feed.parser = dict(entry["parser"]) if entry.get("parser") else None
    feed.max_shrink_pct = entry.get("max_shrink_pct")
    feed.catalog_version = entry["version"]
    feed.etag = None
    feed.last_modified = None


def _list_description(entry: dict[str, Any]) -> str:
    return f"{entry['name']} (managed by threat feed catalog)"


def risk_scoring_inactive_reason(db: Session) -> str | None:
    """Why risk rules would not score right now, or None when scoring is live.

    The policy agent only evaluates risk rules when request fingerprinting is
    on (``req_fp_enabled``) and the rule's ruleset is enabled. Returns a code:
    ``fingerprinting_off`` or ``ruleset_disabled``.
    """
    from ..core.config import get_settings
    from ..models.models import RiskRuleset
    from .policy_agent import _get_setting, _truthy

    if not _truthy(_get_setting(db, "req_fp_enabled", str(get_settings().REQ_FP_ENABLED))):
        return "fingerprinting_off"
    ruleset = db.query(RiskRuleset).filter(RiskRuleset.slug == "default").first()
    if ruleset is not None and not ruleset.enabled:
        return "ruleset_disabled"
    return None


def subscribe(
    db: Session,
    entry_id: str,
    *,
    interval_hours: int | None = None,
    auto_apply: bool = True,
    starter_rule: str = "none",
) -> dict[str, Any]:
    """Subscribe to a catalog entry. Returns ``{feed, refresh, starter_rule}``."""
    from ..models.models import DynamicFeed
    from .security_list_feeds import refresh_feed

    entry = get_entry(entry_id)
    if not entry:
        raise CatalogError(f"Unknown catalog entry: {entry_id}", 404)
    if starter_rule not in entry["allowed_actions"]:
        allowed = ", ".join(entry["allowed_actions"])
        raise CatalogError(f"starter_rule '{starter_rule}' is not allowed for {entry_id} (allowed: {allowed})")
    if db.query(DynamicFeed).filter(DynamicFeed.catalog_id == entry_id).first():
        raise CatalogError(f"Already subscribed to {entry_id}", 409)

    model = _list_model(entry["list_type"])
    name = list_name_for(entry)
    lst = db.query(model).filter(model.name == name).first()
    if lst is not None:
        other = (
            db.query(DynamicFeed)
            .filter(DynamicFeed.list_type == entry["list_type"], DynamicFeed.target_list_id == lst.id)
            .first()
        )
        if other:
            raise CatalogError(f"List '{name}' is already the target of feed '{other.name}'", 409)
        # Only adopt a list the catalog created for this entry (left behind by
        # an earlier unsubscribe) or an empty one; the first refresh replaces
        # every entry, which would destroy a hand-maintained list.
        if lst.entries and lst.description != _list_description(entry):
            raise CatalogError(
                f"A list named '{name}' already exists with entries that were not created by the catalog; "
                "rename or delete it before subscribing",
                409,
            )
    else:
        lst = model(name=name, description=_list_description(entry))
        db.add(lst)
        db.flush()

    feed_name = name
    if db.query(DynamicFeed).filter(DynamicFeed.name == feed_name).first():
        raise CatalogError(f"A feed named '{feed_name}' already exists", 409)
    feed = DynamicFeed(
        name=feed_name,
        list_type=entry["list_type"],
        update_interval_hours=interval_hours or entry["default_interval_hours"],
        description=entry["description"],
        enabled=True,
        auto_apply=auto_apply,
        target_list_id=lst.id,
        catalog_id=entry_id,
    )
    _apply_entry_source(feed, entry)
    db.add(feed)
    db.commit()
    db.refresh(feed)

    try:
        refresh = refresh_feed(db, feed)
    except Exception as exc:
        logger.warning("Initial refresh of catalog feed %s failed: %s", entry_id, exc)
        db.rollback()
        refresh = {"ok": False, "error": str(exc)}
    db.refresh(feed)

    starter = None
    if starter_rule != "none":
        starter = create_starter_rule(db, entry, starter_rule, lst.name)
    return {"feed": feed, "refresh": refresh, "starter_rule": starter}


def create_starter_rule(db: Session, entry: dict[str, Any], action: str, list_name: str) -> dict[str, Any]:
    """Create a security rule (challenge/block/allow) or risk rule (score) for a list.

    Errors (e.g. a missing GeoIP database for ASN expressions) are returned in
    the result rather than raised so the subscription itself still succeeds.
    """
    from ..models.models import RiskRule, RiskRuleset, SecurityRule
    from .security_rules import parse_expression, translate

    expression = starter_expression(entry, list_name)
    try:
        ast = parse_expression(expression)
        translate(ast, db)
    except ValueError as exc:
        return {"ok": False, "action": action, "expression": expression, "error": str(exc)}

    if action == "score":
        scoring_inactive = risk_scoring_inactive_reason(db)
        ruleset = db.query(RiskRuleset).filter(RiskRuleset.slug == "default").first()
        if ruleset is None:
            ruleset = RiskRuleset(name="Default", slug="default", description="Default risk scoring ruleset")
            db.add(ruleset)
            db.flush()
        name = f"Threat feed: {entry['name']}"
        existing = db.query(RiskRule).filter(RiskRule.name == name, RiskRule.ruleset_id == ruleset.id).first()
        if existing:
            return {
                "ok": True,
                "action": action,
                "kind": "risk_rule",
                "id": existing.id,
                "existing": True,
                "scoring_inactive": scoring_inactive,
            }
        top = db.query(RiskRule).order_by(RiskRule.priority.desc()).first()
        rule = RiskRule(
            name=name,
            expression=expression,
            expression_ast=ast,
            points=int(entry.get("score_points") or 20),
            category="list",
            log=True,
            enabled=True,
            ruleset_id=ruleset.id,
            priority=(top.priority + 1) if top else 0,
        )
        db.add(rule)
        db.commit()
        return {
            "ok": True,
            "action": action,
            "kind": "risk_rule",
            "id": rule.id,
            "expression": expression,
            "scoring_inactive": scoring_inactive,
        }

    name = f"Threat feed: {entry['name']} ({action})"
    existing = db.query(SecurityRule).filter(SecurityRule.name == name).first()
    if existing:
        return {"ok": True, "action": action, "kind": "security_rule", "id": existing.id, "existing": True}
    top = db.query(SecurityRule).order_by(SecurityRule.priority.desc()).first()
    rule = SecurityRule(
        name=name,
        expression=expression,
        expression_ast=ast,
        action=action,
        log=True,
        enabled=True,
        listener_ids=[],
        priority=(top.priority + 1) if top else 0,
    )
    db.add(rule)
    db.commit()
    return {"ok": True, "action": action, "kind": "security_rule", "id": rule.id, "expression": expression}


def sync_catalog_feeds(db: Session) -> int:
    """Bring catalog-managed feeds in line with the shipped catalog.

    Updates source URLs/parser when an entry's version changed (e.g. an
    upstream moved) and marks builtin feeds due so a release's packaged list
    is picked up on the next poll. Never touches interval/enabled/auto_apply.
    Returns the number of feeds updated.
    """
    from ..models.models import DynamicFeed
    from .security_list_feeds import _utcnow

    updated = 0
    now = _utcnow()
    for feed in db.query(DynamicFeed).filter(DynamicFeed.catalog_id.isnot(None)).all():
        entry = get_entry(feed.catalog_id)
        if not entry:
            continue
        if entry["list_type"] != feed.list_type:
            logger.warning("Catalog entry %s changed list type; leaving feed %s unchanged", entry["id"], feed.id)
            continue
        changed = False
        if (feed.catalog_version or 0) != entry["version"]:
            _apply_entry_source(feed, entry)
            changed = True
        if changed or entry["source"] == "builtin":
            feed.next_attempt_at = now
            updated += 1
    if updated:
        db.commit()
    return updated


def run_catalog_sync() -> None:
    from ..core.database import SessionLocal

    try:
        with SessionLocal() as db:
            n = sync_catalog_feeds(db)
            if n:
                logger.info("Threat feed catalog sync updated %d feed(s)", n)
    except Exception as exc:
        logger.warning("Threat feed catalog sync failed: %s", exc)
