"""Static analysis of Page Protect script content.

Classifies a script into a category (by origin and library signatures),
detects risky behaviors with short evidence snippets, and computes a 0-100
risk score. The result can be refined by an LLM (see
``page_protect_analysis``), but the static engine always runs and its
critical findings set a floor the LLM cannot lower.

All matching is regex-based over a bounded prefix of the content so a huge
or adversarial body cannot stall the analyzer.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

MAX_SCAN_CHARS = 2_000_000
EVIDENCE_MAX_CHARS = 160
SNIPPET_RADIUS = 160
MAX_SNIPPETS = 20

CATEGORIES: dict[str, str] = {
    "first_party": "First-party",
    "framework": "Framework / library",
    "analytics": "Analytics",
    "advertising": "Advertising",
    "tag_manager": "Tag manager",
    "payment": "Payment",
    "support_chat": "Support / chat widget",
    "consent": "Consent manager",
    "social": "Social",
    "ab_testing": "A/B testing",
    "security": "Bot detection / security",
    "fonts_styles": "Fonts / styles",
    "unknown": "Unknown",
    "suspicious": "Suspicious",
}

SEVERITIES = ("info", "low", "medium", "high", "critical")

# Domain rule trust levels: ``vendor`` halves base behavior weight (known SDKs use
# cookies/beacons legitimately), ``bad`` adds the known_bad_origin floor.
TRUST_LEVELS = ("vendor", "neutral", "bad")
# Rule sources in precedence order (user rules always win).
RULE_SOURCES = ("user", "builtin", "ai")
_SOURCE_RANK = {s: i for i, s in enumerate(RULE_SOURCES)}

# Built-in signatures: (category, host suffixes). Synced into page_protect_domain_rules.
_DOMAIN_SIGNATURES: list[tuple[str, tuple[str, ...]]] = [
    ("tag_manager", ("googletagmanager.com", "tags.tiqcdn.com", "assets.adobedtm.com", "tagcommander.com")),
    (
        "analytics",
        (
            "google-analytics.com", "analytics.google.com", "cdn.segment.com", "api.segment.io", "mixpanel.com",
            "hotjar.com", "amplitude.com", "heapanalytics.com", "plausible.io", "clarity.ms", "matomo.cloud",
            "js-agent.newrelic.com", "nr-data.net", "browser-intake-datadoghq.com", "datadoghq-browser-agent.com",
            "sentry-cdn.com", "sentry.io", "fullstory.com", "quantserve.com", "scorecardresearch.com",
            "cloudflareinsights.com", "mouseflow.com", "posthog.com",
        ),
    ),
    (
        "advertising",
        (
            "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
            "amazon-adsystem.com", "adnxs.com", "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
            "ads-twitter.com", "bat.bing.com", "snap.licdn.com", "ads.linkedin.com", "pubmatic.com",
            "rubiconproject.com", "moatads.com", "adsrvr.org", "analytics.tiktok.com",
        ),
    ),
    (
        "payment",
        (
            "js.stripe.com", "m.stripe.network", "checkout.stripe.com", "paypal.com", "paypalobjects.com",
            "braintreegateway.com", "braintree-api.com", "adyen.com", "squareup.com", "squarecdn.com",
            "klarna.com", "klarnacdn.net", "affirm.com", "afterpay.com", "checkout.com", "authorize.net",
            "pay.google.com", "apple-pay-gateway.apple.com",
        ),
    ),
    (
        "support_chat",
        (
            "intercom.io", "intercomcdn.com", "widget.intercom.io", "zdassets.com", "zendesk.com", "drift.com",
            "driftt.com", "crisp.chat", "tawk.to", "livechatinc.com", "freshchat.com", "olark.com",
            "js.hs-scripts.com", "js.hsforms.net", "hubspot.com", "gorgias.chat", "tidio.co",
        ),
    ),
    (
        "consent",
        (
            "cookielaw.org", "onetrust.com", "cookiebot.com", "consensu.org", "trustarc.com", "usercentrics.eu",
            "osano.com", "termly.io", "iubenda.com", "didomi.io", "quantcast.mgr.consensu.org",
        ),
    ),
    (
        "social",
        (
            "connect.facebook.net", "platform.twitter.com", "platform.linkedin.com", "assets.pinterest.com",
            "addthis.com", "sharethis.com", "instagram.com", "tiktok.com", "youtube.com", "player.vimeo.com",
        ),
    ),
    (
        "ab_testing",
        (
            "optimizely.com", "visualwebsiteoptimizer.com", "abtasty.com", "convertexperiments.com",
            "launchdarkly.com", "split.io", "kameleoon.eu", "googleoptimize.com", "dynamicyield.com",
        ),
    ),
    (
        "security",
        (
            "recaptcha.net", "hcaptcha.com", "challenges.cloudflare.com", "px-cdn.net", "perimeterx.net",
            "datadome.co", "captcha-delivery.com", "arkoselabs.com", "funcaptcha.com", "kasada.io",
        ),
    ),
    ("fonts_styles", ("fonts.googleapis.com", "fonts.gstatic.com", "use.typekit.net", "fast.fonts.net")),
    (
        "framework",
        (
            "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "code.jquery.com", "ajax.googleapis.com",
            "ajax.aspnetcdn.com", "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com", "cdn.skypack.dev",
            "esm.sh", "kit.fontawesome.com",
        ),
    ),
]

# Hosts with a public supply-chain compromise history (e.g. the 2024 polyfill.io takeover).
_KNOWN_BAD_HOSTS = ("polyfill.io", "polyfill.com", "bootcss.com", "bootcdn.net", "staticfile.org", "staticfile.net")


@dataclass(frozen=True)
class DomainRule:
    """Maps a domain (and its subdomains) to a category and trust level."""

    pattern: str
    category: str
    trust: str = "neutral"
    source: str = "builtin"
    id: int | None = None

    def matches(self, host: str) -> bool:
        return host == self.pattern or host.endswith("." + self.pattern)

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "pattern": self.pattern, "category": self.category, "trust": self.trust, "source": self.source}


def _builtin_rules() -> tuple[DomainRule, ...]:
    rules: dict[str, DomainRule] = {}
    for category, suffixes in _DOMAIN_SIGNATURES:
        for suffix in suffixes:
            rules.setdefault(suffix, DomainRule(suffix, category, "vendor"))
    for host in _KNOWN_BAD_HOSTS:
        rules[host] = DomainRule(host, "suspicious", "bad")
    return tuple(rules.values())


BUILTIN_DOMAIN_RULES = _builtin_rules()


class DomainRuleSet:
    """Indexed rules. ``match`` returns the winning rule: user > builtin > ai, then the most specific domain."""

    def __init__(self, rules: Iterable[DomainRule]):
        self._by_pattern: dict[str, list[DomainRule]] = {}
        for rule in rules:
            self._by_pattern.setdefault(rule.pattern, []).append(rule)

    def __len__(self) -> int:
        return sum(len(v) for v in self._by_pattern.values())

    def match(self, host: str) -> DomainRule | None:
        if not host:
            return None
        labels = host.split(".")
        best: DomainRule | None = None
        best_key: tuple[int, int] | None = None
        for i in range(len(labels)):
            for rule in self._by_pattern.get(".".join(labels[i:]), ()):
                key = (_SOURCE_RANK.get(rule.source, len(_SOURCE_RANK)), -len(rule.pattern))
                if best_key is None or key < best_key:
                    best, best_key = rule, key
        return best


_DEFAULT_RULE_SET = DomainRuleSet(BUILTIN_DOMAIN_RULES)

# reCAPTCHA is served from google.com / gstatic.com paths, which are too broad as host signatures.
_PATH_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("security", re.compile(r"(?:google\.com|gstatic\.com)/recaptcha/", re.I)),
    ("tag_manager", re.compile(r"/gtm\.js\b", re.I)),
]

_LIBRARY_BANNER = re.compile(
    r"/\*[!*]?\s*(?:@license\s+)?(jQuery|React|ReactDOM|Vue(?:\.js)?|Lodash|Bootstrap|Angular|AngularJS|Moment(?:\.js)?"
    r"|core-js|D3|Chart\.js|Swiper|Popper|axios|Underscore|Backbone|Svelte|Preact|Alpine|htmx|Ember|Modernizr)\b",
    re.I,
)

_SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Behavior:
    id: str
    label: str
    severity: str
    evidence: str = ""
    weight: int = 0

    def as_dict(self) -> dict[str, str]:
        return {"id": self.id, "label": self.label, "severity": self.severity, "evidence": self.evidence}


@dataclass
class StaticResult:
    category: str
    score: int
    risk_level: str
    behaviors: list[Behavior]
    summary: str
    snippets: list[str] = field(default_factory=list)
    critical_floor: int = 0
    vendor: bool = False
    origin_category: str = "unknown"
    origin_rule: DomainRule | None = None

    def behaviors_dicts(self) -> list[dict[str, str]]:
        return [b.as_dict() for b in self.behaviors]


@dataclass(frozen=True)
class _Rule:
    id: str
    label: str
    severity: str
    weight: int
    patterns: tuple[re.Pattern[str], ...]
    min_count: int = 1


def _rx(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.I) for p in patterns)


_RULES: tuple[_Rule, ...] = (
    _Rule(
        "dynamic_code_execution", "Dynamic code execution (eval / new Function)", "high", 15,
        _rx(r"\beval\s*\(", r"\bnew\s+Function\s*\(", r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]"),
    ),
    _Rule(
        "cookie_access", "Reads or writes cookies", "medium", 5,
        _rx(r"\b(?:document|[A-Za-z_$][\w$]?)\.cookie\b"),
    ),
    _Rule(
        "storage_access", "Uses browser storage", "low", 3,
        _rx(r"\b(?:localStorage|sessionStorage)\s*[.\[]", r"\bindexedDB\.open\s*\("),
    ),
    _Rule(
        "input_capture", "Listens to form or keyboard input", "medium", 10,
        _rx(
            r"addEventListener\s*\(\s*['\"](?:input|keyup|keydown|keypress|change|blur|submit|paste)['\"]",
            r"\.on(?:submit|keyup|keydown|keypress|change|blur)\s*=",
            r"querySelectorAll\s*\(\s*['\"][^'\"]*\b(?:input|form|select|textarea)\b",
            r"\bnew\s+FormData\s*\(",
        ),
    ),
    _Rule(
        "payment_field_targeting", "Targets payment card fields", "high", 20,
        _rx(
            r"['\"#\[.][^'\"\n]{0,40}\b(?:cc[-_]?num(?:ber)?|card[-_ ]?num(?:ber)?|cardnumber|credit[-_ ]?card|cvv2?|cvc"
            r"|card[-_ ]?code|security[-_ ]?code|cc[-_]?exp|exp(?:iry|iration)[-_ ]?(?:date|month|year))\b",
        ),
    ),
    _Rule(
        "outbound_request", "Makes network requests", "low", 4,
        _rx(
            r"\bfetch\s*\(", r"\bXMLHttpRequest\b", r"\bnavigator\.sendBeacon\s*\(", r"\bnew\s+WebSocket\s*\(",
            r"\bnew\s+Image\s*\([^)]*\)\s*\.src\s*=", r"\bnew\s+EventSource\s*\(",
        ),
    ),
    _Rule(
        "dom_script_injection", "Injects scripts or writes to the document", "medium", 8,
        _rx(
            r"createElement\s*\(\s*['\"]script['\"]\s*\)", r"\bdocument\.write(?:ln)?\s*\(",
            r"innerHTML\s*\+?=\s*[^;\n]{0,80}<script",
        ),
    ),
    _Rule(
        "fingerprinting", "Browser fingerprinting", "medium", 6,
        _rx(
            r"\.toDataURL\s*\(", r"UNMASKED_(?:VENDOR|RENDERER)_WEBGL", r"\bnew\s+(?:Offline)?AudioContext\s*\(",
            r"\bnavigator\.(?:plugins|hardwareConcurrency|deviceMemory|mimeTypes)\b",
        ),
        min_count=2,
    ),
    _Rule(
        "clipboard_access", "Accesses the clipboard", "medium", 8,
        _rx(r"\bnavigator\.clipboard\b", r"execCommand\s*\(\s*['\"](?:copy|paste|cut)['\"]"),
    ),
    _Rule(
        "iframe_creation", "Creates iframes", "low", 4,
        _rx(r"createElement\s*\(\s*['\"]iframe['\"]\s*\)"),
    ),
    _Rule(
        "service_worker", "Registers a service worker", "medium", 6,
        _rx(r"serviceWorker\.register\s*\("),
    ),
    _Rule(
        "anti_debugging", "Anti-debugging or devtools detection", "high", 12,
        _rx(
            r"set(?:Interval|Timeout)\s*\(\s*function\s*\(\s*\)\s*\{\s*debugger",
            r"\bdebugger\s*;?\s*\}\s*,\s*\d+",
            r"\bdevtools(?:open|\.isOpen|-detect)",
            r"constructor\s*\(\s*['\"]debugger['\"]\s*\)",
        ),
    ),
    _Rule(
        "conditional_gating", "Runs only for specific pages, hosts or clients", "medium", 6,
        _rx(
            r"location\.(?:hostname|host|pathname|href)\s*(?:===?|!==?|\.indexOf|\.includes|\.match|\.search)\s*\(?\s*['\"/]",
            r"\bnavigator\.webdriver\b",
            r"(?:HeadlessChrome|PhantomJS|selenium|puppeteer)",
        ),
    ),
    _Rule(
        "cryptomining", "Cryptomining indicators", "critical", 45,
        _rx(
            r"\bcoinhive\b", r"\bcoin-hive\b", r"\bcryptonight\b", r"\bwebminepool\b", r"\bminer\.start\s*\(",
            r"stratum\+tcp://", r"\bCoinImp\b", r"\bcryptoloot\b",
        ),
    ),
)

_HEX_ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}")
_UNICODE_ESCAPE = re.compile(r"\\u[0-9a-fA-F]{4}")
_OBFUSCATOR_IDENT = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_PACKER = re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)")
_CHAINED_ATOB = re.compile(r"atob\s*\(\s*(?:atob|decodeURIComponent|escape|unescape)\s*\(")
_LONG_BASE64 = re.compile(r"['\"`][A-Za-z0-9+/]{400,}={0,2}['\"`]")
_ATOB = re.compile(r"\batob\s*\(")
_FROM_CHAR_CODE = re.compile(r"String\.fromCharCode\s*\(")
_URL_HOST = re.compile(r"(?:https?:)?//([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)", re.I)


def _evidence(text: str, start: int, end: int) -> str:
    lo = max(0, start - 40)
    hi = min(len(text), max(end, start + 1) + 80)
    snippet = re.sub(r"\s+", " ", text[lo:hi]).strip()
    return snippet[:EVIDENCE_MAX_CHARS]


def _snippet(text: str, pos: int) -> str:
    lo = max(0, pos - SNIPPET_RADIUS)
    hi = min(len(text), pos + SNIPPET_RADIUS)
    return text[lo:hi]


def _host_of(url: str | None) -> str:
    if not url:
        return ""
    try:
        host = urlparse(url if "//" in url else f"//{url}").hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def _site_of(host: str) -> str:
    """Approximate the registrable domain (last two labels, three for ccTLD second levels)."""
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "net", "org", "gov", "ac", "edu"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _host_matches(host: str, suffixes: tuple[str, ...]) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes)


def is_first_party(host: str, first_party_hosts: set[str]) -> bool:
    if not host:
        return True
    site = _site_of(host)
    for fp in first_party_hosts:
        fp = fp.lower().lstrip("*.").rstrip(".")
        if not fp:
            continue
        if host == fp or host.endswith("." + fp) or site == _site_of(fp):
            return True
    return False


@dataclass(frozen=True)
class OriginMatch:
    category: str
    vendor: bool
    rule: DomainRule | None = None


def _from_rule(rule: DomainRule) -> OriginMatch:
    return OriginMatch(rule.category, rule.trust == "vendor", rule)


def match_origin(
    url: str,
    first_party_hosts: set[str],
    resource_type: str | None = None,
    rules: DomainRuleSet | None = None,
) -> OriginMatch:
    """Classify a script URL by origin.

    Order: user rules, known-bad rules, path signatures, built-in rules,
    first-party hosts, AI rules, then resource type.
    """
    rules = rules if rules is not None else _DEFAULT_RULE_SET
    host = _host_of(url)
    rule = rules.match(host)
    if rule and (rule.source == "user" or rule.trust == "bad"):
        return _from_rule(rule)
    for category, pattern in _PATH_SIGNATURES:
        if pattern.search(url or ""):
            return OriginMatch(category, True)
    if rule and rule.source == "builtin":
        return _from_rule(rule)
    if is_first_party(host, first_party_hosts):
        return OriginMatch("first_party", False)
    if rule:
        return _from_rule(rule)
    if resource_type in ("font", "style"):
        return OriginMatch("fonts_styles", False)
    return OriginMatch("unknown", False)


def classify_origin(
    url: str, first_party_hosts: set[str], resource_type: str | None = None, rules: DomainRuleSet | None = None
) -> tuple[str, bool]:
    """Return (category, is_known_vendor) for a script URL."""
    m = match_origin(url, first_party_hosts, resource_type, rules)
    return m.category, m.vendor


def _detect_obfuscation(text: str) -> tuple[Behavior, int] | None:
    reasons: list[tuple[str, re.Match[str]]] = []
    packer = _PACKER.search(text)
    if packer:
        reasons.append(("packer", packer))
    chained = _CHAINED_ATOB.search(text)
    if chained:
        reasons.append(("chained decoding", chained))
    idents = _OBFUSCATOR_IDENT.findall(text)
    if len(idents) >= 20:
        m = _OBFUSCATOR_IDENT.search(text)
        if m:
            reasons.append((f"{len(idents)} obfuscator identifiers", m))
    hex_count = len(_HEX_ESCAPE.findall(text))
    uni_count = len(_UNICODE_ESCAPE.findall(text))
    # Escape density rather than raw count, so large minified bundles with some i18n strings don't trip it.
    if hex_count >= 60 and hex_count * 400 > len(text):
        m = _HEX_ESCAPE.search(text)
        if m:
            reasons.append((f"{hex_count} hex escapes", m))
    if uni_count >= 80 and uni_count * 300 > len(text):
        m = _UNICODE_ESCAPE.search(text)
        if m:
            reasons.append((f"{uni_count} unicode escapes", m))
    blob = _LONG_BASE64.search(text)
    if blob and _ATOB.search(text):
        reasons.append(("long base64 payload decoded with atob", blob))
    char_codes = len(_FROM_CHAR_CODE.findall(text))
    if char_codes >= 15:
        m = _FROM_CHAR_CODE.search(text)
        if m:
            reasons.append((f"{char_codes} String.fromCharCode calls", m))
    if not reasons:
        return None
    label = "Obfuscated code (" + ", ".join(r for r, _ in reasons[:3]) + ")"
    first = reasons[0][1]
    severity = "high" if len(reasons) >= 2 or reasons[0][0] in ("packer", "chained decoding") else "medium"
    weight = 20 if severity == "high" else 12
    return Behavior("obfuscation", label, severity, _evidence(text, first.start(), first.end()), weight), first.start()


def _third_party_hosts(text: str, own_host: str, first_party_hosts: set[str]) -> list[tuple[str, re.Match[str]]]:
    found: dict[str, re.Match[str]] = {}
    own_site = _site_of(own_host) if own_host else ""
    for m in _URL_HOST.finditer(text):
        host = m.group(1).lower()
        if host in found or "." not in host:
            continue
        # Skip schema/namespace URIs that are never fetched.
        if _host_matches(host, ("w3.org", "schema.org", "xmlns.com", "mozilla.org", "ietf.org")):
            continue
        if own_site and _site_of(host) == own_site:
            continue
        if is_first_party(host, first_party_hosts):
            continue
        found[host] = m
        if len(found) >= 50:
            break
    return list(found.items())


def risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def analyze_script(
    content: str | None,
    *,
    url: str,
    resource_type: str | None = "script",
    first_party_hosts: set[str] | None = None,
    signals: dict[str, Any] | None = None,
    domain_rules: DomainRuleSet | None = None,
) -> StaticResult:
    """Run the static engine.

    ``signals`` carries Page Protect context: ``hash_changed`` (bool) and
    ``distinct_ips`` (int or None — distinct client IPs that reported the origin).
    ``domain_rules`` defaults to the built-in rules only.
    """
    first_party_hosts = first_party_hosts or set()
    signals = signals or {}
    origin = match_origin(url, first_party_hosts, resource_type, domain_rules)
    category, vendor = origin.category, origin.vendor
    own_host = _host_of(url)
    text = (content or "")[:MAX_SCAN_CHARS]
    behaviors: list[Behavior] = []
    snippets: list[str] = []

    if text:
        for rule in _RULES:
            matches: list[re.Match[str]] = []
            for pattern in rule.patterns:
                for m in pattern.finditer(text):
                    matches.append(m)
                    if len(matches) >= rule.min_count + 2:
                        break
                if len(matches) >= rule.min_count + 2:
                    break
            if len(matches) < rule.min_count:
                continue
            first = min(matches, key=lambda m: m.start())
            behaviors.append(
                Behavior(rule.id, rule.label, rule.severity, _evidence(text, first.start(), first.end()), rule.weight)
            )
            snippets.append(_snippet(text, first.start()))

        obf = _detect_obfuscation(text)
        if obf:
            behaviors.append(obf[0])
            snippets.append(_snippet(text, obf[1]))

        third_party = _third_party_hosts(text, own_host, first_party_hosts)
        if third_party and any(b.id == "outbound_request" for b in behaviors):
            hosts = ", ".join(h for h, _ in third_party[:5])
            first_m = third_party[0][1]
            behaviors.append(
                Behavior(
                    "third_party_endpoints",
                    f"Contacts third-party origins ({hosts})"[:120],
                    "medium",
                    _evidence(text, first_m.start(), first_m.end()),
                    8,
                )
            )
            snippets.append(_snippet(text, first_m.start()))

        banner = _LIBRARY_BANNER.search(text[:4000])
        if banner and category in ("unknown", "first_party") and not vendor:
            if category == "unknown":
                category = "framework"
            behaviors.append(
                Behavior("library_banner", f"Library banner: {banner.group(1)}", "info", _evidence(text, banner.start(), banner.end()), 0)
            )

    if origin.rule and origin.rule.trust == "bad":
        reason = (
            "a host with a supply-chain compromise history"
            if origin.rule.source == "builtin"
            else "a host marked as known-bad by a domain rule"
        )
        behaviors.append(Behavior("known_bad_origin", f"Served from {reason} ({own_host})", "critical", own_host, 40))

    if signals.get("hash_changed"):
        behaviors.append(Behavior("content_changed", "Content changed since the first-seen baseline", "medium", "", 10))
    distinct_ips = signals.get("distinct_ips")
    if isinstance(distinct_ips, int) and 0 < distinct_ips < 2 and category != "first_party":
        behaviors.append(
            Behavior("rare_origin", f"Origin reported from only {distinct_ips} client IP", "low", own_host, 5)
        )

    ids = {b.id for b in behaviors}
    base = sum(b.weight for b in behaviors)
    # Known vendor SDKs legitimately use most of these APIs; halve their base weight.
    if vendor:
        base = base // 2

    boost = 0
    floor = 0
    captures_input = bool(ids & {"input_capture", "payment_field_targeting"})
    exfil = bool(ids & {"third_party_endpoints", "outbound_request"})
    if captures_input and exfil:
        boost += 15
        if "obfuscation" in ids:
            boost += 15
            floor = max(floor, 70)
    # An unrecognized off-site script beaconing to its own host exfiltrates just like one posting elsewhere.
    offsite_exfil = "third_party_endpoints" in ids or (
        "outbound_request" in ids and not vendor and category != "first_party"
    )
    if "payment_field_targeting" in ids and offsite_exfil and not (vendor and category == "payment"):
        boost += 10
        if ids & {"obfuscation", "conditional_gating", "anti_debugging"}:
            behaviors.append(
                Behavior(
                    "skimmer_pattern",
                    "Skimmer pattern: payment field capture with exfiltration",
                    "critical",
                    "",
                    0,
                )
            )
            floor = max(floor, 85)
    if "dynamic_code_execution" in ids and "obfuscation" in ids:
        boost += 15
    if "anti_debugging" in ids and "obfuscation" in ids:
        boost += 10
    if "cryptomining" in ids:
        floor = max(floor, 80)
    if "known_bad_origin" in ids:
        floor = max(floor, 75)

    score = max(0, min(100, base + boost))
    score = max(score, floor)

    # Non-vendor labels (including AI-assigned categories) never hide a high-risk script.
    if score >= 60 and not vendor and (category != "first_party" or floor):
        category = "suspicious"

    behaviors.sort(key=lambda b: (-_SEVERITY_ORDER.get(b.severity, 0), b.id))
    level = risk_level(score)
    summary = _summarize(category, level, behaviors, has_content=bool(text))
    return StaticResult(
        category=category,
        score=score,
        risk_level=level,
        behaviors=behaviors,
        summary=summary,
        snippets=snippets[:MAX_SNIPPETS],
        critical_floor=floor,
        vendor=vendor,
        origin_category=origin.category,
        origin_rule=origin.rule,
    )


def _summarize(category: str, level: str, behaviors: list[Behavior], *, has_content: bool) -> str:
    label = CATEGORIES.get(category, category)
    notable = [b.label for b in behaviors if b.severity in ("critical", "high", "medium")][:4]
    parts = [f"{label} script, {level} risk."]
    if not has_content:
        parts.append("No content was available, so it was classified by origin only.")
    if notable:
        parts.append("Notable: " + "; ".join(notable) + ".")
    elif has_content:
        parts.append("No risky behaviors detected.")
    return " ".join(parts)


def first_party_hosts_from_db(db) -> set[str]:
    """Collect hostnames this deployment serves (certificates, host rules, backend Host headers)."""
    from ..models import Backend, BackendRule, Certificate

    hosts: set[str] = set()
    for domain, cn, sans in db.query(Certificate.domain, Certificate.subject_cn, Certificate.sans).all():
        for value in (domain, cn):
            if value:
                hosts.add(value.strip().lower())
        if sans:
            for san in re.split(r"[,\s]+", sans):
                if san:
                    hosts.add(san.strip().lower())
    for (value,) in db.query(BackendRule.value).filter(BackendRule.condition_type == "host").all():
        if value:
            hosts.update(v.strip().lower() for v in re.split(r"[,\s]+", value) if v.strip())
    for (value,) in db.query(Backend.host_header).filter(Backend.host_header.isnot(None)).all():
        if value:
            hosts.add(value.strip().lower())
    return {h.split(":")[0].lstrip("*.") for h in hosts if h and "." in h}


def distinct_ips_for_host(db, host: str) -> int | None:
    """Distinct client IPs that reported a blocked URI on ``host`` (None when no reports exist)."""
    if not host:
        return None
    from ..models import CspReport

    rows = (
        db.query(CspReport.client_ip)
        .filter(CspReport.blocked_uri.like(f"%//{host}%"))
        .filter(CspReport.client_ip.isnot(None))
        .distinct()
        .limit(3)
        .all()
    )
    return len(rows) if rows else None
