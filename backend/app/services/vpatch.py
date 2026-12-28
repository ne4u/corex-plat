"""CVE virtual-patch packs bundled with coreX.

Each pack lives in ``app/threat_intel/vpatch/<pack-id>/`` as a ``pack.yaml``
manifest, a ``rules.conf`` SecLang file and a ``tests.json`` list of requests
the policy-agent test suite replays against the real engine. Packs are loaded and validated
once per process; an invalid pack fails loudly at load time rather than
producing a WAF profile that silently skips it.

See ``app/threat_intel/README.md`` for the authoring guide.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import case, distinct, func, text

from ..models.base import utcnow
from ..models.models import Listener
from ..models.waf import WafMetric, WafVpatchState

VPATCH_DIR = Path(__file__).resolve().parent.parent / "threat_intel" / "vpatch"

RULE_ID_MIN = 9_800_000
RULE_ID_MAX = 9_849_999
SEVERITIES = ("critical", "high", "medium", "low")
MODES = ("block", "detect")
VPATCH_TAG = "corex-vpatch"

_PACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_URL_RE = re.compile(r"^https?://\S+$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

_SECRULE_RE = re.compile(
    r'^SecRule\s+(?P<vars>\S+)\s+"(?P<op>(?:[^"\\]|\\.)*)"\s+"(?P<actions>(?:[^"\\]|\\.)*)"\s*$',
    re.DOTALL,
)

# Operators that need files, network lookups or engine features
# zentinel-modsec parses but never matches with.
_FORBIDDEN_OPERATORS = (
    "rbl",
    "geolookup",
    "gsblookup",
    "inspectfile",
    "fuzzyhash",
    "pmfromfile",
    "pmf",
    "ipmatchfromfile",
    "ipmatchf",
    "validatedtd",
    "validateschema",
)
# Actions that would reach outside the pack: persistent collections, engine
# control and external commands.
_FORBIDDEN_ACTION_RES = (
    re.compile(r"^(initcol|setsid|setuid|exec|expirevar|deprecatevar|append|prepend|proxy)$", re.I),
    re.compile(r"^ctl$", re.I),
)
_FORBIDDEN_SETVAR_RE = re.compile(r"^!?(ip|global|session|user|resource)\.", re.I)
_DISRUPTIVE = {"deny", "block", "drop", "pass", "allow", "redirect"}


class VpatchManifestError(ValueError):
    """Raised when one or more bundled packs fail validation."""


@dataclass(frozen=True)
class VpatchTest:
    name: str
    expect: str
    method: str
    uri: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""


@dataclass(frozen=True)
class VpatchPack:
    id: str
    title: str
    summary: str
    cves: tuple[str, ...]
    products: tuple[str, ...]
    severity: str
    published: str
    revision: int
    references: tuple[str, ...]
    rule_ids: tuple[int, ...]
    false_positive_notes: str
    tests: tuple[VpatchTest, ...]
    rules_text: str

    def to_dict(self, *, include_rules: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "summary": self.summary,
            "cves": list(self.cves),
            "products": list(self.products),
            "severity": self.severity,
            "published": self.published,
            "revision": self.revision,
            "references": list(self.references),
            "rule_ids": list(self.rule_ids),
            "false_positive_notes": self.false_positive_notes,
        }
        if include_rules:
            out["rules_text"] = self.rules_text
            out["tests"] = [
                {
                    "name": t.name,
                    "expect": t.expect,
                    "method": t.method,
                    "uri": t.uri,
                    "headers": dict(t.headers),
                    "body": t.body,
                }
                for t in self.tests
            ]
        return out


# ---------------------------------------------------------------------------
# rules.conf parsing
# ---------------------------------------------------------------------------


def logical_directives(text: str) -> list[str]:
    """Join backslash continuations and drop comments and blank lines."""
    out: list[str] = []
    buf: list[str] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if line.endswith("\\"):
            buf.append(line[:-1].strip())
            continue
        buf.append(line.strip())
        out.append(" ".join(part for part in buf if part))
        buf = []
    if buf:
        out.append(" ".join(part for part in buf if part))
    return out


def split_actions(actions: str) -> list[tuple[str, str | None]]:
    """Split a SecLang action list on commas outside single quotes."""
    parts: list[str] = []
    cur: list[str] = []
    in_quote = False
    i = 0
    while i < len(actions):
        ch = actions[i]
        if ch == "\\" and i + 1 < len(actions):
            cur.append(actions[i : i + 2])
            i += 2
            continue
        if ch == "'":
            in_quote = not in_quote
        if ch == "," and not in_quote:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        parts.append("".join(cur).strip())
    result: list[tuple[str, str | None]] = []
    for p in parts:
        if not p:
            continue
        name, sep, value = p.partition(":")
        v = value.strip() if sep else None
        if v is not None and len(v) >= 2 and v[0] == v[-1] == "'":
            v = v[1:-1]
        result.append((name.strip().lower(), v))
    return result


@dataclass
class _ParsedRule:
    actions: list[tuple[str, str | None]]
    operator: str
    chained_from: bool


def _parse_rules(text: str, errors: list[str], where: str) -> list[_ParsedRule]:
    rules: list[_ParsedRule] = []
    expect_chain = False
    for directive in logical_directives(text):
        m = _SECRULE_RE.match(directive)
        if not m:
            errors.append(f"{where}: only SecRule directives are allowed: {directive[:80]!r}")
            continue
        acts = split_actions(m.group("actions"))
        rules.append(_ParsedRule(acts, m.group("op"), expect_chain))
        expect_chain = any(name == "chain" for name, _ in acts)
    if expect_chain:
        errors.append(f"{where}: the last rule ends with 'chain' but has no chained rule")
    return rules


def _check_rule(rule: _ParsedRule, pack: dict, where: str, errors: list[str]) -> int | None:
    op = rule.operator.strip().lstrip("!")
    if op.startswith("@"):
        name = op[1:].split(None, 1)[0].lower()
        if name in _FORBIDDEN_OPERATORS:
            errors.append(f"{where}: operator @{name} is not supported by the WAF engine")

    names = [n for n, _ in rule.actions]
    for n, v in rule.actions:
        for pat in _FORBIDDEN_ACTION_RES:
            if pat.match(n):
                errors.append(f"{where}: action '{n}' is not allowed in virtual patches")
        if n == "setvar" and v and _FORBIDDEN_SETVAR_RE.match(v):
            errors.append(f"{where}: persistent collection setvar '{v}' is not supported")

    if rule.chained_from:
        bad = [n for n in names if n in _DISRUPTIVE or n in {"id", "phase", "msg", "severity", "ver"}]
        if bad:
            errors.append(f"{where}: chained rule must not set {', '.join(sorted(set(bad)))}")
        return None

    values = {n: v for n, v in rule.actions}
    rule_id: int | None = None
    try:
        rule_id = int(values.get("id") or "")
    except ValueError:
        errors.append(f"{where}: rule has no numeric id")
    if rule_id is not None and not (RULE_ID_MIN <= rule_id <= RULE_ID_MAX):
        errors.append(f"{where}: rule id {rule_id} is outside {RULE_ID_MIN}-{RULE_ID_MAX}")
    label = f"{where} rule {rule_id}"
    if values.get("phase") not in {"1", "2", "request"}:
        errors.append(f"{label}: phase must be 1 or 2")
    disruptive = [n for n in names if n in _DISRUPTIVE]
    if disruptive != ["deny"]:
        errors.append(f"{label}: the only disruptive action must be 'deny'")
    if values.get("status") != "403":
        errors.append(f"{label}: must set status:403")
    if "log" not in names:
        errors.append(f"{label}: must set log")
    if (values.get("severity") or "").upper() != "CRITICAL":
        errors.append(f"{label}: must set severity:CRITICAL")
    if not values.get("msg"):
        errors.append(f"{label}: must set msg")
    tags = [v for n, v in rule.actions if n == "tag"]
    if VPATCH_TAG not in tags:
        errors.append(f"{label}: must carry tag:'{VPATCH_TAG}'")
    if not any(t in pack.get("cves", []) for t in tags):
        errors.append(f"{label}: must carry a tag for one of the pack's CVEs")
    expected_ver = f"corex-vpatch/{pack.get('revision')}"
    if values.get("ver") != expected_ver:
        errors.append(f"{label}: must set ver:'{expected_ver}'")
    return rule_id


def _str_list(value: Any) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        return None
    return value


def validate_pack(manifest: Any, rules_text: str, tests: Any, dir_name: str) -> tuple[list[str], set[str]]:
    """Return ``(errors, cve_tags_seen)`` for one pack."""
    errors: list[str] = []
    where = f"pack {dir_name}"
    if not isinstance(manifest, dict):
        return [f"{where}: pack.yaml must be a mapping"], set()

    pid = manifest.get("id")
    if not isinstance(pid, str) or not _PACK_ID_RE.match(pid):
        errors.append(f"{where}: id must match {_PACK_ID_RE.pattern}")
    elif pid != dir_name:
        errors.append(f"{where}: id '{pid}' must equal the directory name")
    for key in ("title", "summary"):
        if not isinstance(manifest.get(key), str) or not manifest[key].strip():
            errors.append(f"{where}: {key} is required")
    cves = _str_list(manifest.get("cves"))
    if not cves:
        errors.append(f"{where}: cves must be a non-empty list")
    else:
        for c in cves:
            if not _CVE_RE.match(c):
                errors.append(f"{where}: invalid CVE id '{c}'")
    if not _str_list(manifest.get("products")):
        errors.append(f"{where}: products must be a non-empty list")
    if manifest.get("severity") not in SEVERITIES:
        errors.append(f"{where}: severity must be one of {', '.join(SEVERITIES)}")
    published = manifest.get("published")
    if isinstance(published, _dt.date):
        published = published.isoformat()
    try:
        _dt.date.fromisoformat(str(published))
    except ValueError:
        errors.append(f"{where}: published must be an ISO date (YYYY-MM-DD)")
    revision = manifest.get("revision")
    if not isinstance(revision, int) or isinstance(revision, bool) or revision < 1:
        errors.append(f"{where}: revision must be a positive integer")
    refs = _str_list(manifest.get("references"))
    if not refs:
        errors.append(f"{where}: references must be a non-empty list")
    else:
        for r in refs:
            if not _URL_RE.match(r):
                errors.append(f"{where}: reference '{r}' is not an http(s) URL")
    if not isinstance(manifest.get("false_positive_notes"), str):
        errors.append(f"{where}: false_positive_notes must be a string")

    rule_ids = manifest.get("rule_ids")
    if (
        not isinstance(rule_ids, list)
        or not rule_ids
        or not all(isinstance(i, int) and not isinstance(i, bool) for i in rule_ids)
    ):
        errors.append(f"{where}: rule_ids must be a non-empty list of integers")
        rule_ids = []
    elif len(set(rule_ids)) != len(rule_ids):
        errors.append(f"{where}: rule_ids contains duplicates")

    _validate_tests(tests, where, errors)

    parsed = _parse_rules(rules_text, errors, f"{where} rules.conf")
    found: list[int] = []
    cve_tags: set[str] = set()
    for idx, rule in enumerate(parsed, 1):
        rid = _check_rule(rule, manifest, f"{where} rules.conf directive {idx}", errors)
        if rid is not None:
            found.append(rid)
        cve_tags.update(v for n, v in rule.actions if n == "tag" and v and _CVE_RE.match(v))
    if not found:
        errors.append(f"{where}: rules.conf defines no rules")
    if len(set(found)) != len(found):
        errors.append(f"{where}: rules.conf reuses a rule id")
    if rule_ids and set(found) != set(rule_ids):
        missing = sorted(set(found) - set(rule_ids))
        extra = sorted(set(rule_ids) - set(found))
        if missing:
            errors.append(f"{where}: rule ids {missing} are in rules.conf but not in rule_ids")
        if extra:
            errors.append(f"{where}: rule_ids {extra} have no rule in rules.conf")
    if cves:
        uncovered = sorted(set(cves) - cve_tags)
        if uncovered:
            errors.append(f"{where}: no rule is tagged for {', '.join(uncovered)}")
    return errors, cve_tags


def _validate_tests(tests: Any, where: str, errors: list[str]) -> None:
    if not isinstance(tests, list) or not tests:
        errors.append(f"{where}: tests must be a non-empty list")
        return
    expects: set[str] = set()
    for i, t in enumerate(tests, 1):
        label = f"{where} test {i}"
        if not isinstance(t, dict):
            errors.append(f"{label}: must be a mapping")
            continue
        if not isinstance(t.get("name"), str) or not t["name"].strip():
            errors.append(f"{label}: name is required")
        if t.get("expect") not in ("block", "pass"):
            errors.append(f"{label}: expect must be 'block' or 'pass'")
        else:
            expects.add(t["expect"])
        method = t.get("method", "GET")
        if not isinstance(method, str) or not re.match(r"^[A-Z]+$", method):
            errors.append(f"{label}: method must be an upper-case HTTP method")
        uri = t.get("uri")
        if not isinstance(uri, str) or not uri.startswith("/"):
            errors.append(f"{label}: uri must start with '/'")
        headers = t.get("headers", {})
        if not isinstance(headers, dict) or not all(
            isinstance(k, str) and _HEADER_NAME_RE.match(k) and isinstance(v, str) for k, v in headers.items()
        ):
            errors.append(f"{label}: headers must map header names to strings")
        if not isinstance(t.get("body", ""), str):
            errors.append(f"{label}: body must be a string")
    for needed in ("block", "pass"):
        if needed not in expects:
            errors.append(f"{where}: needs at least one '{needed}' test")


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def _build_pack(manifest: dict, rules_text: str, raw_tests: list[dict]) -> VpatchPack:
    published = manifest["published"]
    if isinstance(published, _dt.date):
        published = published.isoformat()
    tests = tuple(
        VpatchTest(
            name=t["name"],
            expect=t["expect"],
            method=t.get("method", "GET"),
            uri=t["uri"],
            headers=dict(t.get("headers") or {}),
            body=t.get("body", ""),
        )
        for t in raw_tests
    )
    return VpatchPack(
        id=manifest["id"],
        title=manifest["title"].strip(),
        summary=manifest["summary"].strip(),
        cves=tuple(manifest["cves"]),
        products=tuple(manifest["products"]),
        severity=manifest["severity"],
        published=str(published),
        revision=int(manifest["revision"]),
        references=tuple(manifest["references"]),
        rule_ids=tuple(sorted(manifest["rule_ids"])),
        false_positive_notes=manifest["false_positive_notes"].strip(),
        tests=tests,
        rules_text=rules_text.strip() + "\n",
    )


def load_packs_from(directory: Path) -> tuple[VpatchPack, ...]:
    """Load and validate every pack under ``directory`` (uncached)."""
    errors: list[str] = []
    packs: list[VpatchPack] = []
    seen_ids: dict[int, str] = {}
    if not directory.is_dir():
        return ()
    for pack_dir in sorted(p for p in directory.iterdir() if p.is_dir()):
        manifest_path = pack_dir / "pack.yaml"
        rules_path = pack_dir / "rules.conf"
        tests_path = pack_dir / "tests.json"
        if not all(p.is_file() for p in (manifest_path, rules_path, tests_path)):
            errors.append(f"pack {pack_dir.name}: needs pack.yaml, rules.conf and tests.json")
            continue
        try:
            manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"pack {pack_dir.name}: invalid YAML: {exc}")
            continue
        try:
            tests = json.loads(tests_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"pack {pack_dir.name}: invalid tests.json: {exc}")
            continue
        rules_text = rules_path.read_text(encoding="utf-8")
        pack_errors, _ = validate_pack(manifest, rules_text, tests, pack_dir.name)
        if pack_errors:
            errors.extend(pack_errors)
            continue
        for rid in manifest["rule_ids"]:
            if rid in seen_ids:
                errors.append(f"pack {pack_dir.name}: rule id {rid} is already used by pack {seen_ids[rid]}")
            seen_ids[rid] = pack_dir.name
        packs.append(_build_pack(manifest, rules_text, tests))
    if errors:
        raise VpatchManifestError("; ".join(errors))
    return tuple(packs)


@lru_cache(maxsize=1)
def load_packs() -> tuple[VpatchPack, ...]:
    """The bundled packs, validated once per process."""
    return load_packs_from(VPATCH_DIR)


def get_pack(pack_id: str) -> VpatchPack | None:
    return next((p for p in load_packs() if p.id == pack_id), None)


def is_vpatch_rule_id(rule_id: int | str | None) -> bool:
    try:
        return RULE_ID_MIN <= int(str(rule_id)) <= RULE_ID_MAX
    except TypeError, ValueError:
        return False


@lru_cache(maxsize=1)
def _rule_index() -> dict[int, VpatchPack]:
    return {rid: p for p in load_packs() for rid in p.rule_ids}


def pack_for_rule_id(rule_id: int | str | None) -> VpatchPack | None:
    if not is_vpatch_rule_id(rule_id):
        return None
    return _rule_index().get(int(str(rule_id)))


# ---------------------------------------------------------------------------
# WAF directive generation
# ---------------------------------------------------------------------------


def load_states(db: Any) -> dict[str, Any]:
    """``{pack_id: WafVpatchState}`` for every pack an admin has touched."""
    return {s.pack_id: s for s in db.query(WafVpatchState).all()}


def _active_packs(states: dict[str, Any], listener_id: int | None) -> list[tuple[VpatchPack, str]]:
    """The packs enabled on ``listener_id``'s WAF profile, with their mode."""
    active = []
    for pack in load_packs():
        state = states.get(pack.id)
        if state is None or not state.enabled:
            continue
        excluded = state.excluded_listener_ids or []
        if listener_id is not None and listener_id in excluded:
            continue
        active.append((pack, state.mode if state.mode in MODES else "block"))
    return active


def detect_rule_ids(states: dict[str, Any], listener_id: int | None) -> list[int]:
    """The rules that only detect on ``listener_id``'s WAF profile. They let
    through, so the policy agent has to be told that their matches matter."""
    return [rid for pack, mode in _active_packs(states, listener_id) if mode == "detect" for rid in pack.rule_ids]


def directive_lines(states: dict[str, Any], listener_id: int | None) -> list[str]:
    """SecLang for the packs enabled on ``listener_id``'s WAF profile.

    The rules come from trusted bundled files and are emitted verbatim.
    Detect mode keeps each rule's logging but swaps ``deny`` for ``pass``.
    """
    lines: list[str] = []
    for pack, mode in _active_packs(states, listener_id):
        lines.append(f"# Virtual patch {pack.id} r{pack.revision} ({mode}): {', '.join(pack.cves)}")
        lines.extend(pack.rules_text.rstrip("\n").splitlines())
        if mode == "detect":
            lines.extend(f'SecRuleUpdateActionById {rid} "pass"' for rid in pack.rule_ids)
    if lines:
        lines.insert(0, "# coreX virtual patches (must precede rule set includes)")
    return lines


def reads_bodies(lines: list[str]) -> bool:
    """Whether one of these directives looks at requests with their body."""
    return any(phase != "1" for phase in re.findall(r"\bphase:'?(\w+)", "\n".join(lines)))


# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------

HITS_WINDOW = _dt.timedelta(hours=24)


def hits_by_pack(db: Any, since: _dt.datetime | None = None) -> dict[str, int]:
    """Requests that matched each pack over the last 24 hours. A request can
    match several rules of a pack that only detects."""
    from .waf_metrics import REQUEST_SQL

    since = since or (utcnow() - HITS_WINDOW)
    pack_of = {str(rid): p.id for p in load_packs() for rid in p.rule_ids}
    if not pack_of:
        return {}
    pack_id = case(pack_of, value=WafMetric.rule_id)
    rows = (
        db.query(pack_id, func.count(distinct(text(REQUEST_SQL))))
        .filter(WafMetric.captured_at >= since, WafMetric.rule_id.in_(pack_of))
        .group_by(text("1"))
        .all()
    )
    return {pack: int(n) for pack, n in rows}


def pack_view(pack: VpatchPack, state: Any, hits: dict[str, int], *, include_rules: bool = False) -> dict[str, Any]:
    seen = state.seen_revision if state is not None else None
    out = pack.to_dict(include_rules=include_rules)
    out.update(
        enabled=bool(state.enabled) if state is not None else False,
        mode=(state.mode if state is not None and state.mode in MODES else "block"),
        excluded_listener_ids=list(state.excluded_listener_ids or []) if state is not None else [],
        seen_revision=seen,
        is_new=seen is None or seen < pack.revision,
        hits_24h=hits.get(pack.id, 0),
        updated_at=state.updated_at.isoformat() if state is not None and state.updated_at else None,
    )
    return out


def listeners_without_waf(db: Any) -> list[dict[str, Any]]:
    """Enabled listeners with no WAF profile, which get no virtual patches."""
    from .waf_directives import has_waf_for_listener, waf_rule_index

    index = waf_rule_index(db)
    return [
        {"id": li.id, "name": li.name}
        for li in db.query(Listener).order_by(Listener.id).all()
        if li.enabled and not has_waf_for_listener(db, li.id, index=index)
    ]


def list_view(db: Any) -> dict[str, Any]:
    states = load_states(db)
    hits = hits_by_pack(db)
    return {
        "packs": [pack_view(p, states.get(p.id), hits) for p in load_packs()],
        "listeners_without_waf": listeners_without_waf(db),
        "rule_id_range": [RULE_ID_MIN, RULE_ID_MAX],
    }


def get_or_create_state(db: Any, pack_id: str) -> Any:
    state = db.get(WafVpatchState, pack_id)
    if state is None:
        state = WafVpatchState(pack_id=pack_id, enabled=False, mode="block", excluded_listener_ids=[])
        db.add(state)
    return state


def apply_update(
    db: Any,
    pack: VpatchPack,
    *,
    enabled: bool | None = None,
    mode: str | None = None,
    excluded_listener_ids: list[int] | None = None,
) -> Any:
    state = get_or_create_state(db, pack.id)
    if enabled is not None:
        state.enabled = enabled
        if enabled:
            state.seen_revision = pack.revision
    if mode is not None:
        state.mode = mode
    if excluded_listener_ids is not None:
        wanted = set(excluded_listener_ids)
        known = {li.id for li in db.query(Listener.id).filter(Listener.id.in_(wanted)).all()} if wanted else set()
        state.excluded_listener_ids = sorted(known)
    state.updated_at = utcnow()
    return state
