import ipaddress
import os
import re
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.models import (
    Listener,
    WafException,
    WafRule,
)
from . import vpatch
from .mcp_regex import validate_rust_compatible_regex

settings = get_settings()


def _one_line(value: Any) -> str:
    return " ".join(str(value if value is not None else "").splitlines()).strip()


def _safe_token(value: Any) -> str:
    """Sanitize a value used as a SecLang config token."""
    return _one_line(value).replace('"', "'")


def _comment(text: str) -> str:
    # After a backslash, the next line would be part of the comment.
    return "# " + _safe_token(text).rstrip("\\ ")


def _escape_pattern(value: str) -> str:
    """Escape double quotes and backslashes for a SecLang regex pattern token."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def scope_path(value: str | None) -> str | None:
    """What the addresses that a policy checks start with. None if that is not
    a plain path: no address starts with a pattern, so the WAF would check
    nothing at all."""
    path = _safe_token(value).rstrip("*").lower()
    if not re.fullmatch(r"/[^\s*^$()\[\]{}|\\'?#%]*", path) or "//" in path or {".", ".."} & set(path.split("/")):
        return None
    return path


def scope_types(value: str | None) -> list[str]:
    """What the content types that a policy checks start with. Empty for all,
    also if one of them is not a content type."""
    types = [t.strip().rstrip("*").lower() for t in _safe_token(value).split(",") if t.strip()]
    return types if all(re.fullmatch(r"[a-z0-9.+-]+(/[a-z0-9.+-]*)?", t) for t in types) else []


# Paths that not every application reads in the same way: /api/../x can be /x or
# in /api, and //x/api is /api for those that take it for a URL. After the
# decoding, so "%" is what was encoded twice. Not with ^ and $: for the engine,
# they are also the start and end of a line, and a path can have some.
_UNCLEAR_PATH = r"\A[^/]|[\\;%\x00-\x1f\x7f]|//|\.\."
# /admin/posts/../login is a path that starts with /admin/posts, but the
# application answers it as /login. Tomcat reads "..;" like "..", and others
# leave out what comes after a "?" or a NUL that was encoded.
_CLIMBING_PATH = r"[\\%]|(?:^|/)\.\.(?:[/;?#\x00-\x20]|$)"


_CLEAR_TYPE = r"\A\s*[\w.+-]+/[\w.+-]+\s*(?:;|\z)"


# The CRS looks at the fields of a body, and one that cannot be read has none. An
# application can be less strict: a mark at the start, a comment in JSON, or no
# end was enough to get an attack past all signatures. ModSecurity's own
# settings, which the CRS expects, refuse these as well. The agent says which
# body it passed on only a part of, as that part has no end either. CRS 3 adds
# up the second score.
_UNREADABLE_BODY = [
    'SecRule REQBODY_ERROR "!@eq 0" "id:990120,phase:2,pass,log,t:none,'
    "msg:'Request body cannot be read',severity:'CRITICAL',tag:'attack-protocol',chain\"",
    '    SecRule &TX:corex_cut_body "@eq 0" "t:none,'
    "setvar:'tx.inbound_anomaly_score_pl1=+5',setvar:'tx.anomaly_score_pl1=+5'\"",
]

# Older rows have the older names.
_CRS_NAMES = ("coraza", "owasp-crs", "crs")

# The rules that make the exceptions. Not where people number their own
# signatures: an exception for those would turn off other exceptions.
_EXCEPTION_ID_MIN = 4_000_000_000


def _all_off(patched: bool) -> str:
    """The action that takes a request out of the WAF. Virtual patches stay on,
    if the listener has any: they are for holes that are known to be there. So
    do the exceptions after this one, as they can be for virtual patches."""
    if not patched:
        return "ctl:ruleEngine=Off"
    ranges = [(1, vpatch.RULE_ID_MIN - 1), (vpatch.RULE_ID_MAX + 1, _EXCEPTION_ID_MIN - 1)]
    return ",".join(f"ctl:ruleRemoveById={first}-{last}" for first, last in ranges)


def _chain(start: str, links: list[tuple[str, str]], then: str) -> list[str]:
    """A rule that does `then` if all of `links` match: each is what it
    compares, and the transformations for that."""
    lines = []
    for i, (match, transformations) in enumerate(links):
        actions = [start] if i == 0 else []
        actions += [transformations, then if i == len(links) - 1 else "chain"]
        lines.append(f'{"    " if i else ""}SecRule {match} "{",".join(a for a in actions if a)}"')
    return lines


def _only_for(rules: list[WafRule], signatures: list[str], number: int) -> list[str]:
    """Signatures that are skipped for paths that none of the policies they come
    from is for. Those of other policies, and virtual patches, are not."""
    paths = sorted({scope_path(r.path_pattern) or "/" for r in rules})
    if "/" in paths or not signatures:
        return signatures
    # Compared as the application reads it, so /%61pi does not get past a policy
    # for /api. Where that is not clear, the path is checked. /api/. is /api/, and
    # the decoding makes a space of a "+".
    links = [(f'REQUEST_FILENAME "!@rx {_escape_pattern(_UNCLEAR_PATH)}"', "t:none,t:urlDecodeUni")]
    for path in (path.replace("+", " ") for path in paths):
        others = [f"!@beginsWith {path}"] + ([f"!@streq {path[:-1]}"] if path.endswith("/") else [])
        links += [(f'REQUEST_FILENAME "{o}"', "t:none,t:urlDecodeUni,t:normalizePath,t:lowercase") for o in others]
    # After those of the virtual patches, so there is room for any number.
    first, outside, end = vpatch.RULE_ID_MAX + 1 + number * 10, f"corex_outside_{number}", f"COREX-END-{number}"
    return [
        f"# Only for paths that start with {' or '.join(paths)}",
        *_chain(f"id:{first},phase:1,pass,nolog", links, f"setvar:tx.{outside}=1"),
        # A rule skips only those of its own phase.
        *(
            f'SecRule TX:{outside} "@eq 1" "id:{first + phase},phase:{phase},pass,nolog,skipAfter:{end}"'
            for phase in range(1, 6)
        ),
        *signatures,
        f'SecMarker "{end}"',
    ]


def _body_type_lines(rules: list[WafRule]) -> list[str]:
    """Do not look at bodies of a type that no policy is for. All else is
    checked whatever the type: it is the sender who says what it is. So are
    bodies whose type is not clear, or close to one that is asked for: many
    applications read application/x+json as JSON."""
    types = [scope_types(r.content_types) for r in rules]
    if not all(types):
        return []
    links = [
        ('&REQUEST_HEADERS:Content-Type "@eq 1"', "t:none"),
        (f'REQUEST_HEADERS:Content-Type "@rx {_escape_pattern(_CLEAR_TYPE)}"', "t:none"),
    ]
    families = {"application/json": "json", "text/json": "json", "application/xml": "xml", "text/xml": "xml"}
    known = {families.get(t, "multipart/" if t.startswith("multipart/") else t) for some in types for t in some}
    for content_type in sorted(known):
        links.append((f'REQUEST_HEADERS:Content-Type "!@contains {content_type}"', "t:none,t:lowercase"))
    return [
        "# Only bodies of the types that a policy is for",
        *_chain("id:990102,phase:1,pass,nolog", links, "ctl:requestBodyAccess=Off"),
    ]


# Content types of the responses whose body the CRS reads, as in
# modsecurity.conf-recommended. Without the directive the engine reads every
# type, and the CRS takes minified JavaScript for leaked PHP or Ruby errors
# (953100, 956100). Custom rules can add a type: the directive accumulates.
_RESPONSE_BODY_TYPES = "text/plain text/html text/xml"

EXCEPTION_OPERATORS = {
    "equals": "@streq",
    "contains": "@contains",
    "regex": "@rx",
    "startsWith": "@beginsWith",
    "gt": "@gt",
    "lt": "@lt",
    "ipMatch": "@ipMatch",
}

# What the engine knows before it has read the body. An exception that looks at
# anything else is also checked after that, before the signatures for the body.
_HEADER_VARIABLES = frozenset({
    "ARGS_GET", "ARGS_GET_NAMES", "QUERY_STRING", "REMOTE_ADDR", "REMOTE_PORT", "REQUEST_BASENAME",
    "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES", "REQUEST_FILENAME", "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES",
    "REQUEST_LINE", "REQUEST_METHOD", "REQUEST_PROTOCOL", "REQUEST_URI", "REQUEST_URI_RAW", "SERVER_ADDR",
    "SERVER_NAME", "SERVER_PORT", "TIME_HOUR", "TIME_WDAY", "TX", "UNIQUE_ID",
})
_BODY_VARIABLES = frozenset({
    "ARGS", "ARGS_COMBINED_SIZE", "ARGS_NAMES", "ARGS_POST", "ARGS_POST_NAMES", "FILES", "FILES_COMBINED_SIZE",
    "FILES_NAMES", "FILES_SIZES", "MULTIPART_FILENAME", "MULTIPART_NAME", "MULTIPART_PART_HEADERS",
    "MULTIPART_STRICT_ERROR", "REQBODY_ERROR", "REQBODY_PROCESSOR", "REQUEST_BODY", "REQUEST_BODY_LENGTH", "XML",
})
_PATH_VARIABLES = frozenset({"REQUEST_BASENAME", "REQUEST_FILENAME", "REQUEST_LINE", "REQUEST_URI", "REQUEST_URI_RAW"})
# These come with the answer, so an exception cannot depend on them.
_RESPONSE_VARIABLES = frozenset({
    "RESPONSE_BODY", "RESPONSE_CONTENT_LENGTH", "RESPONSE_CONTENT_TYPE", "RESPONSE_HEADERS",
    "RESPONSE_HEADERS_NAMES", "RESPONSE_STATUS",
})
_NAMED_RE = re.compile(r"(&?)([A-Z_]+)(?::(/[^\s\"',;|#]+/|[^\s\"',;|#\\]+))?")


def _variable(value: str) -> str:
    """The engine takes the names of variables in any case."""
    name, colon, rest = value.partition(":")
    known = name.upper() in _HEADER_VARIABLES | _BODY_VARIABLES | _RESPONSE_VARIABLES
    return name.upper() + colon + rest if known else value


def _condition_variables(value: str) -> list[str]:
    """What a condition looks at. Empty if the engine cannot read that from a request."""
    variables = [_variable(v.strip()) for v in value.split("|")]
    known = _HEADER_VARIABLES | _BODY_VARIABLES
    return variables if all((m := _NAMED_RE.fullmatch(v)) and m[2] in known for v in variables) else []


def _variable_name(value: str) -> str:
    return value.lstrip("&").partition(":")[0]


def _is_target(value: str) -> bool:
    match = _NAMED_RE.fullmatch(value)
    return bool(match) and not match[1] and match[2] in _HEADER_VARIABLES | _BODY_VARIABLES | _RESPONSE_VARIABLES


def _name_pattern(target: str) -> str | None:
    """The pattern for the names in ARGS:/^utm_/. In XML it is a place."""
    zone, _, name = target.partition(":")
    return name[1:-1] if zone != "XML" and len(name) > 2 and name[0] == name[-1] == "/" else None


def _network(value: str) -> str | None:
    """As the engine takes it. It knows neither 10.0.0.0/0.255.255.255 nor fe80::1%eth0."""
    value = value.strip()
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    return None if "%" in value else str(network) if "/" in value else value


def _rule_id(value: str) -> str | None:
    """An ID or a range of them, as the engine compares it."""
    match = re.fullmatch(r"([0-9]{1,10})(?:-([0-9]{1,10}))?", value)
    if not match or int(match[1]) > int(match[2] or match[1]):
        return None
    return "-".join(str(int(part)) for part in match.groups() if part)


# What a signature can be told to do instead. The engine takes others, too, and
# then ignores them.
_TEXT = r"(?:'[^'\"\\]+'|[^\s',\"\\#]+)"
_FATE_RE = re.compile(rf"pass|deny|drop|allow(?::(?:phase|request))?|redirect:{_TEXT}", re.IGNORECASE)
_DETAIL_RE = re.compile(
    r"block|status:[1-5]\d\d|severity:'?(?:[0-7]|EMERGENCY|ALERT|CRITICAL|ERROR|WARNING|NOTICE|INFO|DEBUG)'?"
    rf"|(?:no)?(?:audit)?log|capture|(?:msg|logdata|tag|setvar|ctl|t):{_TEXT}",
    re.IGNORECASE | re.ASCII,
)


def _action_problem(text: str) -> str | None:
    actions = [a.strip() for a in re.split(r",(?=(?:[^']*'[^']*')*[^']*$)", text)]
    fates = [a for a in actions if _FATE_RE.fullmatch(a)]
    unknown = next((a for a in actions if a not in fates and not _DETAIL_RE.fullmatch(a)), None)
    if unknown is not None:
        return f"“{unknown}” is nothing that a signature can do. Use for example “pass” or “deny”"
    # The engine forgets what the signature did before, so it would not block.
    return None if fates else "Say what becomes of the request, too: for example “deny,status:403”"


def _seclang_op(op: str | None) -> str:
    """Map a matcher/condition operator name to a SecLang @operator."""
    return EXCEPTION_OPERATORS.get(_safe_token(op), "@streq")


def _compare(op: str | None, value: str | None) -> str:
    text = _one_line(value)
    if _safe_token(op) == "ipMatch":
        text = ",".join(_network(v) or "" for v in text.split(","))
    return f"{_seclang_op(op)} {_escape_pattern(text)}"


def _split_multi(value: str | None) -> list[str]:
    """Split a multi-value exception field into clean, de-duplicated tokens.

    The UI stores multi-select values as comma-separated strings, but values
    saved before that UI existed may be whitespace-separated. Split on both.
    """
    tok = _safe_token(value)
    if not tok:
        return []
    out: list[str] = []
    seen = set()
    for part in re.split(r"[,\s]+", tok):
        part = part.strip()
        if part and part not in seen:
            seen.add(part)
            out.append(part)
    return out


def _split_msgs(value: str | None) -> list[str]:
    """Split a multi-message field on commas only.

    Rule messages legitimately contain spaces ("Path Traversal Attack"), so
    unlike _split_multi only commas are treated as separators.
    """
    tok = _safe_token(value)
    if not tok:
        return []
    out: list[str] = []
    seen = set()
    for part in tok.split(","):
        part = part.strip()
        if part and part not in seen:
            seen.add(part)
            out.append(part)
    return out


def _exception_targets(zone: str | None, variable: str | None) -> list[str]:
    """Build exclusion target list ("ZONE:variable") from multi-zone + variable."""
    zones = _split_multi(zone)
    names = _split_multi(variable)
    if zones and names:
        return [_variable(f"{z}:{name}") for z in zones for name in names]
    return [_variable(v) for v in zones or names]


def _regex_problem(op: str, pattern: str) -> str | None:
    # The engine loads one that it cannot read, but it never matches.
    return validate_rust_compatible_regex(pattern)[0] if op == "regex" else None


def _as_used(ex: Any) -> list[Any]:
    """An exception as those that do what it does. Before there were checks, the
    engine left out what it could not do, and the rest of the exception worked."""
    names = (
        "id name action rule_id rule_tag rule_msg zone variable matcher value update_action update_target"
        " condition_variable condition_operator condition_value"
    )
    fields = {name: getattr(ex, name, None) for name in names.split()}
    ids, others = _split_multi(ex.rule_id), bool(_split_multi(ex.rule_tag) or _split_msgs(ex.rule_msg))
    action, condition = _safe_token(ex.action) or "remove", _safe_token(ex.condition_variable)
    if (ids or _split_multi(ex.rule_tag)) and _split_msgs(ex.rule_msg):
        if condition or (action == "allow" and _one_line(ex.value)):
            return [SimpleNamespace(**fields | {"rule_msg": None})]
    if action == "update" and not condition and _safe_token(ex.update_target):
        if others or any("-" in i for i in ids):
            # Only the field was left out. The action was for those with an ID.
            field = {"action": "allow", "zone": ex.update_target, "variable": None, "value": None}
            parts = [SimpleNamespace(**fields | field)]
            if single := [i for i in ids if "-" not in i]:
                changed = {"rule_id": ",".join(single), "rule_tag": None, "rule_msg": None, "update_target": None}
                parts.append(SimpleNamespace(**fields | changed))
            return parts
    return [ex]


def saved_exception_problem(ex: Any) -> str | None:
    """Why one that is there does nothing, or not all that it says."""
    return next((problem for part in _as_used(ex) if (problem := exception_problem(part))), None)


# White space that is part of a name for the engine, but not for str.split().
_ODD_SPACE = r"[^\S \t\r\n]|[\x00-\x08\x0e-\x1f\x7f]"


def exception_problem(ex: Any) -> str | None:
    """Why an exception is not used: it would do nothing, do more than it says,
    or keep the agent from loading the config."""
    action = _safe_token(ex.action) or "remove"
    ids, tags, msgs = _split_multi(ex.rule_id), _split_multi(ex.rule_tag), _split_msgs(ex.rule_msg)
    targets = _exception_targets(ex.zone, ex.variable)
    condition, value = _safe_token(ex.condition_variable), _one_line(ex.condition_value)
    update_action, update_target = _safe_token(ex.update_action), _variable(_safe_token(ex.update_target))
    matched = action == "allow" and bool(_one_line(ex.value))
    ranges = any("-" in i for i in ids)

    if any(re.search(_ODD_SPACE, text or "") for text in (ex.rule_id, ex.rule_tag, ex.zone, ex.variable)):
        # It would be one for two other fields.
        return "The name of a field cannot have a control character or a special space in it"
    if action not in ("remove", "allow", "comment", "update"):
        return f"“{action}” is nothing that an exception can do"
    for i in ids:
        if not _rule_id(i):
            return f"“{i}” is not a signature ID. Use a number, or a range such as 942100-942199"
    for tag in tags:
        if re.search(r"['\";#%\\]", tag):
            return f"“{tag}” is not a category"
    for msg in msgs:
        if msg.endswith("\\"):
            return "The message of a signature cannot end with “\\”"
    if bool(condition) != bool(value):
        return "A condition needs both the part of the request and a value to compare it with"
    variables = _condition_variables(condition) if condition else []
    if condition and not variables:
        return f"The WAF cannot read “{condition}” from a request"
    if not (ids or tags or msgs) and (action not in ("remove", "comment") or not condition):
        return "Choose the signatures that the exception is for"

    if action == "comment" and not (ids or (tags and condition)):
        # It has never done more. "remove" does.
        return "An exception of the old kind “comment” only turns off signatures chosen by their ID"
    if action == "allow" and not targets:
        return "Choose the part of the request that is not checked"
    if action == "update":
        if not update_action:
            return "Say what the signatures do instead"
        if problem := _action_problem(update_action):
            return problem
        if condition:
            return "What a signature does can only be changed for all requests"
        if tags or msgs or ranges:
            return "What a signature does can only be changed by its ID"
        targets = [update_target] if update_target else []
    if action in ("allow", "update"):
        for target in targets:
            if "|" in target:
                return f"“{target}” cannot have a “|” in it. Enter each name"
            if not _is_target(target):
                return f"The WAF does not know a part of the request called “{target}”"
            if (pattern := _name_pattern(target)) is not None:
                if problem := _regex_problem("regex", pattern):
                    return problem
                if condition or matched:
                    return "A pattern for names only works for every request, whatever the content. Enter each name"

    if condition or matched:
        if msgs:
            return "Signatures chosen by message can only be turned off for all requests. Choose them by ID"
        if ranges and action == "allow":
            return "A range of IDs does not work together with a condition. Enter each ID"
    operator = _safe_token(ex.condition_operator)
    compared = [(operator, value)] if condition else []
    if matched:
        compared.append((_safe_token(ex.matcher), _one_line(ex.value)))
    if any("%{" in text for text in (*targets, *variables, *(text for _, text in compared))):
        # It would compare with what the request has there, or with nothing.
        return "The WAF replaces “%{…}” with something else. Use a value without it"
    for variable in variables:
        if (pattern := _name_pattern(variable)) is not None and (problem := _regex_problem("regex", pattern)):
            return problem
    for op, text in compared:
        if op in ("gt", "lt") and not re.fullmatch(r"-?[0-9]{1,15}", text):
            return f"“{text}” is not a whole number"
        if op == "ipMatch" and (unknown := next((v for v in text.split(",") if not _network(v)), None)) is not None:
            return f"“{unknown.strip()}” is not an IP address or network"
        if problem := _regex_problem(op, text):
            return problem
    exact = operator in ("", "equals")
    if exact and variables == ["REMOTE_ADDR"] and not re.fullmatch(r"[0-9a-fA-F.:]+", value):
        return "“equals” is for one IP address. Use “ipMatch” for several, or a network"
    if exact and variables == ["REQUEST_METHOD"] and value != value.upper():
        return "Write the method in capital letters"
    if exact and [v.upper() for v in variables] == ["REQUEST_HEADERS:HOST"] and value != value.lower():
        return "Write the host in lower case"
    if (condition or matched) and any(
        zone == "REQUEST_HEADERS_NAMES" and name != name.lower() for zone, _, name in (t.partition(":") for t in targets)
    ):
        return "With a condition, the names of headers have to be in lower case"
    if variables in (["REQUEST_FILENAME"], ["REQUEST_URI"]) and (exact or operator == "startsWith"):
        path = value.partition("?")[0] if variables == ["REQUEST_URI"] else value
        if "\n" in (ex.condition_value or "").strip().replace("\r", "\n"):
            return "The path cannot have a line break in it"
        # It is compared with the decoded path, and climbing ones never match. An
        # exact one has nowhere to climb, so it can have a “%” that is no code.
        if not path.startswith("/") or re.search(_climbing(variables, operator, value), path):
            return "The path has to start with /, without “%”, “\\” and “..”. Write “/my page”, not “/my%20page”"
        if "?" in value and re.search(r"%[0-9a-fA-F]{2}", value):
            return "It is compared with the decoded address. Write “?q=a b”, not “?q=a%20b”"
    return None


def _climbing(variables: list[str], operator: str, value: str) -> str:
    if variables == ["REQUEST_FILENAME"] and operator in ("", "equals") and "%" in value:
        return _CLIMBING_PATH.replace(r"[\\%]", r"\\|%[0-9a-fA-F]{2}", 1)
    return _CLIMBING_PATH


# Signatures that a header is missing. For the engine, one that is left out is.
_MISSING_HEADER = {
    920280: "host", 920300: "accept", 920320: "user-agent", 920340: "content-type", 920640: "content-type",
}


def _missing_too(selectors: list[tuple[str, str]], targets: list[str]) -> list[str]:
    """The signatures that would match any request once their header is left out."""
    zones = [t.lower().partition(":") for t in targets]
    names = {name for zone, _, name in zones if zone == "request_headers"}

    def chosen(number: int) -> bool:
        for kind, value in selectors:
            first, _, last = value.partition("-")
            if kind == "Id" and int(first) <= number <= int(last or first):
                return True
            # Which signatures are in a group is not known here. Those for one kind
            # of attack are not among them.
            if kind != "Id" and (not value.startswith("attack-") or value == "attack-protocol"):
                return True
        return False

    return [
        str(number)
        for number, name in _MISSING_HEADER.items()
        if chosen(number) and any(n in ("", name) or (n[0] == n[-1] == "/" and _matches(n[1:-1], name)) for n in names)
    ]


def _matches(pattern: str, name: str) -> bool:
    try:
        return re.search(pattern, name, re.IGNORECASE) is not None
    except re.error:
        # Written for another engine. It may match.
        return True


def _exception_ctl_actions(action: str, rule_ids: list[str], rule_tags: list[str], targets: list[str]) -> list[str]:
    """Build the ctl: actions of a conditional exception.

    There are none for messages: the engine has no ctl that takes one.
    """
    selectors = [("Id", v) for v in rule_ids] + [("Tag", v) for v in rule_tags]
    if action in ("remove", "comment"):
        return [f"ctl:ruleRemoveBy{k}={v}" for k, v in selectors]
    if action == "allow":
        missing = [f"ctl:ruleRemoveById={i}" for i in _missing_too(selectors, targets)]
        return [f"ctl:ruleRemoveTargetBy{k}={v};{t}" for k, v in selectors for t in targets] + missing
    return []


def _exception_lines(exceptions: list[WafException], patched: bool = False) -> tuple[list[str], list[str]]:
    """Split exception directives into conditional and unconditional groups.

    Returns ``(conditional_lines, unconditional_lines)``.

    **Conditional** exceptions use runtime ``ctl:ruleRemove*`` actions inside a
    ``SecRule``. These only affect rules evaluated *after* the ctl action fires
    in the current transaction, so they **must** be emitted before the CRS
    ``Include`` directives. Otherwise the CRS rules have already run (and the
    blocking meta-rules like 949110/959100 have already denied the request) by
    the time the ctl takes effect.

    **Unconditional** exceptions use config-time directives
    (``SecRuleRemoveById``, ``SecRuleUpdateTargetByTag``, etc.) that remove or
    alter rules regardless of when they execute, so they can stay after the
    includes (matching the CRS convention where ``crs-setup.conf`` removals
    appear before the rules, and post-include removals also work).

    An exception for a path is not for requests that climb out of it, as in
    ``/path/../other``: anybody could get past the signatures with that.

    Those with a problem are left out: with some of them, the agent would
    refuse the whole config. The API takes none, but old ones can be there.
    """
    conditional: list[str] = []
    unconditional: list[str] = []
    ex_id = 0

    for ex in (part for ex in exceptions for part in _as_used(ex)):
        if exception_problem(ex):
            continue
        action = _safe_token(ex.action) or "remove"
        # rule_id/rule_tag/zone may hold comma- or space-separated lists;
        # rule_msg only splits on commas (messages legitimately contain spaces).
        rule_ids = [i for v in _split_multi(ex.rule_id) if (i := _rule_id(v))]
        rule_tags = _split_multi(ex.rule_tag)
        rule_msgs = _split_msgs(ex.rule_msg)
        targets = _exception_targets(ex.zone, ex.variable)
        condition = _safe_token(ex.condition_variable)
        content = _one_line(ex.value) if action == "allow" else ""

        if condition or content:
            variables: list[str] = []
            links: list[tuple[str, str]] = []
            if condition:
                variables = _condition_variables(condition)
                compare = _compare(ex.condition_operator, ex.condition_value)
                links.append((f'{"|".join(variables)} "{compare}"', ""))
            if set(map(_variable_name, variables)) & _PATH_VARIABLES:
                climbing = _climbing(variables, _safe_token(ex.condition_operator), _one_line(ex.condition_value))
                links.append((f'REQUEST_FILENAME "!@rx {_escape_pattern(climbing)}"', "t:none,t:urlDecodeUni"))
            # Each pair is what the request has to match, and what is off then.
            cases: list[tuple[list[tuple[str, str]], list[str], list[str]]] = []
            if content:
                # Checked for each target on its own.
                for target in targets:
                    link = (f'{target} "{_compare(ex.matcher, content)}"', "")
                    ctls = _exception_ctl_actions(action, rule_ids, rule_tags, [target])
                    cases.append(([*links, link], [*variables, target], ctls))
            elif not (rule_ids or rule_tags):
                # Without a selector it is for all rules: skip the WAF.
                cases.append((links, variables, [_all_off(patched)]))
            else:
                cases.append((links, variables, _exception_ctl_actions(action, rule_ids, rule_tags, targets)))

            # Each has room for 100 ids, but can need more. ex.id is None for
            # unsaved (preview) exceptions.
            ex_id = max(ex_id, _EXCEPTION_ID_MIN + (ex.id or 0) * 100)
            for matches, reads, ctls in cases:
                reads_body = any(_variable_name(v) not in _HEADER_VARIABLES for v in reads)
                for phase in (1, 2) if reads_body else (1,):
                    conditional += _chain(f"id:{ex_id},phase:{phase},pass,nolog", matches, ",".join(ctls))
                    ex_id += 1
            continue

        # --- Unconditional exceptions (no condition, no matcher) ---
        if action == "comment":
            unconditional.append(_comment(f"Exception '{_safe_token(ex.name)}'"))
            # It never did anything for the others.
            rule_tags = rule_msgs = []
        if action == "update":
            targets = [_variable(t)] if (t := _safe_token(ex.update_target)) else []
        selectors = [("Id", i) for i in rule_ids] + [("Tag", t) for t in rule_tags]
        selectors += [("Msg", f'"{m}"') for m in rule_msgs]
        for kind, selector in selectors:
            if action in ("remove", "comment"):
                unconditional.append(f"SecRuleRemoveBy{kind} {selector}")
                continue
            if action == "update":
                unconditional.append(f'SecRuleUpdateActionById {selector} "{_safe_token(ex.update_action)}"')
            unconditional.extend(f"SecRuleUpdateTargetBy{kind} {selector} !{target}" for target in targets)
        if action == "allow":
            unconditional.extend(f"SecRuleRemoveById {i}" for i in _missing_too(selectors, targets))

    return conditional, unconditional


def _rate_limit_lines(primary: WafRule) -> list[str]:
    """Generate rate-limiting directives using the IP collection.

    NOTE: the SecLang engine's setvar action only supports the TX collection, so
    persistent IP-based counting inside the WAF is not currently supported.
    Rate limiting is enforced in HAProxy (stick-tables / sc-inc-gpc0).
    """
    # Returning an empty list avoids the invalid "setvar:ip.*" directives that
    # would cause: "invalid arguments, expected collection TX".
    return []


def _app_directives(
    db: Session,
    rules: list[WafRule],
    exceptions: list[WafException],
    *,
    listener_id: int | None = None,
    vpatch_states: dict | None = None,
) -> str:
    """Build SecLang directives for one application as a multi-line string."""
    if not rules:
        return "SecRuleEngine Off\n"

    # Use the first enabled rule for the base engine / paranoia / thresholds.
    # If multiple rules are bound to the same listener, their custom rules and
    # exceptions are merged, but the tuning parameters come from the first.
    primary = rules[0]
    # The engine mode is independent of the rule's action. Even with "allow" or
    # "log" the engine has to deny, or nobody knows what would have been
    # blocked; the policy agent gets the action beside these directives and
    # decides with it what becomes of the request.
    engine = _safe_token(primary.engine) or "On"
    # Only a policy with the CRS shows a sensitivity and scores. Those of another
    # are the default, and would replace what was chosen for the CRS.
    scored = next((r for r in rules if r.rule_set in _CRS_NAMES), primary)
    paranoia = max(1, min(4, int(scored.paranoia_level or 1)))
    inbound = int(scored.inbound_anomaly_threshold or 5)
    outbound = int(scored.outbound_anomaly_threshold or 4)

    # CRS 3 reads the first of these variables, CRS 4 the others.
    levels = ("paranoia_level", "blocking_paranoia_level", "detection_paranoia_level")
    lines = [
        f'SecAction "id:900001,phase:1,nolog,pass,{",".join(f"setvar:tx.{v}={paranoia}" for v in levels)}"',
        f'SecAction "id:900002,phase:1,nolog,pass,setvar:tx.inbound_anomaly_score_threshold={inbound}"',
        f'SecAction "id:900003,phase:1,nolog,pass,setvar:tx.outbound_anomaly_score_threshold={outbound}"',
    ]

    # Methods listed on any bound rule extend the CRS allowed-methods policy.
    # Rule 911100 enforces tx.allowed_methods, whose crs-setup default
    # (GET HEAD POST OPTIONS) would otherwise reject PUT/DELETE/PATCH.
    allowed_methods = ["GET", "HEAD", "POST", "OPTIONS"]
    for r in rules:
        for m in _safe_token(r.http_methods).split(","):
            m = re.sub(r"[^A-Za-z0-9_-]", "", m).upper()
            if m and m not in allowed_methods:
                allowed_methods.append(m)
    if len(allowed_methods) > 4:
        # Newer versions of the CRS look for "|PUT|", older ones for "PUT".
        listed = " ".join(f"|{m}|" for m in allowed_methods)
        lines.append(f"SecAction \"id:990110,phase:1,nolog,pass,setvar:'tx.allowed_methods={listed}'\"")

    # Rule set version / plugin metadata
    for r in rules:
        if r.rule_set_version:
            lines.append(_comment(f"Rule set {r.rule_set} version {r.rule_set_version}"))
        plugins = r.rule_set_plugins or []
        if plugins:
            lines.append(_comment(f"Plugins: {','.join(str(p) for p in plugins)}"))

    patches: list[str] = []
    if engine != "Off":
        if vpatch_states is None:
            vpatch_states = vpatch.load_states(db)
        patches = vpatch.directive_lines(vpatch_states, listener_id)

    # The engine reads a body for all signatures or for none. Virtual patches are
    # for holes that are known to be there, whatever type the sender names.
    if not vpatch.reads_bodies(patches):
        lines.extend(_body_type_lines(rules))

    rate = _rate_limit_lines(primary)
    if rate:
        lines.extend(rate)

    # Conditional/matcher exceptions use runtime ctl: actions that only affect
    # rules evaluated AFTER them in the transaction, so they must appear before
    # the CRS Include directives. Otherwise CRS rules (and the blocking
    # meta-rules 949110/959100) have already fired by the time the ctl takes
    # effect, and the exception silently does nothing.
    conditional_exceptions, unconditional_exceptions = _exception_lines(exceptions, bool(patches))
    if conditional_exceptions:
        lines.append("# Conditional exceptions (must precede rule set includes)")
        lines.extend(conditional_exceptions)

    lines.extend(patches)

    # CRS lives on the shared volume once downloaded (WAF Signatures > OWASP CRS).
    # zentinel-modsec has no @-prefixed embedded aliases like coraza-spoa's
    # image did, so the coraza.conf-recommended body-access directives are
    # emitted inline and a missing download degrades to a comment rather
    # than an Include that fails the whole profile load.
    with_crs = [r for r in rules if r.rule_set in _CRS_NAMES]
    if with_crs:
        from .crs_downloader import _agent_crs_path, _crs_dir, crs_setup, get_active_crs_version
        from .waf_signatures import default_phases

        lines.extend(["SecRequestBodyAccess On", "SecResponseBodyAccess On"])
        lines.append(f"SecResponseBodyMimeType {_RESPONSE_BODY_TYPES}")
        active_crs = get_active_crs_version(db)
        if active_crs and os.path.exists(_crs_dir(active_crs)):
            crs_path = _agent_crs_path(active_crs)
            # Older versions of the CRS leave these out, and the engine then
            # denies a page for any signature, whatever the score. Those of others
            # after it do so as before.
            missing = sorted({"3", "4"} - default_phases(crs_setup(db) or ""))
            lines.extend(f'SecDefaultAction "phase:{phase},log,auditlog,pass"' for phase in missing)
            lines.append(f"Include {crs_path}/crs-setup.conf.example")
            lines.extend(_only_for(with_crs, [*_UNREADABLE_BODY, f"Include {crs_path}/rules/*.conf"], 0))
            lines.extend(f'SecDefaultAction "phase:{phase},log,auditlog,deny"' for phase in missing)
        else:
            lines.append("# OWASP CRS rule set selected but not installed — download a version under WAF Signatures > OWASP CRS")

    # Remote rule sets: Include downloaded .conf files from the shared volume.
    from .rule_set_downloader import agent_path, rule_file

    for i, r in enumerate(rules, 1):
        if r.rule_set == "remote" and r.rule_set_url:
            if path := rule_file(r):
                lines.extend(_only_for([r], [f"Include {agent_path(path)}"], 2 * i))
            else:
                lines.append(_comment(f"Remote rule set '{r.name}' not yet downloaded from {r.rule_set_url}"))

    # Unconditional exceptions (config-time SecRuleRemove*/SecRuleUpdate*
    # directives) are emitted after the includes. These work regardless of
    # position because they modify the rule set at config load time.
    if unconditional_exceptions:
        lines.append("# Unconditional exceptions")
        lines.extend(unconditional_exceptions)

    # Custom rules from all enabled rules, as they were written: `"` around an
    # action list and `'` around a message in it mean different things.
    for i, r in enumerate(rules, 1):
        # A backslash at the very end would take the next line in as well.
        own = (r.sec_rules or "").rstrip("\\ \t\r\n")
        lines.extend(_only_for([r], [line.strip() for line in own.splitlines() if line.strip()], 2 * i + 1))

    # Set the rule engine last so it overrides the DetectionOnly default in
    # the engine defaults. CRS ships with crs-setup.conf which uses pass
    # by default; the scoring meta-rules (e.g. 949110) use explicit deny so
    # they will block once the engine is On.
    lines.append(f"SecRuleEngine {engine}")

    return "\n".join(lines) + "\n"


def _enabled_rules(rules: list[WafRule]) -> list[WafRule]:
    return [r for r in rules if r.enabled]


def _listener_default_backend_id(db: Session, listener_id: int | None) -> int | None:
    if listener_id is None:
        return None
    listener = db.get(Listener, listener_id)
    return listener.default_backend_id if listener else None


def _preload_waf_context(db: Session) -> tuple[list[WafRule], list[WafException], dict[int, int | None]]:
    """One-shot load of WAF rules, exceptions, and listener→default backend."""
    all_rules = db.query(WafRule).order_by(WafRule.priority, WafRule.id).all()
    all_exceptions = db.query(WafException).order_by(WafException.priority, WafException.id).all()
    listeners = db.query(Listener).all()
    defaults = {l.id: l.default_backend_id for l in listeners}
    return all_rules, all_exceptions, defaults


def _rules_for_listener_cached(
    enabled: list[WafRule],
    listener_id: int | None,
    defaults: dict[int, int | None],
) -> list[WafRule]:
    default_backend_id = defaults.get(listener_id) if listener_id is not None else None
    if listener_id is None:
        default_backend_id = None

    specific = [
        r
        for r in enabled
        if r.listener_id == listener_id and (r.backend_id is None or r.backend_id == default_backend_id)
    ]
    if specific:
        global_rules = [
            r for r in enabled if r.listener_id is None and (r.backend_id is None or r.backend_id == default_backend_id)
        ]
        return specific + global_rules

    return [
        r for r in enabled if r.listener_id is None and (r.backend_id is None or r.backend_id == default_backend_id)
    ]


def _rules_for_listener(db: Session, listener_id: int | None) -> list[WafRule]:
    all_rules, _, defaults = _preload_waf_context(db)
    return _rules_for_listener_cached(_enabled_rules(all_rules), listener_id, defaults)


@dataclass
class WafRuleIndex:
    """Preloaded WAF rules, exceptions, and listener defaults for one generation."""

    enabled_rules: list[WafRule]
    defaults: dict[int, int | None]
    all_exceptions: list[WafException]

    def rules_for(self, listener_id: int | None) -> list[WafRule]:
        return _rules_for_listener_cached(self.enabled_rules, listener_id, self.defaults)


def waf_rule_index(db: Session) -> WafRuleIndex:
    all_rules, all_exceptions, defaults = _preload_waf_context(db)
    return WafRuleIndex(_enabled_rules(all_rules), defaults, all_exceptions)


def _exceptions_for_rules(
    rules: list[WafRule],
    all_exceptions: list[WafException] | None = None,
    db: Session | None = None,
) -> list[WafException]:
    rule_ids = {r.id for r in rules}
    # Global exceptions (waf_rule_id is None) apply to every app block, matching
    # the nullable FK and the UI's "Global" option. Without this, a global
    # exception is silently dropped and never reaches the generated config, so
    # the on-disk file doesn't change and the "unapplied changes" banner never
    # appears after creating one.
    if all_exceptions is None:
        assert db is not None
        all_exceptions = db.query(WafException).order_by(WafException.priority, WafException.id).all()
    return [
        e
        for e in all_exceptions
        if e.waf_rule_id is None or e.waf_rule_id in rule_ids
    ]


def rules_for_listener(
    db: Session,
    listener_id: int | None,
    *,
    index: WafRuleIndex | None = None,
) -> list[WafRule]:
    """Return all enabled WAF rules that apply to a listener."""
    if index is not None:
        return index.rules_for(listener_id)
    return _rules_for_listener(db, listener_id)


# What the policy agent gets of a request body at most.
INSPECTED_BODY_MAX = 1024 * 1024


def allows_large_bodies(rules: list[WafRule]) -> bool:
    """Whether a longer body gets through once its start was checked. As for
    Fail Open, the first rule that covers a listener decides. One that only
    detects refuses nothing, so neither does it refuse uploads. Whatever else
    needs the whole body still does."""
    if not rules:
        return False
    first = rules[0]
    blocks = (first.engine or "On") == "On" and first.action not in ("allow", "log")
    return bool(first.allow_large_bodies) or not blocks


def has_waf_for_listener(
    db: Session,
    listener_id: int,
    *,
    index: WafRuleIndex | None = None,
) -> bool:
    """Return True when at least one enabled WAF rule matches the listener."""
    return bool(rules_for_listener(db, listener_id, index=index))


def per_listener_directives(db: Session) -> list[tuple[int | None, str, list[WafRule]]]:
    """Return ``(listener_id, directives)`` pairs for the policy-agent bundle.

    One entry per enabled listener that has matching enabled WAF rules, plus a
    ``(None, directives)`` global fallback for backend-agnostic rules. The
    directive text is the same SecLang the coraza-spoa apps consumed — the
    agent compiles each profile into its own engine instance.

    Replaces ``generate_coraza_spoa_config``: the SPOA YAML packaging
    (bind/log/applications) is gone — profiles are keyed by listener in
    ``policy-agent.json`` and selected via the ``xngin_var listener_id``
    metadata the dataplane attaches to each request.
    """
    index = waf_rule_index(db)
    listeners = db.query(Listener).all()
    vpatch_states = vpatch.load_states(db)

    out: list[tuple[int | None, str, list[WafRule]]] = []
    seen: set[int] = set()
    for listener in listeners:
        if not listener.enabled or listener.id in seen:
            continue
        rules = index.rules_for(listener.id)
        if not rules:
            continue
        seen.add(listener.id)
        out.append((
            listener.id,
            _app_directives(
                db, rules, _exceptions_for_rules(rules, index.all_exceptions),
                listener_id=listener.id, vpatch_states=vpatch_states,
            ),
            rules,
        ))

    global_rules = index.rules_for(None)
    if global_rules:
        out.append((
            None,
            _app_directives(
                db, global_rules, _exceptions_for_rules(global_rules, index.all_exceptions),
                vpatch_states=vpatch_states,
            ),
            global_rules,
        ))

    return out


def waf_profile_for_listener(
    listener_id: int | None,
    db: Session,
    *,
    index: WafRuleIndex | None = None,
) -> str:
    """Profile name the dataplane/agent resolve for a given listener."""
    if listener_id is not None and rules_for_listener(db, listener_id, index=index):
        return f"listener_{listener_id}"
    return "default"
