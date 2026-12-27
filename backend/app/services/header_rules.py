"""Request and response header rules: their conditions, and what does not work.

Conditions have the syntax of Security Rules. Until 2026-12 they were HAProxy
conditions such as ``{ path_beg /api }``. Those keep working, and the API still
takes them: Terraform configurations, snapshots and backups hold them.

Angie decides about a condition itself, without the policy agent. So only what
it knows about a request or response can be used: see `_FIELDS`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from .haproxy_expr import haproxy_acl_to_ast
from .security_rules import parse_expression


@dataclass(frozen=True)
class Check:
    """One look at one variable. ``keys`` are those of a `map`, or networks for `geo`."""

    source: str
    keys: tuple[str, ...]
    networks: bool = False
    negated: bool = False


@dataclass(frozen=True)
class Group:
    parts: tuple[Check | Group, ...]
    any: bool = False
    negated: bool = False


# field → (variable, whether letters in upper and lower case are the same)
_FIELDS: dict[str, tuple[str, bool]] = {
    "http.request.method": ("$request_method", False),
    "http.request.uri.path": ("$uri", False),
    "http.request.uri": ("$request_uri", False),
    "http.request.uri.query": ("$args", False),
    "http.host": ("$host", True),
    "http.request.user_agent": ("$http_user_agent", False),
    "http.request.referer": ("$http_referer", False),
    "http.request.scheme": ("$cx_scheme", False),
}
_ADDRESSES = {"ip.src": "$remote_addr", "dst.ip": "$server_addr"}
_HTTPS = {"http.request.tls", "http.request.tls.enabled"}
_STATUS = {"http.response.status_code", "http.response.status"}
_KEYED = re.compile(r'(http\.request\.headers|http\.request\.cookies|http\.request\.uri\.query|http\.response\.headers)\["([^"]+)"\]')
_KEYED_VARS = {
    "http.request.headers": "$http_",
    "http.request.cookies": "$cookie_",
    "http.request.uri.query": "$arg_",
    "http.response.headers": "$sent_http_",
}
_NEW_SYNTAX = re.compile(r"\b(?:http|ip|risk|bot|auth|api|graphql|crowdsec)\.")
_OLD_STATUS_RANGE = re.compile(r"(\d+):(\d+)")
_HAPROXY_OR = re.compile(r"(?<=\})\s*(?:\|\||\bor\b)\s*(?=!?\s*\{)", re.I)
_NEGATIVE = {"!=": "=", "!~": "~"}
_COMPARE = {
    "=": lambda code, value: code == value,
    ">": lambda code, value: code > value,
    ">=": lambda code, value: code >= value,
    "<": lambda code, value: code < value,
    "<=": lambda code, value: code <= value,
}


def _parse(text: str) -> dict[str, Any]:
    try:
        return parse_expression(text)
    except ValueError as exc:
        # The HAProxy translator would take the operators of the new syntax for values.
        if _NEW_SYNTAX.search(text):
            raise ValueError(f"The condition cannot be read: {exc}") from exc
        either = [haproxy_acl_to_ast(part) for part in _HAPROXY_OR.split(text)]
        if None in either:
            raise ValueError(
                "The condition cannot be read, or it is a HAProxy condition that has no equivalent in Angie."
            ) from exc
        return either[0] if len(either) == 1 else {"type": "or", "children": either}


def _text(condition: str | None) -> str:
    """Without the ``if`` that belongs to it in a HAProxy configuration."""
    return re.sub(r"^if(?:\s+|$)", "", (condition or "").strip(), flags=re.I).strip()


def header_variable(name: str, response: bool) -> str:
    return ("$sent_http_" if response else "$http_") + name.lower().replace("-", "_")


def _variable(field: str) -> tuple[str, bool]:
    if field in _FIELDS:
        return _FIELDS[field]
    match = _KEYED.fullmatch(field)
    if not match:
        raise ValueError(f"The condition of a header rule cannot use {field}.")
    kind, key = match.groups()
    if kind == "http.request.headers" and key.lower() == "host":
        return "$http_host", True
    if not re.fullmatch(r"[A-Za-z0-9_-]+" if kind.endswith("headers") else r"\w+", key, re.A):
        raise ValueError(f"The name {key!r} cannot be used in the condition of a header rule.")
    return _KEYED_VARS[kind] + (key.lower().replace("-", "_") if kind != "http.request.cookies" else key), False


def _status_keys(op: str, value: Any) -> tuple[str, ...]:
    codes = range(100, 600)
    span = _OLD_STATUS_RANGE.fullmatch(str(value))
    if span and op == "=":
        wanted = {code for code in codes if int(span[1]) <= code <= int(span[2])}
    elif op in _COMPARE and str(value).isdigit():
        wanted = {code for code in codes if _COMPARE[op](code, int(value))}
    else:
        raise ValueError(f"A status code cannot be compared with {op} {value!r}.")
    keys: list[str] = []
    for hundred in range(100, 600, 100):
        here = sorted(wanted & set(range(hundred, hundred + 100)))
        keys += [f"~^{hundred // 100}"] if len(here) == 100 else [str(code) for code in here]
    if not keys:
        raise ValueError(f"No response has a status code {op} {value}.")
    return tuple(keys)


def _network(value: Any) -> str:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError as exc:
        raise ValueError(f"{value!r} is not an IP address or network, such as 203.0.113.7 or 10.0.0.0/8.") from exc


def _text_key(op: str, value: Any, any_case: bool) -> str:
    start = "~*" if any_case else "~"
    text = re.escape(str(value))
    if op == "~":
        try:
            re.compile(str(value))
        except re.error as exc:
            # Python and Angie do not know the same things: only what is broken for both.
            if "group" not in exc.msg and "extension" not in exc.msg:
                raise ValueError(f"The regular expression {value!r} does not work: {exc.msg}.") from exc
        return start + str(value)
    if op == "=":
        return f"{start}^{text}$"
    if op == "starts_with":
        return f"{start}^{text}"
    if op == "ends_with":
        return f"{start}{text}$"
    if op == "contains":
        return start + text
    raise ValueError(f"The condition of a header rule cannot use the operator {op!r} here.")


def _leaf(node: dict[str, Any], response: bool) -> Check:
    kind, field = node["type"], node.get("field", "")
    if not response and (field in _STATUS or field.startswith("http.response.")):
        raise ValueError(
            "Request headers are set before there is a response, so their condition cannot look at the response."
        )
    if kind == "in_list":
        raise ValueError("The condition of a header rule cannot use a security list.")
    if kind not in ("compare", "in_literals", "exists", "bool_field"):
        raise ValueError("The condition is the same for every request. Leave it empty if the rule is for all of them.")

    negated = bool(node.get("negated"))
    op = node.get("op", "=")
    if op in _NEGATIVE:
        op, negated = _NEGATIVE[op], not negated
    values = node["values"] if kind == "in_literals" else [node.get("value")]
    if not values:
        raise ValueError(f"Enter a value for {field}.")

    # Without a comparison it asks for HTTPS: every request has a scheme.
    if field in _HTTPS or (field == "http.request.scheme" and kind == "bool_field"):
        if kind == "compare" and str(values[0]).lower() in ("false", "0", "off"):
            negated = not negated
        return Check("$cx_scheme", ("https",), negated=negated)
    if field in _STATUS and kind != "exists":
        keys = [key for value in values for key in _status_keys(op, value)]
        return Check("$status", tuple(dict.fromkeys(keys)), negated=negated)
    if field in _ADDRESSES and op in ("=", "in_net") and kind != "exists":
        return Check(_ADDRESSES[field], tuple(map(_network, values)), networks=True, negated=negated)

    variable, any_case = (_ADDRESSES[field], False) if field in _ADDRESSES else _variable(field)
    if kind in ("exists", "bool_field"):
        return Check(variable, ("",), negated=not negated)
    if any(value in ("", None) for value in values) and op != "=":
        raise ValueError(f"Enter a value for {field}.")
    return Check(variable, tuple(_text_key(op, value, any_case) for value in values), negated=negated)


def _build(node: dict[str, Any], response: bool) -> Check | Group:
    if node["type"] == "not":
        inner = _build(node["child"], response)
        return type(inner)(**{**inner.__dict__, "negated": not inner.negated})
    if node["type"] not in ("and", "or"):
        return _leaf(node, response)
    parts: list[Check | Group] = []
    for part in (_build(child, response) for child in node["children"]):
        # "a or b" about the same variable is one look at it.
        same = next(
            (i for i, other in enumerate(parts)
             if isinstance(part, Check) and isinstance(other, Check)
             and not part.negated and not other.negated
             and (part.source, part.networks) == (other.source, other.networks)),
            None,
        ) if node["type"] == "or" else None
        if same is None:
            parts.append(part)
        else:
            keys = tuple(dict.fromkeys([*parts[same].keys, *part.keys]))
            parts[same] = Check(part.source, keys, part.networks)
    return parts[0] if len(parts) == 1 else Group(tuple(parts), any=node["type"] == "or")


@lru_cache(maxsize=1024)
def compile_condition(condition: str | None, response: bool) -> Check | Group | None:
    """What Angie has to look at; None without a condition. Raises ValueError
    with the reason if Angie cannot decide about it."""
    text = _text(condition)
    return _build(_parse(text), response) if text else None


def condition_error(condition: str | None, response: bool) -> str | None:
    try:
        compile_condition(condition, response)
    except ValueError as exc:
        return str(exc)
    return None


def _quoted(value: Any) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _to_text(node: dict[str, Any]) -> str:
    kind = node["type"]
    if kind == "not":
        inner = _to_text(node["child"])
        return f"not ({inner})" if node["child"]["type"] in ("and", "or") else f"not {inner}"
    if kind in ("and", "or"):
        values = [child.get("value") for child in node["children"]]
        if kind == "or" and all(isinstance(value, str) for value in values) and len(
            {(child["type"], child.get("field"), child.get("op")) for child in node["children"]}
        ) == 1 and node["children"][0]["op"] == "=":
            return f"{node['children'][0]['field']} in [{', '.join(map(_quoted, values))}]"
        return f" {kind} ".join(
            f"({_to_text(child)})" if child["type"] in ("and", "or") and child["type"] != kind else _to_text(child)
            for child in node["children"]
        )
    field = node["field"]
    if field == "dst.ip":
        raise ValueError("not a field of the current syntax")
    if field in _HTTPS:
        return "http.request.tls"
    if kind == "exists":
        return f"{field} exists"
    op, value = node["op"], node["value"]
    if field in _STATUS:
        span = _OLD_STATUS_RANGE.fullmatch(str(value))
        name = "http.response.status_code"
        return f"{name} >= {span[1]} and {name} <= {span[2]}" if span else f"{name} {op} {value}"
    if op == "in_net":
        op = "="
    if field.lower() == 'http.request.headers["host"]':
        # Upper and lower case make no difference in a host.
        exact = re.fullmatch(r"\(\?i\)\^((?:[\w-]|\\\.)+)\$", str(value), re.A) if op == "~" else None
        if exact:
            op, value = "=", exact[1].replace("\\.", ".")
        field = "http.host"
    return f"{field} {op} {_quoted(value)}"


def current_syntax(condition: str | None) -> str | None:
    """The condition as the page shows it. One from before is written in the
    current syntax, or None if that does not have the same."""
    text = _text(condition)
    if not text:
        return None
    try:
        parse_expression(text)
        return text
    except ValueError:
        pass
    try:
        written = _to_text(_parse(text))
        parse_expression(written)
    except (ValueError, KeyError):
        return None
    return written


# What Angie writes itself, to say where the response ends.
_FRAMING = {"content-length", "transfer-encoding", "connection"}
HEADER_NAME = re.compile(r"[A-Za-z0-9_-]+", re.A)


def name_problem(header: str | None, response: bool) -> str | None:
    if not HEADER_NAME.fullmatch(header or ""):
        return "The name of a header has only letters, digits, - and _."
    if header.lower() in _FRAMING - (set() if response else {"connection"}):
        return f"The gateway sets {header} itself. Another value would break the connection."
    return None


def value_problem(action: str | None, value: str | None) -> str | None:
    if action == "del":
        return None
    if not (value or "").strip():
        return "Enter a value. To take the header away, choose Remove."
    if re.search(r"[\x00-\x1f\x7f]", value):
        return "A value cannot have line breaks or other control characters."
    if "%[" in value:
        return "A HAProxy expression such as %[src] does not work with Angie. It would be sent as it is."
    return None


def cookie_problem(header: str | None, action: str | None, condition: str | None, response: bool) -> str | None:
    if response and (header or "").lower() == "set-cookie" and action != "add" and _text(condition):
        # A variable has all cookies in one line, which browsers would take for a single one.
        return "Cookies can only be replaced or removed for whole backends, without a condition."
    return None


def rule_problem(rule: Any, response: bool) -> str | None:
    return (
        name_problem(rule.header, response)
        or value_problem(rule.action, rule.value)
        or condition_error(rule.condition, response)
        or cookie_problem(rule.header, rule.action, rule.condition, response)
    )


def in_order(rules):
    """The order in which the gateway goes through the rules. Of two that set the
    same header the later one wins: one for some backends over one for all, then
    one with a condition over one without, then the newer one."""
    return sorted(rules, key=lambda rule: (
        bool(rule.backend_ids or getattr(rule, "backend_id", None)), bool((rule.condition or "").strip()), rule.id,
    ))
