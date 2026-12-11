"""Translate HAProxy ACL expressions into the shared expression AST.

``RateLimit.expression`` (``limit_type=advanced``) is authored as a raw
HAProxy ACL condition — the old generator inlined it verbatim into
``acl ratelimit_<name> <expr>``. The policy-agent evaluates the shared
AST instead, so bundle emission translates the condition here.

Supported surface (everything the old docs/tooltips advertised):
  - ``{ ... }`` brace terms, implicit AND between terms, ``!`` negation
  - fetches: ``path``, ``path_beg/path_end/path_reg/path_sub/path_dir``,
    ``url``, ``query``, ``method``, ``hdr*(name)``/``req.hdr*(name)``/
    ``fhdr*(name)`` variants, ``src``, ``url_param(name)``,
    ``http.first_req``
  - match methods: ``-m str|i|beg|end|sub|reg|int``, ``-i`` flag,
    integer comparisons (``gt/ge/lt/le/eq/ne`` spellings and bare ints)

Anything outside that surface returns ``None`` — the caller logs a
warning and emits a ``{"type": "literal", "value": false}`` gate so the
rule never trips (graceful degradation, same spirit as a rejected
``angie -t`` rather than a silently wrong policy).
"""

from __future__ import annotations

import re
from typing import Any


# fetch name → (field, default op for a bare value)
_FETCH_FIELDS: dict[str, tuple[str, str]] = {
    "path": ("http.request.uri.path", "="),
    "url": ("http.request.uri", "="),
    "query": ("http.request.uri.query", "contains"),
    "method": ("http.request.method", "="),
    "src": ("ip.src", "="),
    "dst": ("dst.ip", "="),
    "req.hdr": ('http.request.headers["{a0}"]', "="),
    "fhdr": ('http.request.headers["{a0}"]', "="),
    "hdr": ('http.request.headers["{a0}"]', "="),
    "http.req.method": ("http.request.method", "="),
    "http.request.method": ("http.request.method", "="),
    "http.request.uri": ("http.request.uri", "="),
    "http.request.uri.path": ("http.request.uri.path", "="),
    "url_param": ('http.request.uri.query["{a0}"]', "="),
    # response-phase fetches — used by response-header conditions and
    # response-phase SecurityRules (translated for the agent bundle and
    # for nginx `map` condition emission alike).
    "res.hdr": ('http.response.headers["{a0}"]', "="),
    "res.fhdr": ('http.response.headers["{a0}"]', "="),
    "status": ("http.response.status", "="),
    # ssl_fc — bare `{ ssl_fc }` is an existence test ("client came in
    # over TLS"); the agent resolves http.request.tls.enabled.
    "ssl_fc": ("http.request.tls.enabled", "exists"),
}

# suffixed fetch families: path_beg, hdr_reg, ...
_FETCH_SUFFIX = {
    "beg": "starts_with",
    "end": "ends_with",
    "sub": "contains",
    "reg": "~",
    "dir": "contains",
    "dom": "ends_with",
    "len": "int",
}

_FETCH_BASES = {
    "path": "http.request.uri.path",
    "url": "http.request.uri",
    "hdr": 'http.request.headers["{a0}"]',
    "req.hdr": 'http.request.headers["{a0}"]',
    "fhdr": 'http.request.headers["{a0}"]',
}

_MATCH_METHODS = {
    "str": "=",
    "beg": "starts_with",
    "end": "ends_with",
    "sub": "contains",
    "reg": "~",
    "dom": "ends_with",
    "i": "ci_eq",      # case-insensitive exact — mapped to ~ below
    "int": "=",
}

_TOKEN = re.compile(r"""
    !?\{[^{}]*\}            # optional-negated { ... } group
    | "[^"]*"               # quoted string
    | '[^']*'
    | \S+                   # bare token
""", re.VERBOSE)

_ARG_RE = re.compile(r"^([a-z_.]+)\((.*)\)$")


def _tokens(expr: str) -> list[str]:
    return _TOKEN.findall(expr)


def _unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] in "\"'" and tok[-1] == tok[0]:
        return tok[1:-1]
    return tok


def _fetch_field(fetch: str) -> str | None:
    """Resolve a fetch token like ``hdr_beg(X-Api)`` or ``path`` to a
    field name + optional forced op, or None when unknown."""
    m = _ARG_RE.match(fetch)
    base = m.group(1) if m else fetch
    arg = m.group(2).strip() if m else ""

    if base in _FETCH_FIELDS:
        field, _op = _FETCH_FIELDS[base]
        return field.replace("{a0}", arg.lower())

    # suffixed family: path_beg → starts_with on path field
    for suf, _op in _FETCH_SUFFIX.items():
        stem = f"_{suf}"
        if base.endswith(stem):
            root = base[: -len(stem)]
            tpl = _FETCH_BASES.get(root)
            if tpl:
                return tpl.replace("{a0}", arg.lower())
    return None


def _fetch_op(fetch: str) -> str | None:
    """Forced op implied by the fetch suffix (path_beg etc.)."""
    m = _ARG_RE.match(fetch)
    base = m.group(1) if m else fetch
    for suf, op in _FETCH_SUFFIX.items():
        if base.endswith(f"_{suf}"):
            return op
    return None


def _cond(tokens: list[str]) -> dict[str, Any] | None:
    """One condition term: fetch [ -m method ] [ -i ] [ values... ]
    optionally ``!``-prefixed."""
    negated = False
    if tokens and tokens[0] in ("!", "not"):
        negated = True
        tokens = tokens[1:]

    if not tokens:
        return None
    fetch = tokens.pop(0)
    # '!' directly attached: !{ ... } handled by caller; "!foo" here
    if fetch.startswith("!"):
        negated = not negated
        fetch = fetch[1:]

    field = _fetch_field(fetch)
    if field is None:
        return None
    forced_op = _fetch_op(fetch)

    op = forced_op
    ci = False
    values: list[str] = []
    int_cmp: str | None = None
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "-m" and i + 1 < len(tokens):
            mm = tokens[i + 1]
            mapped = _MATCH_METHODS.get(mm)
            if mm == "i":
                ci = True
                op = op or "="
            elif mapped:
                op = mapped
            i += 2
            continue
        if t == "-i":
            ci = True
            i += 1
            continue
        if t == "--":
            i += 1
            continue
        # integer comparators: path_gt 5 / hdr_cnt gt 2
        if t in ("gt", "ge", "lt", "le", "eq", "ne") and i + 1 < len(tokens):
            int_cmp = {"gt": ">", "ge": ">=", "lt": "<", "le": "<=", "eq": "=", "ne": "!="}[t]
            values.append(_unquote(tokens[i + 1]))
            i += 2
            continue
        values.append(_unquote(t))
        i += 1

    if not values:
        # bare fetch = existence check (e.g. `{ hdr(x-foo) }`)
        node: dict[str, Any] = {"type": "exists", "field": field}
        if negated:
            node["negated"] = True
        return node

    if len(values) > 1:
        children = []
        for v in values:
            children.append(_compare_node(field, op, v, ci, int_cmp))
            if children[-1] is None:
                return None
        node = {"type": "or", "children": children}
    else:
        node = _compare_node(field, op, values[0], ci, int_cmp)
        if node is None:
            return None

    if negated:
        node = {"type": "not", "child": node}
    return node


def _compare_node(field: str, op: str | None, value: str, ci: bool, int_cmp: str | None) -> dict[str, Any] | None:
    if int_cmp:
        try:
            return {"type": "compare", "field": field, "op": int_cmp, "value": int(value)}
        except ValueError:
            return None
    op = op or "="
    if ci:
        if op == "=":
            return {"type": "compare", "field": field, "op": "~", "value": f"(?i)^{re.escape(value)}$"}
        if op == "~":
            return {"type": "compare", "field": field, "op": "~", "value": f"(?i){value}"}
        # other ops + -i: fall back to regex containment of the literal
        return {"type": "compare", "field": field, "op": "~", "value": f"(?i){re.escape(value)}"}
    try:
        val: Any = int(value)
    except ValueError:
        val = value
    # ip.src against a CIDR literal is a network-membership test in
    # HAProxy, not a string equality.
    if field == "ip.src" and op == "=" and isinstance(val, str) and "/" in val:
        return {"type": "compare", "field": field, "op": "in_net", "value": val}
    return {"type": "compare", "field": field, "op": op, "value": val}


def haproxy_acl_to_ast(expr: str | None) -> dict[str, Any] | None:
    """HAProxy ACL condition → shared AST, or ``None`` when untranslatable."""
    if not expr or not expr.strip():
        return None
    expr = expr.strip()
    terms = _tokens(expr)
    if not terms:
        return None

    # No braces anywhere: the expression is an ACL-definition-style
    # single condition spec (`acl NAME path_beg /api`) — parse the
    # whole token stream as one condition.
    if "{" not in expr:
        return _cond(terms)

    children: list[dict[str, Any]] = []
    for term in terms:
        neg = False
        inner = term
        if inner.startswith("!"):
            neg = True
            inner = inner[1:]
        if inner.startswith("{") and inner.endswith("}"):
            inner = inner[1:-1]
        node = _cond(_tokens(inner))
        if node is None:
            return None
        if neg:
            node = {"type": "not", "child": node}
        children.append(node)

    if not children:
        return None
    if len(children) == 1:
        return children[0]
    return {"type": "and", "children": children}
