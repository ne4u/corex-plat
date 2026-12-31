"""What a HAProxy frontend decides about a request: which paths coreX answers
itself, redirects, rewrites, the backend, header rules and error pages.

services/angie.py is the reference for all of them: a rule means the same with
either proxy. The policy agent is asked before any `http-request` rule, and has
to know what comes out. So everything is decided in `tcp-request content` rules
and kept in variables; the `http-request` rules after the agent only act on them.

    txn.cx_host      host of the request, lowercase and without a port
    txn.cx_uri       path and query string as the visitor sent them
    txn.cx_path      decoded path, after the rewrites
    txn.cx_sent      the same path, encoded
    txn.cx_query     query string, after the rewrites
    txn.cx_own       set if coreX answers the request itself, and how
    txn.cx_redirect  ID of the redirect rule that applies
    txn.backend_id   ID of the backend that gets the request
"""

from __future__ import annotations

import itertools
import logging
import re
import string
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import quote

from sqlalchemy.orm import Session

from app.models.proxy import Backend, BackendRule, Listener
from app.services.emit_helpers import _matches_listener, _safe_token
from app.services.haproxy_expr import fill_redirect_target, fill_rewrite_target
from app.services.haproxy_syntax import (
    NEEDS_ENCODING,
    Acls,
    arg,
    call,
    group_numbers,
    html_escaped,
    literal,
    matched_group,
    path_encoded,
    payload,
)
from app.services.header_rules import (
    Check,
    Group,
    compile_condition,
    cookie_problem,
    in_order,
    name_problem,
)

logger = logging.getLogger(__name__)

OWN = "{ var(txn.cx_own) -m found }"
_WITH_QUERY = "{ var(txn.cx_query) -m len gt 0 }"


class Frontend:
    """The lines of one `frontend` section, by when HAProxy looks at them."""

    def __init__(self, listener: Listener, backends: list[Backend]) -> None:
        self.listener = listener
        self.backends = backends  # that it can route to
        self.acl = Acls()
        self.early: list[str] = []  # before the policy agent is asked
        self.late: list[str] = []  # after it
        self.answers: list[str] = []  # on every response, also redirects and errors
        self.policies: set[str] = set()  # variables with a CSP of a header rule
        self._saved: dict[Any, str] = {}

    def decide(self, action: str, *conditions: str) -> None:
        line = f"    tcp-request content {action}"
        self.early.append(" ".join([line, *(["if", *conditions] if conditions else [])]))

    def act(self, action: str, *conditions: str) -> None:
        line = f"    http-request {action}"
        self.late.append(" ".join([line, *(["if", *conditions] if conditions else [])]))

    def answer(self, action: str, *conditions: str) -> None:
        line = f"    http-after-response {action}"
        self.answers.append(" ".join([line, *(["if", *conditions] if conditions else [])]))

    def owns(self, how: str) -> str:
        """The request is one that coreX answers itself in this way."""
        return self.acl("var(txn.cx_own) -m str", [how])

    def once(self, action: str, *conditions: str) -> None:
        """Like `decide`, for something that several rules need."""
        if (action, conditions) not in self._saved:
            self._saved[(action, conditions)] = action
            self.decide(action, *conditions)

    def remembered(self, check: Check) -> str:
        """An ACL for the response, about the request."""
        if check not in self._saved:
            var = f"txn.cx_was_{len(self._saved) + 1}"
            for term in condition_terms(check, lambda c: check_acls(c, self.acl)):
                self.decide(f"set-var({var}) bool(1)", *term)
            self._saved[check] = self.acl(f"var({var}) -m bool")
        return self._saved[check]


# ---------------------------------------------------------------------------
# Backend rules
# ---------------------------------------------------------------------------

_MATCHES = {"beg": "-m beg", "end": "-m end", "sub": "-m sub", "eq": "-m str", "reg": "-m reg", "len": "-m len"}


def _condition_acl(cond: dict, acl: Acls) -> str:
    from app.services.angie import _RULE_CI_TYPES, _needs_host_header, _operator_regex, _source_network

    if network := _source_network(cond):
        return acl("src", [network])
    kind = cond.get("condition_type") or "path"
    operator = cond.get("operator") or "beg"
    name = str(cond.get("condition_name") or "")
    fetch = {
        "path": "var(txn.cx_path)",
        "host": "req.hdr(host)" if _needs_host_header(cond) else "var(txn.cx_host)",
        "src": "src",
        "cookie": call("req.cook", name),
        "url_param": call("url_param", name),
    }.get(kind) or call("req.fhdr", name)
    if operator == "found":
        if kind in ("path", "src"):
            return "TRUE"  # HAProxy's own ACL: every request has them
        return acl(f"{arg(fetch)} -m found" if kind in ("cookie", "url_param") else f"{arg(fetch)} -m len gt 0")
    value = str(cond.get("value") or "")
    if operator == "dir":
        operator, value = "reg", _operator_regex(cond)
    if operator not in _MATCHES:
        raise ValueError(f"unsupported backend-rule operator '{operator}'")
    any_case = " -i" if kind in _RULE_CI_TYPES and operator != "len" else ""
    return acl(f"{arg(fetch)} {_MATCHES[operator]}{any_case}", [value])


def routing_condition(conds: list[dict], acl: Acls) -> str:
    """The conditions of a backend rule. In HAProxy, too, AND binds tighter than OR."""
    words = [_condition_acl(conds[0], acl)]
    for cond in conds[1:]:
        words += ["or"] if cond.get("join") == "or" else []
        words.append(_condition_acl(cond, acl))
    return " ".join(words)


def emit_routing(
    front: Frontend, default: Backend | None, rules: list[tuple[BackendRule, list[dict]]],
) -> None:
    front.decide(f"set-var(txn.backend_id) str({default.id if default else 0})")
    # The first rule that matches decides, so it comes last here.
    for rule, conds in reversed(rules):
        condition = routing_condition(conds, front.acl)
        front.decide(f"set-var(txn.backend_id) str({rule.backend_id})", condition)


# ---------------------------------------------------------------------------
# Targets of redirects and rewrites
# ---------------------------------------------------------------------------

_VARIABLE_RE = re.compile(r"\$(?:\{(\w+)\}|([1-9])|([A-Za-z_]\w*))", re.ASCII)
_HOST_AS_SENT = "${host}${is_request_port}${request_port}"
_VARIABLES = {
    "cx_raw_path": "path",
    "request_uri": "var(txn.cx_uri)",
    "host": "var(txn.cx_host)",
    "server_name": "var(txn.cx_host)",
    "http_host": "req.hdr(host)",
    "request_port": "req.hdr(host),port_only",
    "scheme": "ssl_fc,iif(https,http)",
    "cx_scheme": "var(txn.scheme)",
    "https": "ssl_fc,iif(on,)",
    "remote_addr": "src",
    "remote_port": "src_port",
    "server_addr": "dst",
    "server_port": "dst_port",
    "hostname": "hostname",
    "request_method": "var(txn.cx_method)",
    "request_id": "unique-id",
}
# In the text of a target, only what cannot be in a URL is encoded.
_IN_URLS = string.punctuation


def request_variable(name: str, rewriting: bool = False) -> str | None:
    """The expression for one of Angie's variables, None if there is none."""
    if name in ("uri", "document_uri"):
        return "var(txn.cx_sent)" if rewriting else "path"
    if name in ("args", "query_string"):
        return "var(txn.cx_query)" if rewriting else "query"
    if name in _VARIABLES:
        return _VARIABLES[name]
    kind, _, key = name.partition("_")
    if not key:
        return None
    if kind == "http":
        return f"req.fhdr({key.replace('_', '-')})"
    return {"arg": f"url_param({key})", "cookie": f"req.cook({key})"}.get(kind)


def _log_format(
    target: str, regex: str, subject: str, where: str, *, rewriting: bool = False, in_query: bool = False,
) -> tuple[str, list[tuple[str, str, bool]]]:
    """The target as a log-format, and the groups of the regex that it needs:
    (variable, expression, whether it goes into the query string)."""
    names = group_numbers(regex)
    groups: dict[str, tuple[str, str, bool]] = {}
    out: list[str] = []
    at = 0
    in_args = in_query
    for match in _VARIABLE_RE.finditer(target):
        text, at = target[at:match.start()], match.end()
        in_args = in_args or "?" in text
        out.append(literal(quote(text, safe=_IN_URLS)))
        name = match[1] or match[2] or match[3]
        number = int(name) if name.isdigit() else names.get(name)
        if number is not None:
            if number > 9:
                raise ValueError(f"{where}: only the first 9 groups of a regular expression can be used")
            var = f"txn.cx_{'arg' if in_args else 'part'}_{number}"
            groups[var] = (var, matched_group(subject, regex, number), in_args)
            out.append(f"%[var({var})]")
            continue
        expression = request_variable(name, rewriting)
        if expression is None:
            raise ValueError(f"{where}: HAProxy has no variable ${name}")
        out.append(f"%[{expression}]")
    out.append(literal(quote(target[at:], safe=_IN_URLS)))
    return "".join(out), list(groups.values())


def _set_groups(groups: list[tuple[str, str, bool]], add: Callable[..., None], *conditions: str) -> None:
    """The groups come from the decoded path. As they are, `a%3Fb` would lead
    to another page."""
    for var, expression, in_args in groups:
        add(f"set-var({var}) {arg(expression)}", *conditions)
        encoded = f"var({var}),url_enc" if in_args else path_encoded(f"var({var})")
        unsafe = "[^A-Za-z0-9._~-]" if in_args else NEEDS_ENCODING
        add(f"set-var({var}) {arg(encoded)}", *conditions, f"{{ var({var}) -m reg {arg(unsafe)} }}")


# ---------------------------------------------------------------------------
# Redirects and rewrites
# ---------------------------------------------------------------------------

REDIRECT_CODES = (301, 302, 303, 307, 308)


def _one_line(value: str | None) -> str:
    return re.sub(r"[\r\n\0]", "", str(value or ""))


def emit_redirects(front: Frontend, db: Session, page_max: int) -> None:
    """The first redirect that matches applies. The agent is told, and asked:
    a redirect must not get past a rate limit or a security rule."""
    from app.models.logging import CustomErrorPage
    from app.models.routing import Redirect

    leading: list[int] = []  # to another address, and not to a page
    for r in db.query(Redirect).order_by(Redirect.priority, Redirect.id).all():
        source = _one_line(r.source)
        if not source or not _matches_listener(r, front.listener):
            continue
        chosen = f"{{ var(txn.cx_redirect) -m int {r.id} }}"
        actions: list[tuple[str, ...]] = []
        if r.error_page_id:
            page = db.get(CustomErrorPage, r.error_page_id)
            if not page:
                continue
            from app.services.angie import _page_values

            text = page_payload(page, front.listener, page_max, _page_values(r.error_page_query))
            if text is None:
                continue
            code = page.code if 200 <= page.code <= 599 else 200
            actions.append((f"return status {code} content-type {page_type(page)} lf-string {text}", chosen))
        else:
            target = fill_redirect_target(_one_line(r.target))[0].replace(_HOST_AS_SENT, "${http_host}")
            if not target:
                continue
            leading.append(r.id)
            if r.preserve_query:
                # After the target's own query string, and before its #part.
                url, hash_, part = target.partition("#")
                joint = "&" if "?" in url else "?"
                front.once(f"set-var-fmt(txn.cx_{'more' if joint == '&' else 'with'}_query) {arg(joint + '%[query]')}",
                           "{ query -m len gt 0 }")
            regex = source if r.type == "regex" else ""
            where = f"redirect '{r.name}'"
            if r.preserve_query:
                before, groups = _log_format(url, regex, "var(txn.cx_path)", where)
                after, more = _log_format(hash_ + part, regex, "var(txn.cx_path)", where)
                groups += [group for group in more if group not in groups]
                location = f"{before}%[var(txn.cx_{'more' if joint == '&' else 'with'}_query)]{after}"
            else:
                location, groups = _log_format(target, regex, "var(txn.cx_path)", where)
            _set_groups(groups, lambda *action: actions.append(action), chosen)
            code = r.code if r.code in REDIRECT_CODES else 302
            actions.append((f"redirect location {arg(location)} code {code}", chosen))
        test = front.acl(f"var(txn.cx_path) -m {'reg' if r.type == 'regex' else 'beg'}", [source])
        front.decide(f"set-var(txn.cx_redirect) int({r.id})", f"!{OWN}", "!{ var(txn.cx_redirect) -m found }", test)
        for action in actions:
            front.act(*action)
    if leading:
        front.decide("set-var(txn.cx_redirected) str(rule)", front.acl("var(txn.cx_redirect) -m int", leading))
    if any("set-var(txn.cx_redirect) " in line for line in front.early):
        front.decide("set-var(txn.cx_own) str(redirect)", "{ var(txn.cx_redirect) -m found }")


def emit_rewrites(front: Frontend, db: Session) -> None:
    """path/both: the target replaces the whole path where the pattern matches,
    also if it matches only a part of it. query/both: the target replaces the
    query string where the pattern matches both the path and the query string."""
    from app.models.routing import Rewrite

    first = True
    for rw in db.query(Rewrite).order_by(Rewrite.priority, Rewrite.id).all():
        source = _one_line(rw.source_regex)
        # `\1` is from old versions.
        target = re.sub(r"\\(\d)", r"$\1", _one_line(rw.target)).replace(_HOST_AS_SENT, "${http_host}")
        if not source or not target or not _matches_listener(rw, front.listener):
            continue
        where = f"rewrite '{rw.name}'"
        if re.match(r"https?://|\$\{?scheme\b", target, re.I):
            logger.warning("%s is left out: its target is another site, which takes a redirect", where)
            continue
        if first:
            front.decide("set-var(txn.cx_sent) path")
            front.decide("set-var(txn.cx_query) query")
            first = False
        chosen = f"{{ var(txn.cx_rewrite) -m int {rw.id} }}"
        tests = [front.acl("var(txn.cx_path) -m reg", [source])]
        if rw.host_match:
            host = re.sub(r":\d+$", "", _one_line(rw.host_match).strip().lower())
            tests.append(front.acl("var(txn.cx_host) -m str", [host]))
        front.decide(f"set-var(txn.cx_rewrite) int({rw.id})", f"!{OWN}", *tests)

        # The query string first: it depends on the path before the rewrite.
        if rw.type in ("query", "both"):
            new_query, groups = _log_format(
                fill_rewrite_target(target, "query")[0], source, "var(txn.cx_query)", where,
                rewriting=True, in_query=True)
            matches = front.acl("var(txn.cx_query) -m reg", [source])
            front.decide(f"set-var(txn.cx_rewrite_query) int({rw.id})", chosen, matches)
            _set_groups(groups, front.decide, f"{{ var(txn.cx_rewrite_query) -m int {rw.id} }}")
            front.decide(f"set-var-fmt(txn.cx_query) {arg(new_query)}",
                         f"{{ var(txn.cx_rewrite_query) -m int {rw.id} }}")
        if rw.type in ("path", "both"):
            new_path, question_mark, new_args = fill_rewrite_target(target, "path")[0].partition("?")
            path, groups = _log_format(new_path, source, "var(txn.cx_path)", where, rewriting=True)
            if question_mark:
                args, more = _log_format(
                    new_args, source, "var(txn.cx_path)", where, rewriting=True, in_query=True)
                groups += more
            _set_groups(groups, front.decide, chosen)
            if question_mark:
                # What the visitor sent stays behind the new one, unless the
                # target ends with a question mark.
                kept = f"{args}&%[var(txn.cx_query)]" if new_args else "%[var(txn.cx_query)]"
                if new_args.endswith("?") or not new_args:
                    front.decide(f"set-var-fmt(txn.cx_query) {arg(args.removesuffix('?'))}", chosen)
                else:
                    front.decide("set-var(txn.cx_had_query) bool(1)", chosen, _WITH_QUERY)
                    front.decide(f"set-var-fmt(txn.cx_query) {arg(kept)}", chosen, "{ var(txn.cx_had_query) -m bool }")
                    front.decide(f"set-var-fmt(txn.cx_query) {arg(args)}", chosen, "!{ var(txn.cx_had_query) -m bool }")
            front.decide(f"set-var-fmt(txn.cx_sent) {arg(path)}", chosen)
            front.decide("set-var(txn.cx_path) var(txn.cx_sent),url_dec", chosen)
    if not first:
        rewritten = "{ var(txn.cx_rewrite) -m found }"
        front.act("set-pathq '%[var(txn.cx_sent)]?%[var(txn.cx_query)]'", rewritten, _WITH_QUERY)
        front.act("set-pathq '%[var(txn.cx_sent)]'", rewritten, f"!{_WITH_QUERY}")


# ---------------------------------------------------------------------------
# Header rules
# ---------------------------------------------------------------------------

_SOURCES = {
    "$request_method": "var(txn.cx_method)",
    "$uri": "var(txn.cx_path)",
    "$request_uri": "var(txn.cx_uri)",
    "$args": "query",
    "$host": "var(txn.cx_host)",
    "$http_host": "req.hdr(host)",
    "$cx_scheme": "var(txn.scheme)",
    "$remote_addr": "src",
    "$server_addr": "dst",
    "$status": "status",
}
# Longer conditions are not written out. Nobody can read them, either.
_MOST_TERMS = 200


def _source_fetch(source: str) -> str:
    if source in _SOURCES:
        return _SOURCES[source]
    if source.startswith("$sent_http_"):
        return f"res.fhdr({source.removeprefix('$sent_http_').replace('_', '-')})"
    return request_variable(source.removeprefix("$")) or "always_false"


def is_about_response(check: Check) -> bool:
    return check.source == "$status" or check.source.startswith("$sent_http_")


def check_acls(check: Check, acl: Acls) -> list[str]:
    """ACLs of which one is enough. The keys are those of Angie's `map`."""
    fetch = _source_fetch(check.source)
    if check.networks:
        return [acl(fetch, check.keys)]
    kinds: dict[str, list[str]] = {}
    out: list[str] = []
    for key in check.keys:
        if key == "":
            # Also without the header: its ACL cannot match then.
            out.append("!" + acl(f"{fetch} -m len gt 0"))
        elif key.startswith("~*"):
            kinds.setdefault("-m reg -i", []).append(key[2:])
        elif key.startswith("~"):
            kinds.setdefault("-m reg", []).append(key[1:])
        else:
            kinds.setdefault("-m str", []).append(key)
    return [*out, *(acl(f"{fetch} {how}", values) for how, values in kinds.items())]


def _negated(name: str) -> str:
    return name[1:] if name.startswith("!") else f"!{name}"


def condition_terms(
    node: Check | Group, acls: Callable[[Check], list[str]], negate: bool = False,
) -> list[list[str]]:
    """The condition as HAProxy has it: one of the lists has to be met as a whole."""
    negate ^= node.negated
    if isinstance(node, Check):
        found = acls(node)
        return [[_negated(name) for name in found]] if negate else [[name] for name in found]
    parts = [condition_terms(part, acls, negate) for part in node.parts]
    if node.any != negate:
        return [term for part in parts for term in part]
    size = 1
    for part in parts:
        size *= len(part)
    if size > _MOST_TERMS:
        raise ValueError("The condition is too long for HAProxy. Use several rules.")
    return [list(itertools.chain.from_iterable(combination)) for combination in itertools.product(*parts)]


def _skipped(kind: str, rule: Any, problem: str) -> str:
    return f"    # {kind}-header '{_safe_token(rule.name)}': " + re.sub(r"[\r\n]+", " ", problem) + " — header skipped"


def _header_action(rule: Any, single: bool = False) -> str:
    if rule.action == "del":
        return f"del-header {rule.header}"
    action = "add-header" if rule.action == "add" and not single else "set-header"
    return f"{action} {rule.header} {arg(literal(rule.value or ''))}"


def _backends_of(rule: Any) -> list[int]:
    return list(rule.backend_ids or []) or ([rule.backend_id] if getattr(rule, "backend_id", None) else [])


def _request_rules(db: Session) -> list[Any]:
    from app.models.routing import RequestHeader

    return in_order(db.query(RequestHeader).all())


def _request_rule_problem(rule: Any) -> str | None:
    try:
        condition = compile_condition(rule.condition, response=False)
        if condition:
            condition_terms(condition, lambda check: check_acls(check, Acls()))
    except ValueError as exc:
        return str(exc)
    return name_problem(rule.header, response=False)


def emit_request_conditions(front: Frontend, db: Session) -> None:
    """The header rules themselves are in the backends. But only here, the
    request is still the one that the visitor sent."""
    here = {backend.id for backend in front.backends}
    for rule in _request_rules(db):
        ids = _backends_of(rule)
        if (ids and not here & set(ids)) or _request_rule_problem(rule):
            continue
        condition = compile_condition(rule.condition, response=False)
        if condition:
            for term in condition_terms(condition, lambda check: check_acls(check, front.acl)):
                front.decide(f"set-var(txn.cx_header_{rule.id}) bool(1)", *term)


def request_header_lines(backend: Backend, db: Session) -> list[str]:
    """The rules for the request headers of one backend."""
    lines: list[str] = []
    for rule in _request_rules(db):
        ids = _backends_of(rule)
        if ids and backend.id not in ids:
            continue
        if problem := _request_rule_problem(rule):
            lines.append(_skipped("request", rule, problem))
            continue
        condition = f" if {{ var(txn.cx_header_{rule.id}) -m bool }}" if (rule.condition or "").strip() else ""
        lines.append(f"    http-request {_header_action(rule)}{condition}")
    return lines


# Header → variable of the policy agent, see `on_response` in its page_protect.rs.
_POLICIES = {"content-security-policy": "csp", "content-security-policy-report-only": "csp_report_only"}


def emit_response_headers(front: Frontend, db: Session) -> None:
    """For every response, also redirects and errors."""
    from app.models.routing import ResponseHeader
    from app.services.angie import _SINGLE_RESPONSE_HEADERS
    from app.services.page_protect import is_page_protect_enabled

    protected = is_page_protect_enabled(db)
    here = {backend.id for backend in front.backends} or {0}
    for rule in in_order(db.query(ResponseHeader).all()):
        if not _matches_listener(rule, front.listener):
            continue
        wanted = here & set(rule.backend_ids or here)
        if not wanted:
            continue
        only = [] if wanted == here else [front.acl("var(txn.backend_id) -m str", sorted(wanted))]
        problem = name_problem(rule.header, response=True) or cookie_problem(
            rule.header, rule.action, rule.condition, response=True)
        terms: list[list[str]] = [[]]
        try:
            condition = compile_condition(rule.condition, response=True)
            if condition and not problem:
                terms = condition_terms(condition, lambda check: (
                    check_acls(check, front.acl) if is_about_response(check) else [front.remembered(check)]))
        except ValueError as exc:
            problem = problem or str(exc)
        if problem:
            front.answers.append(_skipped("response", rule, problem))
            continue
        action = _header_action(rule, single=(rule.header or "").lower() in _SINGLE_RESPONSE_HEADERS)
        when = [*only, *terms[0]]
        if len(terms) > 1:
            # One line for each would add a header several times.
            for term in terms:
                front.answer(f"set-var(txn.cx_answer_{rule.id}) bool(1)", *only, *term)
            when = [f"{{ var(txn.cx_answer_{rule.id}) -m bool }}"]
        front.answer(action, *when)
        policy = _POLICIES.get((rule.header or "").lower())
        if protected and policy:
            # Page Protect replaces the header later, and adds this one to its own.
            front.policies.add(policy)
            before = f"%[var(txn.cx_{policy})], " if action.startswith("add-") else ""
            front.answer(f"unset-var(txn.cx_{policy})" if action.startswith("del-") else
                         f"set-var-fmt(txn.cx_{policy}) {arg(before + literal(rule.value or ''))}", *when)


# ---------------------------------------------------------------------------
# Error pages
# ---------------------------------------------------------------------------

_PAGE_VALUES = {
    "request_id": "unique-id",
    "waf_unique_id": "var(txn.xngin.unique_id)",
    "unique_id": "var(txn.xngin.unique_id)",
    "client_ip": "src",
    "client_port": "src_port",
    "frontend_ip": "dst",
    "frontend_port": "dst_port",
    "method": "var(txn.cx_method)",
    "uri": "var(txn.cx_uri)",
    "path": "var(txn.cx_uri),field(1,?)",
    "query": "var(txn.cx_uri),field(2,?,0)",
    "host": "var(txn.host)",
    "user_agent": "var(txn.cx_agent)",
    "referer": "var(txn.cx_referer)",
    "timestamp": "date,utime('%Y-%m-%dT%H:%M:%S+00:00')",
    "haproxy_server": "srv_name",
    "backend_name": "be_name",
}
_FROM_VISITOR = {"uri", "path", "query", "host", "user_agent", "referer", "method"}
_PAGE_VALUE_RE = re.compile(r"\{\{\s*(\w+)\s*\}\}")

# What HAProxy answers itself. With another code it refuses the configuration.
_ERROR_CODES = frozenset({
    400, 401, 403, 404, 405, 407, 408, 410, 411, 413, 414, 425, 429, 431, 500, 501, 502, 503, 504,
})


def page_type(page: Any) -> str:
    return arg(_safe_token(page.content_type) or "text/html")


def page_payload(page: Any, listener: Listener, largest: int, values: dict[str, str] | None = None) -> str | None:
    """The page as a `lf-string`. It is a part of the configuration, so other
    nodes need no file for it. None: it does not fit in HAProxy's buffer."""
    import html

    from app.services.angie import _safe_name

    content = page.content or ""
    if len(content.encode()) > largest:
        logger.warning("the error page for %s is left out on listener '%s': HAProxy takes %d bytes at most",
                       page.code, listener.name, largest)
        return None
    out: list[str] = []
    at = 0
    for match in _PAGE_VALUE_RE.finditer(content):
        out.append(content[at:match.start()].replace("%", "%%"))
        at, name = match.end(), match[1]
        if values and name in values:
            out.append(html.escape(values[name]).replace("%", "%%"))
        elif name == "frontend_name":
            out.append(_safe_name(listener.name))
        elif name in _PAGE_VALUES:
            expression = _PAGE_VALUES[name]
            out.append(f"%[{html_escaped(expression) if name in _FROM_VISITOR else expression}]")
    out.append(content[at:].replace("%", "%%"))
    return payload("".join(out))


def error_page_lines(listener: Listener, db: Session, largest: int) -> list[str]:
    """One page for each status: one for this listener rather than one for all
    of them, and then the newest. The policy agent has the same ones for the
    requests that it blocks."""
    from app.models.logging import CustomErrorPage

    pages = db.query(CustomErrorPage).order_by(CustomErrorPage.id.desc()).all()
    chosen: dict[int, tuple[Any, str]] = {}
    for page in sorted(pages, key=lambda page: not (page.listener_ids or page.listener_id)):
        if page.code in chosen or page.code not in _ERROR_CODES or not _matches_listener(page, listener):
            continue
        if text := page_payload(page, listener, largest):
            chosen[page.code] = (page, text)
    # Without a server that works, Angie answers 502 and HAProxy 503.
    if 502 in chosen:
        chosen.setdefault(503, chosen[502])
    return [f"    http-error status {code} content-type {page_type(page)} lf-string {text}"
            for code, (page, text) in sorted(chosen.items())]


def reachable(ids: Iterable[int | None], db: Session) -> list[Backend]:
    """The backends with these IDs that exist."""
    found = (db.get(Backend, i) for i in sorted({i for i in ids if i}))
    return [backend for backend in found if backend]
