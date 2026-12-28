"""Checks of signatures that somebody wrote.

The engine skips a line that it does not know, and loads a pattern that it
cannot read, but that one never matches. Without a word, the signature is not there.
"""

import os
import re
from collections.abc import Collection
from functools import lru_cache
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session, object_session

if TYPE_CHECKING:
    from ..models.waf import WafRule

_DIRECTIVES = frozenset({
    "include", "secaction", "seccollectiontimeout", "seccomponentsignature", "secdefaultaction", "secmarker",
    "secrequestbodyaccess", "secrequestbodylimit", "secrequestbodylimitaction", "secresponsebodyaccess",
    "secresponsebodylimit", "secresponsebodylimitaction", "secresponsebodymimetype", "secresponsebodymimetypesclear",
    "secrule", "secruleengine", "secruleremovebyid", "secruleremovebymsg", "secruleremovebytag",
    "secruleupdateactionbyid", "secruleupdatetargetbyid", "secruleupdatetargetbymsg", "secruleupdatetargetbytag",
    "secunicodemapfile",
})
_TOKEN = re.compile(r'"((?:\\.|[^"\\])*)"|(\S+)', re.DOTALL)
_ACTION = re.compile(r"(?:'(?:\\.|[^'\\])*'|[^,'])+")

# What the engine certainly cannot do. Everything else is left to it: a guess
# would refuse signatures that work, such as some of the CRS.
_ESCAPE = re.compile(r"\\(?:[xuUpP]\{[^}]*\}|[^1-9])", re.DOTALL)
_CLASS = re.compile(r"\[\^?\]?(?:\[:\^?\w+:\]|[^\]])*\]")
_NEVER = (
    (re.compile(r"\(\?<?[=!]"), "it cannot look ahead or behind, as with (?=…) or (?!…)"),
    (re.compile(r"\(\?>"), "it does not know (?>…)"),
    (re.compile(r"\\[1-9]"), "it cannot refer back to a group, as with \\1"),
    (re.compile(r"\{(?!\d+(?:,\d*)?\}|,\d+\})"), "write \\{ for a {"),
)


def _lines(text: str) -> list[str]:
    joined = re.sub(r"\\[ \t]*\r?\n[ \t]*", "", text)
    return [line for one in joined.splitlines() if (line := one.strip()) and not line.startswith("#")]


def has_signatures(text: str) -> bool:
    return any(line.split(None, 1)[0].lower() in ("secrule", "secaction") for line in _lines(text))


def _pattern_problem(pattern: str) -> str | None:
    rest = _CLASS.sub("a", _ESCAPE.sub("a", pattern))
    return next((why for rx, why in _NEVER if rx.search(rest)), None)


CRS_PHASES = frozenset("12345")
_PHASES = {"request": "2", "response": "4", "logging": "5"}


def _actions(text: str) -> list[str]:
    return [a.strip().lower() for a in _ACTION.findall(text)]


def _phase(actions: list[str]) -> str:
    named = next((a.partition(":")[2].strip("'") for a in actions if a.startswith("phase:")), "2")
    return _PHASES.get(named, named)


def default_phases(text: str) -> frozenset[str]:
    """The phases for which this says what `block` does."""
    lines = [line.split(None, 1) for line in _lines(text)]
    return frozenset(_phase(_actions(rest[0].strip('"'))) for name, *rest in lines if rest and name.lower() == "secdefaultaction")


def crs_only_adds(db: Session) -> frozenset[str]:
    """The phases in which `block` is no more than a remark beside the CRS in
    use. Older versions leave out those of the response."""
    from .crs_downloader import crs_setup

    setup = crs_setup(db)
    return CRS_PHASES if setup is None else default_phases(setup) | {"1", "2"}


def signature_problem(text: str | None, only_adds: Collection[str] = ()) -> str | None:
    """Why one of these signatures would do nothing. ``only_adds``: see crs_only_adds."""
    remarks = set(only_adds)
    for line in _lines(text or ""):
        name, *rest = line.split(None, 1)
        if name.lower() not in _DIRECTIVES:
            return f"The WAF does not know “{name[:60]}”, and leaves out that line"
        tokens = [quoted or plain for quoted, plain in _TOKEN.findall(rest[0] if rest else "")]
        if name.lower() == "secdefaultaction" and tokens:
            # From here on, the signatures say themselves what it does.
            default = _actions(tokens[0])
            if any(a.partition(":")[0] in ("deny", "drop", "redirect") for a in default):
                remarks.discard(_phase(default))
        if name.lower() != "secrule":
            continue
        operator = (tokens[1] if len(tokens) > 1 else "").strip().removeprefix("!").strip()
        if operator.startswith("@rx ") or not operator.startswith("@"):
            pattern = operator.removeprefix("@rx ").strip()
            # The engine puts something else in place of %{…} first.
            if "%{" not in pattern and (why := _pattern_problem(pattern)):
                return f"The pattern “{pattern[:80]}” never matches in the WAF: {why}"
        actions = _actions(tokens[2] if len(tokens) > 2 else "")
        # The CRS looks at the score in the phases 2 and 4, before what is added to it there.
        phase, counts = _phase(actions), any(a.startswith("setvar:") and "anomaly_score" in a for a in actions)
        if "block" in actions and phase in remarks and not (counts and phase in ("1", "3")):
            return "Next to the OWASP CRS, a signature with “block” refuses nothing. Use “deny”"
    return None


@lru_cache(maxsize=64)
def _file_problem(path: str, _changed: int, only_adds: frozenset[str]) -> str | None:
    with open(path, encoding="utf-8", errors="replace") as f:
        return signature_problem(f.read(), only_adds)


def _is_beside_crs(db: Session, policy: WafRule) -> bool:
    """Whether a listener has the policy and the CRS, which can be from another one."""
    from .waf_directives import _CRS_NAMES, waf_rule_index

    if policy.rule_set in _CRS_NAMES:
        return True
    index = waf_rule_index(db)
    return any(
        policy in rules and any(r.rule_set in _CRS_NAMES for r in rules)
        for rules in map(index.rules_for, index.defaults)
    )


def policy_signature_problem(policy: WafRule) -> str | None:
    """Why one of the signatures that a policy brings with it does nothing."""
    from .rule_set_downloader import rule_file

    db = object_session(policy)
    if db is None or not (policy.sec_rules or policy.rule_set == "remote"):
        return None
    only_adds = crs_only_adds(db) if _is_beside_crs(db, policy) else frozenset()
    if problem := signature_problem(policy.sec_rules, only_adds):
        return problem
    path = rule_file(policy) if policy.rule_set == "remote" else None
    try:
        return _file_problem(path, os.stat(path).st_mtime_ns, only_adds) if path else None
    except OSError:
        return None
