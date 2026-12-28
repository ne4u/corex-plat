"""Checks of signatures that somebody wrote.

The engine skips a line that it does not know, and loads a pattern that it
cannot read, but that one never matches. Without a word, the signature is not there.
"""

import os
import re
from functools import lru_cache
from typing import Any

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


def _only_adds(actions: list[str]) -> bool:
    """Whether `block` is no more than a remark in this list. The CRS looks at
    the score in the phases 2 and 4, before what was added to it there."""
    phase = next((a.partition(":")[2].strip("'") for a in actions if a.startswith("phase:")), "2")
    counts = any(a.startswith("setvar:") and "anomaly_score" in a for a in actions)
    return "block" in actions and not (counts and phase in ("1", "3", "response_headers"))


def signature_problem(text: str | None, beside_crs: bool = False) -> str | None:
    """Why one of these signatures would do nothing."""
    for line in _lines(text or ""):
        name, *rest = line.split(None, 1)
        if name.lower() not in _DIRECTIVES:
            return f"The WAF does not know “{name[:60]}”, and leaves out that line"
        if name.lower() != "secrule":
            continue
        tokens = [quoted or plain for quoted, plain in _TOKEN.findall(rest[0] if rest else "")]
        operator = (tokens[1] if len(tokens) > 1 else "").strip().removeprefix("!").strip()
        if operator.startswith("@rx ") or not operator.startswith("@"):
            pattern = operator.removeprefix("@rx ").strip()
            # The engine puts something else in place of %{…} first.
            if "%{" not in pattern and (why := _pattern_problem(pattern)):
                return f"The pattern “{pattern[:80]}” never matches in the WAF: {why}"
        actions = [a.strip().lower() for a in _ACTION.findall(tokens[2] if len(tokens) > 2 else "")]
        if beside_crs and _only_adds(actions):
            return "Next to the OWASP CRS, a signature with “block” refuses nothing. Use “deny”"
    return None


@lru_cache(maxsize=64)
def _file_problem(path: str, _changed: int) -> str | None:
    with open(path, encoding="utf-8", errors="replace") as f:
        return signature_problem(f.read())


def policy_signature_problem(policy: Any) -> str | None:
    """Why one of the signatures that a policy brings with it does nothing."""
    from .rule_set_downloader import rule_file

    if problem := signature_problem(policy.sec_rules, beside_crs=policy.rule_set == "crs"):
        return problem
    path = rule_file(policy) if policy.rule_set == "remote" else None
    try:
        return _file_problem(path, os.stat(path).st_mtime_ns) if path else None
    except OSError:
        return None
