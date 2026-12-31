"""How values from the database are written into haproxy.cfg.

HAProxy reads a line in up to three steps: words and quotes, then for some
words an expression with arguments and quotes of its own, and for others a
log-format, where `%` has a meaning. Each function here is for one of them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_PLAIN_ARG_RE = re.compile(r"[A-Za-z0-9_.:@%+=,/-]+")
_PLAIN_INNER_RE = re.compile(r"[A-Za-z0-9_.:-]+")

# HAProxy takes 64 words per line.
WORDS_PER_LINE = 50


def _quoted(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def arg(value: object) -> str:
    """One word of a directive, whatever it contains. For words that HAProxy
    takes as they are: a log-format also gives `%` a meaning."""
    text = _CONTROL_RE.sub("", str(value))
    return text if _PLAIN_ARG_RE.fullmatch(text) else _quoted(text)


def call(name: str, *args: object) -> str:
    """A fetch or converter with its arguments, as a part of an expression.
    The word that the expression is in still has to go through `arg`."""
    texts = [_CONTROL_RE.sub("", str(value)) for value in args]
    return f"{name}({','.join(t if _PLAIN_INNER_RE.fullmatch(t) else _quoted(t) for t in texts)})"


def literal(value: object) -> str:
    """Text without a meaning in a log-format. Still has to go through `arg`."""
    return _CONTROL_RE.sub("", str(value)).replace("%", "%%")


def payload(log_format: str) -> str:
    """A log-format over many lines, as one word on one line."""
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", log_format.replace("\r", ""))
    for char, escaped in (("\\", "\\\\"), ('"', '\\"'), ("$", "\\$"), ("\n", "\\n"), ("\t", "\\t")):
        text = text.replace(char, escaped)
    return f'"{text}"'


def html_escaped(expression: str) -> str:
    """The expression, for a place in a HTML page."""
    for char, entity in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ('"', "&quot;"), ("'", "&#39;")):
        expression += "," + call("regsub", char, entity, "g")
    return expression


# What a path may contain as it is. `url_enc` encodes these, too.
_IN_PATHS = "/:@,()+;=&*!$|'"
NEEDS_ENCODING = f"[^A-Za-z0-9._~{re.escape(_IN_PATHS)}-]"


def path_encoded(expression: str) -> str:
    return expression + ",url_enc" + "".join(
        "," + call("regsub", f"%{ord(char):02X}", char, "g") for char in _IN_PATHS)


def matched_group(expression: str, regex: str, number: int) -> str:
    """The part of the value that a group of the regex matched. `regsub` only
    replaces what matched, so here everything else is a part of the match."""
    return f"{expression},{call('regsub', f'^(?s:.*?)(?:{regex})(?s:.*)$', f'{chr(92)}{number}')}"


def group_numbers(regex: str) -> dict[str, int]:
    """The numbers of the named groups of a regex."""
    names: dict[str, int] = {}
    number = 0
    in_class = False
    i = 0
    while i < len(regex):
        char = regex[i]
        if char == "\\":
            i += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
            # A `]` right at the start belongs to the class.
            i += 1 + regex[i + 1:].startswith("^")
            i += regex[i:].startswith("]")
            continue
        elif char == "(":
            named = re.match(r"\(\?P?[<'](\w+)[>']", regex[i:])
            if named or not regex[i + 1:].startswith(("?", "*")):
                number += 1
                if named:
                    names[named[1]] = number
        i += 1
    return names


class Acls:
    """The named ACLs of one section. Values from the database are never written
    into `{ … }`, where one of `}` would end the condition."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self._names: dict[tuple[str, tuple[str, ...]], str] = {}

    def __call__(self, test: str, values: Iterable[object] = ()) -> str:
        """The name of the ACL that has one of these values. `test` is what is
        looked at and how, such as `path -m beg`; the values are quoted here."""
        key = (test, tuple(arg(value) for value in values))
        if key not in self._names:
            self._names[key] = name = f"cx_{len(self._names) + 1}"
            # What starts with a dash would be an option.
            dash = " --" if any(value.startswith("-") for value in key[1]) else ""
            # Lines with the same name are one ACL.
            self.lines += [
                f"    acl {name} {test}{dash} {' '.join(key[1][i:i + WORDS_PER_LINE])}".rstrip()
                for i in range(0, max(1, len(key[1])), WORDS_PER_LINE)
            ]
        return self._names[key]
