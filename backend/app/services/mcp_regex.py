"""Shared validation for custom MCP scanner regular expressions.

The control plane writes rules in Python, but the production data plane compiles
them with Rust's `regex` crate. Keep the compatibility validation in one service
module so both the API save path and bundle generation reject rules that would
otherwise make the gateway retain a stale last-known-good configuration.
"""

import re
import warnings

# Rust `regex` crate does not support these features. Patterns using them are
# rejected so custom DLP/guardrail rules behave identically in the Rust gateway.
_RUST_UNSUPPORTED = [
    (re.compile(r"\(\?P\s*=\w+\)"), "named backreferences (?P=name) are not supported by Rust's regex engine"),
    (re.compile(r"\\[1-9]"), "numeric backreferences (\\1-\\9) are not supported by Rust's regex engine"),
    (re.compile(r"\\g<"), "backreference groups (\\g<...>) are not supported by Rust's regex engine"),
    (re.compile(r"\\Z"), "Python's \\Z end anchor is not supported by Rust's regex engine (use \\z)"),
    (re.compile(r"\\N\\{"), "Unicode character-name escapes (\\N{...}) are not supported by Rust's regex engine"),
    (re.compile(r"\(\?\("), "conditional groups (?(id)yes|no) are not supported by Rust's regex engine"),
    (re.compile(r"\(\?#"), "inline comments (?#...) are not supported by Rust's regex engine"),
    (re.compile(r"\(\?[a-zA-Z]*[aL][a-zA-Z]*[):]"), "Python re.ASCII/re.LOCALE inline flags are not supported by Rust's regex engine"),
    (re.compile(r"\(\?<="), "lookbehind (?<=...) is not supported by Rust's regex engine"),
    (re.compile(r"\(\?<!"), "negative lookbehind (?<!...) is not supported by Rust's regex engine"),
    (re.compile(r"\(\?="), "lookahead (?=...) is not supported by Rust's regex engine"),
    (re.compile(r"\(\?!"), "negative lookahead (?!...) is not supported by Rust's regex engine"),
    (re.compile(r"\(\?>"), "atomic groups (?>...) are not supported by Rust's regex engine"),
    (re.compile(r"(?<!\\)(?:\\\\)*\\0"), "octal escapes (\\0) are not supported by Rust's regex engine (use \\x00)"),
    (re.compile(r"[*+?]\+"), "possessive quantifiers (*+, ++, ?+) are not supported by Rust's regex engine"),
]

# Text that Python reads as such, and Rust as the start of something else.
_ESCAPE = re.compile(r"\\(?:[xuU]\{[^}]*\}|[pP]\{[^}]*\}|.)", re.DOTALL)
_CLASS = re.compile(r"\[\^?\]?(?:\[:\^?\w+:\]|[^\]])*\]")
_LITERAL_BRACE = re.compile(r"\{(?!\d+(?:,\d*)?\})")

# What Rust accepts and Python does not, with something that Python reads alike.
_RUST_ONLY = [
    (re.compile(r"\\[pP](?:\{[^}]*\}|\w)"), r"\\w"),
    (re.compile(r"\\[xuU]\{[0-9A-Fa-f]+\}"), "x"),
    (re.compile(r"\\z"), r"\\Z"),
    (re.compile(r"\(\?<(?=[A-Za-z_])"), "(?P<"),
    (re.compile(r"\(\?[imsUuRx]*(?:-[imsUuRx]+)?\)"), ""),
    (re.compile(r"\(\?[imsUuRx]*(?:-[imsUuRx]+)?:"), "(?:"),
]


def _only_python(pattern: str) -> str | None:
    """Why Rust refuses brackets that Python takes as text."""
    rest = _ESCAPE.sub("", pattern)
    for found in _CLASS.findall(rest):
        if "[" in re.sub(r"\[:\^?\w+:\]", "", found[1:]):
            return "write \\[ for a [ inside of [...]"
    if _LITERAL_BRACE.search(_CLASS.sub("", rest)):
        return "write \\{ for a { that is no repetition such as {2,5}"
    return None


def validate_rust_compatible_regex(pattern: str, flags: str = "") -> tuple[str | None, bool]:
    """Return `(error, rust_compatible)` for a custom DLP/guardrail regex.

    Python performs the syntax check while `_RUST_UNSUPPORTED` rejects common
    constructs accepted by Python but guaranteed not to compile in the Rust
    gateway. `flags` must match the gateway compile mode for the rule type.
    """
    if not pattern:
        return "Pattern is required", True

    rust_compatible = True
    rust_error = None
    for rx, msg in _RUST_UNSUPPORTED:
        if rx.search(pattern):
            rust_compatible = False
            rust_error = msg
            break

    py_flags = 0
    if "i" in flags:
        py_flags |= re.IGNORECASE
    if "m" in flags:
        py_flags |= re.MULTILINE
    alike = pattern
    for rx, same in _RUST_ONLY:
        alike = rx.sub(same, alike)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            re.compile(alike, py_flags)
    except re.error as e:
        return f"Invalid regex: {e}", rust_compatible

    if not rust_compatible:
        return rust_error, False
    if reason := _only_python(pattern):
        return f"Invalid regex: {reason}", False
    return None, True
