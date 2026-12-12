"""Shared validation for custom MCP scanner regular expressions.

The control plane writes rules in Python, but the production data plane compiles
them with Rust's `regex` crate. Keep the compatibility validation in one service
module so both the API save path and bundle generation reject rules that would
otherwise make the gateway retain a stale last-known-good configuration.
"""

import re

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
    (re.compile(r"[*+?]\+"), "possessive quantifiers (*+, ++, ?+) are not supported by Rust's regex engine"),
]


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
    try:
        re.compile(pattern, py_flags)
    except re.error as e:
        return f"Invalid regex: {e}", rust_compatible

    if not rust_compatible:
        return rust_error, False
    return None, True
