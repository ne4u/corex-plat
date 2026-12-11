"""PCRE→Rust regex normalization for ``@rx`` rule patterns.

The policy-agent's WAF (zentinel-modsec) parses rule patterns with the Rust
``regex`` crate, which is stricter than PCRE in two places the stock OWASP
CRS relies on:

- a ``{`` that doesn't open a counted repetition (``{n}``, ``{n,}``,
  ``{n,m}``, ``{,m}``) is a PCRE literal but a Rust parse error
  ("repetition operator missing expression");
- ``\\<punct>`` inside ``[...]`` classes is a PCRE literal but an invalid
  escape for Rust, which only accepts ``\\\\ \\[ \\] \\^ \\-`` plus the
  shorthand/hex escapes there.

``normalize_rx_pattern`` rewrites both into forms that parse identically
under either engine: ``{`` → ``\\{`` outside classes, and ``\\<p>`` inside a
class → the bare literal ``p``, with two chars re-escaped as hex instead:
``\\&`` → ``\\x26`` (a stripped ``\\&\\&`` would parse as Rust set
intersection) and ``\\"`` → ``\\x22`` (a bare ``"`` would prematurely
close the quoted ``"@rx ..."`` argument).

Applied to extracted rule sets in :func:`crs_downloader.download_crs` —
the emitted directives stay valid for any PCRE-based consumer as well.
"""

import os
import re
import string

# A counted repetition the Rust parser accepts as-is.
_COUNTED = re.compile(r"\{\d+(?:,\d*)?\}|\{,\d+\}")

# Single-character escapes that are ALSO valid inside a Rust character
# class — every other escaped ASCII punctuation there is a PCRE-only
# literal we can safely unescape.
_CLASS_ESCAPES_KEEP = {"\\", "[", "]", "^", "-"}

# The quoted "@rx ..." operator argument in a SecRule. `\"` and `\\` inside
# are SecLang escapes; the pattern text is group 1.
_RX_ARG = re.compile(r'"@rx\s+((?:\\.|[^"\\])*)"')


def normalize_rx_pattern(pattern: str) -> str:
    """Rewrite one @rx pattern so the Rust regex engine parses it."""
    out: list[str] = []
    i, n = 0, len(pattern)
    in_class = False
    # True when the previous token was an escape that takes a braced
    # argument (\x{e2}, \u{...}, \p{Lu}, ...): its `{` is not a literal.
    braced_escape = False
    while i < n:
        c = pattern[i]
        if c == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if (
                in_class
                and nxt in string.punctuation
                and nxt not in _CLASS_ESCAPES_KEEP
            ):
                out.append("\\x26" if nxt == "&" else "\\x22" if nxt == '"' else nxt)
            else:
                out.append(c + nxt)
            braced_escape = nxt in "xuUpP"
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
            out.append(c)
        elif c == "[":
            in_class = True
            out.append(c)
        elif c == "{":
            if braced_escape:
                out.append(c)
            else:
                m = _COUNTED.match(pattern, i)
                if m:
                    out.append(pattern[i : m.end()])
                    i = m.end()
                    continue
                out.append("\\{")
        else:
            out.append(c)
        braced_escape = False
        i += 1
    return "".join(out)


def normalize_rx_text(text: str) -> tuple[str, int]:
    """Normalize every ``@rx`` argument in .conf text.

    Returns (text, count of patterns actually changed).
    """
    changed = 0

    def repl(m: re.Match) -> str:
        nonlocal changed
        norm = normalize_rx_pattern(m.group(1))
        if norm == m.group(1):
            return m.group(0)
        changed += 1
        return f'"@rx {norm}"'

    return _RX_ARG.sub(repl, text), changed


def normalize_rx_file(path: str) -> int:
    """Normalize one rule file in place. Returns the @rx arguments rewritten."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    text, n = normalize_rx_text(text)
    if n:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    return n


def normalize_rx_tree(root: str) -> int:
    """Normalize every ``.conf``/``.example`` file under ``root``.

    Returns the total @rx arguments rewritten.
    """
    subs = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if name.endswith((".conf", ".example")):
                subs += normalize_rx_file(os.path.join(dirpath, name))
    return subs
