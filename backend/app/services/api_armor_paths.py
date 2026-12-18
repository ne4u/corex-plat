"""Canonical request paths shared by API Armor learning and enforcement.

The policy agent implements the same rules in
``policy-agent/src/modules/armor/pathutil.rs``. Keep the two in lockstep:
callers that learn a path and callers that match a path must see one shape.
"""

from __future__ import annotations

import re


class PathRejected(ValueError):
    """The path contains an encoding the proxy must not accept."""


def canonicalize_path(raw: str) -> str:
    """Collapse dot segments, matrix params, and case; reject ``%2F`` and ``%00``.

    A single percent-decode is applied. ``%252F`` therefore stays a literal
    segment and cannot introduce a slash. Invalid percent sequences and
    overlong paths are rejected.
    """
    if raw is None:
        raise PathRejected("empty path")
    path = str(raw).split("?", 1)[0].split("#", 1)[0]
    if path == "":
        path = "/"
    if len(path) > 8192:
        raise PathRejected("path too long")
    lowered = path.lower()
    if "%2f" in lowered or "%5c" in lowered or "%00" in lowered:
        raise PathRejected("rejected percent-encoding")
    path = _percent_decode(path)
    if "\x00" in path or "\\" in path:
        raise PathRejected("rejected encoding")
    segments: list[str] = []
    for seg in path.split("/"):
        if ";" in seg:
            seg = seg.split(";", 1)[0]
        if seg in ("", "."):
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg.lower())
    if not segments:
        return "/"
    return "/" + "/".join(segments)


def _percent_decode(path: str) -> str:
    out = bytearray()
    i = 0
    while i < len(path):
        ch = path[i]
        if ch == "%":
            if i + 2 >= len(path):
                raise PathRejected("truncated percent-encoding")
            try:
                out.append(int(path[i + 1 : i + 3], 16))
            except ValueError as exc:
                raise PathRejected("bad percent-encoding") from exc
            i += 3
        else:
            out.extend(ch.encode("utf-8"))
            i += 1
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PathRejected("invalid path utf-8") from exc


def _is_uuid(seg: str) -> bool:
    parts = seg.split("-")
    lens = (8, 4, 4, 4, 12)
    return len(parts) == len(lens) and all(
        len(part) == size and all(c in "0123456789abcdef" for c in part) for part, size in zip(parts, lens)
    )


def _is_objectid(seg: str) -> bool:
    return len(seg) == 24 and all(c in "0123456789abcdef" for c in seg)


def normalize_ids(path: str) -> str:
    """Replace numeric, UUID, and ObjectId segments with ``:id``."""
    parts: list[str] = []
    for seg in path.split("/"):
        if not seg:
            continue
        if seg.isdigit() or _is_uuid(seg) or _is_objectid(seg):
            parts.append(":id")
        else:
            parts.append(seg)
    if not parts:
        return "/"
    return "/" + "/".join(parts)


def learning_path(raw: str) -> str:
    """Path key used for profiles and learned schemas."""
    return normalize_ids(canonicalize_path(raw))


def path_segments(path: str) -> list[str]:
    if path == "/":
        return []
    return [seg for seg in path.split("/") if seg]


def path_matches(pattern: str, path: str) -> bool:
    """Match ``:param`` wildcards against an already-canonical path."""
    pat = path_segments(pattern)
    segs = path_segments(path)
    if len(pat) != len(segs):
        return False
    return all(p.startswith(":") or p == v for p, v in zip(pat, segs))


def rust_regex_ok(pattern: str) -> bool:
    """True when ``pattern`` is in the subset the Rust ``regex`` crate accepts.

    Python ``re`` accepts lookaround and backreferences that the policy agent
    drops. A dropped pattern must not widen the gate to every path.
    """
    import re

    if len(pattern) > 512:
        return False
    if re.search(r"\(\?(?:[=!]|<[=!]|x|[\d])", pattern):
        return False
    if re.search(r"\\[1-9Z]", pattern):
        return False
    if "(?(" in pattern:
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


# ---------------------------------------------------------------------------
# API discovery templating
#
# Mirror of ``policy-agent/src/modules/armor/discovery.rs::template`` (the
# stateless part: ``:id`` ``:uuid`` ``:date`` ``:hash``). Cardinality
# promotion to ``:param`` happens only in the agent. Both implementations are
# tested against ``shared/api-discovery-template-parity.json``.
# ---------------------------------------------------------------------------

DISCOVERY_MAX_SEGMENTS = 16
DISCOVERY_MAX_TEMPLATE_LEN = 256
_HEXDIGITS = frozenset("0123456789abcdefABCDEF")


def _disc_is_uuid(seg: str) -> bool:
    if len(seg) != 36:
        return False
    for i, ch in enumerate(seg):
        if i in (8, 13, 18, 23):
            if ch != "-":
                return False
        elif ch not in _HEXDIGITS:
            return False
    return True


def _disc_is_date(seg: str) -> bool:
    if len(seg) != 10:
        return False
    for i, ch in enumerate(seg):
        if i in (4, 7):
            if ch != "-":
                return False
        elif not ("0" <= ch <= "9"):
            return False
    return True


def classify_discovery_segment(seg: str) -> str | None:
    """``:id`` / ``:uuid`` / ``:date`` / ``:hash`` for id-like segments."""
    if not seg:
        return None
    if all("0" <= ch <= "9" for ch in seg):
        return ":id"
    if _disc_is_uuid(seg):
        return ":uuid"
    if _disc_is_date(seg):
        return ":date"
    if len(seg) >= 16 and all(ch in _HEXDIGITS for ch in seg):
        return ":hash"
    return None


def discovery_template(raw_path: str) -> str:
    """Stateless endpoint template for ``raw_path`` (query/fragment ignored)."""
    path = re.split(r"[?#]", raw_path or "", maxsplit=1)[0]
    out: list[str] = []
    for seg in path.split("/"):
        if not seg:
            continue
        if len(out) >= DISCOVERY_MAX_SEGMENTS:
            out.append("*")
            break
        out.append(classify_discovery_segment(seg) or seg)
    if not out:
        return "/"
    template = "/" + "/".join(out)
    encoded = template.encode("utf-8")
    if len(encoded) > DISCOVERY_MAX_TEMPLATE_LEN:
        template = encoded[:DISCOVERY_MAX_TEMPLATE_LEN].decode("utf-8", "ignore")
    return template
