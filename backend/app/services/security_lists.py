"""Security Lists: validation helpers, dynamic-feed parser, and list-file writer.

A Security List is a named collection of entries (IP/CIDR, ASN, or country code).
Dynamic feeds auto-populate Network or ASN lists from a remote URL.
"""

import csv
import io
import ipaddress
import json
import os
import re
import threading
from collections.abc import Callable, Iterator
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from .country_names import COUNTRY_NAMES

settings = get_settings()


# ---------------------------------------------------------------------------
# Filename safety
# ---------------------------------------------------------------------------

_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.-]")


def safe_filename(name: str) -> str:
    """Sanitize a list name into a safe filename component (no path traversal)."""
    if not isinstance(name, str):
        name = str(name)
    cleaned = _FILENAME_RE.sub("_", name).strip("._") or "unnamed"
    # Reject any residual traversal attempts after sanitization.
    if cleaned in (".", ".."):
        cleaned = "unnamed"
    return cleaned


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

_ASN_RE = re.compile(r"^(?:AS)?(\d+)$", re.IGNORECASE)
_MAX_ASN = 4294967295
_LIST_NAME_RE = re.compile(r"[A-Za-z0-9_.:-]+")


def validate_list_name(name: str) -> str:
    """Return a name for a list that conditions can refer to as ``$type:name``."""
    name = name.strip()
    if not name:
        raise ValueError("Enter a name for the list.")
    if not _LIST_NAME_RE.fullmatch(name):
        raise ValueError(
            f"Invalid list name {name!r}: use only plain letters, digits and _ . : - and no spaces. "
            "Rules could not use the list otherwise."
        )
    return name


def validate_network_value(value: str) -> str:
    """Validate and canonicalize a single IP address or CIDR block.

    Returns the canonical string form. Raises ValueError on invalid input.
    """
    if not value or not isinstance(value, str):
        raise ValueError("Value is required")
    v = value.strip()
    if not v:
        raise ValueError("Value is required")
    # Try a single IP first.
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    # Then a CIDR / network.
    try:
        net = ipaddress.ip_network(v, strict=False)
        return str(net)
    except ValueError:
        pass
    raise ValueError(f"Invalid IP or CIDR: {value}")


def validate_asn_value(value: str) -> str:
    """Validate and normalize an ASN. Accepts 'AS12345' or '12345'.

    Returns the normalized 'AS<n>' form. Raises ValueError on invalid input.
    """
    if not value or not isinstance(value, str):
        raise ValueError("ASN is required")
    m = _ASN_RE.match(value.strip())
    if not m:
        raise ValueError(f"Invalid ASN format: {value}")
    n = int(m.group(1))
    if n < 1 or n > _MAX_ASN:
        raise ValueError(f"ASN out of range (1-{_MAX_ASN}): {value}")
    return f"AS{n}"


# ---------------------------------------------------------------------------
# Country code validation (ISO 3166-1 alpha-2 + optional MaxMind DB check)
# ---------------------------------------------------------------------------

# ISO 3166-1 alpha-2 officially assigned country codes.
ISO_ALPHA2_CODES: set[str] = {
    "AD",
    "AE",
    "AF",
    "AG",
    "AI",
    "AL",
    "AM",
    "AO",
    "AQ",
    "AR",
    "AS",
    "AT",
    "AU",
    "AW",
    "AX",
    "AZ",
    "BA",
    "BB",
    "BD",
    "BE",
    "BF",
    "BG",
    "BH",
    "BI",
    "BJ",
    "BL",
    "BM",
    "BN",
    "BO",
    "BQ",
    "BR",
    "BS",
    "BT",
    "BV",
    "BW",
    "BY",
    "BZ",
    "CA",
    "CC",
    "CD",
    "CF",
    "CG",
    "CH",
    "CI",
    "CK",
    "CL",
    "CM",
    "CN",
    "CO",
    "CR",
    "CU",
    "CV",
    "CW",
    "CX",
    "CY",
    "CZ",
    "DE",
    "DJ",
    "DK",
    "DM",
    "DO",
    "DZ",
    "EC",
    "EE",
    "EG",
    "EH",
    "ER",
    "ES",
    "ET",
    "FI",
    "FJ",
    "FK",
    "FM",
    "FO",
    "FR",
    "GA",
    "GB",
    "GD",
    "GE",
    "GF",
    "GG",
    "GH",
    "GI",
    "GL",
    "GM",
    "GN",
    "GP",
    "GQ",
    "GR",
    "GS",
    "GT",
    "GU",
    "GW",
    "GY",
    "HK",
    "HM",
    "HN",
    "HR",
    "HT",
    "HU",
    "ID",
    "IE",
    "IL",
    "IM",
    "IN",
    "IO",
    "IQ",
    "IR",
    "IS",
    "IT",
    "JE",
    "JM",
    "JO",
    "JP",
    "KE",
    "KG",
    "KH",
    "KI",
    "KM",
    "KN",
    "KP",
    "KR",
    "KW",
    "KY",
    "KZ",
    "LA",
    "LB",
    "LC",
    "LI",
    "LK",
    "LR",
    "LS",
    "LT",
    "LU",
    "LV",
    "LY",
    "MA",
    "MC",
    "MD",
    "ME",
    "MF",
    "MG",
    "MH",
    "MK",
    "ML",
    "MM",
    "MN",
    "MO",
    "MP",
    "MQ",
    "MR",
    "MS",
    "MT",
    "MU",
    "MV",
    "MW",
    "MX",
    "MY",
    "MZ",
    "NA",
    "NC",
    "NE",
    "NF",
    "NG",
    "NI",
    "NL",
    "NO",
    "NP",
    "NR",
    "NU",
    "NZ",
    "OM",
    "PA",
    "PE",
    "PF",
    "PG",
    "PH",
    "PK",
    "PL",
    "PM",
    "PN",
    "PR",
    "PS",
    "PT",
    "PW",
    "PY",
    "QA",
    "RE",
    "RO",
    "RS",
    "RU",
    "RW",
    "SA",
    "SB",
    "SC",
    "SD",
    "SE",
    "SG",
    "SH",
    "SI",
    "SJ",
    "SK",
    "SL",
    "SM",
    "SN",
    "SO",
    "SR",
    "SS",
    "ST",
    "SV",
    "SX",
    "SY",
    "SZ",
    "TC",
    "TD",
    "TF",
    "TG",
    "TH",
    "TJ",
    "TK",
    "TL",
    "TM",
    "TN",
    "TO",
    "TR",
    "TT",
    "TV",
    "TW",
    "TZ",
    "UA",
    "UG",
    "UM",
    "US",
    "UY",
    "UZ",
    "VA",
    "VC",
    "VE",
    "VG",
    "VI",
    "VN",
    "VU",
    "WF",
    "WS",
    "YE",
    "YT",
    "ZA",
    "ZM",
    "ZW",
}

_country_cache_lock = threading.Lock()
_country_cache: dict[str, str] | None = None
_country_cache_db_mtime: float | None = None


def _load_country_cache() -> dict[str, str] | None:
    """Load a mapping of country code -> name from the MaxMind Country DB.

    Returns None if the DB is absent or unreadable. The result is cached and
    refreshed when the DB file mtime changes.
    """
    global _country_cache, _country_cache_db_mtime
    db_path = settings.GEOIP_DB_PATH
    if not db_path or not os.path.exists(db_path):
        return None
    try:
        mtime = os.path.getmtime(db_path)
    except OSError:
        return None
    with _country_cache_lock:
        if _country_cache is not None and _country_cache_db_mtime == mtime:
            return _country_cache
        code_to_name: dict[str, str] = {}
        try:
            import geoip2.database

            with geoip2.database.Reader(os.path.abspath(db_path)) as reader:
                for _network, record in reader.networks():
                    iso = record.country.iso_code
                    name = record.country.name
                    if iso:
                        code_to_name[iso.upper()] = name or iso.upper()
        except Exception:
            return None
        _country_cache = code_to_name
        _country_cache_db_mtime = mtime
        return _country_cache


def get_known_country_codes() -> set[str] | None:
    """Return the set of country codes present in the MaxMind Country DB.

    Returns None if the DB is absent. The result is cached and refreshed when
    the DB file mtime changes.
    """
    cache = _load_country_cache()
    if cache is None:
        return None
    return set(cache.keys())


def get_country_options() -> list[dict[str, str]]:
    """Return a sorted list of {code, name} country options.

    If the MaxMind Country DB is present, the list is derived from it and
    sorted by country name. Otherwise, a static ISO 3166-1 alpha-2 fallback
    mapping is used.
    """
    cache = _load_country_cache()
    if cache is None:
        cache = COUNTRY_NAMES
    options = [{"code": code, "name": name} for code, name in cache.items() if code in ISO_ALPHA2_CODES]
    options.sort(key=lambda o: (o["name"].lower(), o["code"]))
    return options


def validate_country_code(value: str) -> str:
    """Validate an ISO 3166-1 alpha-2 country code.

    If the MaxMind Country DB is present, additionally require the code to be
    present in it. If the DB is absent, accept any valid-format code.

    Returns the uppercased code. Raises ValueError on invalid input.
    """
    if not value or not isinstance(value, str):
        raise ValueError("Country code is required")
    code = value.strip().upper()
    if len(code) != 2 or not code.isalpha():
        raise ValueError(f"Country code must be 2 letters: {value}")
    if code not in ISO_ALPHA2_CODES:
        raise ValueError(f"Unknown ISO 3166-1 alpha-2 country code: {code}")
    known = get_known_country_codes()
    if known is not None and code not in known:
        raise ValueError(f"Country code {code} not present in MaxMind database")
    return code


# ---------------------------------------------------------------------------
# JA4 fingerprint validation
# ---------------------------------------------------------------------------

# JA4 format: {proto}{version}{sni}{cipher_count}{ext_count}{alpn}_{cipher_hash}_{ext_hash}
#   proto:         t (TCP), q (QUIC), d (DTLS)
#   version:       2 alphanumeric chars (e.g. 13, 12, 11, 10, s1, 00)
#   sni:           d (domain/SNI present) or i (IP/no SNI)
#   cipher_count:  2 digits (00-99)
#   ext_count:     2 digits (00-99)
#   alpn:          2 alphanumeric chars (first+last char of first ALPN, or 00)
#   cipher_hash:   12 lowercase hex chars (truncated SHA256)
#   ext_hash:      12 lowercase hex chars (truncated SHA256)
# Example: t13d1516h2_8daaf6152771_b186095e22b6
_JA4_RE = re.compile(r"^[tqd][a-z0-9]{2}[di]\d{2}\d{2}[a-z0-9]{2}_[a-f0-9]{12}_[a-f0-9]{12}$")

# JA4H: method(2) version(2) cookie(c|n) referer(r|n) header-count(2)
# accept-language(4) then three 12-hex hashes (headers, cookie names, pairs).
_JA4H_RE = re.compile(r"^[a-z]{2}\d{2}[cn][rn]\d{2}[a-z0-9]{4}_[a-f0-9]{12}_[a-f0-9]{12}_[a-f0-9]{12}$")


# JA4T (TCP SYN fingerprint): ``window_options_mss_wscale``, e.g.
# ``64240_2-4-8-1-3_1460_7``. The kernel-side XDP key keeps at most 16 option
# kinds, so the canonical form truncates there; absent mss/wscale are 0.
# Must stay in step with ``corex_xdp::ja4t::canonical`` (shared golden vectors
# in ``shared/ja4t-golden.json``).
_JA4T_RE = re.compile(r"^(\d{1,5})_((?:\d{1,3})(?:-\d{1,3})*)?_(\d{0,5})_(\d{0,3})$")
JA4T_MAX_OPTS = 16


def validate_ja4t_value(value: str) -> str:
    """Validate and canonicalise a JA4T fingerprint. Raises ValueError."""
    if not value or not isinstance(value, str):
        raise ValueError("JA4T fingerprint is required")
    m = _JA4T_RE.match(value.strip())
    if not m:
        raise ValueError(
            f"Invalid JA4T fingerprint format: {value}. Expected window_options_mss_wscale "
            "(e.g. 64240_2-4-8-1-3_1460_7)"
        )
    window, opts, mss, wscale = m.groups()
    kinds = [int(k) for k in opts.split("-")] if opts else []
    if int(window) > 65535 or any(k > 255 for k in kinds):
        raise ValueError(f"JA4T value out of range: {value}")
    mss_n = int(mss) if mss else 0
    wscale_n = int(wscale) if wscale else 0
    if mss_n > 65535 or wscale_n > 255:
        raise ValueError(f"JA4T value out of range: {value}")
    kinds = kinds[:JA4T_MAX_OPTS]
    return f"{int(window)}_{'-'.join(str(k) for k in kinds)}_{mss_n}_{wscale_n}"


def is_ja4t_value(value: str) -> bool:
    try:
        validate_ja4t_value(value)
    except ValueError:
        return False
    return True


def validate_ja4_value(value: str) -> str:
    """Validate a JA4 TLS fingerprint string.

    Returns the normalized (lowercased) fingerprint. Raises ValueError on
    invalid input. JA4T (TCP SYN) fingerprints are accepted too and returned
    in canonical form; they are kept in the same list and shipped to the
    policy agent as a separate ``ja4t`` kind.
    """
    if not value or not isinstance(value, str):
        raise ValueError("JA4 fingerprint is required")
    v = value.strip().lower()
    if is_ja4t_value(v):
        return validate_ja4t_value(v)
    if not (_JA4_RE.match(v) or _JA4H_RE.match(v)):
        raise ValueError(
            f"Invalid JA4 fingerprint format: {value}. "
            "Expected format: {proto}{version}{sni}{ciphers}{exts}{alpn}_{hash1}_{hash2} "
            "(e.g. t13d1516h2_8daaf6152771_b186095e22b6), JA4H "
            "(e.g. ge11cn04enus_4da5efaf0cbd_000000000000_000000000000) or JA4T"
        )
    return v


# ---------------------------------------------------------------------------
# Pattern (regex) validation
# ---------------------------------------------------------------------------


def validate_pattern_value(value: str) -> str:
    """Validate a regex pattern entry for a Pattern security list.

    Best-effort validation: compile with Python's ``re`` module to catch
    obvious typos. HAProxy uses POSIX ERE, which is close enough for
    validation purposes (Python accepts a superset).

    Returns the raw string as-is (no normalization). Raises ValueError on
    invalid input (empty, contains literal newlines, or fails to compile).
    """
    if not value or not isinstance(value, str):
        raise ValueError("Pattern is required")
    v = value.strip()
    if not v:
        raise ValueError("Pattern is required")
    # Newlines would break the one-pattern-per-line file format.
    if "\n" in v or "\r" in v:
        raise ValueError(f"Pattern must not contain newlines: {value!r}")
    try:
        re.compile(v)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern: {value} ({exc})")
    return v


# ---------------------------------------------------------------------------
# Dynamic feed parser
# ---------------------------------------------------------------------------


def _get_validator(list_type: str | None) -> Callable[[str], str] | None:
    """Return the validator for a given list type, or None."""
    if list_type == "network":
        return validate_network_value
    if list_type == "asn":
        return validate_asn_value
    if list_type == "ja4":
        return validate_ja4_value
    if list_type == "geo":
        return validate_country_code
    if list_type == "pattern":
        return validate_pattern_value
    return None


def _is_valid_for_list_type(value: str, list_type: str | None) -> bool:
    """Return True if ``value`` is a valid entry for ``list_type``."""
    validator = _get_validator(list_type)
    if not validator:
        return False
    try:
        validator(value.strip())
        return True
    except ValueError:
        return False


def _record_note(record: dict, note_fields: list[str] | None) -> str | None:
    if not note_fields:
        return None
    parts = []
    for f in note_fields:
        v = record.get(f)
        if v is None or v == "":
            continue
        parts.append(", ".join(str(x) for x in v) if isinstance(v, list) else str(v))
    return " | ".join(parts) or None


def _record_passes(record: dict, row_filter: dict | None) -> bool:
    if not row_filter:
        return True
    v = record.get(row_filter.get("column", ""))
    if v is None:
        return False
    return re.search(row_filter.get("regex", ""), str(v)) is not None


def _split_json_path(path: str) -> list[tuple[str, bool]]:
    segs = []
    for raw in path.split("."):
        raw = raw.strip()
        if not raw:
            continue
        if raw.endswith("[]"):
            segs.append((raw[:-2], True))
        else:
            segs.append((raw, False))
    return segs


def _walk_json_path(doc: Any, path: str) -> list[tuple[Any, dict]]:
    """Resolve ``a[].b[].c`` style paths. Returns ``(value, parent_record)`` pairs.

    ``[]`` flattens a list at that segment. A trailing ``[]`` on the leaf
    yields every item of a list of scalars.
    """
    segs = _split_json_path(path)
    if not segs:
        return []
    nodes: list[Any] = [doc]
    for name, is_list in segs[:-1]:
        nxt: list[Any] = []
        for node in nodes:
            child = node.get(name) if isinstance(node, dict) and name else node
            if is_list:
                if isinstance(child, list):
                    nxt.extend(child)
            elif child is not None:
                nxt.append(child)
        nodes = nxt
    leaf, leaf_is_list = segs[-1]
    out: list[tuple[Any, dict]] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        v = node.get(leaf)
        if v is None:
            continue
        if leaf_is_list and isinstance(v, list):
            out.extend((item, node) for item in v)
        elif not isinstance(v, (dict, list)):
            out.append((v, node))
    return out


def _parse_structured_feed(text: str, parser: dict) -> list[tuple[str, str | None]]:
    fmt = parser.get("format") or "text"
    note_fields = parser.get("note_fields")
    row_filter = parser.get("row_filter")
    rows: list[tuple[str, str | None]] = []

    if fmt == "jsonl":
        field = parser.get("field") or "value"
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if not isinstance(record, dict) or record.get(field) is None:
                continue
            if not _record_passes(record, row_filter):
                continue
            rows.append((str(record[field]).strip(), _record_note(record, note_fields)))
        return rows

    if fmt == "json":
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"Feed is not valid JSON: {exc}") from exc
        paths = parser.get("json_paths") or ([parser["field"]] if parser.get("field") else [])
        for path in paths:
            for value, record in _walk_json_path(doc, path):
                if not _record_passes(record, row_filter):
                    continue
                rows.append((str(value).strip(), _record_note(record, note_fields)))
        return rows

    # csv with a header row
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    reader = csv.DictReader(io.StringIO("\n".join(lines)), skipinitialspace=True)
    column = parser.get("csv_column")
    for record in reader:
        record = {(k or "").strip(): (v or "").strip() if isinstance(v, str) else v for k, v in record.items()}
        if not _record_passes(record, row_filter):
            continue
        if column:
            value = record.get(column)
            if value is None:
                # Header spelling varies between upstream revisions.
                lc = column.lower()
                value = next((v for k, v in record.items() if k.lower() == lc), None)
        else:
            value = next(iter(record.values()), None)
        if not value:
            continue
        rows.append((str(value), _record_note(record, note_fields)))
    return rows


def _uses_structured_parser(parser: dict | None) -> bool:
    if not parser:
        return False
    fmt = parser.get("format") or "text"
    if fmt in ("jsonl", "json"):
        return True
    return fmt == "csv" and bool(parser.get("csv_column") or parser.get("row_filter") or parser.get("note_fields"))


def parse_feed_text(
    text: str,
    list_type: str | None = None,
    parser: dict | None = None,
) -> list[tuple[str, str | None]]:
    """Parse dynamic-feed text into (value, optional note) rows.

    ``parser`` (see ``FeedParserConfig``) selects structured extraction:
    ``jsonl`` reads ``field`` from each JSON object per line, ``json`` walks
    ``json_paths``, and ``csv`` with ``csv_column``/``row_filter`` reads a
    headered CSV. Without a structured parser the line-oriented rules below
    apply.

    Splits on newlines. Blank lines and lines starting with '#' are ignored.

    When ``list_type`` is provided, each line is treated as a potential CSV row:
    the first field is the entry value and the second field is treated as a note
    unless it is itself a valid value for ``list_type``. Any remaining fields are
    joined into the note. Header rows are automatically removed: the first
    non-comment, non-blank line is skipped if none of its fields validate for
    ``list_type``.

    When ``list_type`` is not provided, the feed is treated as a plain token
    list: lines are split on comma, semicolon, pipe, tab, and runs of
    whitespace, and every token is returned with a ``None`` note.
    """
    if not text:
        return []
    if _uses_structured_parser(parser):
        return _parse_structured_feed(text, parser)
    rows: list[tuple[str, str | None]] = []
    first_line = True
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # When list_type is not provided, treat the feed as a plain token list
        # and split on all common delimiters. When list_type is provided, use
        # CSV quoting for lines that contain commas so notes can contain commas.
        if list_type is None or "," not in line:
            fields = [p for p in re.split(r"[,;|\t\s]+", line) if p]
        else:
            reader = csv.reader(io.StringIO(line), skipinitialspace=True)
            try:
                fields = next(reader)
            except StopIteration:
                fields = []

        if not fields:
            continue

        # Skip a leading header row when all fields fail validation.
        if first_line and list_type and not any(_is_valid_for_list_type(f, list_type) for f in fields):
            first_line = False
            continue
        first_line = False

        # Value + note when the second field is not a valid entry for this list type.
        if list_type and len(fields) >= 2:
            first = fields[0].strip()
            if _is_valid_for_list_type(first, list_type) and not _is_valid_for_list_type(fields[1], list_type):
                note = ", ".join(f.strip() for f in fields[1:])
                rows.append((first, note))
                continue

        for f in fields:
            f = f.strip()
            if f and not f.startswith("#"):
                rows.append((f, None))
    return rows


# ---------------------------------------------------------------------------
# List-file writer (consumed by HAProxy config generation)
# ---------------------------------------------------------------------------


def generate_security_list_file_contents(db: Session) -> dict[str, str]:
    """Return ``{rel_path: content}`` for every security list, without writing.

    ``rel_path`` is relative to ``SECURITY_LISTS_DIR``, e.g.
    ``"network/blocklist.lst"``. Content is one value per line with a trailing
    newline. Used by the config-status check to detect unapplied list edits
    without touching disk.
    """
    from ..models.models import AsnList, GeoList, Ja4List, NetworkList, PatternList

    out: dict[str, str] = {}
    for _, model_cls, subdir in (
        ("network", NetworkList, "network"),
        ("asn", AsnList, "asn"),
        ("geo", GeoList, "geo"),
        ("ja4", Ja4List, "ja4"),
        ("pattern", PatternList, "pattern"),
    ):
        for lst in db.query(model_cls).all():
            fname = safe_filename(lst.name) + ".lst"
            rel = f"{subdir}/{fname}"
            values = [e.value for e in lst.entries]
            out[rel] = "".join(f"{v}\n" for v in values)
    return out


def write_security_list_files(db: Session) -> dict[str, Any]:
    """Write each Security List to a file on disk under SECURITY_LISTS_DIR.

    Network lists -> {dir}/network/{name}.lst  (one IP/CIDR per line)
    ASN lists     -> {dir}/asn/{name}.lst      (one ASN per line, AS<n> form)
    Geo lists     -> {dir}/geo/{name}.lst      (one country code per line)
    JA4 lists     -> {dir}/ja4/{name}.lst      (one JA4 fingerprint per line)
    Pattern lists -> {dir}/pattern/{name}.lst  (one regex per line)

    Both the live file (``{name}.lst``) and an applied snapshot
    (``{name}.lst.applied``) are written so the config-status check can detect
    unapplied list edits. Stale files for deleted/renamed lists are removed.

    Returns a summary dict with paths written and counts.
    """

    base = settings.SECURITY_LISTS_DIR
    subdirs = ("network", "asn", "geo", "ja4", "pattern")
    summary: dict[str, Any] = {"network": [], "asn": [], "geo": [], "ja4": [], "pattern": []}

    for sub in subdirs:
        os.makedirs(os.path.join(base, sub), exist_ok=True)

    contents = generate_security_list_file_contents(db)
    written_paths: set[str] = set()
    for rel, content in contents.items():
        path = os.path.join(base, rel)
        with open(path, "w") as f:
            f.write(content)
        with open(f"{path}.applied", "w") as f:
            f.write(content)
        written_paths.add(path)
        kind = rel.split("/", 1)[0]
        summary[kind].append({"path": path, "count": content.count("\n")})

    # Remove stale .lst / .lst.applied files for lists that no longer exist
    # (deleted or renamed). Without this the applied snapshot would linger and
    # the config-status check would permanently report unapplied changes.
    for sub in subdirs:
        sub_dir = os.path.join(base, sub)
        if not os.path.isdir(sub_dir):
            continue
        for fn in os.listdir(sub_dir):
            if not fn.endswith(".lst"):
                continue
            p = os.path.join(sub_dir, fn)
            if p not in written_paths:
                for stale in (p, f"{p}.applied"):
                    if os.path.exists(stale):
                        try:
                            os.remove(stale)
                        except OSError:
                            pass

    return summary


# ---------------------------------------------------------------------------
# What uses a list: it cannot be deleted then, and a new name goes there too
# ---------------------------------------------------------------------------

# Conditions name a list as ``$type:name``. The policy agent knows some types by
# a second name, which agent policies can hold: nothing checks it there.
_LIST_TYPE_NAMES = {"network": ("network", "ip"), "geo": ("geo", "country"), "ja4": ("ja4", "ja4t")}

# Settings with the names of lists: a JSON list, or names with commas between.
_LIST_SETTINGS = {
    "network": {
        "restore_client_ip_trusted_network_list": "Restore Client IP trusted-source setting (Global Options)",
        "xdp_cidr_lists": "Host Defense, CIDR lists",
    },
    "ja4": {"xdp_ja4t_lists": "Host Defense, JA4T lists"},
}


# Map list_type -> model class. Lazy import to avoid circular imports
# (security_rules imports security_lists for safe_filename).
def _list_model(list_type: str):
    from ..models.models import AsnList, GeoList, Ja4List, NetworkList, PatternList

    return {
        "network": NetworkList,
        "asn": AsnList,
        "geo": GeoList,
        "ja4": Ja4List,
        "pattern": PatternList,
    }.get(list_type)


def _condition_columns() -> tuple[tuple[Any, str, str, str | None], ...]:
    """Every column with a condition that can read a list: the model, what to
    call a row, the text and what was parsed from it."""
    from ..models.models import AgentPolicy, LogicRule, McpSkill, RateLimit, RiskRule, SecurityRule

    return (
        (SecurityRule, "security rule", "expression", "expression_ast"),
        (RiskRule, "risk rule", "expression", "expression_ast"),
        (LogicRule, "business-logic rule", "exempt_expression", "exempt_ast"),
        (RateLimit, "rate limit", "expression", None),
        (AgentPolicy, "agent policy", "expression", "expression_ast"),
        (McpSkill, "MCP skill", "enable_when", "enable_when_ast"),
    )


def _rename_in_text(text: str | None, types: tuple[str, ...], old: str, new: str) -> str | None:
    from .security_rules import rename_list

    try:
        for list_type in types if text else ():
            text = rename_list(text, list_type, old, new)
    except ValueError:
        pass  # A HAProxy condition from before 2026-12, which cannot name a list.
    return text


def _rename_in_ast(node: Any, types: tuple[str, ...], old: str, new: str) -> Any:
    if isinstance(node, list):
        return [_rename_in_ast(n, types, old, new) for n in node]
    if not isinstance(node, dict):
        return node
    if node.get("type") == "in_list" and node.get("list_type") in types and node.get("list_name") == old:
        return {**node, "list_name": new}
    return {k: _rename_in_ast(v, types, old, new) for k, v in node.items()}


def _conditions_reading(db: Session, list_type: str, old: str, new: str = "") -> Iterator[tuple[str, Any, dict]]:
    """The rows with a condition that reads a list: what each one is, the row,
    and its columns as they are when the list is called ``new``."""
    types = _LIST_TYPE_NAMES.get(list_type, (list_type,))
    for model, what, text, ast in _condition_columns():
        for row in db.query(model).order_by(model.id).all():
            renamed = {text: _rename_in_text(getattr(row, text), types, old, new)}
            if ast:
                renamed[ast] = _rename_in_ast(getattr(row, ast), types, old, new)
            if any(getattr(row, column) != value for column, value in renamed.items()):
                yield what, row, renamed


def _setting_names(value: str | None) -> tuple[list[str], bool]:
    """The names of lists in a setting, and whether they are JSON."""
    try:
        names = json.loads(value or "")
        if isinstance(names, list):
            return [str(n) for n in names], True
    except ValueError:
        pass
    return [n.strip() for n in (value or "").split(",") if n.strip()], False


def bots_using_feed(db: Session, feed: Any) -> list[str]:
    """The verified bots that are on and check addresses against a feed.

    One that is off does not count: turning it on subscribes to its feeds again.
    """
    from ..models.models import VerifiedBot

    if not feed.catalog_id:
        return []
    bots = db.query(VerifiedBot).filter(VerifiedBot.enabled.is_(True)).order_by(VerifiedBot.id).all()
    return [f"verified bot '{b.name}' (while it is on)" for b in bots if feed.catalog_id in (b.feed_catalog_ids or [])]


def find_list_references(db: Session, list_type: str, list_id: int) -> dict[str, Any]:
    """Collect every reference to a security list.

    Returns a dict with:
      - ``feed``: the DynamicFeed targeting this list (network/asn/ja4), or None.
      - ``rule_refs``: list of human-readable strings naming the rules, limits,
        policies and bots that read this list.
      - ``setting_refs``: list of human-readable strings for setting-based
        references (e.g. the Restore Client IP trusted-source setting).

    The feed reference is force-bypassable; rule/setting references are not.
    """
    from ..models.models import DynamicFeed
    from .settings import get_setting as _get_setting

    model = _list_model(list_type)
    refs: dict[str, Any] = {"feed": None, "rule_refs": [], "setting_refs": []}
    if model is None:
        return refs

    obj = db.get(model, list_id)
    if obj is None:
        return refs

    # Dynamic feed ownership (network/asn/ja4 only).
    feeds = (
        db.query(DynamicFeed).filter(DynamicFeed.list_type == list_type, DynamicFeed.target_list_id == list_id).all()
    )
    refs["feed"] = feeds[0] if feeds else None

    for what, row, _ in _conditions_reading(db, list_type, obj.name):
        # Only advanced rate limits use their expression.
        if what != "rate limit" or row.limit_type == "advanced":
            refs["rule_refs"].append(f"{what} '{row.name}'")
    for feed in feeds:
        refs["rule_refs"].extend(bots_using_feed(db, feed))

    for key, label in _LIST_SETTINGS.get(list_type, {}).items():
        if obj.name in _setting_names(_get_setting(db, key))[0]:
            refs["setting_refs"].append(label)

    return refs


def rename_list_references(db: Session, list_type: str, old: str, new: str) -> None:
    """Give everything that names a list its new name. The caller commits."""
    from ..models.models import Setting

    for _, row, renamed in _conditions_reading(db, list_type, old, new):
        for column, value in renamed.items():
            setattr(row, column, value)
    for row in db.query(Setting).filter(Setting.key.in_(list(_LIST_SETTINGS.get(list_type, {})))).all():
        names, is_json = _setting_names(row.value)
        if old in names:
            names = [new if n == old else n for n in names]
            row.value = json.dumps(names) if is_json else ",".join(names)


def build_in_use_message(list_name: str, refs: dict[str, Any]) -> str | None:
    """Combine rule + setting references into a single 409 body.

    Returns None when there are no rule/setting references (the feed reference
    is handled separately by the caller with its own force-bypassable message).
    """
    parts: list[str] = list(refs.get("rule_refs", [])) + list(refs.get("setting_refs", []))
    if not parts:
        return None
    return f"List '{list_name}' is in use by: {', '.join(parts)}. Remove those references before deleting."
