"""WAF policies and exceptions that were saved before the limits of a policy and
the conditions of an exception worked.

The migration w1a2f3l4i5m6 kept those that did nothing from ending protection.
Saved states and exports still have them as they were, so they get the same
conversion when they come back.
"""

import ipaddress
import logging
import re
from typing import Any

from ..models.base import utcnow

logger = logging.getLogger(__name__)

# A saved state or an export with this key is from after the change.
MARK = "waf_limits_work"

VERSION = "Before the update that made limits work"
NOTE = "Did nothing before the update."
# What these were when the conditions were checked. None: there was none.
_BEFORE_THE_BODY = {
    **dict.fromkeys((
        "ARGS_POST", "ARGS_POST_NAMES", "FILES", "FILES_NAMES", "FILES_SIZES", "MULTIPART_FILENAME", "MULTIPART_NAME",
        "MULTIPART_PART_HEADERS", "MULTIPART_STRICT_ERROR", "REQBODY_PROCESSOR", "XML",
    )),
    "FILES_COMBINED_SIZE": "0",
    "REQBODY_ERROR": "0",
    "REQUEST_BODY": "",
    "REQUEST_BODY_LENGTH": "0",
}
_SELECTORS = ("rule_id", "rule_tag", "rule_msg")
_CONDITION = ("condition_variable", "condition_operator", "condition_value")
_CONTENT = ("zone", "variable", "matcher", "value")


def keep_idle(saved: dict[str, Any]) -> list[str]:
    """Convert the rows of ``saved`` unless it is marked. → The names of
    those that had done nothing."""
    if saved.get(MARK):
        return []
    changed: dict[str, str] = {}
    for rule in saved.get("waf_rules") or []:
        limits = [name for name in ("path_pattern", "content_types") if (rule.get(name) or "").strip()]
        if not limits:
            continue
        # Where the versions of a policy are restored too, so can its limits be.
        versions = saved.setdefault("waf_rule_versions", [])
        versions.append({
            "id": max((v["id"] for v in versions), default=0) + 1, "waf_rule_id": rule.get("id"),
            "version": VERSION, "snapshot": dict(rule), "created_at": utcnow().isoformat(),
        })
        changed[str(rule.get("name"))] = ", ".join(str(rule[name]) for name in limits)
        rule.update(dict.fromkeys(limits))
    for ex in saved.get("waf_exceptions") or []:
        note = _made_idle(ex)
        if note:
            ex["description"] = "\n".join(filter(None, (ex.get("description"), f"{NOTE} {note}")))
            changed[str(ex.get("name"))] = note
    if changed:
        logger.warning("WAF settings that did nothing when they were saved were left out: %s",
                       "; ".join(f"{name}: {what}" for name, what in changed.items()))
    return list(changed)


def _made_idle(ex: dict[str, Any]) -> str | None:
    """Take out what would start to work. → What that was."""
    def text(name: str) -> str:
        return str(ex.get(name) or "").strip()

    if ex.get("action") == "update" and text("update_action") and not text("update_target"):
        action, ex["update_action"] = ex["update_action"], None
        return f"Its action was: {action}"
    signatures = ", ".join(str(ex[name]) for name in _SELECTORS if ex.get(name))
    has_condition = text("condition_variable") and text("condition_value")
    if has_condition and _never_matched(
        text("condition_variable"), text("condition_operator"), text("condition_value")
    ):
        what = "Condition: " + " ".join(str(ex[name]) for name in _CONDITION if ex.get(name))
        ex.update(condition_variable=None, condition_value=None)
    elif ex.get("action") == "allow" and signatures and _field_never_matched(
        text("zone"), text("variable"), text("matcher"), text("value")
    ):
        what = "Field: " + " ".join(str(ex[name]) for name in _CONTENT if ex.get(name))
        ex["value"] = None
    else:
        return None
    # Without the signatures as well: for older versions, an exception that has
    # some and no condition is for all requests.
    ex.update(dict.fromkeys(_SELECTORS))
    return f"It was for signatures: {signatures or 'all'}. {what}"


def _field_never_matched(zone: str, variable: str, matcher: str, value: str) -> bool:
    """A list of names was taken for one name, and the body was not read yet."""
    if re.search(r"[,\s]", variable):
        return True
    return bool(zone and matcher and value) and _never_matched(zone, matcher, value)


def _never_matched(variables: str, operator: str, value: str) -> bool:
    if operator == "ipMatch":
        try:
            if str(ipaddress.ip_address(value)) != value:
                return True
        except ValueError:
            return True
    for variable in re.split(r"[|,\s]+", variables):
        name = variable.lstrip("&").partition(":")[0].upper()
        if name not in _BEFORE_THE_BODY:
            return False
        was = _BEFORE_THE_BODY[name]
        if variable.startswith("&"):
            was = "0" if was is None else "1"
        if was is not None and _matches(operator, value, was):
            return False
    return True


def _matches(operator: str, value: str, text: str) -> bool:
    try:
        if operator in ("gt", "lt"):
            return int(text or 0) > int(value) if operator == "gt" else int(text or 0) < int(value)
        if operator == "regex":
            return bool(re.search(value, text))
    except (ValueError, re.error):
        # Such a condition is refused now.
        return True
    if operator == "contains":
        return value in text
    return text.startswith(value) if operator == "startsWith" else text == value
