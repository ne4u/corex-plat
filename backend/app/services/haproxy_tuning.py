"""HAProxy process knobs stored as settings and emitted into haproxy.cfg."""

from __future__ import annotations

import re

from sqlalchemy.orm import Session

from .settings import get_setting, set_setting

KEYS = (
    "haproxy_nbthread",
    "haproxy_timeout_connect",
    "haproxy_timeout_client",
    "haproxy_timeout_server",
    "haproxy_tune_bufsize",
)

DEFAULTS = {
    "haproxy_nbthread": "",
    "haproxy_timeout_connect": "5s",
    "haproxy_timeout_client": "50s",
    "haproxy_timeout_server": "50s",
    "haproxy_tune_bufsize": "65536",
}

_DURATION = re.compile(r"^[0-9]+(us|ms|s|m|h|d)?$")
_INT = re.compile(r"^[0-9]+$")


def tuning_state(db: Session) -> dict:
    stored = {key: get_setting(db, key) for key in KEYS}
    return {"stored": stored, "defaults": dict(DEFAULTS)}


def validate_pending(values: dict[str, str | None]) -> str | None:
    unknown = [key for key in values if key not in KEYS]
    if unknown:
        return f"unknown HAProxy tuning key {unknown[0]}"
    for key, value in values.items():
        if value is None or value == "":
            continue
        if key == "haproxy_nbthread" and not _INT.fullmatch(value):
            return "nbthread must be a whole number"
        if key == "haproxy_tune_bufsize" and not _INT.fullmatch(value):
            return "tune.bufsize must be a whole number of bytes"
        if key.startswith("haproxy_timeout_") and not _DURATION.fullmatch(value):
            return f"{key} must be a HAProxy duration such as 5s"
    return None


def apply_update(db: Session, values: dict[str, str | None]) -> dict:
    err = validate_pending(values)
    if err:
        raise ValueError(err)
    for key, value in values.items():
        set_setting(db, key, "" if value is None else value)
    return tuning_state(db)


def effective(db: Session, key: str) -> str:
    stored = get_setting(db, key)
    if stored:
        return stored
    return DEFAULTS[key]
