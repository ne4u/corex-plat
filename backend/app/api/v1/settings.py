import json
import logging
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...models.models import NetworkList, RateLimit, Setting
from ...models.security import SecurityRule
from ...schemas.settings import AngieTuningState, AngieTuningUpdate, SettingCreate, SettingResponse
from ...services import angie_tuning, haproxy_tuning
from ...services.proxy_engine import is_haproxy
from ...services.rate_limits import reads_fields
from ...services.security_rules import (
    FINGERPRINT_TOGGLE_FIELDS,
    fingerprint_toggle_default,
    rule_references_fields,
)
from ...services.settings import get_setting, list_settings, set_setting
from ..deps import get_current_user, get_db, rate_limit, require_admin

router = APIRouter()
logger = logging.getLogger(__name__)

# The menu of every user needs these, not only that of administrators.
_READABLE_BY_ALL = frozenset({"dns_management_enabled"})


def _may_read_setting(key: str, user=Depends(get_current_user)):
    return user if key in _READABLE_BY_ALL else require_admin(user)


def _stored_ids(db: Session, key: str) -> list[int]:
    stored = get_setting(db, key, "[]") or "[]"
    try:
        ids = json.loads(stored) if isinstance(stored, str) else []
    except (json.JSONDecodeError, TypeError):
        ids = []
    return [i for i in ids if isinstance(i, int)]


# Capture setting → (default, restore-list setting, does-this-rule-read-it).
_Gates = dict[str, tuple[str, str, Callable[[Any], bool]]]


def _rule_gates() -> _Gates:
    return {
        key: (fingerprint_toggle_default(key), f"{key.removesuffix('_enabled')}_auto_disabled_rule_ids",
              lambda rule, f=fields: rule_references_fields(rule, f))
        for key, fields in FINGERPRINT_TOGGLE_FIELDS.items()
    }


def _rate_limit_gates() -> _Gates:
    return {
        key: (fingerprint_toggle_default(key), f"{key.removesuffix('_enabled')}_auto_disabled_rate_limit_ids",
              lambda limit, f=fields: reads_fields(limit, f))
        for key, fields in FINGERPRINT_TOGGLE_FIELDS.items()
    }


def _risk_gates() -> _Gates:
    from ...core.config import get_settings
    from ...services.risk_scoring import (
        RISK_FINGERPRINT_TOGGLE_FIELDS,
        risk_rule_references_fields,
        risk_rule_references_req_fp,
    )

    gates: _Gates = {
        key: (fingerprint_toggle_default(key), f"{key.removesuffix('_enabled')}_risk_auto_disabled_rule_ids",
              lambda rule, f=fields: risk_rule_references_fields(rule, f))
        for key, fields in RISK_FINGERPRINT_TOGGLE_FIELDS.items()
    }
    gates["req_fp_enabled"] = (str(get_settings().REQ_FP_ENABLED), "risk_auto_disabled_rule_ids",
                               risk_rule_references_req_fp)
    return gates


def _toggle_gate(db: Session, model: Any, gates: _Gates, key: str, enabling: bool) -> None:
    """Disable rules that read a capture while it is off and record them;
    on re-enable, restore a recorded rule only once every capture it reads
    is on again — otherwise hand it to the toggle that is still off."""
    _, store, reads = gates[key]
    held = set(_stored_ids(db, store))
    others = {k: g for k, g in gates.items() if k != key}
    if enabling:
        off = [g for k, g in others.items() if str(get_setting(db, k, g[0])).lower() not in ("true", "1", "yes")]
        for rid in sorted(held):
            rule = db.get(model, rid)
            if rule is None:
                continue
            blocker = next((g for g in off if g[2](rule)), None)
            if blocker:
                set_setting(db, blocker[1], json.dumps(sorted(set(_stored_ids(db, blocker[1])) | {rid})))
            else:
                rule.enabled = True
        set_setting(db, store, "[]")
    else:
        # Rules another toggle already disabled still depend on this capture.
        parked = set().union(*(_stored_ids(db, g[1]) for g in others.values()))
        for rule in db.query(model).all():
            if (rule.enabled or rule.id in parked) and reads(rule):
                rule.enabled = False
                held.add(rule.id)
        set_setting(db, store, json.dumps(sorted(held)))


def _apply_fingerprint_toggle(db: Session, key: str, enabling: bool) -> None:
    from ...models.models import RiskRule

    _toggle_gate(db, SecurityRule, _rule_gates(), key, enabling)
    _toggle_gate(db, RiskRule, _risk_gates(), key, enabling)
    _toggle_gate(db, RateLimit, _rate_limit_gates(), key, enabling)
    db.commit()


@router.get("/settings", response_model=list[SettingResponse])
def list_settings_endpoint(
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    return list_settings(db)


@router.get("/settings/angie/tuning", response_model=AngieTuningState)
def get_angie_tuning(
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    if is_haproxy(db):
        raise HTTPException(status_code=400, detail="Angie tuning is only available on an Angie install")
    return angie_tuning.tuning_state(db)


@router.put("/settings/angie/tuning", response_model=AngieTuningState)
def update_angie_tuning(
    body: AngieTuningUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Validate and write several tuning keys at once.

    The proxy buffer settings constrain each other, so they are checked as
    a group against the final state rather than one key at a time.
    """
    if is_haproxy(db):
        raise HTTPException(status_code=400, detail="Angie tuning is only available on an Angie install")
    err = angie_tuning.validate_pending(db, body.values)
    if err:
        raise HTTPException(status_code=400, detail=err)
    for key, value in body.values.items():
        row = db.query(Setting).filter(Setting.key == key).first()
        if value is None:
            if row is not None:
                db.delete(row)
        elif row is None:
            db.add(Setting(key=key, value=value.strip()))
        else:
            row.value = value.strip()
    db.commit()
    return angie_tuning.tuning_state(db)


@router.get("/settings/{key}", response_model=SettingResponse)
def get_setting_endpoint(
    key: str,
    db: Session = Depends(get_db),
    user=Depends(_may_read_setting),
    _=Depends(rate_limit),
):
    value = get_setting(db, key)
    row = db.query(Setting).filter(Setting.key == key).first()
    if not row:
        row = Setting(key=key, value=value)
    return row


@router.get("/settings/haproxy/tuning", response_model=AngieTuningState)
def get_haproxy_tuning(
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    if not is_haproxy(db):
        raise HTTPException(status_code=400, detail="HAProxy tuning is only available on a HAProxy install")
    return haproxy_tuning.tuning_state(db)


@router.put("/settings/haproxy/tuning", response_model=AngieTuningState)
def update_haproxy_tuning(
    body: AngieTuningUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    if not is_haproxy(db):
        raise HTTPException(status_code=400, detail="HAProxy tuning is only available on a HAProxy install")
    try:
        return haproxy_tuning.apply_update(db, body.values)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/settings/{key}", response_model=SettingResponse)
def update_setting_endpoint(
    key: str,
    s_in: SettingCreate,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    if key == "proxy_engine":
        raise HTTPException(
            status_code=400,
            detail="proxy_engine is chosen at install and cannot be changed on a live install",
        )
    if key == "session_timeout_minutes":
        try:
            val = int(s_in.value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="session_timeout_minutes must be an integer")
        if val <= 4 or val >= 1441:
            raise HTTPException(status_code=400, detail="session_timeout_minutes must be between 5 and 1440")
    if key == "session_warning_seconds":
        try:
            val = int(s_in.value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="session_warning_seconds must be an integer")
        if val <= 4 or val >= 121:
            raise HTTPException(status_code=400, detail="session_warning_seconds must be between 5 and 120")

    if key == "password_min_length":
        try:
            val = int(s_in.value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="password_min_length must be an integer")
        if val < 8 or val > 128:
            raise HTTPException(status_code=400, detail="password_min_length must be between 8 and 128")
    if key in (
        "password_require_uppercase",
        "password_require_lowercase",
        "password_require_digit",
        "password_require_symbol",
    ):
        if (s_in.value or "").strip().lower() not in ("true", "1", "yes", "false", "0", "no"):
            raise HTTPException(status_code=400, detail=f"{key} must be a boolean (true/false)")
    if key == "password_rotation_months":
        try:
            val = int(s_in.value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="password_rotation_months must be an integer")
        if val < 0 or val > 24:
            raise HTTPException(
                status_code=400, detail="password_rotation_months must be between 0 and 24 (0 = disabled)"
            )

    if key in FINGERPRINT_TOGGLE_FIELDS:
        _apply_fingerprint_toggle(db, key, (s_in.value or "").lower() in ("true", "1", "yes"))

    if key == "req_fp_max_body_bytes":
        try:
            val = int(s_in.value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="req_fp_max_body_bytes must be an integer")
        if val < 0 or val > 18_446_744_073_709_551_615:
            raise HTTPException(status_code=400, detail="req_fp_max_body_bytes must be between 0 and 2^64-1")

    if key == "req_fp_enabled":
        enabling = (s_in.value or "").lower() in ("true", "1", "yes")
        if not enabling:
            # API Armor depends on req_fp subfields at runtime. Reject
            # disabling req_fp while API Armor is enabled.
            from ...core.config import get_settings

            _settings = get_settings()
            api_armor_on = get_setting(db, "api_armor_enabled", str(_settings.API_ARMOR_ENABLED)).lower() in (
                "true",
                "1",
                "yes",
            )
            if api_armor_on:
                raise HTTPException(
                    status_code=400,
                    detail="Cannot disable HTTP Request Fingerprinting while API Armor is enabled. "
                    "Disable API Armor first.",
                )
        # Risk rules reading txn.risk_fp.* / req_fp-derived fields.
        from ...models.models import RiskRule

        _toggle_gate(db, RiskRule, _risk_gates(), key, enabling)
        db.commit()

    if key == "restore_client_ip_trusted_network_list":
        # Empty value clears the setting (restore becomes ungated).
        # Multiple list names are stored as a comma-separated string.
        val = (s_in.value or "").strip()
        if val:
            names = [n.strip() for n in val.split(",") if n.strip()]
            for n in names:
                if not db.query(NetworkList).filter(NetworkList.name == n).first():
                    raise HTTPException(
                        status_code=400,
                        detail=f"trusted network list not found: {n}",
                    )

    if key in angie_tuning.ENV_KEYS:
        err = angie_tuning.validate_pending(db, {key: s_in.value})
        if err:
            raise HTTPException(status_code=400, detail=err)

    row = set_setting(db, key, s_in.value)

    if key == "mcp_gateway_enabled" and (s_in.value or "").strip().lower() in ("true", "1", "yes"):
        try:
            from ...services.mcp_self_register import ensure_self_registration

            ensure_self_registration(db)
        except Exception as exc:
            logger.warning("MCP self-registration after feature enable failed: %s", exc)

    return row
