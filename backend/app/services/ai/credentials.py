"""AI credential storage, settings, and resolution.

Org-scoped credentials are managed by admins and are used for chat (unless a
user brings their own key) and for background Page Protect analysis.
User-scoped credentials override the org chat key for that user only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ...models.models import AiCredential, User
from ..ai_secrets import key_last4, load_secret, store_secret
from ..settings import get_setting, set_setting
from .providers import PROVIDERS, default_model_for

_SETTINGS_DEFAULTS: dict[str, Any] = {
    "chat_enabled": False,
    "allow_user_keys": True,
    "chat_org_credential_id": None,
    "analysis_credential_id": None,
}


@dataclass
class ResolvedCredential:
    id: int
    scope: str
    provider: str
    api_key: str
    base_url: str | None
    model: str


def get_ai_settings(db: Session) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, default in _SETTINGS_DEFAULTS.items():
        raw = get_setting(db, f"ai_{key}", None)
        if isinstance(default, bool):
            out[key] = default if raw is None else str(raw).lower() in ("true", "1", "yes")
        else:
            try:
                out[key] = int(raw) if raw not in (None, "", "None") else None
            except (TypeError, ValueError):
                out[key] = None
    return out


def update_ai_settings(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    for key, value in updates.items():
        if key not in _SETTINGS_DEFAULTS:
            continue
        if key.endswith("_credential_id") and value is not None:
            cred = db.get(AiCredential, int(value))
            if not cred or cred.scope != "org":
                raise ValueError(f"{key} must reference an org credential")
        stored = "" if value is None else (str(value).lower() if isinstance(value, bool) else str(value))
        set_setting(db, f"ai_{key}", stored)
    return get_ai_settings(db)


def validate_provider(provider: str) -> str:
    p = (provider or "").strip().lower()
    if p not in PROVIDERS:
        raise ValueError(f"provider must be one of: {', '.join(sorted(PROVIDERS))}")
    return p


def validate_base_url(base_url: str | None) -> str | None:
    """Admin-supplied base URL for OpenAI-compatible / Azure providers."""
    if not base_url:
        return None
    from ..page_protect_fetch import is_hasher_url_safe

    url = base_url.strip().rstrip("/")
    if not url.startswith("https://") and not url.startswith("http://"):
        raise ValueError("base_url must be an http(s) URL")
    safe, reason = is_hasher_url_safe(url)
    if not safe:
        raise ValueError(f"base_url rejected: {reason}")
    return url


def credential_to_dict(cred: AiCredential) -> dict[str, Any]:
    return {
        "id": cred.id,
        "scope": cred.scope,
        "user_id": cred.user_id,
        "provider": cred.provider,
        "label": cred.label,
        "configured": bool(cred.api_key_enc),
        "key_last4": cred.key_last4,
        "base_url": cred.base_url,
        "default_model": cred.default_model,
        "enabled": bool(cred.enabled),
        "last_used_at": cred.last_used_at,
        "created_at": cred.created_at,
        "updated_at": cred.updated_at,
    }


KEEP: Any = object()


def upsert_credential(
    db: Session,
    *,
    scope: str,
    user_id: int | None,
    provider: str,
    api_key: str | None,
    label: str | None = None,
    base_url: str | None | Any = None,
    default_model: str | None = None,
    enabled: bool = True,
    cred: AiCredential | None = None,
) -> AiCredential:
    """``base_url=KEEP`` leaves an existing value alone; ``None`` or ``""`` clears it."""
    provider = validate_provider(provider)
    if scope == "user" and ((base_url is not KEEP and base_url) or provider == "openai_compatible"):
        raise ValueError("Custom base URLs (OpenAI-compatible / Azure) are only allowed on org credentials")
    if cred is None:
        cred = (
            db.query(AiCredential)
            .filter(AiCredential.scope == scope, AiCredential.provider == provider)
            .filter(AiCredential.user_id == user_id if user_id is not None else AiCredential.user_id.is_(None))
            .first()
        )
    if base_url is KEEP:
        new_base = cred.base_url if cred else None
    else:
        new_base = validate_base_url(base_url) if base_url else None
    if provider == "openai_compatible" and scope == "org" and not new_base:
        # Without one the custom key would be sent to api.openai.com.
        raise ValueError("openai_compatible credentials require a base_url")
    if cred is None:
        if not api_key:
            raise ValueError("api_key is required")
        cred = AiCredential(scope=scope, user_id=user_id, provider=provider)
        db.add(cred)
    if api_key:
        cred.api_key_enc = store_secret(api_key.strip())
        cred.key_last4 = key_last4(api_key.strip())
    cred.provider = provider
    cred.label = label
    if scope == "org":
        cred.base_url = new_base
    cred.default_model = (default_model or "").strip() or None
    cred.enabled = enabled
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ValueError("A key for this provider already exists") from exc
    db.refresh(cred)
    return cred


def _to_resolved(cred: AiCredential, model: str | None = None) -> ResolvedCredential:
    api_key = load_secret(cred.api_key_enc) or ""
    return ResolvedCredential(
        id=cred.id,
        scope=cred.scope,
        provider=cred.provider,
        api_key=api_key,
        base_url=cred.base_url,
        model=(model or cred.default_model or default_model_for(cred.provider)),
    )


def _org_credential(db: Session, setting_id: int | None) -> AiCredential | None:
    if setting_id:
        cred = db.get(AiCredential, setting_id)
        if cred and cred.scope == "org" and cred.enabled:
            return cred
    return (
        db.query(AiCredential)
        .filter(AiCredential.scope == "org", AiCredential.enabled == True)  # noqa: E712
        .order_by(AiCredential.id)
        .first()
    )


def resolve_credential(
    db: Session,
    user: User | None,
    purpose: str,
    *,
    provider: str | None = None,
    model: str | None = None,
) -> ResolvedCredential | None:
    """Pick the key to use. ``purpose`` is ``chat`` or ``analysis``."""
    ai = get_ai_settings(db)
    if purpose == "analysis":
        cred = _org_credential(db, ai["analysis_credential_id"])
        return _to_resolved(cred, model) if cred else None

    if user is not None and getattr(user, "id", None) and ai["allow_user_keys"]:
        q = db.query(AiCredential).filter(
            AiCredential.scope == "user",
            AiCredential.user_id == user.id,
            AiCredential.enabled == True,  # noqa: E712
        )
        if provider:
            q = q.filter(AiCredential.provider == provider)
        cred = q.order_by(AiCredential.updated_at.desc()).first()
        if cred:
            return _to_resolved(cred, model)

    if provider:
        cred = (
            db.query(AiCredential)
            .filter(
                AiCredential.scope == "org",
                AiCredential.provider == provider,
                AiCredential.enabled == True,  # noqa: E712
            )
            .first()
        )
    else:
        cred = _org_credential(db, ai["chat_org_credential_id"])
    return _to_resolved(cred, model) if cred else None


def touch_credential(db: Session, cred_id: int) -> None:
    from ...models.base import utcnow

    cred = db.get(AiCredential, cred_id)
    if cred:
        cred.last_used_at = utcnow()
        db.commit()
