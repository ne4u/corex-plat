"""Bring-your-own-key AI: credentials, settings, status, and the chat stream."""

import json
import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from ...core.middleware import access_token_payload
from ...models.models import AiCredential, User
from ...schemas.ai import (
    AiCredentialCreate,
    AiCredentialResponse,
    AiCredentialUpdate,
    AiModelsResponse,
    AiProviderInfo,
    AiSettings,
    AiStatus,
    AiTestResult,
    ChatRequest,
)
from ...services.ai.chat import ChatSession, ChatUser, run_chat
from ...services.ai.credentials import (
    KEEP,
    credential_to_dict,
    get_ai_settings,
    resolve_credential,
    touch_credential,
    update_ai_settings,
    upsert_credential,
)
from ...services.ai.providers import PROVIDER_LABELS, PROVIDERS, ProviderError, default_model_for, get_adapter
from ...services.ai_secrets import load_secret
from ..deps import MCP_SERVICE_USERNAME, ROLE_LEVEL, get_current_user, get_db, rate_limit, require_admin

logger = logging.getLogger(__name__)
router = APIRouter()


def require_human(user: User = Depends(get_current_user)) -> User:
    """The MCP service principal must never drive the AI endpoints."""
    if user.username == MCP_SERVICE_USERNAME:
        raise HTTPException(status_code=403, detail="Not available to service principals")
    return user


def _require_user_id(user: User) -> int:
    if not getattr(user, "id", None):
        raise HTTPException(status_code=400, detail="Personal AI keys require a persisted user")
    return user.id


async def _test_credential(cred: AiCredential) -> AiTestResult:
    try:
        api_key = load_secret(cred.api_key_enc) or ""
    except ValueError as exc:
        return AiTestResult(ok=False, detail=str(exc))
    try:
        adapter = get_adapter(cred.provider, api_key, cred.base_url)
        detail, models = await adapter.check()
        return AiTestResult(ok=True, detail=detail, models=models[:200])
    except ProviderError as exc:
        return AiTestResult(ok=False, detail=str(exc))
    except Exception as exc:  # noqa: BLE001 — network errors surface to the admin
        return AiTestResult(ok=False, detail=f"Request failed: {type(exc).__name__}")


# ----- Settings / status -----


@router.get("/ai/settings", response_model=AiSettings)
def get_ai_settings_route(db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    return AiSettings(**get_ai_settings(db))


@router.put("/ai/settings", response_model=AiSettings)
def update_ai_settings_route(
    s_in: AiSettings, db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)
):
    try:
        return AiSettings(**update_ai_settings(db, s_in.model_dump()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/ai/status", response_model=AiStatus)
def get_ai_status(db: Session = Depends(get_db), user=Depends(require_human), _=Depends(rate_limit)):
    ai = get_ai_settings(db)
    resolved = None
    if ai["chat_enabled"]:
        try:
            resolved = resolve_credential(db, user, "chat")
        except ValueError:
            resolved = None
    return AiStatus(
        chat_enabled=ai["chat_enabled"],
        allow_user_keys=ai["allow_user_keys"],
        available=bool(ai["chat_enabled"] and resolved),
        provider=resolved.provider if resolved else None,
        model=resolved.model if resolved else None,
        scope=resolved.scope if resolved else None,
        can_write=ROLE_LEVEL.get(user.role, 0) >= ROLE_LEVEL["operator"],
        user=user.username,
        providers=[
            AiProviderInfo(id=p, label=PROVIDER_LABELS.get(p, p), default_model=default_model_for(p)) for p in PROVIDERS
        ],
    )


@router.get("/ai/models", response_model=AiModelsResponse)
async def list_ai_models(
    provider: str | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(require_human),
    _=Depends(rate_limit),
):
    try:
        resolved = resolve_credential(db, user, "chat", provider=provider)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail="Stored AI key could not be decrypted") from exc
    if not resolved:
        raise HTTPException(status_code=404, detail="No AI key configured for this provider")
    try:
        adapter = get_adapter(resolved.provider, resolved.api_key, resolved.base_url)
        models = await adapter.list_models()
    except ProviderError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Request failed: {type(exc).__name__}") from exc
    return AiModelsResponse(provider=resolved.provider, models=models[:500], default_model=resolved.model)


# ----- Org credentials (admin) -----


@router.get("/ai/credentials", response_model=list[AiCredentialResponse])
def list_org_credentials(db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    rows = db.query(AiCredential).filter(AiCredential.scope == "org").order_by(AiCredential.id).all()
    return [credential_to_dict(c) for c in rows]


@router.post("/ai/credentials", response_model=AiCredentialResponse, status_code=201)
def create_org_credential(
    c_in: AiCredentialCreate, db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)
):
    existing = (
        db.query(AiCredential)
        .filter(AiCredential.scope == "org", AiCredential.provider == c_in.provider)
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="An org key for this provider already exists")
    try:
        cred = upsert_credential(
            db,
            scope="org",
            user_id=None,
            provider=c_in.provider,
            api_key=c_in.api_key,
            label=c_in.label,
            base_url=c_in.base_url,
            default_model=c_in.default_model,
            enabled=c_in.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return credential_to_dict(cred)


@router.put("/ai/credentials/{cid}", response_model=AiCredentialResponse)
def update_org_credential(
    cid: int,
    c_in: AiCredentialUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    cred = db.get(AiCredential, cid)
    if not cred or cred.scope != "org":
        raise HTTPException(status_code=404, detail="Credential not found")
    data = c_in.model_dump(exclude_unset=True)
    try:
        cred = upsert_credential(
            db,
            scope="org",
            user_id=None,
            provider=cred.provider,
            api_key=data.get("api_key") or None,
            label=data.get("label", cred.label),
            base_url=data["base_url"] if "base_url" in data else KEEP,
            default_model=data.get("default_model", cred.default_model),
            enabled=data["enabled"] if data.get("enabled") is not None else cred.enabled,
            cred=cred,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return credential_to_dict(cred)


@router.delete("/ai/credentials/{cid}")
def delete_org_credential(cid: int, db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    cred = db.get(AiCredential, cid)
    if not cred or cred.scope != "org":
        raise HTTPException(status_code=404, detail="Credential not found")
    ai = get_ai_settings(db)
    db.delete(cred)
    db.commit()
    cleared = {k: None for k in ("chat_org_credential_id", "analysis_credential_id") if ai.get(k) == cid}
    if cleared:
        update_ai_settings(db, cleared)
    return {"status": "ok"}


@router.post("/ai/credentials/{cid}/test", response_model=AiTestResult)
async def test_org_credential(
    cid: int, db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)
):
    cred = db.get(AiCredential, cid)
    if not cred or cred.scope != "org":
        raise HTTPException(status_code=404, detail="Credential not found")
    return await _test_credential(cred)


# ----- Personal credentials -----


@router.get("/ai/me/credentials", response_model=list[AiCredentialResponse])
def list_my_credentials(db: Session = Depends(get_db), user=Depends(require_human), _=Depends(rate_limit)):
    uid = _require_user_id(user)
    rows = (
        db.query(AiCredential)
        .filter(AiCredential.scope == "user", AiCredential.user_id == uid)
        .order_by(AiCredential.id)
        .all()
    )
    return [credential_to_dict(c) for c in rows]


@router.put("/ai/me/credentials", response_model=AiCredentialResponse)
def upsert_my_credential(
    c_in: AiCredentialCreate, db: Session = Depends(get_db), user=Depends(require_human), _=Depends(rate_limit)
):
    uid = _require_user_id(user)
    if not get_ai_settings(db)["allow_user_keys"]:
        raise HTTPException(status_code=403, detail="Personal AI keys are disabled by your administrator")
    try:
        cred = upsert_credential(
            db,
            scope="user",
            user_id=uid,
            provider=c_in.provider,
            api_key=c_in.api_key,
            label=c_in.label,
            base_url=c_in.base_url,
            default_model=c_in.default_model,
            enabled=c_in.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return credential_to_dict(cred)


def _own_credential(db: Session, user: User, cid: int) -> AiCredential:
    uid = _require_user_id(user)
    cred = db.get(AiCredential, cid)
    if not cred or cred.scope != "user" or cred.user_id != uid:
        raise HTTPException(status_code=404, detail="Credential not found")
    return cred


@router.delete("/ai/me/credentials/{cid}")
def delete_my_credential(cid: int, db: Session = Depends(get_db), user=Depends(require_human), _=Depends(rate_limit)):
    cred = _own_credential(db, user, cid)
    db.delete(cred)
    db.commit()
    return {"status": "ok"}


@router.post("/ai/me/credentials/{cid}/test", response_model=AiTestResult)
async def test_my_credential(
    cid: int, db: Session = Depends(get_db), user=Depends(require_human), _=Depends(rate_limit)
):
    return await _test_credential(_own_credential(db, user, cid))


# ----- Chat -----


@router.post("/ai/chat")
async def ai_chat(
    req: ChatRequest,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_human),
    _=Depends(rate_limit),
):
    """Stream one chat turn as Server-Sent Events (``data: {json}`` per event)."""
    if not get_ai_settings(db)["chat_enabled"]:
        raise HTTPException(status_code=403, detail="AI chat is disabled by your administrator")
    try:
        resolved = resolve_credential(db, user, "chat", provider=req.provider, model=req.model)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail="Stored AI key could not be decrypted") from exc
    if not resolved:
        raise HTTPException(status_code=400, detail="No AI key is configured for chat")
    if not resolved.model:
        raise HTTPException(status_code=400, detail="No model selected for this provider")
    touch_credential(db, resolved.id)

    token_payload = access_token_payload(request) or {}
    try:
        session = ChatSession(
            ChatUser(
                user_id=getattr(user, "id", None),
                username=user.username,
                role=user.role or "viewer",
                pwd_exp=bool(token_payload.get("pwd_exp")),
            ),
            resolved,
        )
    except ProviderError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    history = [m.model_dump(exclude_none=True) for m in req.messages]
    confirmation = req.confirmation.model_dump() if req.confirmation else None

    async def events():
        try:
            async for ev in run_chat(session, history, confirmation):
                yield f"data: {json.dumps(ev, default=str)}\n\n"
        except Exception:
            logger.exception("AI chat stream failed")
            yield f"data: {json.dumps({'type': 'error', 'message': 'Chat failed unexpectedly'})}\n\n"
            yield f"data: {json.dumps({'type': 'done', 'status': 'error'})}\n\n"

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
