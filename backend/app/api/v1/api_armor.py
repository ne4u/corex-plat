"""API Armor endpoint router.

Provides CRUD and runtime-test endpoints for the API Armor feature (GraphQL
protection, schema validation, auth validation, behavioral profiling).
"""

import json
import logging
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy.orm import Session

from ...core.config import get_settings
from ...models.api_armor import ApiSchema, OpenApiSpec
from ...services.settings import get_setting, set_setting
from ..deps import get_current_user, get_db, rate_limit, require_write

logger = logging.getLogger(__name__)
settings = get_settings()
router = APIRouter()


class ApiArmorSettings(BaseModel):
    """API Armor feature settings (stored in DB settings table with env fallbacks)."""

    api_armor_enabled: bool = Field(default=False, description="Master toggle for API Armor")
    api_armor_max_body_bytes: int = Field(default=1048576, description="Max request body size for inspection (bytes)")
    api_armor_module_enabled: bool = Field(
        default=True,
        description="Ignored. The policy agent always enforces API Armor in-process. Kept for compatibility.",
    )
    warnings: list[str] = Field(default_factory=list, description="Scope and opt-in warnings")
    api_armor_schema_learning_enabled: bool = Field(
        default=False, description="Enable learned schema inference from traffic"
    )
    api_armor_profiling_learning_enabled: bool = Field(
        default=False, description="Enable behavioral profile learning from traffic"
    )
    api_armor_profile_retention_days: int = Field(
        default=30, description="Retention for behavioral profiles and anomalies"
    )
    api_armor_scope: str = Field(default="listener", description="API Armor scope: listener, backend, or path")
    api_armor_backend_ids: list[int] = Field(
        default_factory=list, description="Backend IDs to protect when scope is backend"
    )
    api_armor_path_patterns: list[str] = Field(
        default_factory=list, description="Path regex patterns to protect when scope is path, or to narrow the backend scope"
    )


def _parse_json_list(value: str | None, item_type: type) -> list[Any]:
    """Parse a JSON list stored as a string, falling back to an empty list."""
    if not value:
        return []
    try:
        parsed = json.loads(value)
        if not isinstance(parsed, list):
            return []
        return [item_type(x) for x in parsed]
    except (json.JSONDecodeError, TypeError, ValueError):
        return []


def _api_armor_warnings(db: Session, scope: str, backend_ids: list[int], path_patterns: list[str]) -> list[str]:
    """Tell operators when a scope cannot actually enforce anything."""
    from ...models.api_armor import AuthPolicy
    from ...models.models import Listener

    warnings: list[str] = []
    if scope == "backend" and not backend_ids:
        warnings.append("API Armor scope is backend but no backend ids are selected, so no traffic is gated.")
    if scope == "path" and not path_patterns:
        warnings.append("API Armor scope is path but there are no path patterns, so no traffic is gated.")
    if scope == "listener":
        for listener in db.query(Listener).order_by(Listener.id).all():
            if (listener.mode or "http") != "http":
                continue
            options = listener.options or {}
            if not options.get("api_armor"):
                warnings.append(
                    f"Listener {listener.name} ({listener.id}) has not opted in to API Armor."
                )
    for policy in db.query(AuthPolicy).filter(AuthPolicy.enabled.is_(True)).all():
        if not (policy.listener_ids or []) and (policy.backend_ids or []):
            warnings.append(
                f"Auth policy {policy.name} is backend-scoped and is enforced only when the engine supplies backend_id."
            )
    return warnings


def _get_api_armor_settings(db: Session) -> dict:
    """Read all API Armor settings from DB with env fallbacks."""
    scope = get_setting(db, "api_armor_scope", settings.API_ARMOR_SCOPE).lower()
    if scope not in ("listener", "backend", "path"):
        scope = "listener"
    backend_ids = _parse_json_list(get_setting(db, "api_armor_backend_ids", settings.API_ARMOR_BACKEND_IDS), int)
    path_patterns = _parse_json_list(get_setting(db, "api_armor_path_patterns", settings.API_ARMOR_PATH_PATTERNS), str)
    return {
        "api_armor_enabled": get_setting(db, "api_armor_enabled", str(settings.API_ARMOR_ENABLED)).lower()
        in ("true", "1", "yes"),
        "api_armor_max_body_bytes": int(
            get_setting(db, "api_armor_max_body_bytes", str(settings.API_ARMOR_MAX_BODY_BYTES))
        ),
        "api_armor_module_enabled": get_setting(
            db, "api_armor_module_enabled", str(settings.API_ARMOR_MODULE_ENABLED)
        ).lower()
        in ("true", "1", "yes"),
        "api_armor_schema_learning_enabled": get_setting(db, "api_armor_schema_learning_enabled", "false").lower()
        in ("true", "1", "yes"),
        "api_armor_profiling_learning_enabled": get_setting(db, "api_armor_profiling_learning_enabled", "false").lower()
        in ("true", "1", "yes"),
        "api_armor_profile_retention_days": int(
            get_setting(db, "api_armor_profile_retention_days", str(settings.API_ARMOR_PROFILE_RETENTION_DAYS))
        ),
        "api_armor_scope": scope,
        "api_armor_backend_ids": backend_ids,
        "api_armor_path_patterns": path_patterns,
        "warnings": _api_armor_warnings(db, scope, backend_ids, path_patterns),
    }


def _update_api_armor_settings(db: Session, updates: dict) -> dict:
    """Update API Armor settings in DB."""
    if "api_armor_enabled" in updates:
        enabling = str(updates["api_armor_enabled"]).lower() in ("true", "1", "yes")
        if enabling:
            # API Armor depends on req_fp subfields at runtime (req_fp_ctype,
            # req_fp_method, req_fp_path, etc. are read by the body parser).
            # Reject enabling API Armor if request fingerprinting is disabled.
            req_fp_on = get_setting(db, "req_fp_enabled", str(settings.REQ_FP_ENABLED)).lower() in ("true", "1", "yes")
            if not req_fp_on:
                raise HTTPException(
                    status_code=400,
                    detail="API Armor requires HTTP Request Fingerprinting to be enabled. "
                    "Enable it under Global Options → Client identification first.",
                )
        set_setting(db, "api_armor_enabled", str(updates["api_armor_enabled"]).lower())
    if "api_armor_max_body_bytes" in updates:
        val = int(updates["api_armor_max_body_bytes"])
        if val < 1024:
            raise HTTPException(status_code=400, detail="api_armor_max_body_bytes must be at least 1024 bytes")
        set_setting(db, "api_armor_max_body_bytes", str(val))
    if "api_armor_module_enabled" in updates:
        set_setting(db, "api_armor_module_enabled", str(updates["api_armor_module_enabled"]).lower())
    if "api_armor_schema_learning_enabled" in updates:
        set_setting(db, "api_armor_schema_learning_enabled", str(updates["api_armor_schema_learning_enabled"]).lower())
    if "api_armor_profiling_learning_enabled" in updates:
        set_setting(
            db, "api_armor_profiling_learning_enabled", str(updates["api_armor_profiling_learning_enabled"]).lower()
        )
    if "api_armor_profile_retention_days" in updates:
        val = int(updates["api_armor_profile_retention_days"])
        if val < 1:
            raise HTTPException(status_code=400, detail="api_armor_profile_retention_days must be at least 1")
        set_setting(db, "api_armor_profile_retention_days", str(val))
    if "api_armor_scope" in updates:
        scope = str(updates["api_armor_scope"]).lower()
        if scope not in ("listener", "backend", "path"):
            raise HTTPException(status_code=400, detail="api_armor_scope must be listener, backend, or path")
        set_setting(db, "api_armor_scope", scope)
    if "api_armor_backend_ids" in updates:
        backend_ids = [
            int(x)
            for x in updates["api_armor_backend_ids"]
            if isinstance(x, int) or (isinstance(x, str) and x.isdigit())
        ]
        set_setting(db, "api_armor_backend_ids", json.dumps(backend_ids))
    if "api_armor_path_patterns" in updates:
        path_patterns = [str(x) for x in updates["api_armor_path_patterns"] if x]
        # Validate each pattern is a parseable regex to avoid breaking HAProxy
        from ...services.api_armor_paths import rust_regex_ok

        for pattern in path_patterns:
            if not rust_regex_ok(pattern):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid path regex pattern '{pattern}': must be a Rust-compatible regular expression",
                )
        set_setting(db, "api_armor_path_patterns", json.dumps(path_patterns))
    db.commit()
    # The leader tails the profiling log. A save on a non-leader is picked
    # up by the leader renewal loop. Failure to sync must not fail the save.
    try:
        from ...core.leader import holds_leader_lock

        if holds_leader_lock():
            from ...services.api_armor_profiler import sync_api_armor_learners

            sync_api_armor_learners(db)
    except Exception as exc:
        logger.warning("API Armor learner sync after settings update failed: %s", exc)
    return _get_api_armor_settings(db)


@router.get("/api-armor/settings", response_model=ApiArmorSettings)
def get_api_armor_settings_route(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get API Armor feature settings."""
    return ApiArmorSettings(**_get_api_armor_settings(db))


@router.put("/api-armor/settings", response_model=ApiArmorSettings)
def update_api_armor_settings_route(
    s_in: ApiArmorSettings,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Update API Armor feature settings. Fields that are not sent keep their value."""
    result = _update_api_armor_settings(db, s_in.model_dump(exclude_unset=True))
    return ApiArmorSettings(**result)


# ----- Preset Security Rules -----


class PresetRuleResponse(BaseModel):
    """A preset API Armor security rule definition."""

    name: str
    description: str
    expression: str
    action: str
    log: bool
    status_code: int | None = None


class ApplyPresetsRequest(BaseModel):
    """Request to apply preset rules."""

    listener_ids: list[int] | None = None


class ApplyPresetsResponse(BaseModel):
    """Response after applying preset rules."""

    applied: int
    rules: list[dict] = []


@router.get("/api-armor/presets", response_model=list[PresetRuleResponse])
def list_preset_rules(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List available API Armor preset security rules."""
    from ...services.api_armor_presets import get_preset_rules

    presets = get_preset_rules()
    return [PresetRuleResponse(**p) for p in presets]


@router.post("/api-armor/presets/apply", response_model=ApplyPresetsResponse)
def apply_preset_rules(
    req: ApplyPresetsRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Apply all API Armor preset security rules that don't already exist."""
    from ...services.api_armor_presets import apply_preset_rules as _apply

    created = _apply(db, listener_ids=req.listener_ids)
    return ApplyPresetsResponse(
        applied=len(created),
        rules=[{"id": r.id, "name": r.name} for r in created],
    )


# ----- OpenAPI Specs -----


class OpenApiSpecCreate(BaseModel):
    name: str
    spec: str  # raw JSON or YAML text
    listener_ids: list[int] = Field(default_factory=list)
    backend_ids: list[int] = Field(default_factory=list)


class OpenApiSpecResponse(BaseModel):
    id: int
    name: str
    version: str | None = None
    listener_ids: list[int] = Field(default_factory=list)
    backend_ids: list[int] = Field(default_factory=list)
    enabled: bool = True
    schema_count: int = 0
    created_at: str | None = None
    updated_at: str | None = None


class ApiSchemaResponse(BaseModel):
    id: int
    name: str
    method: str
    path: str
    schema_def: dict
    spec_id: int | None = None
    source: str = "openapi"
    enabled: bool = True
    sample_count: int = 0


@router.get("/api-armor/specs", response_model=list[OpenApiSpecResponse])
def list_openapi_specs(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List all uploaded OpenAPI specs."""
    specs = db.query(OpenApiSpec).order_by(OpenApiSpec.id).all()
    result = []
    for s in specs:
        schema_count = db.query(ApiSchema).filter(ApiSchema.spec_id == s.id).count()
        result.append(
            OpenApiSpecResponse(
                id=s.id,
                name=s.name,
                version=s.version,
                listener_ids=s.listener_ids or [],
                backend_ids=s.backend_ids or [],
                enabled=s.enabled,
                schema_count=schema_count,
                created_at=s.created_at.isoformat() if s.created_at else None,
                updated_at=s.updated_at.isoformat() if s.updated_at else None,
            )
        )
    return result


@router.post("/api-armor/specs", response_model=OpenApiSpecResponse)
def create_openapi_spec(
    s_in: OpenApiSpecCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Upload and import an OpenAPI spec, extracting per-endpoint schemas."""
    from ...services.api_armor_schemas import import_openapi_spec

    try:
        spec, schemas = import_openapi_spec(
            db,
            name=s_in.name,
            spec_text=s_in.spec,
            listener_ids=s_in.listener_ids,
            backend_ids=s_in.backend_ids,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return OpenApiSpecResponse(
        id=spec.id,
        name=spec.name,
        version=spec.version,
        listener_ids=spec.listener_ids or [],
        backend_ids=spec.backend_ids or [],
        enabled=spec.enabled,
        schema_count=len(schemas),
        created_at=spec.created_at.isoformat() if spec.created_at else None,
        updated_at=spec.updated_at.isoformat() if spec.updated_at else None,
    )


@router.delete("/api-armor/specs/{sid}")
def delete_openapi_spec(
    sid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete an OpenAPI spec and its associated schemas."""
    spec = db.get(OpenApiSpec, sid)
    if not spec:
        raise HTTPException(status_code=404, detail="Spec not found")
    db.delete(spec)
    db.commit()
    return {"status": "ok"}


@router.get("/api-armor/specs/{sid}/schemas", response_model=list[ApiSchemaResponse])
def list_spec_schemas(
    sid: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List the per-endpoint schemas extracted from an OpenAPI spec."""
    spec = db.get(OpenApiSpec, sid)
    if not spec:
        raise HTTPException(status_code=404, detail="Spec not found")
    schemas = db.query(ApiSchema).filter(ApiSchema.spec_id == sid).order_by(ApiSchema.id).all()
    return [
        ApiSchemaResponse(
            id=s.id,
            name=s.name,
            method=s.method,
            path=s.path,
            schema_def=s.schema,
            spec_id=s.spec_id,
            source=s.source,
            enabled=s.enabled,
            sample_count=s.sample_count or 0,
        )
        for s in schemas
    ]


@router.get("/api-armor/schemas", response_model=list[ApiSchemaResponse])
def list_all_schemas(
    method: str | None = None,
    path: str | None = None,
    source: str | None = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List all API schemas (from OpenAPI specs and learned)."""
    q = db.query(ApiSchema)
    if method:
        q = q.filter(ApiSchema.method == method.upper())
    if path:
        q = q.filter(ApiSchema.path == path)
    if source:
        q = q.filter(ApiSchema.source == source)
    schemas = q.order_by(ApiSchema.id).all()
    return [
        ApiSchemaResponse(
            id=s.id,
            name=s.name,
            method=s.method,
            path=s.path,
            schema_def=s.schema,
            spec_id=s.spec_id,
            source=s.source,
            enabled=s.enabled,
            sample_count=s.sample_count or 0,
        )
        for s in schemas
    ]


@router.put("/api-armor/schemas/{sid}", response_model=ApiSchemaResponse)
def update_schema(
    sid: int,
    s_in: ApiSchemaResponse,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Update an API schema (e.g., edit a learned schema)."""
    schema = db.get(ApiSchema, sid)
    if not schema:
        raise HTTPException(status_code=404, detail="Schema not found")
    if schema.source == "learned" and s_in.enabled and not schema.enabled:
        minimum = int(get_settings().API_ARMOR_SCHEMA_LEARN_MIN_SAMPLES)
        if (schema.sample_count or 0) < minimum:
            raise HTTPException(
                status_code=400,
                detail=f"learned schema needs at least {minimum} samples before it can be enabled",
            )
    schema.enabled = s_in.enabled
    if s_in.schema_def:
        schema.schema = s_in.schema_def
    db.commit()
    db.refresh(schema)
    return ApiSchemaResponse(
        id=schema.id,
        name=schema.name,
        method=schema.method,
        path=schema.path,
        schema_def=schema.schema,
        spec_id=schema.spec_id,
        source=schema.source,
        enabled=schema.enabled,
        sample_count=schema.sample_count or 0,
    )


@router.delete("/api-armor/schemas/learned")
def delete_learned_schemas(
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete every learned schema. OpenAPI schemas stay with their spec.

    Rows leave the published schema index on the next config apply.
    """
    count = (
        db.query(ApiSchema)
        .filter(ApiSchema.source == "learned")
        .delete(synchronize_session=False)
    )
    db.commit()
    return {"deleted": count}


@router.post("/api-armor/schemas/{sid}/approve", response_model=ApiSchemaResponse)
def approve_schema(
    sid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Enable a learned schema after it has reached the minimum sample count."""
    from ...services.api_armor_schemas import approve_learned_schema

    try:
        schema = approve_learned_schema(db, sid)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return ApiSchemaResponse(
        id=schema.id,
        name=schema.name,
        method=schema.method,
        path=schema.path,
        schema_def=schema.schema,
        spec_id=schema.spec_id,
        source=schema.source,
        enabled=schema.enabled,
        sample_count=schema.sample_count or 0,
    )


@router.delete("/api-armor/schemas/{sid}")
def delete_schema(
    sid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete one learned schema so a later observation starts fresh.

    OpenAPI schemas belong to an uploaded spec and are removed with it.
    The row leaves the published schema index on the next config apply.
    """
    schema = db.get(ApiSchema, sid)
    if not schema:
        raise HTTPException(status_code=404, detail="Schema not found")
    if schema.source != "learned":
        raise HTTPException(
            status_code=409,
            detail="OpenAPI schemas are removed by deleting their spec",
        )
    db.delete(schema)
    db.commit()
    return {"status": "ok"}


# ----- Auth Policies -----


class AuthPolicyCreate(BaseModel):
    name: str
    listener_ids: list[int] = Field(default_factory=list)
    backend_ids: list[int] = Field(default_factory=list)
    auth_type: str = "jwt"
    jwt_algorithm: str = "hs256"
    jwt_secret_env: str | None = None
    jwt_jwks_url: str | None = None
    jwt_cookie: str | None = None
    jwt_issuer: str | None = None
    jwt_audience: str | None = None
    jwt_claim_headers: list[dict] = Field(default_factory=list)
    api_key_header: str | None = None
    api_key_list_id: int | None = None
    on_failure: str = "block"
    enabled: bool = True

    @field_validator("auth_type")
    @classmethod
    def _auth_type(cls, value: str) -> str:
        kind = (value or "").strip().lower()
        if kind not in ("jwt", "api_key", "both"):
            raise ValueError("auth_type must be jwt, api_key, or both")
        return kind

    @field_validator("on_failure")
    @classmethod
    def _on_failure(cls, value: str) -> str:
        action = (value or "").strip().lower()
        if action not in ("block", "challenge", "log_only"):
            raise ValueError("on_failure must be block, challenge, or log_only")
        return action

    @field_validator("jwt_algorithm")
    @classmethod
    def _jwt_algorithm(cls, value: str) -> str:
        from ...services.api_armor_oidc import JWT_ALGORITHMS

        algorithm = (value or "hs256").strip().lower()
        if algorithm == "es512":
            raise ValueError("es512 is not supported; use es256 or es384")
        if algorithm in ("none", "") or algorithm not in JWT_ALGORITHMS:
            raise ValueError("jwt_algorithm must be one of: " + ", ".join(JWT_ALGORITHMS))
        return algorithm

    @field_validator("jwt_jwks_url")
    @classmethod
    def _jwt_jwks_url(cls, value: str | None) -> str | None:
        from ...services.api_armor_oidc import normalize_https_url

        if value is None or not value.strip():
            return None
        return normalize_https_url(value, field="jwt_jwks_url")

    @field_validator("jwt_cookie")
    @classmethod
    def _jwt_cookie(cls, value: str | None) -> str | None:
        name = (value or "").strip()
        if not name:
            return None
        # RFC 6265 cookie-name (an HTTP token).
        if len(name) > 128 or not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", name):
            raise ValueError("jwt_cookie must be a valid cookie name")
        return name

    @model_validator(mode="after")
    def _asymmetric_needs_jwks(self) -> AuthPolicyCreate:
        from ...services.api_armor_oidc import is_asymmetric

        if self.auth_type in ("jwt", "both") and is_asymmetric(self.jwt_algorithm):
            if not self.jwt_jwks_url:
                raise ValueError("jwt_jwks_url is required for asymmetric JWT algorithms")
        return self

    @field_validator("jwt_secret_env")
    @classmethod
    def _jwt_secret_env(cls, value: str | None) -> str | None:
        from ...services.api_armor_keys import jwt_secret_env_ok

        if value is None or value == "":
            return None
        if not jwt_secret_env_ok(value):
            raise ValueError("jwt_secret_env must match API_ARMOR_JWT_[A-Z0-9_]+")
        return value

    @field_validator("jwt_claim_headers")
    @classmethod
    def _claim_headers(cls, value: list[dict]) -> list[dict]:
        blocked = {
            "host",
            "content-length",
            "content-type",
            "transfer-encoding",
            "authorization",
            "cookie",
            "set-cookie",
            "connection",
            "forwarded",
        }
        for item in value:
            header = str(item.get("header", "")).strip().lower()
            if header in blocked or header.startswith("x-forwarded-") or header.startswith("x-real-"):
                raise ValueError(f"claim header {header} is reserved")
        return value


class AuthPolicyResponse(BaseModel):
    id: int
    name: str
    listener_ids: list[int] = Field(default_factory=list)
    backend_ids: list[int] = Field(default_factory=list)
    auth_type: str = "jwt"
    jwt_algorithm: str = "hs256"
    jwt_secret_env: str | None = None
    jwt_jwks_url: str | None = None
    jwt_cookie: str | None = None
    jwt_issuer: str | None = None
    jwt_audience: str | None = None
    jwt_claim_headers: list[dict] = Field(default_factory=list)
    api_key_header: str | None = None
    api_key_list_id: int | None = None
    on_failure: str = "block"
    enabled: bool = True


class OidcDiscoverRequest(BaseModel):
    issuer: str


@router.post("/api-armor/auth-policies/oidc-discover")
def oidc_discover(
    body: OidcDiscoverRequest,
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Resolve ``jwks_uri`` + signing algorithms from an OIDC issuer."""
    from ...services.api_armor_oidc import OidcDiscoveryError, discover

    try:
        return discover(body.issuer)
    except OidcDiscoveryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/api-armor/auth-policies", response_model=list[AuthPolicyResponse])
def list_auth_policies(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List all auth policies."""
    from ...models.api_armor import AuthPolicy

    policies = db.query(AuthPolicy).order_by(AuthPolicy.id).all()
    return [
        AuthPolicyResponse(
            id=p.id,
            name=p.name,
            listener_ids=p.listener_ids or [],
            backend_ids=p.backend_ids or [],
            auth_type=p.auth_type,
            jwt_algorithm=p.jwt_algorithm,
            jwt_secret_env=p.jwt_secret_env,
            jwt_jwks_url=p.jwt_jwks_url,
            jwt_cookie=p.jwt_cookie,
            jwt_issuer=p.jwt_issuer,
            jwt_audience=p.jwt_audience,
            jwt_claim_headers=p.jwt_claim_headers or [],
            api_key_header=p.api_key_header,
            api_key_list_id=p.api_key_list_id,
            on_failure=p.on_failure,
            enabled=p.enabled,
        )
        for p in policies
    ]


@router.post("/api-armor/auth-policies", response_model=AuthPolicyResponse)
def create_auth_policy(
    p_in: AuthPolicyCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Create a new auth policy."""
    from ...models.api_armor import AuthPolicy

    existing = db.query(AuthPolicy).filter(AuthPolicy.name == p_in.name).first()
    if existing:
        raise HTTPException(status_code=409, detail="Auth policy with this name already exists")
    policy = AuthPolicy(**p_in.model_dump())
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return AuthPolicyResponse(
        id=policy.id,
        name=policy.name,
        listener_ids=policy.listener_ids or [],
        backend_ids=policy.backend_ids or [],
        auth_type=policy.auth_type,
        jwt_algorithm=policy.jwt_algorithm,
        jwt_secret_env=policy.jwt_secret_env,
        jwt_jwks_url=policy.jwt_jwks_url,
        jwt_cookie=policy.jwt_cookie,
        jwt_issuer=policy.jwt_issuer,
        jwt_audience=policy.jwt_audience,
        jwt_claim_headers=policy.jwt_claim_headers or [],
        api_key_header=policy.api_key_header,
        api_key_list_id=policy.api_key_list_id,
        on_failure=policy.on_failure,
        enabled=policy.enabled,
    )


@router.put("/api-armor/auth-policies/{pid}", response_model=AuthPolicyResponse)
def update_auth_policy(
    pid: int,
    p_in: AuthPolicyCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Update an auth policy."""
    from ...models.api_armor import AuthPolicy

    policy = db.get(AuthPolicy, pid)
    if not policy:
        raise HTTPException(status_code=404, detail="Auth policy not found")
    if db.query(AuthPolicy).filter(AuthPolicy.name == p_in.name, AuthPolicy.id != pid).first():
        raise HTTPException(status_code=409, detail="Auth policy with this name already exists")
    for k, v in p_in.model_dump().items():
        setattr(policy, k, v)
    db.commit()
    db.refresh(policy)
    return AuthPolicyResponse(
        id=policy.id,
        name=policy.name,
        listener_ids=policy.listener_ids or [],
        backend_ids=policy.backend_ids or [],
        auth_type=policy.auth_type,
        jwt_algorithm=policy.jwt_algorithm,
        jwt_secret_env=policy.jwt_secret_env,
        jwt_jwks_url=policy.jwt_jwks_url,
        jwt_cookie=policy.jwt_cookie,
        jwt_issuer=policy.jwt_issuer,
        jwt_audience=policy.jwt_audience,
        jwt_claim_headers=policy.jwt_claim_headers or [],
        api_key_header=policy.api_key_header,
        api_key_list_id=policy.api_key_list_id,
        on_failure=policy.on_failure,
        enabled=policy.enabled,
    )


@router.delete("/api-armor/auth-policies/{pid}")
def delete_auth_policy(
    pid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete an auth policy."""
    from ...models.api_armor import AuthPolicy

    policy = db.get(AuthPolicy, pid)
    if not policy:
        raise HTTPException(status_code=404, detail="Auth policy not found")
    db.delete(policy)
    db.commit()
    return {"status": "ok"}


# ----- API Key Lists -----


class ApiKeyListEntryCreate(BaseModel):
    value: str = Field(min_length=1)
    note: str | None = None


class ApiKeyListCreate(BaseModel):
    name: str
    description: str | None = None
    entries: list[str | ApiKeyListEntryCreate] = Field(default_factory=list)


class ApiKeyListEntryResponse(BaseModel):
    id: int
    value: str
    note: str | None = None


class ApiKeyListResponse(BaseModel):
    id: int
    name: str
    description: str | None = None
    entries: list[ApiKeyListEntryResponse] = Field(default_factory=list)


def _masked_key_entry(entry) -> ApiKeyListEntryResponse:
    return ApiKeyListEntryResponse(id=entry.id, value=entry.key_prefix or "****", note=entry.note)


def _new_key_entry(list_id: int, raw: str, note: str | None = None):
    from ...models.api_armor import ApiKeyListEntry
    from ...services.api_armor_keys import hash_api_key, mask_api_key

    return ApiKeyListEntry(list_id=list_id, value=hash_api_key(raw), key_prefix=mask_api_key(raw), note=note)


@router.get("/api-armor/api-key-lists", response_model=list[ApiKeyListResponse])
def list_api_key_lists(
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """List all API key lists."""
    from ...models.api_armor import ApiKeyList, ApiKeyListEntry

    lists = db.query(ApiKeyList).order_by(ApiKeyList.id).all()
    result = []
    for l in lists:
        entries = db.query(ApiKeyListEntry).filter(ApiKeyListEntry.list_id == l.id).all()
        result.append(
            ApiKeyListResponse(
                id=l.id,
                name=l.name,
                description=l.description,
                entries=[_masked_key_entry(e) for e in entries],
            )
        )
    return result


@router.post("/api-armor/api-key-lists", response_model=ApiKeyListResponse)
def create_api_key_list(
    k_in: ApiKeyListCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Create a new API key list with entries."""
    from ...models.api_armor import ApiKeyList, ApiKeyListEntry

    existing = db.query(ApiKeyList).filter(ApiKeyList.name == k_in.name).first()
    if existing:
        raise HTTPException(status_code=409, detail="API key list with this name already exists")
    key_list = ApiKeyList(name=k_in.name, description=k_in.description)
    db.add(key_list)
    db.flush()
    for item in k_in.entries:
        value, note = (item, None) if isinstance(item, str) else (item.value, item.note)
        db.add(_new_key_entry(key_list.id, value, note))
    db.commit()
    db.refresh(key_list)
    entries = db.query(ApiKeyListEntry).filter(ApiKeyListEntry.list_id == key_list.id).all()
    return ApiKeyListResponse(
        id=key_list.id,
        name=key_list.name,
        description=key_list.description,
        entries=[_masked_key_entry(e) for e in entries],
    )


@router.get("/api-armor/api-key-lists/{lid}", response_model=ApiKeyListResponse)
def get_api_key_list(
    lid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Get a single API key list."""
    from ...models.api_armor import ApiKeyList, ApiKeyListEntry

    key_list = db.get(ApiKeyList, lid)
    if not key_list:
        raise HTTPException(status_code=404, detail="API key list not found")
    entries = db.query(ApiKeyListEntry).filter(ApiKeyListEntry.list_id == key_list.id).all()
    return ApiKeyListResponse(
        id=key_list.id,
        name=key_list.name,
        description=key_list.description,
        entries=[_masked_key_entry(e) for e in entries],
    )


class ApiKeyListUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    # Strings are new secrets or legacy masks. Objects may include the entry id
    # so two keys that share a mask can be removed independently, and a note.
    entries: list[Any] = Field(default_factory=list)


@router.put("/api-armor/api-key-lists/{lid}", response_model=ApiKeyListResponse)
def update_api_key_list(
    lid: int,
    k_in: ApiKeyListUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Update an API key list (name, description, and replace entries)."""
    from ...models.api_armor import ApiKeyList, ApiKeyListEntry

    key_list = db.get(ApiKeyList, lid)
    if not key_list:
        raise HTTPException(status_code=404, detail="API key list not found")

    if k_in.name and k_in.name != key_list.name:
        existing = db.query(ApiKeyList).filter(ApiKeyList.name == k_in.name).first()
        if existing:
            raise HTTPException(status_code=409, detail="API key list with this name already exists")
        key_list.name = k_in.name

    if k_in.description is not None:
        key_list.description = k_in.description

    # Keep a stored digest when the client sends its id or, for older
    # clients, its display mask. Hash only genuinely new secrets.
    current = db.query(ApiKeyListEntry).filter(ApiKeyListEntry.list_id == key_list.id).all()
    by_id = {entry.id: entry for entry in current}
    pools: dict[str, list] = {}
    for entry in current:
        pools.setdefault(entry.key_prefix or "****", []).append(entry)
    kept_ids: set[int] = set()
    fresh: list[tuple[str, str | None]] = []
    for item in k_in.entries:
        entry_id = None
        note = None
        raw = item
        if isinstance(item, dict):
            entry_id = item.get("id")
            note = str(item.get("note") or "").strip() or None
            raw = item.get("value") or ""
        raw = str(raw)
        if isinstance(entry_id, int) and entry_id in by_id:
            kept_ids.add(entry_id)
            if "note" in item:
                by_id[entry_id].note = note
            continue
        pool = pools.get(raw)
        if pool:
            kept_ids.add(pool.pop(0).id)
        elif raw == "****" and pools.get("****"):
            kept_ids.add(pools["****"].pop(0).id)
        elif raw:
            fresh.append((raw, note))
    for entry in current:
        if entry.id not in kept_ids:
            db.delete(entry)
    for raw, note in fresh:
        db.add(_new_key_entry(key_list.id, raw, note))

    db.commit()
    db.refresh(key_list)
    entries = db.query(ApiKeyListEntry).filter(ApiKeyListEntry.list_id == key_list.id).all()
    return ApiKeyListResponse(
        id=key_list.id,
        name=key_list.name,
        description=key_list.description,
        entries=[_masked_key_entry(e) for e in entries],
    )


@router.post("/api-armor/api-key-lists/{lid}/entries", response_model=ApiKeyListEntryResponse)
def create_api_key_entry(
    lid: int,
    e_in: ApiKeyListEntryCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Add a single entry to an API key list."""
    from ...models.api_armor import ApiKeyList

    key_list = db.get(ApiKeyList, lid)
    if not key_list:
        raise HTTPException(status_code=404, detail="API key list not found")
    entry = _new_key_entry(key_list.id, e_in.value, e_in.note)
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return _masked_key_entry(entry)


@router.delete("/api-armor/api-key-lists/{lid}/entries/{eid}")
def delete_api_key_entry(
    lid: int,
    eid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete a single API key list entry."""
    from ...models.api_armor import ApiKeyList, ApiKeyListEntry

    key_list = db.get(ApiKeyList, lid)
    if not key_list:
        raise HTTPException(status_code=404, detail="API key list not found")
    entry = db.get(ApiKeyListEntry, eid)
    if not entry or entry.list_id != key_list.id:
        raise HTTPException(status_code=404, detail="API key entry not found")
    db.delete(entry)
    db.commit()
    return {"status": "ok"}


@router.delete("/api-armor/api-key-lists/{lid}")
def delete_api_key_list(
    lid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete an API key list and its entries. Refused while an auth policy checks keys against it."""
    from ...models.api_armor import ApiKeyList, AuthPolicy

    key_list = db.get(ApiKeyList, lid)
    if not key_list:
        raise HTTPException(status_code=404, detail="API key list not found")
    policies = db.query(AuthPolicy.name).filter(AuthPolicy.api_key_list_id == lid).order_by(AuthPolicy.name).all()
    if policies:
        names = ", ".join(name for (name,) in policies)
        raise HTTPException(status_code=409, detail=f"This list is used by the auth policy: {names}")
    db.delete(key_list)
    db.commit()
    return {"status": "ok"}


# ----- Behavioral Profiles & Anomalies -----


class ApiProfileResponse(BaseModel):
    id: int
    listener_id: int | None = None
    method: str
    path: str
    dimensions: dict
    sample_count: int = 0
    learned: bool = False
    enforcement: str = "log_only"
    status_codes: dict = Field(default_factory=dict)
    first_seen: str | None = None
    last_seen: str | None = None


class ApiAnomalyResponse(BaseModel):
    id: int
    listener_id: int | None = None
    method: str
    path: str
    dimension: str
    observed_value: str | None = None
    expected_values: dict | None = None
    request_id: str | None = None
    client_ip: str | None = None
    created_at: str | None = None


@router.get("/api-armor/profiles", response_model=list[ApiProfileResponse])
def list_profiles(
    method: str | None = None,
    path: str | None = None,
    learned: bool | None = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List behavioral profiles."""
    from ...models.api_armor import ApiProfile

    q = db.query(ApiProfile)
    if method:
        q = q.filter(ApiProfile.method == method.upper())
    if path:
        q = q.filter(ApiProfile.path == path)
    if learned is not None:
        q = q.filter(ApiProfile.learned == learned)
    profiles = q.order_by(ApiProfile.id).all()
    return [
        ApiProfileResponse(
            id=p.id,
            listener_id=p.listener_id,
            method=p.method,
            path=p.path,
            dimensions=p.dimensions or {},
            sample_count=p.sample_count or 0,
            learned=p.learned,
            enforcement=p.enforcement or "log_only",
            status_codes=p.status_codes or {},
            first_seen=p.first_seen.isoformat() if p.first_seen else None,
            last_seen=p.last_seen.isoformat() if p.last_seen else None,
        )
        for p in profiles
    ]


def _profile_response(p) -> ApiProfileResponse:
    return ApiProfileResponse(
        id=p.id,
        listener_id=p.listener_id,
        method=p.method,
        path=p.path,
        dimensions=p.dimensions or {},
        sample_count=p.sample_count or 0,
        learned=p.learned,
        enforcement=p.enforcement or "log_only",
        status_codes=p.status_codes or {},
        first_seen=p.first_seen.isoformat() if p.first_seen else None,
        last_seen=p.last_seen.isoformat() if p.last_seen else None,
    )


@router.get("/api-armor/profiles/{pid}", response_model=ApiProfileResponse)
def get_profile(
    pid: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Read one behavioral profile."""
    from ...models.api_armor import ApiProfile

    profile = db.get(ApiProfile, pid)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    return _profile_response(profile)


class ApiProfileEnforcementUpdate(BaseModel):
    enforcement: str

    @field_validator("enforcement")
    @classmethod
    def _mode(cls, value: str) -> str:
        mode = (value or "").strip().lower()
        if mode not in ("log_only", "enforce"):
            raise ValueError("enforcement must be log_only or enforce")
        return mode


@router.put("/api-armor/profiles/{pid}", response_model=ApiProfileResponse)
def update_profile_enforcement(
    pid: int,
    body: ApiProfileEnforcementUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Set whether a learned profile only logs anomalies or denies them."""
    from ...models.api_armor import ApiProfile

    profile = db.get(ApiProfile, pid)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    if body.enforcement == "enforce" and not profile.learned:
        raise HTTPException(status_code=400, detail="Profile must be learned before enforcement")
    profile.enforcement = body.enforcement
    db.commit()
    db.refresh(profile)
    return _profile_response(profile)


@router.post("/api-armor/profiles/{pid}/finalize", response_model=ApiProfileResponse)
def finalize_profile_route(
    pid: int,
    min_samples: int = 100,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Mark a profile as learned (baseline confirmed)."""
    from ...services.api_armor_profiler import finalize_profile

    success = finalize_profile(db, pid, min_samples=min_samples)
    if not success:
        raise HTTPException(status_code=400, detail="Profile not found or insufficient samples")
    from ...models.api_armor import ApiProfile

    p = db.get(ApiProfile, pid)
    return ApiProfileResponse(
        id=p.id,
        listener_id=p.listener_id,
        method=p.method,
        path=p.path,
        dimensions=p.dimensions or {},
        sample_count=p.sample_count or 0,
        learned=p.learned,
        status_codes=p.status_codes or {},
        first_seen=p.first_seen.isoformat() if p.first_seen else None,
        last_seen=p.last_seen.isoformat() if p.last_seen else None,
    )


@router.delete("/api-armor/profiles/{pid}")
def delete_profile(
    pid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete a behavioral profile."""
    from ...models.api_armor import ApiProfile

    profile = db.get(ApiProfile, pid)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    db.delete(profile)
    db.commit()
    return {"status": "ok"}


def _coerce_expected_values(raw: Any) -> dict | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return {"values": [raw]}
    if isinstance(raw, list):
        return {"values": raw}
    if isinstance(raw, dict):
        return raw
    return {"values": [raw]}


@router.get("/api-armor/anomalies", response_model=list[ApiAnomalyResponse])
def list_anomalies(
    method: str | None = None,
    path: str | None = None,
    dimension: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List detected anomalies."""
    from ...models.api_armor import ApiAnomaly

    q = db.query(ApiAnomaly)
    if method:
        q = q.filter(ApiAnomaly.method == method.upper())
    if path:
        q = q.filter(ApiAnomaly.path == path)
    if dimension:
        q = q.filter(ApiAnomaly.dimension == dimension)
    anomalies = q.order_by(ApiAnomaly.created_at.desc()).limit(limit).all()
    return [
        ApiAnomalyResponse(
            id=a.id,
            listener_id=a.listener_id,
            method=a.method,
            path=a.path,
            dimension=a.dimension,
            observed_value=a.observed_value,
            expected_values=_coerce_expected_values(a.expected_values),
            request_id=a.request_id,
            client_ip=a.client_ip,
            created_at=a.created_at.isoformat() if a.created_at else None,
        )
        for a in anomalies
    ]


@router.delete("/api-armor/anomalies")
def clear_anomalies(
    method: str | None = None,
    path: str | None = None,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Clear anomalies (optionally filtered by method/path)."""
    from ...models.api_armor import ApiAnomaly

    q = db.query(ApiAnomaly)
    if method:
        q = q.filter(ApiAnomaly.method == method.upper())
    if path:
        q = q.filter(ApiAnomaly.path == path)
    count = q.delete()
    db.commit()
    return {"status": "ok", "deleted": count}


# ----- Manual learning & test ingestion helpers -----


class ApiSchemaLearnRequest(BaseModel):
    method: str
    path: str
    body: dict


@router.post("/api-armor/schemas/learn", response_model=ApiSchemaResponse)
def learn_schema(
    req: ApiSchemaLearnRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Merge an observed request body into a learned schema for method+path."""
    from ...services.api_armor_schemas import merge_learned_schema

    schema = merge_learned_schema(db, req.method.upper(), req.path, req.body)
    if schema is None:
        raise HTTPException(status_code=400, detail="The path has an encoding that API Armor rejects")
    return ApiSchemaResponse(
        id=schema.id,
        name=schema.name,
        method=schema.method,
        path=schema.path,
        schema_def=schema.schema,
        spec_id=schema.spec_id,
        source=schema.source,
        enabled=schema.enabled,
        sample_count=schema.sample_count or 0,
    )


class ProfileIngestRequest(BaseModel):
    method: str
    path: str
    content_type: str | None = None
    auth_type: str | None = "n"
    response_status: int | None = None
    listener_id: int | None = None
    client_ip: str | None = None
    request_id: str | None = None


@router.post("/api-armor/profiles/ingest")
def ingest_profile(
    req: ProfileIngestRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Ingest a single observation into the profiling pipeline (for testing)."""
    from ...services.api_armor_profiler import ingest_profiling_entry

    entry = {
        "method": req.method.upper(),
        "path": req.path,
        "content_type": req.content_type,
        "auth_type": req.auth_type,
        "response_status": req.response_status,
        "listener_id": req.listener_id,
        "client_ip": req.client_ip,
        "request_id": req.request_id,
    }
    ingest_profiling_entry(db, entry)
    db.commit()
    return {"status": "ok"}


class AnomalyIngestRequest(BaseModel):
    listener_id: int | None = None
    method: str
    path: str
    dimension: str
    observed_value: str | None = None
    expected_values: dict | None = None
    request_id: str | None = None
    client_ip: str | None = None


@router.post("/api-armor/anomalies/ingest", response_model=ApiAnomalyResponse)
def ingest_anomaly(
    req: AnomalyIngestRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Manually record an anomaly (for testing)."""
    from ...models.api_armor import ApiAnomaly

    anomaly = ApiAnomaly(
        listener_id=req.listener_id,
        method=req.method.upper(),
        path=req.path,
        dimension=req.dimension,
        observed_value=req.observed_value,
        expected_values=req.expected_values,
        request_id=req.request_id,
        client_ip=req.client_ip,
    )
    db.add(anomaly)
    db.commit()
    db.refresh(anomaly)
    return ApiAnomalyResponse(
        id=anomaly.id,
        listener_id=anomaly.listener_id,
        method=anomaly.method,
        path=anomaly.path,
        dimension=anomaly.dimension,
        observed_value=anomaly.observed_value,
        expected_values=_coerce_expected_values(anomaly.expected_values),
        request_id=anomaly.request_id,
        client_ip=anomaly.client_ip,
        created_at=anomaly.created_at.isoformat() if anomaly.created_at else None,
    )
