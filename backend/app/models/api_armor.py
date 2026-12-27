from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import relationship

from .base import Base, utcnow


class OpenApiSpec(Base):
    """Uploaded OpenAPI 3.x specification for API schema validation.

    When enabled, the spec is parsed into per-endpoint JSON Schemas (ApiSchema
    rows with source='openapi') that the Rust schema_validator module enforces
    at the proxy layer.
    """

    __tablename__ = "openapi_specs"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    spec = Column(Text, nullable=False)  # raw JSON or YAML text
    spec_json = Column(JSON, nullable=True)  # parsed spec (for quick lookup)
    version = Column(String, nullable=True)  # OpenAPI version (e.g. "3.0.3")
    listener_ids = Column(JSON, default=list, nullable=True)  # [] = all
    backend_ids = Column(JSON, default=list, nullable=True)  # [] = all
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    schemas = relationship("ApiSchema", back_populates="spec", cascade="all, delete-orphan")


class ApiSchema(Base):
    """JSON Schema for a specific endpoint (method + path).

    Schemas come from two sources:
    - source='openapi': extracted from an uploaded OpenApiSpec.
    - source='learned': inferred from observed traffic by the profiler sampler.
    """

    __tablename__ = "api_schemas"
    __table_args__ = (
        Index(
            "uq_api_schema_learned_method_path",
            "method",
            "path",
            unique=True,
            sqlite_where=text("source = 'learned'"),
            postgresql_where=text("source = 'learned'"),
        ),
        Index(
            "uq_api_schema_spec_method_path",
            "spec_id",
            "method",
            "path",
            unique=True,
            sqlite_where=text("spec_id IS NOT NULL"),
            postgresql_where=text("spec_id IS NOT NULL"),
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    method = Column(String, nullable=False)  # GET, POST, PUT, PATCH, DELETE
    path = Column(String, nullable=False)  # exact path or pattern (e.g. /api/v1/users)
    schema = Column(JSON, nullable=False)  # JSON Schema for the request body
    spec_id = Column(Integer, ForeignKey("openapi_specs.id"), nullable=True)
    source = Column(String, default="openapi")  # openapi | learned
    enabled = Column(Boolean, default=True)
    # OpenAPI requestBody.required. Absent bodies skip validation when this is false.
    body_required = Column(Boolean, default=False, nullable=False)
    sample_count = Column(Integer, default=0)  # for learned schemas: observations
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    spec = relationship("OpenApiSpec", back_populates="schemas")


class AuthPolicy(Base):
    """Authentication validation policy for API endpoints.

    When enabled, the Rust jwt_validator module validates JWT signatures and
    claims (or API keys against an ApiKeyList) at the proxy layer. Failed auth
    can block (401), challenge (redirect to captcha), or log only.
    """

    __tablename__ = "auth_policies"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    listener_ids = Column(JSON, default=list, nullable=True)  # [] = all
    backend_ids = Column(JSON, default=list, nullable=True)  # [] = all
    auth_type = Column(String, default="jwt")  # jwt | api_key | both
    # JWT config
    jwt_algorithm = Column(String, default="hs256")  # hs* | rs* | ps* | es256/384 | eddsa
    jwt_secret_env = Column(String, nullable=True)  # env var name for HS256 secret
    jwt_jwks_url = Column(String, nullable=True)  # JWKS URL for asymmetric algorithms
    jwt_cookie = Column(String, nullable=True)  # cookie that may carry the JWT (web apps)
    jwt_issuer = Column(String, nullable=True)  # expected iss claim
    jwt_audience = Column(String, nullable=True)  # expected aud claim
    jwt_claim_headers = Column(JSON, default=list, nullable=True)  # [{claim, header}] to inject
    # API-key config
    api_key_header = Column(String, nullable=True)  # e.g. X-API-Key
    api_key_list_id = Column(Integer, ForeignKey("api_key_lists.id"), nullable=True)
    # Failure behavior
    on_failure = Column(String, default="block")  # block | challenge | log_only
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    api_key_list = relationship("ApiKeyList", foreign_keys=[api_key_list_id])


class ApiKeyList(Base):
    """Named collection of API keys for proxy-side validation.

    Entries are stored as digests and exported into the policy-agent
    bundle ``api_key_lists`` map (never as plaintext ``.lst`` files).
    """

    __tablename__ = "api_key_lists"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    description = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    entries = relationship("ApiKeyListEntry", back_populates="list", cascade="all, delete-orphan")


class ApiKeyListEntry(Base):
    __tablename__ = "api_key_list_entries"

    id = Column(Integer, primary_key=True, index=True)
    list_id = Column(Integer, ForeignKey("api_key_lists.id"), nullable=False)
    value = Column(String, nullable=False)  # SHA-256 hex digest of the API key
    key_prefix = Column(String, nullable=True)  # masked display prefix, never the secret
    note = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow)

    list = relationship("ApiKeyList", back_populates="entries")


class ApiProfile(Base):
    """Learned behavioral baseline for an API endpoint.

    Profiles are multi-dimensional: each dimension (body structure, GraphQL
    metrics, content-type, auth, status codes, client signals) stores the set
    of observed normal values. The profiler sampler upserts these from the
    separate API Armor profiling log.
    """

    __tablename__ = "api_profiles"
    __table_args__ = (UniqueConstraint("method", "path", name="uq_api_profile_method_path"),)

    id = Column(Integer, primary_key=True, index=True)
    listener_id = Column(Integer, ForeignKey("listeners.id"), nullable=True)
    method = Column(String, nullable=False)  # GET, POST, etc.
    path = Column(String, nullable=False)  # normalized path (IDs replaced)
    dimensions = Column(JSON, nullable=False)  # learned baseline per dimension
    sample_count = Column(Integer, default=0)
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow, onupdate=utcnow)
    status_codes = Column(JSON, default=dict, nullable=True)  # {code: count}
    learned = Column(Boolean, default=False)  # confirmed as normal baseline
    # log_only records anomalies without a proxy 403. enforce denies.
    enforcement = Column(String, default="log_only", nullable=False)


class ApiAnomaly(Base):
    """A request that deviated from the learned ApiProfile on one or more dimensions.

    Recorded by the profiler sampler when a request's dimension values are not
    in the learned baseline, whether or not the request was denied for it.
    """

    __tablename__ = "api_anomalies"

    id = Column(Integer, primary_key=True, index=True)
    # Not a foreign key: this is a log, and the listener may be deleted by now.
    listener_id = Column(Integer, nullable=True)
    method = Column(String, nullable=False)
    path = Column(String, nullable=False)
    dimension = Column(String, nullable=False)  # which dimension was anomalous
    observed_value = Column(Text, nullable=True)  # what was seen
    expected_values = Column(JSON, nullable=True)  # what the baseline expected
    request_id = Column(String, nullable=True)  # HAProxy unique-id
    client_ip = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)


class ApiEndpoint(Base):
    """Observed API endpoint (path-templated) aggregated from discovery deltas.

    Written by ``ApiDiscoveryIngest`` from the policy-agent's
    ``api-discovery.ndjson``. Counters only — PII findings keep class and
    location, never values.
    """

    __tablename__ = "api_endpoints"
    __table_args__ = (
        UniqueConstraint(
            "host", "method", "path_template", "listener_id", "backend_id", name="uq_api_endpoint_key"
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    host = Column(String, nullable=False, default="")
    method = Column(String, nullable=False)
    path_template = Column(String, nullable=False)
    listener_id = Column(Integer, nullable=False, default=0)  # 0 = unknown
    backend_id = Column(Integer, nullable=False, default=0)  # 0 = unknown
    request_count = Column(Integer, nullable=False, default=0)
    denied_count = Column(Integer, nullable=False, default=0)
    policy_matched_count = Column(Integer, nullable=False, default=0)
    status_counts = Column(JSON, nullable=False, default=dict)  # {"2xx": n}
    auth_counts = Column(JSON, nullable=False, default=dict)  # {"ok"|"fail"|"none": n}
    auth_status_counts = Column(JSON, nullable=False, default=dict)  # {"none:2xx": n}
    auth_kinds = Column(JSON, nullable=False, default=dict)  # {"jwt": n}
    content_types = Column(JSON, nullable=False, default=dict)
    policy_ids = Column(JSON, nullable=False, default=list)
    on_failure = Column(JSON, nullable=False, default=list)
    pii = Column(JSON, nullable=False, default=dict)  # {"class|loc": {"n": n, "unauth": n}}
    # Query fields with identifiers: {"page=invoice|id": {"n": n, "values": n, "last": "2026-12-01"}}
    id_fields = Column(JSON, nullable=True, default=dict)
    state = Column(String, nullable=False, default="active")  # active | ignored
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow, index=True)
    last_2xx_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class ApiFinding(Base):
    """Posture finding derived from the endpoint inventory and the specs.

    Deduplicated on ``(kind, dedupe_key)``; the analyzer re-opens, refreshes
    and auto-resolves findings on every run. ``endpoint_id`` is null for
    spec-only subjects such as dormant operations.
    """

    __tablename__ = "api_findings"
    __table_args__ = (UniqueConstraint("kind", "dedupe_key", name="uq_api_finding_kind_key"),)

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("api_endpoints.id", ondelete="SET NULL"), nullable=True, index=True)
    kind = Column(String, nullable=False, index=True)
    severity = Column(String, nullable=False, default="medium")  # info | low | medium | high | critical
    subject = Column(String, nullable=False, default="")  # human label: "GET api.example.com/users/:id"
    dedupe_key = Column(String, nullable=False)
    details = Column(JSON, nullable=False, default=dict)
    status = Column(String, nullable=False, default="open", index=True)  # open | ack | resolved
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)
    resolved_at = Column(DateTime, nullable=True)
    acked_by = Column(String, nullable=True)
    acked_at = Column(DateTime, nullable=True)
    ack_note = Column(String, nullable=True)

    endpoint = relationship("ApiEndpoint")


__all__ = [
    "ApiEndpoint",
    "ApiFinding",
    "OpenApiSpec",
    "ApiSchema",
    "AuthPolicy",
    "ApiKeyList",
    "ApiKeyListEntry",
    "ApiProfile",
    "ApiAnomaly",
]
