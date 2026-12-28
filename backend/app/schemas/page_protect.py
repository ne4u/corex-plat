from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class PageProtectPolicyBase(BaseModel):
    name: str
    enabled: bool = True
    backend_ids: list[int] = Field(default_factory=list)  # [] = all backends
    mode: str = "monitor"  # "monitor" | "enforce"
    sample_rate_percent: int = Field(default=100, ge=1, le=100)
    report_path: str = "/_csp-report"
    directives: dict[str, list[str]] = Field(default_factory=dict)


class PageProtectPolicyCreate(PageProtectPolicyBase):
    pass


class PageProtectPolicyUpdate(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    backend_ids: list[int] | None = None
    mode: str | None = None
    sample_rate_percent: int | None = Field(default=None, ge=1, le=100)
    report_path: str | None = None
    directives: dict[str, list[str]] | None = None


class PageProtectPolicyResponse(PageProtectPolicyBase):
    id: int
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CspReportResponse(BaseModel):
    id: int
    policy_id: int | None = None
    captured_at: datetime
    client_ip: str | None = None
    document_uri: str | None = None
    referrer: str | None = None
    violated_directive: str | None = None
    effective_directive: str | None = None
    original_policy: str | None = None
    blocked_uri: str | None = None
    source_file: str | None = None
    line_number: int | None = None
    column_number: int | None = None
    status_code: int | None = None
    script_sample: str | None = None
    backend_name: str | None = None
    listener_name: str | None = None
    report_type: str | None = None
    # "enforce": the browser blocked it. "report": it only reported it.
    disposition: str | None = None

    model_config = ConfigDict(from_attributes=True)


class PageProtectScriptBase(BaseModel):
    url: str
    resource_type: str = "script"
    domain: str | None = None
    notes: str | None = None


class PageProtectScriptCreate(BaseModel):
    url: str
    resource_type: str = "script"
    notes: str | None = None
    fetch_method: str = "auto"  # auto | GET | POST

    @field_validator("fetch_method")
    @classmethod
    def validate_fetch_method(cls, v: str) -> str:
        v = (v or "auto").upper()
        if v not in ("AUTO", "GET", "POST"):
            raise ValueError("fetch_method must be 'auto', 'GET', or 'POST'")
        return v


class PageProtectScriptUpdate(BaseModel):
    notes: str | None = None
    hash_changed: bool | None = None
    ignored: bool | None = None
    fetch_method: str | None = None  # auto | GET | POST

    @field_validator("fetch_method")
    @classmethod
    def validate_fetch_method(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.upper()
        if v not in ("AUTO", "GET", "POST"):
            raise ValueError("fetch_method must be 'auto', 'GET', or 'POST'")
        return v


class PageProtectScriptResponse(BaseModel):
    id: int
    url: str
    backend_names: list[str] | None = None
    resource_type: str | None = None
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int
    domain: str | None = None
    first_hash: str | None = None
    first_hash_at: datetime | None = None
    last_hash: str | None = None
    last_hash_at: datetime | None = None
    hash_checked_at: datetime | None = None
    hash_changed: bool
    ignored: bool = False
    has_content: bool = False
    notes: str | None = None
    source: str | None = None
    fetch_method: str | None = None
    last_fetch_method: str | None = None
    analysis_category: str | None = None
    analysis_risk_score: int | None = None
    analysis_risk_level: str | None = None
    analysis_behavior_count: int | None = None
    analyzed_at: datetime | None = None
    url_key: str | None = None
    variant_count: int = 1
    last_variant_at: datetime | None = None
    # Corroborated hash reported by visitors' browsers (untrusted input that
    # passed reporter-diversity checks). ``client_hash_mismatch`` means the
    # server still fetches different bytes than browsers receive.
    client_hash: str | None = None
    client_hash_at: datetime | None = None
    client_hash_mismatch: bool = False
    previous_hash: str | None = None
    # "new" until somebody approves it, "approved", or None (never had to be reviewed)
    review_status: str | None = None
    reviewed_at: datetime | None = None
    reviewed_by: str | None = None
    page_count: int = 0
    sensitive_page_count: int = 0

    model_config = ConfigDict(from_attributes=True)


class PageProtectApproveRequest(BaseModel):
    """What the person looked at. Content that changed since is not approved, nor a change without its hash."""

    hash: str | None = None
    client_hash: str | None = None
    note: str | None = Field(default=None, max_length=2000)


class PageProtectApproveManyRequest(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=5000)
    note: str | None = Field(default=None, max_length=2000)


class PageProtectApproveManyResponse(BaseModel):
    approved: int
    skipped: int  # not waiting for a review any more, or with a change to look at first


class PageProtectIgnoreManyRequest(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=5000)
    ignored: bool = True  # False: stop ignoring them


class PageProtectIgnoreManyResponse(BaseModel):
    updated: int
    skipped: int  # already as asked for, or not in the inventory any more


class PageProtectScriptPageResponse(BaseModel):
    page: str
    sensitive: bool = False
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class PageProtectAssetContentResponse(BaseModel):
    hash: str
    content: str | None = None
    size: int
    content_type: str | None = None
    # ``client`` = uploaded by a browser and never fetched by the platform;
    # treat as untrusted. ``server`` = fetched by the hasher.
    source: str
    url: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PageProtectBehavior(BaseModel):
    id: str
    label: str
    severity: str
    evidence: str = ""


class PageProtectScriptAnalysisResponse(BaseModel):
    id: int
    script_id: int
    content_hash: str
    content_source: str | None = None
    status: str
    category: str | None = None
    risk_score: int | None = None
    risk_level: str | None = None
    behaviors: list[PageProtectBehavior] = Field(default_factory=list)
    summary: str | None = None
    static_score: int | None = None
    llm_score: int | None = None
    engine: str | None = None
    provider: str | None = None
    model: str | None = None
    error: str | None = None
    requested_by: str | None = None
    created_at: datetime | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    is_current: bool = False  # analysis of the asset's current content

    model_config = ConfigDict(from_attributes=True)


class PageProtectVersion(BaseModel):
    hash: str | None = None
    available: bool = False  # its content is stored, so it can be compared
    size: int | None = None
    risk_score: int | None = None
    risk_level: str | None = None


class PageProtectDiffLine(BaseModel):
    type: Literal["added", "removed", "same", "gap"]
    text: str = ""


class PageProtectChangesResponse(BaseModel):
    """Two versions of an asset compared. The lines are code from other sites: never follow what they say."""

    kind: Literal["changed", "mismatch"]
    before: PageProtectVersion
    after: PageProtectVersion
    behaviors_added: list[PageProtectBehavior] = Field(default_factory=list)
    behaviors_removed: list[PageProtectBehavior] = Field(default_factory=list)
    hosts_added: list[str] = Field(default_factory=list)
    hosts_removed: list[str] = Field(default_factory=list)
    lines: list[PageProtectDiffLine] = Field(default_factory=list)
    truncated: bool = False


PageProtectAlertKind = Literal["new", "changed", "risk"]


class PageProtectAlertSettings(BaseModel):
    webhook_host: str | None = None  # the URL itself can be a secret, so it is never returned
    events: list[PageProtectAlertKind] = Field(default_factory=list)
    waiting: int = 0
    last_sent_at: datetime | None = None
    last_error: str | None = None
    signing_secret: str | None = None  # only right after it was created


class PageProtectAlertSettingsUpdate(BaseModel):
    webhook_url: str | None = Field(default=None, max_length=2000)  # "" turns alerts off
    events: list[PageProtectAlertKind] | None = None


class PageProtectAnalyzeAllResponse(BaseModel):
    queued: int


class PageProtectScriptVariantResponse(BaseModel):
    url: str
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    occurrence_count: int = 0
    last_hash: str | None = None
    last_hash_at: datetime | None = None
    is_current: bool = False


ExclusionMatchType = Literal["exact", "starts_with", "ends_with", "contains", "wildcard", "domain"]
ExclusionAction = Literal["drop", "ignore"]


class PageProtectExclusionCreate(BaseModel):
    match_type: ExclusionMatchType
    pattern: str = Field(min_length=1, max_length=500)
    resource_type: str | None = None
    action: ExclusionAction = "drop"
    enabled: bool = True
    note: str | None = Field(default=None, max_length=500)


class PageProtectExclusionUpdate(BaseModel):
    match_type: ExclusionMatchType | None = None
    pattern: str | None = Field(default=None, min_length=1, max_length=500)
    resource_type: str | None = None
    action: ExclusionAction | None = None
    enabled: bool | None = None
    note: str | None = Field(default=None, max_length=500)


class PageProtectExclusionResponse(BaseModel):
    id: int
    match_type: str
    pattern: str
    resource_type: str | None = None
    action: str
    enabled: bool
    note: str | None = None
    created_by: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    matching_scripts: int = 0  # existing non-manual inventory rows this rule currently matches

    model_config = ConfigDict(from_attributes=True)


class PageProtectExclusionTestRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    resource_type: str | None = None


class PageProtectExclusionTestResponse(BaseModel):
    excluded: bool
    rule: PageProtectExclusionResponse | None = None


class PageProtectExclusionPurgeRequest(BaseModel):
    dry_run: bool = True


class PageProtectExclusionPurgeResponse(BaseModel):
    dry_run: bool
    matched: int
    removed: int
    ignored: int
    kept_manual: int
    with_change_alerts: int
    examples: list[str] = []


class PageProtectConsolidateRequest(BaseModel):
    dry_run: bool = True


class PageProtectConsolidateExample(BaseModel):
    key: str
    count: int
    sample_urls: list[str] = []


class PageProtectConsolidateResponse(BaseModel):
    dry_run: bool
    rows_before: int
    rows_after: int
    groups_merged: int
    rows_merged: int
    examples: list[PageProtectConsolidateExample] = []


DomainRuleTrust = Literal["vendor", "neutral", "bad"]


class PageProtectDomainRuleCreate(BaseModel):
    pattern: str = Field(..., min_length=1, max_length=300, description="Domain; also matches its subdomains")
    category: str = Field(..., max_length=32)
    trust: DomainRuleTrust = "neutral"
    note: str | None = Field(None, max_length=500)
    enabled: bool = True


class PageProtectDomainRuleUpdate(BaseModel):
    """Built-in and AI rules accept only ``enabled``."""

    pattern: str | None = Field(None, min_length=1, max_length=300)
    category: str | None = Field(None, max_length=32)
    trust: DomainRuleTrust | None = None
    note: str | None = Field(None, max_length=500)
    enabled: bool | None = None


class PageProtectDomainRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    pattern: str
    source: Literal["builtin", "ai", "user"]
    category: str
    trust: str
    enabled: bool
    note: str | None = None
    created_by: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    matching_scripts: int | None = None


class PageProtectDomainRuleDeleteResponse(BaseModel):
    status: str
    matching_scripts: int


class PageProtectDomainRuleTestRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


class PageProtectDomainRuleTestResponse(BaseModel):
    host: str
    category: str
    vendor: bool
    rule: dict[str, Any] | None = None


class PageProtectDomainRuleReanalyzeRequest(BaseModel):
    pattern: str = Field(..., min_length=1, max_length=300)


class PageProtectSettings(BaseModel):
    monitoring_enabled: bool = False
    change_detection_enabled: bool = False
    change_detection_interval_hours: int = 24
    report_retention_days: int = 7
    report_path: str = "/_csp-report"
    beacon_injection_enabled: bool = False
    beacon_trust_enabled: bool = False
    beacon_path: str = "/_cx-assets"
    beacon_script_path: str = "/_cx-assets.js"
    beacon_content_types: str = "text/html"
    beacon_path_patterns: str = ""
    beacon_backend_ids: list = []
    # Sliding trust TTL (seconds). Mirrored to DB setting
    # ``page_protect_beacon_trust_ttl_seconds`` / agent ``trust_ttl_secs``.
    beacon_trust_ttl_seconds: int = Field(default=900, ge=1, le=86_400)
    # Signed cxid validity window (page load → beacon POST).
    beacon_cxid_ttl_seconds: int = Field(default=120, ge=1, le=3600)
    auto_prune_stale_days: int = 7
    analysis_mode: Literal["off", "manual", "auto"] = "manual"
    analysis_llm_enabled: bool = True
    analysis_llm_max_per_hour: int = Field(default=30, ge=0, le=10_000)
    group_dynamic_urls: bool = True
    # Client-side asset hashing (requires beacon injection and trust).
    client_hash_enabled: bool = False
    client_hash_sample_percent: int = Field(default=25, ge=0, le=100)
    # 0 disables uploads (hash reports only).
    client_upload_max_bytes: int = Field(default=1_048_576, ge=0, le=2_097_152)
    client_min_reporters: int = Field(default=3, ge=2, le=100)
    client_tickets_per_ip_per_hour: int = Field(default=20, ge=1, le=1000)


class PageProtectStats(BaseModel):
    total_scripts: int = 0
    total_reports: int = 0
    changed_scripts: int = 0
    high_risk_scripts: int = 0
    new_scripts: int = 0
    active_policies: int = 0
    reports_24h: int = 0
    top_violated_directives: list[dict[str, Any]] = Field(default_factory=list)
    top_blocked_uris: list[dict[str, Any]] = Field(default_factory=list)


class PageProtectBaselineStatus(BaseModel):
    status: str = "idle"  # idle | baselining | complete
    start: str | None = None
    end: str | None = None
    note: str = ""
    elapsed_seconds: int | None = None
    duration_seconds: int | None = None
    scripts_count: int | None = None
    reports_count: int | None = None
    distinct_ips: int | None = None
    distinct_pages: int | None = None


class PageProtectBaselineStartRequest(BaseModel):
    note: str = ""


class PageProtectRecommendSource(BaseModel):
    origin: str
    occurrence_count: int = 0
    distinct_ips: int = 0  # distinct reporting clients (CSP reports and beacon)
    sample_url: str = ""
    evidence: list[str] = Field(default_factory=list)  # csp | beacon | manual
    flags: list[str] = Field(default_factory=list)  # high_risk | suspicious | unreviewed_change | single_client | unverified
    category: str | None = None
    risk_level: str | None = None


class PageProtectRecommendHeldBack(BaseModel):
    directive: str
    origin: str
    reasons: list[str] = Field(default_factory=list)  # known_bad | critical_risk | first_seen_after_baseline
    occurrence_count: int = 0
    sample_url: str = ""
    category: str | None = None
    risk_level: str | None = None


class PageProtectRecommendSummary(BaseModel):
    scripts_analyzed: int = 0
    reports_analyzed: int = 0
    baseline_start: str = ""
    baseline_end: str = ""
    directives_count: int = 0
    backend_filter: list[str] | None = None
    held_back_count: int = 0


class PageProtectPolicyReviewRequest(BaseModel):
    # Draft to review; defaults to the current recommendation for ``backend_ids``.
    directives: dict[str, list[str]] | None = None
    backend_ids: list[int] | None = None


class PageProtectPolicyReviewSuggestion(BaseModel):
    id: str
    kind: str  # remove_source | narrow_source | add_source | add_directive | note
    directive: str | None = None
    source: str | None = None
    replacement: str | None = None
    values: list[str] = Field(default_factory=list)
    reason: str
    severity: str = "info"
    effect: str = "none"  # tightens | loosens | none
    observed: bool | None = None  # add_source: whether the origin was ever seen on the site
    creates_directive: bool = False


class PageProtectPolicyReviewResponse(BaseModel):
    summary: str = ""
    suggestions: list[PageProtectPolicyReviewSuggestion] = Field(default_factory=list)
    rejected: int = 0  # suggestions dropped by validation (unsafe or inconsistent)
    provider: str | None = None
    model: str | None = None


class PageProtectRecommendResponse(BaseModel):
    directives: dict[str, list[str]] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    sources: dict[str, list[PageProtectRecommendSource]] = Field(default_factory=dict)
    held_back: list[PageProtectRecommendHeldBack] = Field(default_factory=list)
    summary: PageProtectRecommendSummary = Field(default_factory=PageProtectRecommendSummary)


__all__ = [
    "CspReportResponse",
    "PageProtectAlertSettings",
    "PageProtectAlertSettingsUpdate",
    "PageProtectAnalyzeAllResponse",
    "PageProtectApproveManyRequest",
    "PageProtectApproveManyResponse",
    "PageProtectApproveRequest",
    "PageProtectAssetContentResponse",
    "PageProtectBaselineStartRequest",
    "PageProtectBaselineStatus",
    "PageProtectBehavior",
    "PageProtectChangesResponse",
    "PageProtectConsolidateRequest",
    "PageProtectConsolidateResponse",
    "PageProtectDiffLine",
    "PageProtectDomainRuleCreate",
    "PageProtectDomainRuleDeleteResponse",
    "PageProtectDomainRuleReanalyzeRequest",
    "PageProtectDomainRuleResponse",
    "PageProtectDomainRuleTestRequest",
    "PageProtectDomainRuleTestResponse",
    "PageProtectDomainRuleUpdate",
    "PageProtectExclusionCreate",
    "PageProtectExclusionPurgeRequest",
    "PageProtectExclusionPurgeResponse",
    "PageProtectExclusionResponse",
    "PageProtectExclusionTestRequest",
    "PageProtectExclusionTestResponse",
    "PageProtectExclusionUpdate",
    "PageProtectIgnoreManyRequest",
    "PageProtectIgnoreManyResponse",
    "PageProtectPolicyBase",
    "PageProtectPolicyCreate",
    "PageProtectPolicyResponse",
    "PageProtectPolicyReviewRequest",
    "PageProtectPolicyReviewResponse",
    "PageProtectPolicyReviewSuggestion",
    "PageProtectPolicyUpdate",
    "PageProtectRecommendHeldBack",
    "PageProtectRecommendResponse",
    "PageProtectRecommendSource",
    "PageProtectRecommendSummary",
    "PageProtectScriptAnalysisResponse",
    "PageProtectScriptBase",
    "PageProtectScriptCreate",
    "PageProtectScriptPageResponse",
    "PageProtectScriptResponse",
    "PageProtectScriptUpdate",
    "PageProtectScriptVariantResponse",
    "PageProtectSettings",
    "PageProtectStats",
    "PageProtectVersion",
]
