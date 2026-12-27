from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    select,
)
from sqlalchemy.orm import column_property, relationship

from .base import Base, utcnow


class PageProtectPolicy(Base):
    """CSP policy scoped to backends. Generates Content-Security-Policy headers."""

    __tablename__ = "page_protect_policies"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    enabled = Column(Boolean, default=True)
    backend_ids = Column(JSON, default=list, nullable=True)  # [] = all backends
    mode = Column(String, default="monitor")  # "monitor" | "enforce"
    sample_rate_percent = Column(Integer, default=100)  # 1-100, user-selectable
    report_path = Column(String, default="/_csp-report")  # CSP report-uri path
    directives = Column(JSON, default=dict, nullable=True)  # {"script-src": ["'self'", "https://..."], ...}
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class CspReport(Base):
    """Individual CSP violation report collected from HAProxy logs."""

    __tablename__ = "csp_reports"

    id = Column(Integer, primary_key=True, index=True)
    policy_id = Column(Integer, ForeignKey("page_protect_policies.id"), nullable=True)
    captured_at = Column(DateTime, default=utcnow, index=True)
    client_ip = Column(String, nullable=True)
    document_uri = Column(String, nullable=True)
    referrer = Column(String, nullable=True)
    violated_directive = Column(String, nullable=True, index=True)
    effective_directive = Column(String, nullable=True)
    original_policy = Column(Text, nullable=True)
    blocked_uri = Column(String, nullable=True, index=True)
    source_file = Column(String, nullable=True)
    line_number = Column(Integer, nullable=True)
    column_number = Column(Integer, nullable=True)
    status_code = Column(Integer, nullable=True)
    script_sample = Column(Text, nullable=True)
    backend_name = Column(String, nullable=True)
    listener_name = Column(String, nullable=True)
    report_type = Column(String, default="csp")  # "csp" (report-uri) | "reporting-api" (report-to)
    disposition = Column(String, nullable=True)  # "enforce" (blocked) | "report" (only reported) | NULL (not known)

    policy = relationship("PageProtectPolicy")


class PageProtectScript(Base):
    """Detected script/connection/resource inventory with code-change tracking."""

    __tablename__ = "page_protect_scripts"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, unique=True, index=True, nullable=False)
    resource_type = Column(String, default="script")  # script|connect|img|style|font|frame|object|other
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)
    occurrence_count = Column(Integer, default=1)
    domain = Column(String, nullable=True, index=True)
    first_hash = Column(String, nullable=True)  # SHA-256 of first-seen content
    first_hash_at = Column(DateTime, nullable=True)
    last_hash = Column(String, nullable=True)  # SHA-256 of last-checked content
    last_hash_at = Column(DateTime, nullable=True)  # When last_hash was set (last successful check)
    hash_checked_at = Column(DateTime, nullable=True)
    hash_changed = Column(Boolean, default=False)
    previous_hash = Column(String, nullable=True)  # content before the change that set hash_changed
    # new | approved | NULL (recorded before reviews existed, or a type nobody has to review)
    review_status = Column(String, nullable=True, index=True)
    reviewed_at = Column(DateTime, nullable=True)
    reviewed_by = Column(String, nullable=True)
    ignored = Column(Boolean, default=False)
    content = Column(Text, nullable=True)  # fetched body text for AI/manual analysis
    has_content = column_property(content.isnot(None))
    notes = Column(Text, nullable=True)
    source = Column(String, default="csp")  # csp | manual | beacon
    fetch_method = Column(String, default="auto")  # auto | GET | POST
    last_fetch_method = Column(String, nullable=True)  # method used by last successful check (GET | POST)
    # Latest completed analysis, copied from page_protect_script_analyses for list filtering
    analysis_category = Column(String, nullable=True, index=True)
    analysis_risk_score = Column(Integer, nullable=True, index=True)  # 0-100
    analysis_risk_level = Column(String, nullable=True)  # low | medium | high | critical
    analysis_behavior_count = Column(Integer, nullable=True)
    analyzed_at = Column(DateTime, nullable=True)
    # Grouping of dynamic URLs (cache-busters, bundler hashes). ``url`` is the representative
    # (newest) variant; ``url_key`` is the normalized identity shared by all variants.
    url_key = Column(String, nullable=True, index=True)
    variant_count = Column(Integer, default=1, nullable=False, server_default="1")
    last_variant_at = Column(DateTime, nullable=True)  # when the representative URL last switched variants
    # Where the asset was seen, for per-backend policy recommendations (capped; NULL = recorded before tracking)
    backend_names = Column(JSON, nullable=True)
    # Keyed hashes of distinct client IPs that reported the asset (capped; evidence it isn't a one-off probe)
    client_keys = Column(JSON, nullable=True)
    # Latest client-reported hash corroborated by enough distinct networks.
    client_hash = Column(String, nullable=True)
    client_hash_at = Column(DateTime, nullable=True)
    # Corroborated client hash disagrees with the server-fetched hash.
    client_hash_mismatch = Column(Boolean, default=False)

    # ORM-side cascades: SQLite runs without PRAGMA foreign_keys, so ON DELETE CASCADE alone leaves orphans.
    observations = relationship(
        "PageProtectHashObservation",
        back_populates="script",
        cascade="all, delete-orphan",
    )
    variants = relationship("PageProtectScriptVariant", cascade="all, delete-orphan")
    analyses = relationship("PageProtectScriptAnalysis", cascade="all, delete-orphan")
    pages = relationship("PageProtectScriptPage", cascade="all, delete-orphan")


class PageProtectScriptPage(Base):
    """A page that loads a script (``host/path``, see ``page_protect_pages``)."""

    __tablename__ = "page_protect_script_pages"
    __table_args__ = (UniqueConstraint("script_id", "page", name="uq_pp_script_page"),)

    id = Column(Integer, primary_key=True, index=True)
    script_id = Column(
        Integer, ForeignKey("page_protect_scripts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    page = Column(String, nullable=False)
    sensitive = Column(Boolean, default=False, nullable=False)  # checkout, login and the like
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)


# Deferred: the collector loads scripts all the time and never needs the counts.
PageProtectScript.page_count = column_property(
    select(func.count(PageProtectScriptPage.id))
    .where(PageProtectScriptPage.script_id == PageProtectScript.id)
    .correlate_except(PageProtectScriptPage)
    .scalar_subquery(),
    deferred=True,
)
PageProtectScript.sensitive_page_count = column_property(
    select(func.count(PageProtectScriptPage.id))
    .where(PageProtectScriptPage.script_id == PageProtectScript.id, PageProtectScriptPage.sensitive.is_(True))
    .correlate_except(PageProtectScriptPage)
    .scalar_subquery(),
    deferred=True,
)


class PageProtectAlert(Base):
    """An alert to send, stored along with what caused it, so that a restart loses none.

    No foreign key: it stays when the script is deleted.
    """

    __tablename__ = "page_protect_alerts"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String, nullable=False, index=True)  # new | changed | risk (what the user can turn off)
    type = Column(String, nullable=False)  # script.new | script.changed | script.mismatch | script.high_risk | script.known_bad
    script_id = Column(Integer, nullable=True, index=True)
    url = Column(String, nullable=False)
    detail = Column(JSON, default=dict, nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)
    sent_at = Column(DateTime, nullable=True)
    attempts = Column(Integer, default=0, nullable=False)
    next_attempt_at = Column(DateTime, nullable=True)  # NULL: no more attempts
    error = Column(String, nullable=True)


class PageProtectScriptVariant(Base):
    """A distinct raw URL seen for a grouped script (capped per script, oldest pruned)."""

    __tablename__ = "page_protect_script_variants"
    __table_args__ = (UniqueConstraint("script_id", "url", name="uq_pp_script_variant_url"),)

    id = Column(Integer, primary_key=True, index=True)
    script_id = Column(
        Integer, ForeignKey("page_protect_scripts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url = Column(String, nullable=False)
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)
    occurrence_count = Column(Integer, default=1)
    last_hash = Column(String, nullable=True)  # content hash of this exact URL (change detection is per variant)
    last_hash_at = Column(DateTime, nullable=True)


class PageProtectExclusion(Base):
    """User-defined URL match that keeps assets out of the Page Protect inventory."""

    __tablename__ = "page_protect_exclusions"

    id = Column(Integer, primary_key=True, index=True)
    match_type = Column(String, nullable=False)  # exact | starts_with | ends_with | contains | wildcard | domain
    pattern = Column(String, nullable=False, index=True)
    resource_type = Column(String, nullable=True)  # restrict to one resource type; NULL = any
    action = Column(String, nullable=False, default="drop")  # drop (never recorded) | ignore (recorded, ignored)
    enabled = Column(Boolean, default=True, nullable=False)
    note = Column(String, nullable=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class PageProtectScriptAnalysis(Base):
    """Static + optional LLM analysis of one version (content hash) of a script."""

    __tablename__ = "page_protect_script_analyses"
    __table_args__ = (UniqueConstraint("script_id", "content_hash", name="uq_pp_script_analysis_hash"),)

    id = Column(Integer, primary_key=True, index=True)
    script_id = Column(
        Integer, ForeignKey("page_protect_scripts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    content_hash = Column(String, nullable=False)
    content_source = Column(String, default="server")  # server | client
    status = Column(String, default="pending", index=True)  # pending | running | done | error
    category = Column(String, nullable=True)
    risk_score = Column(Integer, nullable=True)
    risk_level = Column(String, nullable=True)
    behaviors = Column(JSON, default=list, nullable=True)  # [{id, label, severity, evidence}]
    summary = Column(Text, nullable=True)
    static_score = Column(Integer, nullable=True)
    llm_score = Column(Integer, nullable=True)
    engine = Column(String, nullable=True)  # static | static+llm
    provider = Column(String, nullable=True)
    model = Column(String, nullable=True)
    error = Column(Text, nullable=True)
    requested_by = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)


class PageProtectDomainRule(Base):
    """Maps a domain (and its subdomains) to an analysis category and trust level.

    ``builtin`` rows are synced from code on startup and ``ai`` rows come from
    LLM analysis; both are read-only apart from ``enabled``. ``user`` rows are
    fully editable and take precedence over the others.
    """

    __tablename__ = "page_protect_domain_rules"
    __table_args__ = (UniqueConstraint("source", "pattern", name="uq_pp_domain_rule_source_pattern"),)

    id = Column(Integer, primary_key=True, index=True)
    pattern = Column(String, nullable=False, index=True)
    source = Column(String, nullable=False, index=True)  # builtin | ai | user
    category = Column(String, nullable=False)
    trust = Column(String, nullable=False, default="neutral")  # vendor | neutral | bad
    enabled = Column(Boolean, nullable=False, default=True)
    note = Column(Text, nullable=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class PageProtectHashObservation(Base):
    """Client-reported hash for one inventory URL, with its reporter count."""

    __tablename__ = "page_protect_hash_observations"
    __table_args__ = (UniqueConstraint("script_id", "hash", name="uq_pp_hash_obs_script_hash"),)

    id = Column(Integer, primary_key=True, index=True)
    script_id = Column(
        Integer, ForeignKey("page_protect_scripts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    hash = Column(String(64), index=True, nullable=False)
    # Distinct reporter networks (/24, /48), from the agent's HyperLogLog.
    reporter_count = Column(Integer, default=0)
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)
    corroborated_at = Column(DateTime, nullable=True)

    script = relationship("PageProtectScript", back_populates="observations")


class PageProtectAssetContent(Base):
    """Content-addressed asset bodies (client uploads and hasher fetches).

    Client-sourced content is untrusted: it is only requested for hashes
    corroborated by several networks, and the agent verified it matches
    the hash, but it was produced by browsers, not fetched by coreX.
    """

    __tablename__ = "page_protect_asset_contents"

    hash = Column(String(64), primary_key=True)
    content = Column(Text, nullable=True)  # decoded text; None for binary
    size = Column(Integer, default=0)
    content_type = Column(String, nullable=True)
    source = Column(String, default="client")  # client | server
    url = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow)


__all__ = [
    "PageProtectAlert",
    "PageProtectScriptPage",
    "CspReport",
    "PageProtectAssetContent",
    "PageProtectDomainRule",
    "PageProtectExclusion",
    "PageProtectHashObservation",
    "PageProtectPolicy",
    "PageProtectScript",
    "PageProtectScriptAnalysis",
    "PageProtectScriptVariant",
]
