from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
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
    ignored = Column(Boolean, default=False)
    content = Column(Text, nullable=True)  # fetched body text for AI/manual analysis
    has_content = column_property(content.isnot(None))
    notes = Column(Text, nullable=True)
    source = Column(String, default="csp")  # csp | manual | beacon
    fetch_method = Column(String, default="auto")  # auto | GET | POST
    last_fetch_method = Column(String, nullable=True)  # method used by last successful check (GET | POST)
    # Latest client-reported hash corroborated by enough distinct networks.
    client_hash = Column(String, nullable=True)
    client_hash_at = Column(DateTime, nullable=True)
    # Corroborated client hash disagrees with the server-fetched hash.
    client_hash_mismatch = Column(Boolean, default=False)

    observations = relationship(
        "PageProtectHashObservation",
        back_populates="script",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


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
    "CspReport",
    "PageProtectAssetContent",
    "PageProtectHashObservation",
    "PageProtectPolicy",
    "PageProtectScript",
]
