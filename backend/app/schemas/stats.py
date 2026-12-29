from typing import Any

from pydantic import BaseModel


class StatsResponse(BaseModel):
    process_id: int
    cpu_load: float
    memory_usage: float
    current_connections: int
    max_connections: int
    total_requests: int
    bytes_in: int
    bytes_out: int
    listeners: list[dict[str, Any]] = []
    backends: list[dict[str, Any]] = []


class LiveStatusResponse(BaseModel):
    """Structured live view of the Angie status tree (Metrics -> Status tab)."""

    available: bool = True
    angie: dict[str, Any] = {}
    connections: dict[str, Any] = {}
    upstreams: list[dict[str, Any]] = []
    server_zones: list[dict[str, Any]] = []
    shared_zones: list[dict[str, Any]] = []
    caches: list[dict[str, Any]] = []
    alerts: dict[str, Any] = {"problems": 0, "warnings": 0, "items": []}


class MetricsResponse(BaseModel):
    data: list[dict[str, Any]]


class WafMetricsResponse(BaseModel):
    time: list[str]
    series: list[dict[str, Any]]
    breakdown: str
    totals: dict[str, int]


class WafSummaryKpis(BaseModel):
    flagged: int = 0
    blocked: int = 0
    detected: int = 0
    block_share: float = 0.0
    unique_clients: int = 0
    unique_rules: int = 0
    countries: int = 0


class WafTimelinePoint(BaseModel):
    time: str
    blocked: int
    detected: int


class WafCountItem(BaseModel):
    key: str
    count: int


class WafTopRule(BaseModel):
    rule_id: str
    msg: str | None = None
    category: str | None = None
    hits: int
    blocked: int


class WafTopUri(BaseModel):
    uri: str
    hits: int
    clients: int
    blocked: int


class WafTopClient(BaseModel):
    client: str
    country: str | None = None
    hits: int
    blocked: int


class WafHourBucket(BaseModel):
    time: str
    count: int


class WafSummaryResponse(BaseModel):
    """Metrics → WAF tab overview. Counts are distinct requests where the
    request ID is known, otherwise individual WAF decisions."""

    start: str
    end: str
    step: int
    kpis: WafSummaryKpis
    # Not if the events of that time are deleted already.
    previous_kpis: WafSummaryKpis | None = None
    timeline: list[WafTimelinePoint] = []
    categories: list[WafCountItem] = []
    severity: list[WafCountItem] = []
    top_rules: list[WafTopRule] = []
    top_uris: list[WafTopUri] = []
    top_clients: list[WafTopClient] = []
    countries: dict[str, int] = {}
    heatmap: list[WafHourBucket] | None = None


# ---------------------------------------------------------------------------
# HAProxy stick-table viewer (System → Diagnostics)
# ---------------------------------------------------------------------------


class StickTableSummary(BaseModel):
    name: str
    type: str
    size: int
    used: int


class StickTableEntry(BaseModel):
    key: str = ""
    use: Any = 0
    exp: Any = 0
    stores: dict[str, str] = {}


class StickTableDetail(BaseModel):
    name: str
    type: str = ""
    size: int = 0
    used: int = 0
    total: int = 0
    offset: int = 0
    limit: int = 100
    entries: list[StickTableEntry] = []


class StickTableClearResponse(BaseModel):
    ok: bool
    cleared: int


# ---------------------------------------------------------------------------
# Valkey inspector (System → Diagnostics)
# ---------------------------------------------------------------------------


class ValkeyServerInfo(BaseModel):
    available: bool
    version: str | None = None
    uptime_seconds: int = 0
    connected_clients: int = 0
    used_memory_human: str = ""
    used_memory_peak_human: str = ""
    maxmemory_human: str = ""
    memory_warning: bool = False
    total_keys: int = 0
    db_count: int = 0
    role: str = ""
    error: str | None = None


class ValkeyNamespaceSummary(BaseModel):
    prefix: str
    count: int
    sample_keys: list[str] = []


class ValkeyKeyEntry(BaseModel):
    key: str
    type: str
    ttl: int  # -1 = no expiry, -2 = missing
    size: int | None = None  # bytes from MEMORY USAGE
    preview: str = ""


class ValkeyNamespaceDetail(BaseModel):
    prefix: str
    total: int = 0
    offset: int = 0
    limit: int = 100
    keys: list[ValkeyKeyEntry] = []


class ValkeyDeleteResponse(BaseModel):
    ok: bool
    deleted: int


__all__ = [
    "MetricsResponse",
    "StatsResponse",
    "WafMetricsResponse",
    "WafSummaryResponse",
    "StickTableSummary",
    "StickTableEntry",
    "StickTableDetail",
    "StickTableClearResponse",
    "ValkeyServerInfo",
    "ValkeyNamespaceSummary",
    "ValkeyKeyEntry",
    "ValkeyNamespaceDetail",
    "ValkeyDeleteResponse",
]
