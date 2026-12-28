from functools import lru_cache
from typing import Any
from urllib.parse import unquote, urlparse

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "coreX Manager"
    DATABASE_URL: str = "sqlite:///data/haproxy_manager.db"
    # Number of uvicorn worker processes. Defaults to 1 (single process) for
    # backward compatibility. Set to ~CPU cores on a multi-core Postgres
    # deployment to use more capacity. A Valkey leader lock ensures only one
    # worker runs the background samplers/schedulers; the rest serve HTTP.
    # Note: multi-worker mode is intended for the PostgreSQL deployment —
    # SQLite (local dev) contends on a single DB file across workers.
    # The validator below and entrypoint.sh both force this to 1 when
    # DATABASE_URL is SQLite, so misconfiguration can't cause file-lock
    # deadlocks.
    UVICORN_WORKERS: int = 1

    @field_validator("UVICORN_WORKERS")
    @classmethod
    def _clamp_workers_for_sqlite(cls, v: int, info: Any) -> int:
        """Force single-worker mode when using SQLite — multiple worker
        processes contend on the database file and hit 'database is locked'."""
        url = info.data.get("DATABASE_URL", "")
        if url.startswith("sqlite") and v > 1:
            return 1
        return v
    HAPROXY_CONFIG_PATH: str = "data/haproxy.cfg"
    HAPROXY_SOCKET_PATH: str = "/var/run/haproxy.sock"
    HAPROXY_MASTER_SOCKET_PATH: str = "/var/run/haproxy-master.sock"
    CERT_DIR: str = "certs"

    # Angie data plane (corex_plat replaces HAProxy)
    ANGIE_CONFIG_PATH: str = "data/angie.conf"
    ANGIE_API_URL: str = "http://angie:8404/status/"
    ANGIE_CONTAINER_NAME: str = "angie"
    ANGIE_BINARY_PATH: str = "/usr/sbin/angie"
    # Optional basic-auth on the /status/ API tree (entrypoint writes
    # /etc/angie/.htpasswd when both are set).
    ANGIE_STATS_USER: str = ""
    ANGIE_STATS_PASS: str = ""
    # `listen` address of Angie's status server. Containers only publish it on
    # request; without a container network it must be 127.0.0.1:8404.
    ANGIE_STATS_LISTEN: str = "8404"

    # Unified policy agent (replaces coraza-spoa)
    POLICY_AGENT_CONFIG_PATH: str = "data/policy-agent.json"
    POLICY_AGENT_LOG_PATH: str = "data/policy-agent.log"
    POLICY_AGENT_SOCKET: str = "unix:/run/xngin/policy.sock"
    POLICY_AGENT_CONTAINER_NAME: str = "policy-agent"
    # Agent debug/state API — System → Zones viewer reads agent tables.
    POLICY_AGENT_DEBUG_URL: str = "http://policy-agent:9200"
    # Shared bearer token for the agent debug API. Normally auto-generated
    # and persisted in the DB on first bundle generation; set explicitly to
    # rotate or to pin across disaster-recovery rebuilds.
    POLICY_AGENT_DEBUG_TOKEN: str = ""

    # Remote dataplane-node API (HA config push / health — implemented by the
    # policy-agent's admin endpoint on each remote node; see services/dataplane.py)
    REMOTE_NODE_API_URL: str = "http://angie:9100"
    REMOTE_NODE_API_USER: str | None = None
    REMOTE_NODE_API_PASSWORD: str | None = None
    REMOTE_NODE_API_ENABLED: bool = True
    # Read by angie/entrypoint.sh and angie/receiver.py. Listeners cannot have
    # the port of the receiver. Any value in DISABLED means there is none.
    REMOTE_NODE_API_LISTEN: str = "0.0.0.0:9100"
    REMOTE_NODE_API_DISABLED: str = ""
    # Optional CA bundle path for verifying the remote node API TLS cert.
    # If unset, TLS verification is skipped (self-signed internal cert).
    REMOTE_NODE_API_CA_BUNDLE: str | None = None

    # acme.sh
    ACME_SH_ENABLED: bool = True
    ACME_SH_HOME: str = "/app/certs/.acme.sh"
    # The binary lives outside /app/certs — that path is a volume mount and
    # would shadow a binary baked into the image. ACME_SH_HOME stays on the
    # volume so account keys and per-domain state persist.
    ACME_SH_BIN: str = "/opt/acme.sh/acme.sh"
    ACME_SH_CA: str = "letsencrypt"  # or zerossl, etc.
    # DNS-01: fixed wait (seconds) for TXT propagation before the CA validates.
    # 0 (default) = use acme.sh's built-in public-DoH check; >0 replaces it
    # with a fixed sleep — useful when the provider's authoritative NS fleet
    # replicates slowly and LE secondary validation reports NXDOMAIN even
    # though public resolvers already see the record.
    ACME_SH_DNS_SLEEP: int = 0
    # Upper bound (seconds) for a single acme.sh/certbot run, on top of
    # ACME_SH_DNS_SLEEP. A hung DNS API or CA call is killed after this.
    ACME_SH_TIMEOUT_SECONDS: int = 1800
    # ACME account contact used when a certificate has no email of its own.
    # Empty = register without a contact (ZeroSSL still requires one).
    ACME_ACCOUNT_EMAIL: str = ""
    # External Account Binding per CA, keyed by CA short name or directory URL.
    # EAB is only used when the account for that CA is first registered.
    # e.g. ACME_EAB='{"google": {"kid": "...", "hmac_key": "..."}}'
    ACME_EAB: dict[str, dict[str, str]] = {}
    # certbot account/lineage state. Empty = <CERT_DIR>/.certbot.
    CERTBOT_CONFIG_DIR: str = ""

    # ACME HTTP-01 challenge — HAProxy serves challenge files directly from the
    # shared webroot volume (primary method). The API container fallback is only
    # used for backward compatibility with existing --standalone renewals.
    ACME_WEBROOT_PATH: str = "/app/data/acme-webroot"
    ACME_CHALLENGE_BACKEND_HOST: str = "api"
    ACME_CHALLENGE_BACKEND_PORT: int = 80

    # Metrics
    # `worker_connections`: how many connections each worker can have, to
    # visitors and backends together. Unset: 16,384 to 65,535, depending on the
    # number of workers (angie_tuning.worker_connections).
    ANGIE_MAXCONN: int | None = None
    # `listen ... backlog=N` on each TCP socket (kernel clamps to
    # net.core.somaxconn). 0 disables the parameter (nginx default 511).
    ANGIE_LISTEN_BACKLOG: int = 4096
    METRICS_SAMPLE_INTERVAL_SECONDS: int = 30
    METRICS_RETENTION_DAYS: int = 7

    # WAF metrics
    POLICY_AGENT_AUTO_RESTART: bool = True

    # Cap CAPTCHA service
    CAPTCHA_SERVICE_URL: str = "http://cap:3000"
    CAPTCHA_SERVICE_PUBLIC_URL: str = "http://localhost:3000"
    CAPTCHA_CHALLENGE_URL: str = "/_cap/challenge"
    CAPTCHA_SITE_KEY: str | None = None
    CAPTCHA_SECRET: str | None = None
    # Path prefix for proxying captcha traffic through the HAProxy listener
    CAPTCHA_PROXY_PATH: str = "/_cap"
    # URL for the @cap.js/widget script (default pinned version; editable via
    # the UI settings table — cap_widget_cdn_url — or set to a self-hosted path)
    CAPTCHA_WIDGET_CDN_URL: str = "https://cdn.jsdelivr.net/npm/@cap.js/widget@0.1.69/cap.min.js"
    # URL for the @cap.js/wasm proof-of-work module (window.CAP_CUSTOM_WASM_URL)
    CAPTCHA_WIDGET_WASM_URL: str = "https://cdn.jsdelivr.net/npm/@cap.js/wasm@0.0.8/browser/cap_wasm_bg.wasm"
    # Backend API host/port for the challenge page and verify endpoint proxy
    CAPTCHA_API_BACKEND_HOST: str = "api"
    CAPTCHA_API_BACKEND_PORT: int = 8000
    # How long a rendered captcha challenge stays solvable (seconds). The cid
    # token written by HAProxy's Lua action has a short TTL covering only the
    # redirect -> page load; the backend extends it to this window when the
    # challenge page is rendered so users have time to solve. The token is
    # consumed (deleted) on a successful solve.
    CAPTCHA_CHALLENGE_TTL_SECONDS: int = 900
    # reCAPTCHA (Google) — env-var fallbacks; UI can override via settings table
    RECAPTCHA_SITE_KEY: str | None = None
    RECAPTCHA_SECRET: str | None = None
    RECAPTCHA_VERSION: str = "v2"  # "v2" or "v3"
    RECAPTCHA_MIN_SCORE: float = 0.5  # v3 only: minimum score (0.0-1.0) to accept
    # Cloudflare Turnstile — env-var fallbacks; UI can override via settings table
    TURNSTILE_SITE_KEY: str | None = None
    TURNSTILE_SECRET: str | None = None
    # CAPTCHA challenge event retention (challenge_events table pruned on startup)
    CAPTCHA_CHALLENGE_RETENTION_DAYS: int = 7
    WAF_METRICS_SAMPLE_INTERVAL_SECONDS: int = 10
    WAF_METRICS_RETENTION_DAYS: int = 7
    # Raw policy-agent.log retention (max lines kept; 0 = unlimited).
    # The log file is pruned by the WAF metrics sampler on every cycle.
    # Hits below the score limit alone can be 5 lines a second, and what was
    # blocked has to stay long enough to make an exception from it.
    WAF_LOG_RETENTION_LINES: int = 5000

    # WAF rule snapshot retention (per-rule max; 0 = unlimited)
    WAF_RULE_VERSION_MAX_PER_RULE: int = 10

    # WAF remote rule set downloader
    CUSTOM_RULES_DIR: str = "data/custom-rules"
    RULE_SET_DOWNLOAD_INTERVAL_SECONDS: int = 300

    # WAF CRS downloader
    CRS_DIR: str = "data/crs"
    CRS_GITHUB_API: str = "https://api.github.com/repos/coreruleset/coreruleset/releases/latest"
    CRS_SNAPSHOT_MAX: int = 5

    # Rate limiting
    RATE_LIMIT_REQUESTS: int = 100
    RATE_LIMIT_WINDOW: int = 60

    # Task queue
    TASK_QUEUE_ENABLED: bool = True

    # Certificate auto-renewal
    AUTO_RENEW_ENABLED: bool = True
    AUTO_RENEW_INTERVAL_SECONDS: int = 86400  # once per day

    SECRET_KEY: str
    # Valkey (Redis-compatible) cache/store. VALKEY_URL is the canonical
    # Helm/container form; host/port/db/password remain supported for
    # existing compose deployments.
    VALKEY_URL: str | None = None
    VALKEY_HOST: str = "localhost"
    VALKEY_PORT: int = 6379
    VALKEY_DB: int = 0
    VALKEY_PASSWORD: str | None = None
    # Valkey inspector (System → Valkey tab). The scanned key list per namespace
    # is cached for VALKEY_INSPECT_CACHE_TTL_SECONDS so repeated pagination clicks
    # don't rescan. SCAN is bounded by VALKEY_INSPECT_MAX_SCAN_BATCHES batches of
    # ~200 keys each (default 1000 → ~200k keys max) to avoid unbounded scans on
    # large keyspaces.
    VALKEY_INSPECT_CACHE_TTL_SECONDS: int = 5
    VALKEY_INSPECT_MAX_PAGE_SIZE: int = 500
    VALKEY_INSPECT_MAX_SCAN_BATCHES: int = 1000
    GEOIP_DB_PATH: str = "data/GeoLite2-Country.mmdb"
    ASN_DB_PATH: str = "data/GeoLite2-ASN.mmdb"
    GEOIP_CITY_DB_PATH: str = "data/GeoLite2-City.mmdb"
    MAXMIND_LICENSE_KEY: str | None = None
    GEOIP_DOWNLOAD_INTERVAL_HOURS: int = 24
    # haproxy-geoip2 Rust Lua module — the primary GeoIP engine. Reads MMDB files
    # directly via the maxminddb Rust crate, registers lua.geoip2-lookup-city/asn
    # converters, and hot-reloads DBs in-place without a full HAProxy restart.
    # When disabled, falls back to native geoip2 converter, then map_ip files.
    GEOIP_LUA_MODULE_ENABLED: bool = True
    GEOIP_LUA_RELOAD_INTERVAL_SECONDS: int = 3600  # 1h hot-reload cycle
    # Legacy HAProxy map_ip fallback paths — only referenced by the dead
    # map_ip branch of security_rules._resolve_field (kept for validation).
    # The Angie stack reads MMDBs directly via ngx_http_geoip2_module.
    GEOIP_COUNTRY_MAP_PATH: str = "data/geo_country.map"
    GEOIP_ASN_MAP_PATH: str = "data/geo_asn.map"
    LOG_LEVEL: str = "INFO"

    # Security Lists
    SECURITY_LISTS_DIR: str = "data/lists"
    SECURITY_LISTS_FEED_POLL_INTERVAL_SECONDS: int = 300
    # Dynamic feed fetch limits. FEED_MAX_BYTES caps the decoded body (so a
    # gzip bomb cannot exceed it either); FEED_MAX_ENTRIES caps parsed rows.
    FEED_MAX_BYTES: int = 25 * 1024 * 1024
    FEED_MAX_ENTRIES: int = 250_000
    FEED_FETCH_TIMEOUT_SECONDS: int = 60
    FEED_USER_AGENT: str = "coreX-ThreatFeeds/1.0"
    # Feeds may not target private/CGNAT/ULA addresses unless this is set
    # (for feeds hosted on an internal server).
    FEED_ALLOW_PRIVATE_URLS: bool = False

    # Security Rules
    SECURITY_RULES_BLOCK_STATUS: int = 403

    # SSL Labs API (for certificate host scanning)
    SSLLABS_API_BASE: str = "https://api.ssllabs.com/api/v4"

    # Lua fingerprint scripts (toggled via Global Options GUI; stored in DB settings)
    JA4_ENABLED: bool = True
    # xngin captures — per-request work on every listener, so opt-in.
    JA4H_ENABLED: bool = False
    JA4T_ENABLED: bool = False
    H2FP_ENABLED: bool = False
    REQ_FP_ENABLED: bool = False
    REQ_FP_PARSE_BODY: bool = False  # parse form/JSON bodies into req_fp params (adds body buffering)
    REQ_FP_MAX_BODY_BYTES: int = 1048576  # 1MB max body size when req_fp_parse_body is on
    REQ_FP_ENFORCE_MAX_BODY: bool = False  # reject oversized bodies with 413 instead of skipping body parsing
    REQ_FP_MODULE_ENABLED: bool = True  # use Rust Lua module (true) vs no fingerprinting (false, dev escape hatch)

    # Server-Timing metrics (toggled via Global Options GUI; stored in DB settings).
    # When enabled, HAProxy adds connect/response/total timing metrics to the
    # Server-Timing response header on all responses. Values are in milliseconds
    # (matching the Server-Timing spec's dur parameter).
    SERVER_TIMING_METRICS_ENABLED: bool = False

    # Response compression (toggled via Global Options GUI; stored in DB settings).
    # Disk cache (toggled via Global Options GUI; stored in DB settings).
    # When enabled, the disk cache (file-backed) option becomes available
    # per-backend in the Caching page. Memory cache (HAProxy native) is always
    # available and does not require this toggle.
    DISK_CACHE_ENABLED: bool = False

    # Response transforms (toggled via Global Options GUI; stored in DB settings).
    # When enabled, the haproxy-resp-transform Rust Lua module is loaded
    # (via the combined modules.lua loader) and replace/inject/mask rules
    # become selectable per-backend. Valkey connection params for tokenize
    # mode are reused from VALKEY_HOST/PORT/DB/PASSWORD and injected into
    # the generated modules.lua loader (no separate setting needed).
    RESP_TRANSFORM_ENABLED: bool = False
    RESP_TRANSFORM_DIR: str = "/app/data/resp-transform"
    RESP_TRANSFORM_RELOAD_INTERVAL_SECONDS: int = 30
    # Fallback AES key env var name for tokenize-mode rules when Valkey is down.
    # The Rust module reads this env var to get the AES-256 key for fail-to-encrypt.
    # The env var itself must be set on the haproxy service (not the backend).
    RESP_TRANSFORM_FALLBACK_KEY_ENV: str = "RESP_TRANSFORM_KEY"

    # Image conversion — per-backend opt-in via ngx_http_recode_module.
    # Performs content negotiation on the Accept header (Vary: Accept keeps
    # WebP vs original as separate cache entries).
    IMG_2_WEBP_DEFAULT_QUALITY: int = 80
    # Memory for converted images, shared by all of Angie's workers. It fills up
    # as images are converted, then the least used make room. A `webp_cache`
    # among the global options goes first.
    IMG_2_WEBP_CACHE_SIZE: str = "64m"
    # Minimum response body size to attempt converting. Below ~1KB the WebP
    # container/bitstream overhead means conversion rarely wins, and the
    # decode+encode CPU is pure waste. 0 disables the floor.
    IMG_2_WEBP_MIN_FILE_SIZE: int = 1_024  # 1 KB
    IMG_2_WEBP_MAX_FILE_SIZE: int = 10_000_000  # 10 MB
    IMG_2_WEBP_MAX_DIMENSIONS: int = 4096
    # Optional `tune.bufsize` override for image conversion. 0 = do not emit
    # tune.bufsize at all and assume HAProxy's 16384 default (the safe default).
    #
    # The img_2_webp filter must buffer the whole body and re-insert the
    # converted result in ONE `msg:set()` call, which HAProxy caps at
    # `htx_free_data_space()`. Exceeding it makes msg:set() return -1 and copy
    # nothing — a silently empty response body. So the largest convertible
    # image is bounded by tune.bufsize, NOT by IMG_2_WEBP_MAX_FILE_SIZE.
    #
    # WARNING: tune.bufsize is GLOBAL and HAProxy allocates roughly 2 buffers
    # per connection, so the worst-case buffer memory is
    # `maxconn * 2 * tune.bufsize`. With HAPROXY_MAXCONN=100000 that is ~3.3 GB
    # at the 16384 default and ~52 GB at 262144. Raise this ONLY together with
    # a suitably lowered HAPROXY_MAXCONN, and verify actual memory headroom.
    # Images larger than the resulting ceiling are served unconverted, which is
    # a safe, working fallback — so leaving this at 0 costs correctness nothing.
    IMG_2_WEBP_BUFSIZE: int = 0
    # HAProxy's built-in tune.bufsize default, used to derive the filter's
    # max_buffer ceiling when IMG_2_WEBP_BUFSIZE is 0.
    HAPROXY_DEFAULT_BUFSIZE: int = 16_384
    # Minimum tune.bufsize emitted automatically when 3+ Lua response filters
    # are active simultaneously (resp_transform + compression + img_2_webp).
    # Each filter buffers response data, and compress's offload mode buffers
    # the entire response before dispatching to the compression thread pool.
    # With HAProxy's 16KB default, a fast origin (e.g. Varnish cache hit)
    # delivering a 32KB+ response in one shot overflows the buffer during
    # response header processing, producing PH (proxy header) termination →
    # 500. 64KB handles 64KB responses with the full filter chain and
    # standard response headers (CSP, HSTS, etc.). Only emitted when the
    # user has not set tune.bufsize explicitly (via Global Options or
    # IMG_2_WEBP_BUFSIZE). See generate_global_section in haproxy.py.
    HAPROXY_MULTI_FILTER_BUFSIZE: int = 65_536
    # Optional tune.bufsize floor emitted when request-phase Lua actions
    # (req_fp_capture, risk_capture, risk_compute) are active. 0 = disabled
    # (default). A previous default of 512KB was used to paper over PH
    # terminations observed with many concurrent large HTTP/2 responses, but
    # tune.bufsize is global: every stream and mux buffer is sized from it, so
    # 512KB × HAPROXY_MAXCONN × 2 is a ~32× memory multiplier that exhausts
    # RAM long before the buffer helps. The Lua-side causes (shared-state
    # lua-load lock, per-request dofile, oversized txn vars) are addressed
    # directly instead. Set this (or tune.bufsize in Global Options) only
    # together with a suitably lowered HAPROXY_MAXCONN.
    HAPROXY_LUA_REQFP_BUFSIZE: int = 0
    # Minimum tune.bufsize emitted automatically when any listener has QUIC
    # (HTTP/3) enabled OR disk cache (Varnish) is active. HAProxy's H2 and H3
    # muxes can only allocate one buffer per stream. When a backend (e.g.
    # Varnish cache hit) delivers the entire response instantly, responses
    # larger than tune.bufsize overflow the single stream buffer and HAProxy
    # aborts with PH (proxy header) termination → 500. This affects both HTTP/2
    # and HTTP/3 — disabling QUIC does not help because the H2 mux has the same
    # one-buffer-per-stream limitation. 1MB handles most large static assets
    # (OSD bundle JS files up to ~1MB). Only emitted when the user has not set
    # tune.bufsize explicitly. If the user sets a smaller value, a warning
    # comment is emitted instead. Memory impact: bufsize × maxconn × 2 — with
    # 1MB and maxconn 4096, worst-case buffer memory is ~8GB. Lower
    # HAPROXY_MAXCONN accordingly. See generate_global_section.
    HAPROXY_QUIC_MIN_BUFSIZE: int = 1_048_576  # 1 MB
    # Headroom added to the effective tune.bufsize to derive the emitted
    # tune.vars.txn-max-size (HAProxy default: unlimited). A buffered request
    # body var (txn.req_fp_body / txn.api_body) is at most one buffer; the
    # headroom covers the few dozen small fingerprint/risk/security-rule vars.
    # 0 disables emitting the cap.
    HAPROXY_TXN_VARS_HEADROOM: int = 65_536
    # Safety margin subtracted from the effective bufsize to account for
    # tune.maxrewrite (1024) and the response header block, which share the same
    # buffer. Capped at a quarter of the bufsize so small buffers stay sane.
    IMG_2_WEBP_BUFFER_RESERVE: int = 32_768  # 32 KB

    # Cache metrics sampler
    CACHE_METRICS_SAMPLE_INTERVAL_SECONDS: int = 30
    CACHE_METRICS_RETENTION_DAYS: int = 7


    # Audit
    AUDIT_PAYLOAD_MAX_BYTES: int = 16384

    # Page Protect (Cloudflare Page Shield-style client-side security)
    PAGE_PROTECT_SAMPLER_INTERVAL_SECONDS: int = 10
    PAGE_PROTECT_REPORT_BODY_MAX_BYTES: int = 16384
    PAGE_PROTECT_HASH_TIMEOUT_SECONDS: int = 10
    PAGE_PROTECT_HASH_USER_AGENT: str = "coreX-Manager-PageProtect/2.0 (https://corex.app/docs/page-protect/)"
    # Internal bypass token sent by the Page Protect hasher in the
    # PAGE_PROTECT_HASHER_BYPASS_HEADER so HAProxy can identify its local
    # requests and skip logging, risk scoring, security rules, rate limiting,
    # and WAF. When unset, a random token is generated once per process.
    PAGE_PROTECT_HASHER_BYPASS_TOKEN: str = ""
    PAGE_PROTECT_HASHER_BYPASS_HEADER: str = "X-CoreX-Internal"
    PAGE_PROTECT_DEFAULT_REPORT_PATH: str = "/_csp-report"
    PAGE_PROTECT_BEACON_JS_PATH: str = "/app/data/page-protect-beacon.js"
    # Let Vector write the CSP reports and asset beacons to a file for the
    # sampler, and keep them off Angie's stdout. Only for a Vector that has a
    # coreX sink and may write to PAGE_PROTECT_EVENTS_PATH: our deployments
    # mount /app/data read-only for it, and then nobody gets the events.
    PAGE_PROTECT_EVENTS_VIA_VECTOR: bool = False
    # JSONL sink written by Vector — Page Protect sampler tails this file.
    PAGE_PROTECT_EVENTS_PATH: str = "/app/data/page_protect_events.jsonl"
    # Rotate the Vector JSONL spool once it exceeds this size (bytes).
    PAGE_PROTECT_EVENTS_MAX_BYTES: int = 8 * 1024 * 1024
    # Loopback server that answers Page Protect POST endpoints after the
    # agent has inspected them (a rewrite-phase `return` skips the agent).
    # Sockets Angie listens on must match /run/xngin/cx-*.sock: a killed Angie
    # leaves them behind, and angie/entrypoint.sh clears those before a start.
    PAGE_PROTECT_SINK_SOCKET: str = "unix:/run/xngin/cx-pp-sink.sock"
    # Beacon Trust — IP trust via Page Protect beacon + Server-Timing cxid
    BEACON_TRUST_TTL_SECONDS: int = 900  # 15 min sliding window, refreshed on every request
    BEACON_CXID_TTL_SECONDS: int = 120  # 2 min cxid validity window (page load → beacon POST)
    BEACON_TRUST_ABSOLUTE_MAX_SECONDS: int = 86_400  # sliding TTL cannot extend past 24h
    BEACON_TRUST_SIGNING_KEY: str = ""  # HMAC key for IP-bound cxids; auto-generated if empty
    BEACON_TRUST_PERSIST_INTERVAL_SECONDS: int = 60  # export trust table to Valkey

    # Stick-table viewer (System → Tables tab). The full parsed entry list for a
    # table is cached in Valkey for this many seconds so repeated pagination
    # clicks on a 100k+ entry table don't re-dump the whole table over the socket.
    # The cache is invalidated on clear-entry/clear-all, so a longer TTL only
    # risks stale entry counts on external mutations — acceptable for a viewer.
    STICK_TABLE_CACHE_TTL_SECONDS: int = 10
    STICK_TABLE_MAX_PAGE_SIZE: int = 500

    # API Armor (Cloudflare API Shield-parity: GraphQL, schema validation, auth,
    # behavioral profiling). Toggled via Global Options GUI; stored in DB settings.
    # When enabled, opted-in listeners buffer bodies for the policy-agent armor
    # path (method/Content-Type independent) and req_fp can merge body params.
    API_ARMOR_ENABLED: bool = False
    # Max request body size for API Armor inspection (bytes). Runtime-editable
    # via the API Armor settings UI (DB setting api_armor_max_body_bytes).
    API_ARMOR_MAX_BODY_BYTES: int = 1048576  # 1MB
    # Rust Lua module vs pure-Lua fallback toggle (DB setting api_armor_module_enabled).
    API_ARMOR_MODULE_ENABLED: bool = True
    # API Armor scoping: listener (per-listener option), backend (all traffic to
    # selected backends), or path (selected backends + path patterns).
    API_ARMOR_SCOPE: str = "listener"
    API_ARMOR_BACKEND_IDS: str = "[]"  # JSON list of backend IDs
    API_ARMOR_PATH_PATTERNS: str = "[]"  # JSON list of regex patterns
    # API Armor data directory (schemas, api-keys, JWKS, profiles, profiling log).
    API_ARMOR_DIR: str = "data/api-armor"
    # Separate profiling log — written by the Rust body_parser module, tailed by
    # the ApiArmorProfiler sampler. Mirrors the policy-agent log pattern.
    # Only written when schema learning or profiling learning is enabled.
    API_ARMOR_PROFILE_LOG_PATH: str = "data/api-armor/profiling.log"
    API_ARMOR_PROFILE_LOG_MAX_BODY_BYTES: int = 4096  # truncate bodies in profiling log
    API_ARMOR_PROFILE_LOG_MAX_SIZE_MB: int = 100  # prune file when it exceeds this
    # API discovery inventory — aggregated NDJSON deltas written by the
    # policy-agent, tailed by the ApiDiscoveryIngest thread.
    API_ARMOR_DISCOVERY_LOG_PATH: str = "data/api-armor/api-discovery.ndjson"
    # Schema learning (infers JSON Schemas from observed traffic)
    API_ARMOR_SCHEMA_LEARN_INTERVAL_SECONDS: int = 30
    API_ARMOR_SCHEMA_LEARN_MIN_SAMPLES: int = 100
    API_ARMOR_SCHEMA_LEARN_RETENTION_DAYS: int = 30
    # Behavioral profiling (multi-dimensional per-endpoint baselines)
    API_ARMOR_PROFILE_RETENTION_DAYS: int = 30
    API_ARMOR_PROFILER_INTERVAL_SECONDS: int = 30

    # Platform Logging
    HAPROXY_LOG_DEFAULT_STDOUT: bool = True  # emit log stdout format raw daemon in the global section
    HAPROXY_LOG_VIEWER_ENABLED: bool = True  # enable the /logs/recent Docker SDK log tailing endpoint
    HAPROXY_LOG_MAX_LEN: int = 65535  # max HAProxy log line length (HAProxy default 1024 truncates CSP report bodies)
    HAPROXY_LOG_RING_SIZE: int = 32 * 1024 * 1024  # `ring vector_tcp` buffer size — must exceed HAPROXY_LOG_MAX_LEN or large log lines never reach Vector
    HAPROXY_CONTAINER_NAME: str = "corex"  # container name for Docker SDK log retrieval

    # Vector log pipeline (managed vector.dev sidecar/service)
    VECTOR_CONFIG_PATH: str = "data/vector/vector.toml"  # generated config on the shared haproxy data volume
    VECTOR_SYSLOG_TARGET: str = "vector:601"  # Angie `access_log syslog:server=<target>` host:port. Helm overrides to 127.0.0.1:601 (same-pod sidecar). nginx-family syslog is UDP; Vector's corex_syslog source listens on UDP to match.
    VECTOR_SYSLOG_LISTEN: str = "0.0.0.0:601"  # where Vector's corex_syslog source listens; 127.0.0.1:601 without a container network
    VECTOR_SECRETS_KEY: str | None = None  # Fernet key material for vector sink secrets; falls back to SECRET_KEY
    VECTOR_CONTAINER_NAME: str = "vector"  # container name/compose service for the vector sidecar
    VECTOR_CONTAINER_CONFIG_PATH: str = (
        "/app/data/vector/vector.toml"  # config path as seen inside the vector container (shared volume mount)
    )

    # Runtime backend selection — controls how the backend interacts with
    # sibling containers (Angie, policy-agent, Varnish) for config validation,
    # log retrieval, VCL management, and agent restart.
    #   auto       → detect at startup (K8s SA token → kubernetes, docker.sock → docker, else none)
    #   docker     → use the Docker SDK (docker.from_env) — the traditional compose path
    #   kubernetes → use the Kubernetes API (in-cluster config) — the Helm chart path
    #   host       → ask bare-host/corex-host.py, which runs the services without containers
    #   none       → graceful degradation (no exec/logs/restart; falls back to local haproxy -c)
    COREX_RUNTIME: str = "auto"
    # Host runtime only: the control socket, and the ports that other coreX
    # services use on the network they share with Angie ("3000=web UI,...").
    COREX_HOST_SOCKET: str = "/run/corex/control.sock"
    COREX_HOST_PORTS: str = ""
    # Kubernetes-only settings (read only when COREX_RUNTIME=kubernetes).
    # Set via the downward API in the Helm chart Pod spec.
    COREX_POD_NAME: str = ""
    COREX_POD_NAMESPACE: str = ""
    # Container names within the sidecar Pod (used for exec/log targeting).
    K8S_ANGIE_CONTAINER: str = "angie"
    K8S_AGENT_CONTAINER: str = "policy-agent"
    K8S_VECTOR_CONTAINER: str = "vector"

    # Angie runtime DNS resolver. OSS Angie has one unnamed resolver per
    # http/stream context rather than HAProxy-style named resolver sections,
    # so HAPROXY_RESOLVER_NAMESERVER is the deployment-global nameserver used
    # by server `resolve` entries. HAPROXY_RESOLVER_NAME is legacy/unused and
    # retained only for environment compatibility.
    # Defaults match Docker's embedded DNS (127.0.0.11:53); the Helm chart
    # points at cluster DNS (for example 169.254.25.10:53 or CoreDNS).
    HAPROXY_RESOLVER_NAME: str = "docker"  # legacy/unused: Angie resolvers are unnamed
    HAPROXY_RESOLVER_NAMESERVER: str = "127.0.0.11:53"

    # GUI session configuration
    SESSION_TIMEOUT_MINUTES: int = 30
    SESSION_WARNING_SECONDS: int = 60

    # Password complexity + rotation policy (overridable via the settings
    # table at runtime; these are the env/config fallback defaults).
    PASSWORD_MIN_LENGTH: int = 8
    PASSWORD_REQUIRE_UPPERCASE: bool = False
    PASSWORD_REQUIRE_LOWERCASE: bool = False
    PASSWORD_REQUIRE_DIGIT: bool = False
    PASSWORD_REQUIRE_SYMBOL: bool = False
    # Number of months before a password is considered expired (0 = disabled).
    PASSWORD_ROTATION_MONTHS: int = 0

    # MCP Gateway
    MCP_GATEWAY_ENABLED: bool = False
    # Which gateway backend Angie routes to: "rust" (the only remaining
    # implementation — mcp-gateway-rs:8089). "python" is a dead value kept
    # so old .env/DB settings still parse; it routes to a nonexistent host.
    MCP_GATEWAY_BACKEND: str = "rust"
    MCP_GATEWAY_RS_INTERNAL_HOST: str = "mcp-gateway-rs"
    MCP_GATEWAY_RS_INTERNAL_PORT: int = 8089
    MCP_EVENTS_LOG_PATH: str = "data/mcp/events.ndjson"
    MCP_CONFIG_PATH: str = "data/mcp/config.json"
    MCP_CATALOG_REFRESH_SECONDS: int = 60
    MCP_UPSTREAM_PORT: int = 8090
    # CA bundle (path inside the Angie container) that verifies https MCP
    # servers with replicas. The default is the image's public CA bundle.
    MCP_UPSTREAM_CA_FILE: str = "/etc/ssl/certs/ca-certificates.crt"
    MCP_METRICS_SAMPLE_INTERVAL_SECONDS: int = 30
    MCP_METRICS_RETENTION_DAYS: int = 7
    MCP_SECRETS_KEY: str | None = None  # 32+ byte key for Fernet; separate from SECRET_KEY
    MCP_ADMIN_TOKEN: str | None = None  # shared bearer token for gateway admin /status and /metrics
    MCP_JWT_ISSUER: str | None = None
    MCP_JWT_AUDIENCE: str | None = None
    MCP_JWT_JWKS_URL: str | None = None

    # Auth0 IdP integration for MCP identities
    # The onboarding tool writes AUTH0_DOMAIN, CLIENT_ID, CLIENT_SECRET and SECRET.
    # AUTH0_MCP_AUDIENCE is the Auth0 API identifier that MCP clients request tokens for.
    AUTH0_DOMAIN: str | None = None
    AUTH0_CLIENT_ID: str | None = None
    AUTH0_CLIENT_SECRET: str | None = None
    AUTH0_SECRET: str | None = None
    AUTH0_MCP_AUDIENCE: str | None = None
    AUTH0_SYNC_ENABLED: bool = False
    AUTH0_SYNC_TEAM_ID: int | None = None

    MCP_ALLOWED_ORIGINS: str | None = None  # comma-separated list
    MCP_LOG_PAYLOADS: bool = False
    MCP_DEFAULT_RPM: int = 600
    # MCP Server (coreX Manager's own MCP server exposing the control plane)
    MCP_SELF_REGISTER: bool = True  # auto-register the coreX Manager MCP server into the gateway
    MCP_SERVICE_TOKEN: str | None = None  # shared secret authenticating mcp-server → api service calls
    MCP_SERVER_INTERNAL_HOST: str = "mcp-server"
    MCP_SERVER_INTERNAL_PORT: int = 8082
    # Shared bearer token for api → mcp-server calls made by the in-UI AI chat.
    COREX_MCP_TOKEN: str | None = None

    # Bring-your-own-key AI (in-UI chat + Page Protect script analysis)
    AI_SECRETS_KEY: str | None = None  # Fernet key material for AI provider keys; falls back to SECRET_KEY
    DNS_SECRETS_KEY: str | None = None  # Fernet key material for DNS account credentials; falls back to SECRET_KEY
    AI_HTTP_TIMEOUT_SECONDS: int = 120
    AI_CHAT_MAX_TOOL_ROUNDS: int = 8
    AI_CHAT_TOOL_RESULT_MAX_CHARS: int = 16384
    AI_CHAT_DELEGATED_TOKEN_MINUTES: int = 5
    AI_CHAT_CONFIRM_TTL_SECONDS: int = 600

    # ──────────────────────────────────────────────────────────────────────
    # High Availability (HA) — all disabled by default. When HA_ENABLED=false
    # (the default), the system is byte-for-byte identical to the single-
    # instance deployment: no peers section in haproxy.cfg, single Data Plane
    # API push target, no keepalived, no sentinel, no HA UI tab.
    # ──────────────────────────────────────────────────────────────────────
    # Master HA flag (env or DB setting ha_enabled). When false, all HA code
    # paths are short-circuited.
    HA_ENABLED: bool = False
    # Topology: "single" (all HA containers on one host) or "multi" (each
    # HAProxy instance on a separate host). Affects documentation and
    # keepalived networking guidance, not the control-plane logic directly.
    HA_TOPOLOGY: str = "single"
    # Per-service replica counts (informational; the actual container count
    # is controlled by docker-compose.ha.yml / Helm values).
    HAPROXY_HA_REPLICAS: int = 1
    VALKEY_HA_REPLICAS: int = 1
    AGENT_HA_REPLICAS: int = 1
    # Policy-agent runtime-state sharing. ``auto`` uses Valkey only for
    # configured HA/multi-agent deployments; ``never`` forces the legacy
    # memory-only behavior (rollback). There is intentionally no ``always``
    # mode — single-agent installs must not grow a Valkey dependency.
    POLICY_STATE_SHARED: str = "auto"

    # Dataplane instance inventory — comma-separated "name=url[,user[,password]]"
    # pairs. Each entry is one Angie container's receiver API endpoint.
    # Drives config push (per-instance POST /config + /bundle). When unset or
    # HA disabled, falls back to the single REMOTE_NODE_API_URL with name
    # "angie". Env/DB key names kept for settings compat.
    #   Example: angie1=https://angie1:9100,angie2=https://angie2:9100
    HAPROXY_INSTANCES: str | None = None
    # Legacy HAProxy stick-table peer sync port — unused in the Angie
    # stack (kept so old .env files don't break Settings parsing).
    HAPROXY_PEER_PORT: int = 10000
    # This instance's peer name (defaults to hostname at runtime if empty).
    HAPROXY_PEER_NAME: str = ""

    # Keepalived configuration (stored in DB settings with env fallback).
    # The HAProxy entrypoint renders /app/data/keepalived.conf from these
    # when HA_ENABLED=true.
    KEEPALIVED_VIP: str = ""
    KEEPALIVED_VIRTUAL_ROUTER_ID: int = 51
    KEEPALIVED_PRIORITY: int = 100
    KEEPALIVED_INTERFACE: str = "eth0"
    KEEPALIVED_AUTH_PASSWORD: str | None = None
    # Comma-separated list of peer VRRP interface addresses (other keepalived
    # instances). Used for unicast peers; if empty, keepalived uses multicast.
    KEEPALIVED_PEER_ADDRESSES: str | None = None
    KEEPALIVED_ADVERT_INT: int = 1
    KEEPALIVED_PREEMPT: bool = True
    # Optional track script path (HAProxy health check). When set, keepalived
    # runs the script and enters FAULT state if it fails.
    KEEPALIVED_TRACK_SCRIPT: str | None = None

    # Valkey Sentinel — when VALKEY_SENTINEL_ENABLED=true, the Valkey client
    # connects via Sentinel (valkey.Sentinel + master_for) instead of direct
    # host:port. Enables automatic failover to the replica on primary failure.
    VALKEY_SENTINEL_ENABLED: bool = False
    # Comma-separated list of "host:port" sentinel addresses.
    VALKEY_SENTINEL_HOSTS: str | None = None
    # Sentinel monitor service name (default "mymaster").
    VALKEY_SENTINEL_SERVICE: str = "mymaster"
    # Optional Sentinel auth password (AUTH command).
    VALKEY_SENTINEL_PASSWORD: str | None = None

    # Docker Swarm mode — when true, the backend knows it's running in a
    # Swarm stack. Affects HA behavior: keepalived is skipped (Swarm's
    # ingress mesh provides VIP + failover), and HA health reporting
    # omits keepalived state.
    SWARM_MODE: bool = False

    @field_validator("ANGIE_MAXCONN", mode="before")
    @classmethod
    def _blank_maxconn_is_unset(cls, v: Any) -> Any:
        return None if v == "" else v

    @field_validator("POLICY_STATE_SHARED")
    @classmethod
    def _validate_policy_state_shared(cls, v: str) -> str:
        v = (v or "auto").lower()
        if v not in ("auto", "never"):
            raise ValueError("POLICY_STATE_SHARED must be 'auto' or 'never'")
        return v

    @field_validator("SECRET_KEY")
    @classmethod
    def _validate_secret_key(cls, v: str) -> str:
        if len(v.encode("utf-8")) < 32:
            raise ValueError(
                "SECRET_KEY must be at least 32 bytes (UTF-8) for HS256 JWT security. "
                'Generate one with: python -c "import secrets; print(secrets.token_urlsafe(32))"'
            )
        return v

    @field_validator("PAGE_PROTECT_HASHER_BYPASS_TOKEN")
    @classmethod
    def _validate_pp_hasher_bypass_token(cls, v: str) -> str:
        # The token is resolved at startup: env var takes precedence, then
        # the DB-persisted value, then a random value is generated and
        # persisted. See resolve_pp_hasher_token() in main.py.
        return v

    @field_validator("AUTH0_SYNC_TEAM_ID", mode="before")
    @classmethod
    def _validate_auth0_sync_team_id(cls, v: Any) -> int | None:
        if v is None or v == "":
            return None
        if isinstance(v, int):
            return v
        try:
            return int(v)
        except ValueError:
            return None

    @field_validator("AUTH0_SYNC_ENABLED", mode="before")
    @classmethod
    def _validate_auth0_sync_enabled(cls, v: Any) -> bool:
        if v is None or v == "":
            return False
        if isinstance(v, bool):
            return v
        return str(v).lower() in ("true", "1", "yes", "on")

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()


def valkey_connection_params(settings: Settings | None = None) -> tuple[str, int, int, str | None, str | None]:
    """Return ``(host, port, db, password, username)`` for Valkey.

    Helm and several Redis-compatible operators expose one URL while the
    original compose deployment used discrete host/port/db/password envs.
    Prefer ``VALKEY_URL`` when present; malformed URLs fall back to the
    discrete settings so a bad optional value cannot disable the backend.
    """
    s = settings or get_settings()
    host, port, db = s.VALKEY_HOST, s.VALKEY_PORT, s.VALKEY_DB
    password = s.VALKEY_PASSWORD or None
    username: str | None = None
    raw = (s.VALKEY_URL or "").strip()
    if raw:
        try:
            u = urlparse(raw)
            if u.scheme in ("valkey", "redis"):
                # Parse into temporaries and commit only after every
                # component validates. A failure partway through (bad
                # port, non-numeric db) must not leave a half-URL endpoint
                # mixed into the discrete fallback settings.
                url_host = u.hostname or host
                url_port = u.port or port
                url_db = db
                path = u.path.strip("/")
                if path:
                    url_db = int(path.split("/", 1)[0])
                url_password = unquote(u.password) if u.password is not None else password
                url_username = unquote(u.username) if u.username else username
                host, port, db = url_host, url_port, url_db
                password, username = url_password, url_username
        except (ValueError, TypeError):
            pass
    return host, port, db, password, username
