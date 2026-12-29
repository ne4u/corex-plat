//! Policy bundle — the JSON document the control plane writes alongside
//! angie.conf (services/policy_agent.py) and the agent reloads on SIGHUP.
//!
//! Schema is deliberately additive: every section is optional so the
//! backend can ship partial bundles during bring-up, and Phase 2 fields
//! land without breaking older agents.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;

/// Top-level bundle written to `policy-agent.json`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PolicyBundle {
    /// Monotonic version — bumped by the backend on every apply.
    pub version: u64,
    /// Coraza/CRS rule sets keyed by profile name (per-listener WafRule
    /// parity — the listener ships `xngin_var waf_profile "<name>"`).
    pub waf_profiles: HashMap<String, WafProfile>,
    /// Named default profile when a NOTIFY carries no `waf_profile` var.
    pub waf_default_profile: Option<String>,
    /// Security rules, already priority-ordered for each listener.
    pub security_rules: Vec<SecurityRuleCfg>,
    /// Security lists: name → entries (IP/CIDR, ASN, country, JA4).
    pub lists: HashMap<String, ListCfg>,
    /// Sliding-window rate limits (stick-table gpc0 parity).
    pub rate_limits: Vec<RateLimitCfg>,
    /// HA shared policy-state connection. Disabled/absent means the
    /// legacy memory-only tables (single-agent deployments).
    pub state_store: StateStoreCfg,
    /// Risk scoring configuration (risk_score.lua port).
    pub risk: RiskCfg,
    /// API Armor profiles + learned schemas.
    pub api_armor: ApiArmorCfg,
    /// Request-fingerprint body-parsing toggles (is_req_fp_body parity).
    pub req_fp: ReqFpCfg,
    /// CAPTCHA challenge configuration.
    pub captcha: CaptchaCfg,
    /// Response transforms (replace/inject/mask) — resp_transform.lua port.
    pub resp_transform: RespTransformCfg,
    /// Page Protect — CSP headers via `res-hdr-set`, csp_report/beacon
    /// body capture → `$xngin_*` log vars, cxid + beacon-trust tables.
    pub page_protect: PageProtectCfg,
    /// Upstream health-check targets (active check parity).
    pub health_checks: Vec<HealthCheckCfg>,
    /// HTTP upstream names listed in Angie's `upstream_control` directive.
    pub peer_control_upstreams: Vec<String>,
    /// Paths to MaxMind MMDB files the agent owns (hot-reload parity).
    pub geoip_dbs: GeoIpDbs,
    /// Custom error pages per listener — deny verdicts render the page
    /// matching the verdict status (HAProxy errorfile parity). Keyed by
    /// listener id; `"*"` holds globally-bound pages (fallback).
    pub error_pages: HashMap<String, HashMap<String, ErrorPageCfg>>,
    /// Debug-API authentication. The control plane generates the token;
    /// when present every `/debug/*` request must carry it.
    pub debug_api: DebugApiCfg,
    /// CrowdSec LAPI decision stream + optional CTI reputation.
    /// Decisions are signals for risk/security rules — never auto-ban.
    pub crowdsec: CrowdsecCfg,
    /// XDP host defense (`xdp-guard` sidecar): which bans the agent mirrors
    /// into the pinned kernel maps, and the kernel-side modes/ports it owns.
    pub xdp: XdpCfg,
    /// Enabled verified bots / AI crawlers (VerifiedBot rows). Verification
    /// results surface as `bot.*` rule fields — never an implicit allow.
    pub verified_bots: Vec<VerifiedBotCfg>,
    /// Response-body data-leak scan (SQL errors, stack traces, keys) on
    /// async taps and held responses.
    pub leak_watch: LeakWatchCfg,
    /// Agent governance (shared with the MCP gateway bundle): identities,
    /// scope bindings, HTTP agent policies, approvals and budgets.
    pub governance: corex_identity::GovernanceConfig,
    /// Business-logic rules: who may ask for which object.
    pub business_logic: BusinessLogicCfg,
}

/// `business_logic`, see `modules/logic.rs`.
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub struct BusinessLogicCfg {
    pub rules: Vec<LogicRuleCfg>,
    pub logins: Vec<LogicLoginCfg>,
    /// Keys the hashes of users and addresses in Valkey. The same for all
    /// agents, and never stored in Valkey.
    pub hash_key: String,
}

impl std::fmt::Debug for BusinessLogicCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BusinessLogicCfg")
            .field("rules", &self.rules)
            .field("logins", &self.logins)
            .field("hash_key", &"<redacted>")
            .finish()
    }
}

/// An application's own login: how to recognise one that worked.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LogicLoginCfg {
    pub id: i64,
    /// Names these settings; reported with each outcome, so that a success
    /// under earlier settings does not vouch for changed ones.
    pub rev: String,
    pub name: String,
    pub enabled: bool,
    /// Empty: every listener.
    pub listener_ids: Vec<i64>,
    /// Empty: every backend.
    pub backend_ids: Vec<i64>,
    pub methods: Vec<String>,
    pub path: String,
    pub conditions: Vec<LogicParamCfg>,
    /// Query or body field holding the username; empty when the request does
    /// not carry one (a single sign-on callback).
    pub username_field: String,
    /// The application's session cookie.
    pub session_cookie: String,
    pub success_statuses: Vec<u16>,
    /// Where a successful login redirects to (`/index.php?page=home`);
    /// empty: anywhere but back to the login page.
    pub success_location: String,
    /// How long a login is remembered after it was last looked up.
    pub remember_seconds: u64,
}

impl Default for LogicLoginCfg {
    fn default() -> Self {
        Self {
            id: 0,
            rev: String::new(),
            name: String::new(),
            enabled: false,
            listener_ids: Vec::new(),
            backend_ids: Vec::new(),
            methods: vec!["POST".into()],
            path: String::new(),
            conditions: Vec::new(),
            username_field: String::new(),
            session_cookie: String::new(),
            success_statuses: vec![302, 303],
            success_location: String::new(),
            remember_seconds: 86_400,
        }
    }
}

/// One step of a `sequence` rule.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LogicStepCfg {
    /// `login` (one of the rule's `login_ids`), `token` (age of the verified
    /// JWT) or `request`. The first two can only come first.
    pub kind: String,
    /// `token` only: `auth_time` or `iat`.
    pub claim: String,
    pub methods: Vec<String>,
    pub path: String,
    pub conditions: Vec<LogicParamCfg>,
    pub statuses: Vec<u16>,
    /// The next step (the rule's own endpoint after the last one) has to
    /// follow within this time.
    pub within_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LogicRuleCfg {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    /// `claim_match`, `login_match`, `sequence`, `enumeration` or `unseen`;
    /// the agent skips types it does not know.
    pub rule_type: String,
    /// Empty: every listener.
    pub listener_ids: Vec<i64>,
    /// Empty: every backend.
    pub backend_ids: Vec<i64>,
    /// Empty: every method except OPTIONS.
    pub methods: Vec<String>,
    /// `/users/:id`, `/invoice.php`, `/tenants/:tenant/*`.
    pub path: String,
    /// All must hold (`page=invoice` on a front controller).
    pub conditions: Vec<LogicParamCfg>,
    /// Where the object identifier is; every value found is checked.
    pub object_refs: Vec<LogicParamCfg>,
    /// `claim_match`: verified JWT claim the identifier must equal (or be
    /// listed in). A `login_match` rule compares with the username instead.
    pub claim: String,
    /// `violation` or `ignore`: a request for an object without a
    /// verified token carrying the claim, or without a login.
    pub missing_claim: String,
    pub ignore_case: bool,
    /// Identifiers anyone may use (`me`, `self`).
    pub allowed_values: Vec<String>,
    /// Logins that count for `login_match` and a `login` step. An
    /// `enumeration` rule without any goes by the verified token.
    pub login_ids: Vec<i64>,
    /// `sequence`: what has to happen before this endpoint, in order.
    pub steps: Vec<LogicStepCfg>,
    /// `enumeration`: how many different objects a user may ask for in this
    /// time, and how many the application may refuse them; 0 off. `unseen`:
    /// how long a user may ask for an object after a page has shown it.
    pub window_seconds: u64,
    pub max_objects: usize,
    pub max_denied: usize,
    /// Any of these is a refusal: the status, a redirect to this path, or
    /// one of these texts in the page.
    pub denied_statuses: Vec<u16>,
    pub denied_location: String,
    pub denied_texts: Vec<String>,
    /// `enumeration`: names under which to note how far these counts usually
    /// go, for suggesting limits. Empty: not at all.
    pub objects_usage: String,
    pub denied_usage: String,
    /// `allow` or `deny` when Valkey does not answer and this agent has not
    /// seen the login itself.
    pub on_unavailable: String,
    /// Requests matching this expression are never checked.
    pub exempt_ast: Option<serde_json::Value>,
    /// log | challenge | block
    pub action: String,
    pub status_code: u16,
    /// `block` only: keep the user out of the rule's scope this long; 0 off.
    pub ban_seconds: u64,
}

impl Default for LogicRuleCfg {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            enabled: false,
            rule_type: "claim_match".into(),
            listener_ids: Vec::new(),
            backend_ids: Vec::new(),
            methods: Vec::new(),
            path: String::new(),
            conditions: Vec::new(),
            object_refs: Vec::new(),
            claim: String::new(),
            missing_claim: "violation".into(),
            ignore_case: false,
            allowed_values: Vec::new(),
            login_ids: Vec::new(),
            steps: Vec::new(),
            window_seconds: 3600,
            max_objects: 0,
            max_denied: 0,
            denied_statuses: vec![401, 403, 404],
            denied_location: String::new(),
            denied_texts: Vec::new(),
            objects_usage: String::new(),
            denied_usage: String::new(),
            on_unavailable: "allow".into(),
            exempt_ast: None,
            action: "log".into(),
            status_code: 403,
            ban_seconds: 0,
        }
    }
}

/// A request parameter: `path` (a `:name` of the rule's path), `query`,
/// `form` (any body field), `param` (query or body, PHP's `$_REQUEST`) or
/// `cookie`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LogicParamCfg {
    pub source: String,
    pub name: String,
    /// Conditions only.
    pub value: String,
}

/// `leak_watch`: phrases and secret detectors searched in decoded
/// response bodies. A tap only logs; a held response under `action:
/// "deny"` is denied with `deny_status`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LeakWatchCfg {
    pub enabled: bool,
    /// Literal phrases (`You have an error in your SQL syntax`,
    /// `Traceback (most recent call last)`).
    pub phrases: Vec<String>,
    /// Phrases match in any ASCII case.
    pub phrases_icase: bool,
    /// Detector classes from the API discovery PII set (`aws_key`,
    /// `private_key`, `github_token`, `slack_token`, `jwt`, `ssn`, `card`,
    /// `email`, `phone`).
    pub detectors: Vec<String>,
    /// Listeners in scope; empty: every listener.
    pub listener_ids: Vec<i64>,
    /// `log` or `deny` (held responses only).
    pub action: String,
    pub deny_status: u16,
    /// Decoded bytes scanned per response.
    pub max_decoded: usize,
    /// Decoded bytes an event keeps each side of the match; 0 keeps no
    /// body byte (the default: events then name the entry, never the
    /// leaked value).
    pub context_bytes: usize,
}

impl Default for LeakWatchCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            phrases: Vec::new(),
            phrases_icase: false,
            detectors: Vec::new(),
            listener_ids: Vec::new(),
            action: "log".into(),
            deny_status: 403,
            max_decoded: 256 * 1024,
            context_bytes: 0,
        }
    }
}

/// One verified-bot definition. A request is a candidate when its UA
/// matches `ua_patterns` (or, for UA-less agents, its Signature-Agent is
/// listed); it is verified by IP feed, forward-confirmed rDNS, or Web Bot
/// Auth signature, in that order.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct VerifiedBotCfg {
    pub slug: String,
    pub name: String,
    pub category: String,
    pub ua_patterns: Vec<String>,
    pub rdns_suffixes: Vec<String>,
    /// Network list names (bundle `lists`) holding the operator IP ranges.
    pub list_names: Vec<String>,
    /// The bot has IP ranges that no list in the bundle holds, because their
    /// feed is off or was never subscribed.
    pub lists_missing: bool,
    /// Allowed Signature-Agent origins (`https://host`).
    pub signature_agents: Vec<String>,
}

/// Per-class XDP action. `Off` makes the class pass untouched, `Monitor`
/// counts what would drop, `Enforce` drops.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XdpMode {
    Off,
    #[default]
    Monitor,
    Enforce,
}

impl XdpMode {
    pub fn kernel(self) -> u32 {
        match self {
            XdpMode::Off => corex_xdp::MODE_OFF,
            XdpMode::Monitor => corex_xdp::MODE_MONITOR,
            XdpMode::Enforce => corex_xdp::MODE_ENFORCE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default)]
pub struct XdpCfg {
    /// Master switch. When it is turned off the agent stands the program down
    /// and removes everything it mirrored, also if that was before a restart.
    /// Maps without entries of an agent are left alone (a sidecar configured
    /// from its own env keeps working).
    pub enabled: bool,
    /// IP-ban and CIDR-feed class.
    pub mode: XdpMode,
    /// JA4T class (coarse fingerprints — start in monitor).
    pub ja4t_mode: XdpMode,
    /// Destination ports the XDP program guards (22 is always excluded).
    pub ports: Vec<u16>,
    /// Upper bound applied to every mirrored TTL.
    pub max_ttl_secs: u64,
    /// Sample one in N drops into the ring buffer (0 = off).
    pub sample_rate: u32,
    /// Mirror IP bans. The backend turns this off when `restore_client_ip`
    /// is active anywhere, because `src-ip` is then a header-derived address,
    /// not the L3 peer the kernel sees.
    pub mirror_ip_bans: bool,
    /// Mirror the bans of rate limits: with `block` those by address or JA4T,
    /// with `tarpit` those by address, who then get no answer any more.
    pub mirror_rate_bans: bool,
    /// Drop the addresses that CrowdSec bans. Off unless the operator asks
    /// for it: rules that allow a visitor never see what the kernel drops.
    pub mirror_crowdsec: bool,
    /// Network-kind list names pushed as CIDR denies.
    pub cidr_lists: Vec<String>,
    /// JA4T-kind list names pushed as fingerprint denies.
    pub ja4t_lists: Vec<String>,
    /// Networks that are never dropped, next to the sidecar's own allowlist.
    pub allow_cidrs: Vec<String>,
    /// Entry budget for list-derived entries, so a huge feed can never
    /// starve the ban maps (excess is dropped and counted).
    pub max_list_entries: usize,
    /// Full reconcile cadence against the in-memory ban tables.
    pub reconcile_secs: u64,
}

impl Default for XdpCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: XdpMode::Monitor,
            ja4t_mode: XdpMode::Monitor,
            ports: vec![80, 443],
            max_ttl_secs: 86400,
            sample_rate: 0,
            mirror_ip_bans: true,
            mirror_rate_bans: true,
            mirror_crowdsec: false,
            cidr_lists: Vec::new(),
            ja4t_lists: Vec::new(),
            allow_cidrs: Vec::new(),
            max_list_entries: 50_000,
            reconcile_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CrowdsecCfg {
    pub enabled: bool,
    pub lapi_url: String,
    pub api_key: String,
    pub tls_verify: bool,
    /// Lowercase scopes to accept from LAPI (`ip`, `range`).
    pub scopes: Vec<String>,
    pub poll_interval_secs: u64,
    pub cti_api_key: String,
    pub cti_enabled: bool,
    pub cti_cache_ttl_secs: u64,
}

impl Default for CrowdsecCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            lapi_url: String::new(),
            api_key: String::new(),
            tls_verify: true,
            scopes: vec!["ip".into(), "range".into()],
            poll_interval_secs: 10,
            cti_api_key: String::new(),
            cti_enabled: false,
            cti_cache_ttl_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DebugApiCfg {
    /// Bearer token required on debug-API requests. Empty means legacy
    /// unauthenticated mode — only possible with a pre-auth bundle, since
    /// the control plane generates a token into every new bundle.
    pub token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ErrorPageCfg {
    pub content_type: String,
    /// Raw `{{ var }}` template — rendered per deny with request fields.
    pub content: String,
}

impl Default for ErrorPageCfg {
    fn default() -> Self {
        Self {
            content_type: "text/html".into(),
            content: String::new(),
        }
    }
}

/// One WAF profile — a SecLang document (may `Include` CRS files) either
/// inline or referenced by path. Same content the backend generates for
/// coraza-spoa.yaml today.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WafProfile {
    /// Inline SecLang directives (what coraza.cfg/coraza-spoa.yaml holds).
    pub directives: Option<String>,
    /// Or a path to a .conf the agent loads (CRS trees live on disk).
    pub conf_path: Option<String>,
    /// Per-profile WAF-deny rate limit (WafRule rate_* parity — the
    /// first rate-enabled rule in the profile's scope).
    pub rate_limit: Option<WafRateCfg>,
    /// Let a request through whose body is longer than Angie sends it, once
    /// this many bytes of the body were checked. Unset, it is refused.
    pub body_prefix: Option<usize>,
    /// What becomes of a request that the rules deny: `block`, `allow`,
    /// `log`, `redirect` or `challenge`. Anything else blocks it, and so
    /// does `redirect` without a `redirect_url`.
    pub action: String,
    /// The status of a request that a rule denies, instead of 403. A rule that
    /// names another status keeps it. Only from 400 to 599: Angie makes a 403
    /// of the others.
    pub status: Option<u16>,
    /// Where `redirect` sends the visitor, or the page of a `challenge` if it
    /// is not the usual one.
    pub redirect_url: Option<String>,
    /// Rules that let through but whose matches belong in the event log: the
    /// virtual patches that only detect. They have to `log`.
    pub detect_rules: Vec<u64>,
    /// The WAF rule behind `action`, which the log of a `challenge` names.
    pub rule_id: i64,
    pub rule_name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SecurityRuleCfg {
    /// DB row id — challenge ctx attribution (cap:cid "i" field).
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub priority: i64,
    /// Empty = applies to all listeners.
    pub listener_ids: Vec<i64>,
    /// Expression AST — same JSON the backend already derives on save.
    pub expression_ast: serde_json::Value,
    pub action: RuleAction,
    /// custom_response body / redirect target / challenge settings.
    pub action_params: HashMap<String, serde_json::Value>,
    /// Record the rule hit in the event log line (coraza log parity).
    pub log: bool,
    /// Suppress the entire request log line for matching requests
    /// (surfaced to the engine as the `no_log` verdict var).
    pub no_log: bool,
    pub status: u16,
}

impl Default for SecurityRuleCfg {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            enabled: false,
            priority: 0,
            listener_ids: Vec::new(),
            expression_ast: serde_json::Value::Null,
            action: RuleAction::default(),
            action_params: HashMap::new(),
            log: false,
            no_log: false,
            status: 403,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Block,
    Allow,
    Redirect,
    CustomResponse,
    Challenge,
    SkipRules,
    SkipRulesRatelimit,
    SkipRulesWaf,
    SkipAll,
    /// Only record the match and go on with the next rule.
    Log,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ListCfg {
    pub kind: ListKind,
    /// List name as referenced by `$kind:name` in rules. Bundles key lists by
    /// `kind:name` so same-named lists of different kinds don't collide;
    /// older bundles omit this and use the bare map key as the name.
    pub name: Option<String>,
    /// Entries as written to the .lst files today ("10.0.0.0/8", "AS1234",
    /// "US", "t13d1516h2_8af36bd11f42_ab1cd2ef3").
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    #[default]
    Network,
    Asn,
    Geo,
    Ja4,
    /// TCP-SYN fingerprints (`window_options_mss_wscale`).
    Ja4t,
    /// Regexes; a value is a member when any entry matches (unanchored).
    Pattern,
}

/// Full parity with backend RateLimit — see
/// app/services/policy_agent.py::_rate_limits for the emission and the
/// HAProxy stick-table semantics each field replaces.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RateLimitCfg {
    /// DB row id — challenge ctx attribution.
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub priority: i64,
    pub limit_type: LimitType,
    /// Allowed events per window (sc_http_req_rate gt events).
    pub events: u64,
    pub window_secs: u64,
    /// Extra requests tolerated over `events` before the first
    /// blocking decision (dead knob in the old emit; honored here).
    pub burst: u64,
    /// allow|block|log|tarpit|challenge — string to survive unknown
    /// future actions (mapped at decision time).
    pub action: String,
    /// Post-trip ban duration (block duration / tarpit parity).
    pub duration_secs: u64,
    /// advanced gate — HAProxy-ACL expression already translated to
    /// the shared AST at bundle-write time.
    pub expression_ast: Option<serde_json::Value>,
    /// Deny status override (default 429, and 403 for limits on hits).
    pub response_code: Option<u16>,
    /// response_code type: backend status that increments the counter
    /// (default 404).
    pub match_status_code: Option<u16>,
    /// waf type: deny after this many WAF-deny events in
    /// `waf_window_secs`.
    pub waf_event_threshold: u64,
    pub waf_window_secs: u64,
    /// waf type: ban duration after the WAF-event threshold trips.
    pub waf_block_secs: u64,
    /// strict = shared across agents in HA mode; local = per-agent.
    pub consistency: RateConsistency,
    /// sliding = exact trailing window; gcra = O(1)-state approximation.
    pub algorithm: RateAlgorithm,
    /// src|user_id|header|path|asn|graphql_operation|api_key —
    /// string not enum: unknown keys resolve like the old
    /// `_rate_key_track_expr` fallback (to src).
    pub rate_key: String,
    pub rate_header: Option<String>,
    pub log: bool,
    pub no_log: bool,
    /// API Armor endpoint scope — path_beg semantics.
    pub path_pattern: Option<String>,
    /// API Armor endpoint scope — method match (None = all).
    pub method: Option<String>,
    pub api_armor_scoped: bool,
    pub listener_id: Option<i64>,
    pub listener_ids: Vec<i64>,
}

impl Default for RateLimitCfg {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            enabled: false,
            priority: 0,
            limit_type: LimitType::default(),
            events: 0,
            window_secs: 60,
            burst: 0,
            action: "block".into(),
            duration_secs: 0,
            expression_ast: None,
            response_code: None,
            match_status_code: None,
            waf_event_threshold: 1,
            waf_window_secs: 60,
            waf_block_secs: 0,
            consistency: RateConsistency::default(),
            algorithm: RateAlgorithm::default(),
            rate_key: "src".into(),
            rate_header: None,
            log: true,
            no_log: false,
            path_pattern: None,
            method: None,
            api_armor_scoped: false,
            listener_id: None,
            listener_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitType {
    #[default]
    Basic,
    Advanced,
    /// Counts what the WAF stops, or lets through with its `log` action.
    Waf,
    /// Counts what a security rule blocks, or answers with a page and 4xx.
    SecurityRule,
    /// Counts both together.
    WafOrSecurityRule,
    ResponseCode,
}

impl LimitType {
    pub fn counts_waf_hits(&self) -> bool {
        matches!(self, Self::Waf | Self::WafOrSecurityRule)
    }

    pub fn counts_rule_blocks(&self) -> bool {
        matches!(self, Self::SecurityRule | Self::WafOrSecurityRule)
    }

    /// Whether it counts requests that something else stops. No exemption from
    /// rate limits is one from these.
    pub fn counts_hits(&self) -> bool {
        self.counts_waf_hits() || self.counts_rule_blocks()
    }
}

/// The numbers of a limit on hits.
pub struct HitNumbers {
    pub events: u64,
    /// So many are fine.
    pub limit: u64,
    pub window_secs: u64,
    pub ban_secs: u64,
}

impl RateLimitCfg {
    /// Limits that only count WAF hits have fields of their own for them.
    pub fn hit_numbers(&self) -> HitNumbers {
        if self.limit_type == LimitType::Waf {
            return HitNumbers {
                events: self.waf_event_threshold,
                limit: self.waf_event_threshold,
                window_secs: self.waf_window_secs,
                ban_secs: self.waf_block_secs,
            };
        }
        HitNumbers {
            events: self.events,
            limit: self.events.saturating_add(self.burst),
            window_secs: self.window_secs,
            ban_secs: self.duration_secs,
        }
    }
}

/// Counter consistency in multi-agent HA mode. Missing/legacy bundles
/// default to strict because strict local and strict shared are identical
/// on a single agent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateConsistency {
    #[default]
    Strict,
    Local,
}

/// Counter representation. Sliding preserves exact trailing-window
/// semantics; GCRA uses one state value per key and is intentionally a
/// scalable approximation/leaky-bucket-style limiter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateAlgorithm {
    #[default]
    Sliding,
    Gcra,
}

/// WafRule rate_* fields — per-profile WAF-deny-event rate limiting.
/// Lives inside the profile because it travels with `rules[0]`'s scope.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct WafRateCfg {
    pub events: u64,
    pub window_secs: u64,
    pub key: String,
    pub header: Option<String>,
    /// block|challenge
    pub action: String,
    pub duration_secs: u64,
    pub consistency: RateConsistency,
    pub algorithm: RateAlgorithm,
}

impl Default for WafRateCfg {
    fn default() -> Self {
        Self {
            events: 100,
            window_secs: 60,
            key: "src".into(),
            header: None,
            action: "block".into(),
            duration_secs: 0,
            consistency: RateConsistency::default(),
            algorithm: RateAlgorithm::default(),
        }
    }
}

/// Structured Valkey/Sentinel connection emitted by the control plane.
/// `enabled=false` or an absent section means memory-only policy state.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct StateStoreCfg {
    pub enabled: bool,
    /// disabled | direct | sentinel
    pub mode: String,
    pub direct: DirectStateStoreCfg,
    pub sentinel: Option<SentinelStateStoreCfg>,
    pub connect_timeout_ms: u64,
    pub command_timeout_ms: u64,
    pub reconcile_interval_secs: u64,
}

impl Default for StateStoreCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "disabled".into(),
            direct: DirectStateStoreCfg::default(),
            sentinel: None,
            connect_timeout_ms: 200,
            command_timeout_ms: 150,
            reconcile_interval_secs: 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct DirectStateStoreCfg {
    pub host: String,
    pub port: u16,
    pub db: i64,
    pub password: Option<String>,
    pub username: Option<String>,
}

impl Default for DirectStateStoreCfg {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 6379,
            db: 0,
            password: None,
            username: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SentinelStateStoreCfg {
    pub master_name: String,
    pub nodes: Vec<String>,
    pub db: i64,
    pub password: Option<String>,
    pub username: Option<String>,
    pub sentinel_password: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RiskCfg {
    /// Emitted whenever req_fp is on (risk_capture vars need the
    /// fingerprint); compute runs even with zero rules → score=0 vars.
    pub enabled: bool,
    /// enabled ruleset slugs, priority order (default must exist for the
    /// risk.score aliases).
    pub rulesets: Vec<String>,
    /// ALL rules from enabled rulesets — disabled entries count toward
    /// `total_enabled` for hit_density but never evaluate.
    pub rules: Vec<RiskRuleCfg>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RiskRuleCfg {
    pub id: i64,
    pub name: String,
    /// owning ruleset slug ("default" when unknown).
    pub ruleset: String,
    pub points: i64,
    /// record the name in risk.<slug>.rules_hit on match.
    pub log: bool,
    pub enabled: bool,
    pub listener_ids: Vec<i64>,
    pub expression_ast: serde_json::Value,
}

impl Default for RiskRuleCfg {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            ruleset: "default".into(),
            points: 0,
            log: true,
            enabled: false,
            listener_ids: Vec::new(),
            expression_ast: serde_json::Value::Null,
        }
    }
}

/// Request fingerprint — the old is_req_fp_body / is_req_fp_body_oversize
/// ACL parity. Request-body capture can be enabled by req_fp parsing or
/// other consumers; these flags only gate the fingerprint's body-param
/// extraction step. Field names match
/// backend/app/services/policy_agent.py::_req_fp.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct ReqFpCfg {
    /// req_fp feature flag — same value as `api_armor.req_fp_enabled`
    /// unless API Armor forced it on (armor needs fp subfields).
    pub enabled: bool,
    /// Parse form/JSON bodies into the fingerprint's param fields.
    /// Defaults to true for bundles written before this section existed
    /// (bodies were always parsed); the backend now emits it explicitly.
    pub parse_body: bool,
    /// Max body size parsed for params (req.body_len cap). 0 = unlimited.
    pub max_body_bytes: u64,
    /// Oversized fp-parseable bodies (json/form only) are denied 413
    /// instead of skipping body parsing.
    pub enforce_max_body: bool,
}

impl Default for ReqFpCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            parse_body: true,
            max_body_bytes: 0,
            enforce_max_body: false,
        }
    }
}

/// API Armor — ApiSchema/AuthPolicy/ApiKeyList/ApiProfile export.
/// Field names match backend/app/services/policy_agent.py::_api_armor.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct ApiArmorCfg {
    pub enabled: bool,
    pub max_body_bytes: u64,
    /// listener | backend | path (backend needs post-routing context —
    /// listener+path handled at NOTIFY time).
    pub scope: String,
    pub backend_ids: Vec<i64>,
    /// `is_api_armor_path` regex set (path|backend scopes).
    pub path_patterns: Vec<String>,
    /// Endpoint → JSON Schema (exact + `:`-wildcard paths).
    pub schemas: Vec<SchemaCfg>,
    pub auth_policies: Vec<AuthPolicyCfg>,
    /// list id (string) → raw key strings.
    pub api_key_lists: HashMap<String, Vec<String>>,
    /// Learned ApiProfile baselines (learned=true only enforce).
    pub profiles: Vec<ProfileCfg>,
    /// req_fp feature flag — fingerprint subfields populate regardless
    /// (cheap); the flag only gates the *capture stage* var emission.
    pub req_fp_enabled: bool,
    /// API_ARMOR_PROFILING_LEARNING_ENABLED / API_ARMOR_SCHEMA_LEARNING_ENABLED
    /// setenv parity — either flag turns on profiling.log emission.
    pub profiling_learning_enabled: bool,
    pub schema_learning_enabled: bool,
    /// API_ARMOR_PROFILING_LOG_PATH parity.
    pub profiling_log_path: String,
    /// API_ARMOR_PROFILE_LOG_MAX_BODY_BYTES parity (default 4096).
    pub profile_log_max_body_bytes: usize,
    /// API_ARMOR_PROFILE_LOG_MAX_SIZE_MB, in bytes. 0 uses 100 MiB.
    #[serde(default)]
    pub profile_log_max_bytes: u64,
    /// API discovery / posture inventory (aggregated, bounded NDJSON).
    #[serde(default)]
    pub api_discovery: ApiDiscoveryCfg,
}

/// `api_armor.api_discovery` — see `modules/armor/discovery.rs`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ApiDiscoveryCfg {
    pub enabled: bool,
    /// `armor` (requests API Armor is gated on) | `all` (every HTTP request).
    pub scope: String,
    /// Distinct endpoints kept per flush window; the rest fold into one
    /// overflow bucket.
    pub max_endpoints: usize,
    pub flush_secs: u64,
    /// Distinct literal values under one path prefix before the segment
    /// collapses to `:param`.
    pub cardinality_threshold: usize,
    pub log_path: String,
    /// 0 uses 100 MiB (same rotation as the profiling log).
    pub log_max_bytes: u64,
    pub pii: ApiDiscoveryPiiCfg,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ApiDiscoveryPiiCfg {
    /// Scan query strings and JSON request bodies.
    pub request: bool,
    /// Scan JSON response bodies (opt-in; needs the response hook).
    pub response: bool,
    /// Fraction of requests scanned (0.0–1.0).
    pub sample_rate: f64,
    /// Skip bodies larger than this.
    pub max_bytes: usize,
}

impl Default for ApiDiscoveryPiiCfg {
    fn default() -> Self {
        Self {
            request: true,
            response: false,
            sample_rate: 0.25,
            max_bytes: 65_536,
        }
    }
}

impl Default for ApiDiscoveryCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            scope: "armor".into(),
            max_endpoints: 5000,
            flush_secs: 60,
            cardinality_threshold: 100,
            log_path: "/var/log/api-armor/api-discovery.ndjson".into(),
            log_max_bytes: 0,
            pii: ApiDiscoveryPiiCfg::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SchemaCfg {
    /// Stable DB id — used as a final sort tie-break with the Python exporter.
    #[serde(default)]
    pub id: i64,
    pub method: String,
    /// exact path or `:`-wildcard pattern (`/api/v1/users/:id`).
    pub path: String,
    pub schema: serde_json::Value,
    pub source: String,
    /// Empty applies to every listener. Copied from the parent OpenAPI spec.
    #[serde(default)]
    pub listener_ids: Vec<i64>,
    #[serde(default)]
    pub backend_ids: Vec<i64>,
    /// When false, a request with no body and no Content-Type skips this schema.
    #[serde(default)]
    pub body_required: bool,
}

impl Default for SchemaCfg {
    fn default() -> Self {
        Self {
            id: 0,
            method: "GET".into(),
            path: "/".into(),
            schema: serde_json::Value::Null,
            source: "openapi".into(),
            listener_ids: Vec::new(),
            backend_ids: Vec::new(),
            body_required: false,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct AuthPolicyCfg {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub listener_ids: Vec<i64>,
    pub backend_ids: Vec<i64>,
    /// jwt | api_key | both. Any other value is not treated as `both`.
    pub auth_type: String,
    /// hs256|hs384|hs512 (shared secret) or rs256|rs384|rs512|ps256|ps384|
    /// ps512|es256|es384|eddsa (verified against `jwt_jwks_url`).
    #[serde(default = "default_hs256")]
    pub jwt_algorithm: String,
    /// JWKS endpoint for asymmetric algorithms (fetched by the agent through
    /// the SSRF-guarded shared `corex-jwks` client).
    #[serde(default)]
    pub jwt_jwks_url: Option<String>,
    /// Cookie that may carry the token instead of `Authorization: Bearer`.
    pub jwt_cookie: Option<String>,
    /// Missing `exp` fails validation unless this is explicitly false.
    #[serde(default = "default_true")]
    pub jwt_require_exp: bool,
    /// resolved in the AGENT's env (Lua os.getenv parity).
    pub jwt_secret_env: Option<String>,
    /// secret resolved backend-side into the bundle (haproxy `setenv`
    /// parity — preferred over `jwt_secret_env` when present).
    #[serde(default)]
    pub jwt_secret: Option<String>,
    pub jwt_issuer: Option<String>,
    pub jwt_audience: Option<String>,
    /// [{claim, header}] → request-header injection toward upstream.
    pub jwt_claim_headers: Vec<serde_json::Value>,
    pub api_key_header: Option<String>,
    pub api_key_list_id: Option<i64>,
    /// block | challenge | log_only
    pub on_failure: String,
}

impl Default for AuthPolicyCfg {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            enabled: false,
            listener_ids: Vec::new(),
            backend_ids: Vec::new(),
            auth_type: "jwt".into(),
            jwt_algorithm: "hs256".into(),
            jwt_jwks_url: None,
            jwt_cookie: None,
            jwt_require_exp: true,
            jwt_secret_env: None,
            jwt_secret: None,
            jwt_issuer: None,
            jwt_audience: None,
            jwt_claim_headers: Vec::new(),
            api_key_header: None,
            api_key_list_id: None,
            on_failure: "block".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ProfileCfg {
    pub method: String,
    /// normalized path (`:id` wildcards already applied).
    pub path: String,
    /// {dimension: allowed-values-or-{values:[]}}.
    pub dimensions: serde_json::Value,
    pub learned: bool,
    /// `log_only` (default) records the anomaly without a 403. `enforce` denies.
    #[serde(default = "default_log_only")]
    pub enforcement: String,
}

impl Default for ProfileCfg {
    fn default() -> Self {
        Self {
            method: String::new(),
            path: String::new(),
            dimensions: serde_json::Value::Null,
            learned: false,
            enforcement: "log_only".into(),
        }
    }
}

fn default_hs256() -> String {
    "hs256".into()
}

fn default_true() -> bool {
    true
}

fn default_log_only() -> String {
    "log_only".into()
}

impl std::fmt::Debug for ApiArmorCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lists: Vec<(&String, usize)> = self
            .api_key_lists
            .iter()
            .map(|(id, keys)| (id, keys.len()))
            .collect();
        f.debug_struct("ApiArmorCfg")
            .field("enabled", &self.enabled)
            .field("scope", &self.scope)
            .field("schemas", &self.schemas.len())
            .field("auth_policies", &self.auth_policies)
            .field("api_key_lists", &lists)
            .field("profiles", &self.profiles.len())
            .finish()
    }
}

impl std::fmt::Debug for AuthPolicyCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthPolicyCfg")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("auth_type", &self.auth_type)
            .field("jwt_algorithm", &self.jwt_algorithm)
            .field("jwt_jwks_url", &self.jwt_jwks_url)
            .field("jwt_secret_env", &self.jwt_secret_env)
            .field(
                "jwt_secret",
                &self.jwt_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("jwt_issuer", &self.jwt_issuer)
            .field("jwt_audience", &self.jwt_audience)
            .field("api_key_header", &self.api_key_header)
            .field("api_key_list_id", &self.api_key_list_id)
            .field("on_failure", &self.on_failure)
            .finish()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CaptchaCfg {
    pub provider: String,
    pub challenge_path: String,
    /// Valkey connection for `cap:cid:` / `cap:_cv:` lookups (agent
    /// replaces captcha_ctx.lua's Valkey calls).
    pub valkey_url: Option<String>,
    pub valid_seconds: u64,
    /// The _cv binding hash includes JA4 only when the engine emits it
    /// (ja4_enabled parity — both sides used "" otherwise).
    pub ja4_enabled: bool,
}

/// Global resp-transform settings — valkey_url reuses the shared
/// VALKEY_* settings; fallback_key_env names the env var holding the
/// AES-256 fail-to-encrypt key (RESP_TRANSFORM_FALLBACK_KEY_ENV parity,
/// default RESP_TRANSFORM_KEY).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RespTransformCfg {
    pub enabled: bool,
    pub valkey_url: Option<String>,
    pub fallback_key_env: Option<String>,
    /// AES key of this installation, for all that has no variable of its own.
    pub mask_key: Option<String>,
    /// Priority-ordered rules (resp_transform/{backend}.json parity).
    pub rules: Vec<TransformCfg>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TransformCfg {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    /// "replace" | "inject" | "mask"
    pub transform_type: String,
    /// Per-backend scoping; empty = all backends (backend_ids column).
    pub backend_ids: Vec<i64>,
    /// MIME prefixes; empty = all.
    pub content_types: Vec<String>,
    /// URL path prefixes; empty = all (the mask-detok side ignores these).
    pub path_patterns: Vec<String>,
    #[serde(default = "default_max_body_size")]
    pub max_body_size: usize,
    pub find_regex: Option<String>,
    /// replace mode — `$1` backreferences.
    pub replace_string: Option<String>,
    pub inject_string: Option<String>,
    /// before | after | replace
    pub inject_position: Option<String>,
    /// regex | detector
    pub mask_mode: Option<String>,
    /// email | phone | ssn | credit_card | ip
    pub detector: Option<String>,
    /// hide | partial | tokenize | encrypt
    pub token_mode: Option<String>,
    pub token_prefix: Option<String>,
    /// seconds; tokenize mode.
    pub token_ttl: Option<u64>,
    /// env var name holding another AES key than `mask_key`.
    pub encrypt_key_env: Option<String>,
    /// Also detokenize URL query strings on request — the resolved
    /// args ride the verdict's `req-args` (HAProxy set-query parity).
    pub detokenize_query: bool,
}

fn default_max_body_size() -> usize {
    1_048_576
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PageProtectCfg {
    pub enabled: bool,
    /// CSP report path — body captured into `vars.csp_report` (nginx
    /// serves the 204; the sampler reads the JSON log).
    pub report_path: String,
    pub beacon: BeaconCfg,
    /// Local hasher bypass — UA + token header → silent-allow.
    pub hasher: HasherCfg,
    /// CSP policies — `res-hdr-set` on the response verdict.
    pub policies: Vec<CspPolicyCfg>,
    /// Client-side asset hashing: browsers report SHA-256 hashes and
    /// upload content only for corroborated, unknown hashes.
    pub client_hash: ClientHashCfg,
    /// Also hand the CSP reports and asset beacons to the API through
    /// Valkey: it cannot read the proxy's log, as in Docker Swarm.
    pub share_events: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ClientHashCfg {
    /// Requires beacon trust (signed cxids) and a Valkey topology.
    pub enabled: bool,
    /// Hash-report endpoint; the want list rides `x-cx-want` on the response.
    pub query_path: String,
    /// Content upload endpoint (ticket in `x-cx-ticket`, raw body).
    pub upload_path: String,
    /// 0 disables uploads (hash reports only).
    pub upload_max_bytes: u64,
    /// Distinct reporter networks (/24, /48) before a hash is requested.
    pub min_reporters: u32,
    pub tickets_per_ip_per_hour: u32,
    pub queries_per_ip_per_hour: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct BeaconCfg {
    pub enabled: bool,
    /// `bc+pp.beacon_trust` parity — cxid generation + beacon validation
    /// + trusted-IP set with sliding TTL.
    pub trust_enabled: bool,
    /// POST endpoint the beacon JS sends resource JSON to.
    pub beacon_path: String,
    /// URL the transform rule injects `<script src=…>` for.
    pub beacon_script_path: String,
    /// [] = all backends.
    pub backend_ids: Vec<i64>,
    pub trust_ttl_secs: u64,
    /// Absolute ceiling on trust age (sliding TTL cannot extend past this).
    /// 0 → default 86400s.
    pub trust_absolute_max_secs: u64,
    /// HMAC key for IP-bound signed cxids. Empty disables minting (fail closed).
    pub signing_key: String,
    /// Signed-cxid validity window (page load → beacon POST). 0 → 120s.
    pub cxid_ttl_secs: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct HasherCfg {
    pub user_agent: String,
    pub token: String,
    pub header: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CspPolicyCfg {
    pub name: String,
    /// `Content-Security-Policy` | `…-Report-Only`.
    pub header: String,
    /// Pre-rendered header value (report-uri already appended).
    pub value: String,
    /// 'self'-injected rendering for beacon-fronted backends.
    pub value_beacon: Option<String>,
    /// [] = all backends.
    pub backend_ids: Vec<i64>,
    /// 1-100 — `rand(100) lt sample` parity.
    pub sample_rate: u8,
}

/// One active-check target — `option httpchk`/`http-check expect` +
/// per-server `check inter/rise/fall` parity. HTTP upstreams listed in
/// `upstream_control` get live `peer-down` / `peer-up` CONTROL ops from the
/// prober; L4 `stream{}` backends omit `upstream` and use `health_sync`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HealthCheckCfg {
    pub backend: String,
    pub server_name: String,
    /// Angie `http{}` upstream block name when eligible for `peer-down`/`peer-up`.
    pub upstream: Option<String>,
    /// Server text as written in the `upstream{}` block (`address:port`, IPv6
    /// in brackets), distinct from the probe `port` when `check_port` overrides it.
    pub peer: Option<String>,
    /// Host:port the prober dials (`check_port` override applied).
    pub address: String,
    pub port: u16,
    /// The server does not speak HTTP: a connection (and TLS handshake) is all
    /// the check asks for.
    pub connect_only: bool,
    /// httpchk method/uri.
    pub method: String,
    pub url: String,
    /// `http-check expect status` — bare int or "min-max" range.
    pub expect_status: String,
    /// `http-check expect string` — body substring match.
    pub expect_body: Option<String>,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub fall: u32,
    pub rise: u32,
    /// `check-ssl` + `sni`.
    pub ssl: bool,
    pub sni: Option<String>,
}

impl HealthCheckCfg {
    /// `(upstream, server, ttl)` for XNAP `peer-down` / `peer-up`, or `None`
    /// when this check does not target a peer-controlled HTTP upstream.
    pub fn peer_target(&self) -> Option<(String, String, u32)> {
        let upstream = self.upstream.as_deref()?.trim();
        if upstream.is_empty() {
            return None;
        }
        let peer = self
            .peer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}:{}", self.address, self.port));
        let cycle = self
            .interval_secs
            .max(1)
            .saturating_add(self.timeout_secs.max(1));
        let ttl = cycle.saturating_mul(3).clamp(60, 86400) as u32;
        Some((upstream.to_string(), peer, ttl))
    }
}

impl Default for HealthCheckCfg {
    fn default() -> Self {
        Self {
            backend: String::new(),
            server_name: String::new(),
            upstream: None,
            peer: None,
            address: String::new(),
            port: 80,
            connect_only: false,
            method: "GET".into(),
            url: "/".into(),
            expect_status: "200".into(),
            expect_body: None,
            interval_secs: 10,
            timeout_secs: 2,
            fall: 3,
            rise: 2,
            ssl: false,
            sni: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct GeoIpDbs {
    pub country: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
}

impl PolicyBundle {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read(path)?;
        Self::from_slice(&raw)
    }

    pub fn from_slice(raw: &[u8]) -> anyhow::Result<Self> {
        Ok(serde_json::from_slice(raw)?)
    }
}
