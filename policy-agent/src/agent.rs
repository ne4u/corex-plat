//! PolicyAgent — the unified decision pipeline behind one XNAP socket.
//!
//! Order of a request (`decide_request`):
//!   bans → api-armor → governance → business logic → risk score
//!   → security rules → rate limits → WAF → allow
//! The admin UI shows this order: frontend/src/components/CheckOrder.tsx.
//! Skip actions of the security rules leave out later stages only.

use std::fmt::Arguments;
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tracing::{debug, error, info};
use xngin_rs::server::ServerStats;
use xngin_rs::{AgentHandler, Request, Text, Verdict};

use crate::config::{LimitType, PolicyBundle, RateLimitCfg, RuleAction, SecurityRuleCfg};
use crate::modules::armor::{Armor, ArmorData};
use crate::modules::boxed;
use crate::modules::captcha::{Captcha, Challenge, ChallengeMode};

use xngin_rs::server::ControlSender;

/// Outcome of a path-based reload (SIGHUP / mtime watcher).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadOutcome {
    Reloaded {
        version: i64,
    },
    Unchanged,
    /// the bytes of the last bundle that failed to load: not compiled
    /// again, the running bundle stays
    KnownBad,
}

/// Bundle reload bookkeeping for `/debug/stats`.
#[derive(Default)]
struct ReloadStats {
    reloads: std::sync::atomic::AtomicU64,
    errors: std::sync::atomic::AtomicU64,
    /// sha256 of the last bytes that failed to load; cleared by a good
    /// load or by the file going back to the running bytes
    bad_hash: Mutex<Option<[u8; 32]>>,
    /// (unix secs, one-line error) of the last failure
    last_error: Mutex<Option<(u64, String)>>,
}

fn hex32(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// What `--check-config` reports for a bundle that compiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleCheck {
    pub version: i64,
    pub security_rules: usize,
    pub rate_limits: usize,
    pub waf_profiles: usize,
    pub leak_watch_patterns: usize,
    pub business_logic_rules: usize,
}

/// Compile everything in `bundle` that a reload could fail on (security
/// rules, risk, advanced rate-limit expressions, WAF/CRS profiles, the
/// leak-watch list) without starting shared state, probers or anything
/// else with side effects.
pub fn check_bundle(bundle: &PolicyBundle) -> anyhow::Result<BundleCheck> {
    Rules::load(&bundle.security_rules)?;
    CompiledRisk::load(&bundle.risk)?;
    for rl in &bundle.rate_limits {
        RuntimeRateLimit::load(rl)?;
    }
    let waf = Waf::load_strict(bundle)?;
    let leak = crate::modules::leak_watch::LeakWatch::load(&bundle.leak_watch)?;
    crate::modules::governance::CompiledGovernance::load(bundle)?;
    let logic = crate::modules::logic::Logic::load(&bundle.business_logic)?;
    Ok(BundleCheck {
        version: bundle.version as i64,
        security_rules: bundle.security_rules.iter().filter(|r| r.enabled).count(),
        rate_limits: bundle.rate_limits.iter().filter(|r| r.enabled).count(),
        waf_profiles: waf.profile_count(),
        leak_watch_patterns: leak.pattern_count(),
        business_logic_rules: logic.len(),
    })
}

use crate::modules::bans::BanTables;
use crate::modules::crowdsec::CrowdsecEngine;
use crate::modules::events::{Action as EvAction, EventLog};
use crate::modules::governance::RateWho;
use crate::modules::logic::Logic;
use crate::modules::logins::{Caller, Outcome, Pending, Wanted};
use crate::modules::geoip::GeoIp;
use crate::modules::heavy::{self, beside, Heavy};
use crate::modules::lists::Lists;
use crate::modules::page_protect::{PageProtect, PageProtectState};
use crate::modules::ratelimit::{Ns, RateDecision, RateLimiter};
use crate::modules::rid::{Recent, Rid};
use crate::modules::risk::CompiledRisk;
use crate::modules::rules::{self, src_ip, PreparedAst, RuleEngine, RuleHit, Rules};
use crate::modules::state::{SharedState, StateEvent};
use crate::modules::transforms::{self, Transforms};
use crate::modules::waf::{self, OnMatch, Waf};
use crate::modules::NO_ANSWER;

/// HAProxy `http-request tarpit` held the request for `timeout tarpit`
/// (falling back to the generated 5s `timeout connect`) before denying.
/// XNAP verdicts carry no delay field, but handle() is async per stream:
/// sleeping holds only this request open while other streams continue.
const TARPIT_DELAY: Duration = Duration::from_secs(5);

/// Most requests held in a tarpit at a time. Each takes up a stream of its
/// engine connection (4096 by default), which other requests need as well: in
/// a flood, the rest is denied at once.
const TARPIT_MAX: usize = 1024;

/// Soft ceiling for engine-side verdict-cache TTLs. Longer agent-side
/// bans still apply on the next miss; this only bounds how long a
/// cached deny can short-circuit the agent without a recheck.
const VERDICT_CACHE_TTL_CAP_SECS: u32 = 300;

/// Requests past the WAF that are remembered until their response comes.
const PAST_WAF: usize = 1 << 20;

/// Replacement bodies larger than this leave the VERDICT inline path
/// (`body_stream`) so they don't trip the negotiated max-frame-size
/// (~16 KiB) and get degraded to deny 500. Deny pages stream on their
/// own when oversize — the SDK handles that without the flag.
const BODY_STREAM_THRESHOLD: usize = 8 * 1024;

/// Strip side-effect fields and set `cache_ttl` so the engine can store
/// the verdict. Vars / hdr-set make a verdict mutable and uncacheable
/// (engine treats them as lost on a cache hit).
fn make_cacheable(mut v: Verdict, ttl_secs: u32) -> Verdict {
    let ttl = ttl_secs.clamp(1, VERDICT_CACHE_TTL_CAP_SECS);
    v.vars.clear();
    v.set_headers.clear();
    v.unset_headers.clear();
    v.req_body = None;
    v.req_uri = None;
    v.req_args = None;
    v.res_set_headers.clear();
    v.res_unset_headers.clear();
    v.res_body = None;
    v.body_stream = false;
    v.cache_ttl = Some(ttl);
    v
}

/// True when the rate-limit track key is the client IP — the only case
/// where an IP-scoped `xngin_cache_key` can safely store the deny.
fn rate_limit_is_ip_keyed(cfg: &RateLimitCfg) -> bool {
    matches!(
        cfg.rate_key.as_str(),
        "" | "src" | "ip" | "src_ip" | "src-ip"
    )
}

/// How a request is over a rate limit.
#[derive(Clone, Copy)]
enum Over {
    /// The limit tripped before, and its duration is not over.
    Banned,
    Tripped { retry_after_secs: u64 },
}

/// What stopped a request that a rate limit counts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hit {
    Waf,
    Rule,
}

/// What a limit on hits is called in events.
fn hit_limit_kind(cfg: &RateLimitCfg) -> &'static str {
    match cfg.limit_type {
        LimitType::SecurityRule => "security-rule rate limit",
        LimitType::WafOrSecurityRule => "waf and security-rule rate limit",
        _ => "waf-event rate limit",
    }
}

/// What becomes of a request that is over a rate limit.
enum OverLimit {
    Pass,
    /// The limits after this one do not apply to it.
    Exempt,
    Challenge(Box<Verdict>),
    Deny(Box<Verdict>),
}

fn rate_ban_key(cfg: &RateLimitCfg, key: &str) -> String {
    format!("rlb:{}:{key}", cfg.name)
}

/// Whether a limit refuses everything that a client sends to this listener:
/// only then can Angie answer the next requests by itself, since it keeps a
/// verdict per client and listener. Not if the limit is for some requests only,
/// or if something before it can exempt one.
fn refuses_all_of_client(rt: &RuntimeBundle, listener: Option<i64>, cfg: &RateLimitCfg) -> bool {
    let part_only = cfg.path_pattern.is_some()
        || cfg.method.is_some()
        || (cfg.limit_type == LimitType::Advanced && cfg.expression_ast.is_some());
    let waf_skipped = cfg.limit_type == LimitType::Waf && rt.waf_bypass.on(listener);
    let earlier = rt.raw.rate_limits.iter().take_while(|c| !std::ptr::eq(*c, cfg));
    rate_limit_is_ip_keyed(cfg)
        && !part_only
        && !waf_skipped
        && !client_may_be_exempt(rt, listener)
        && !earlier.into_iter().any(|c| c.action == "allow" && rl_in_scope_of_listener(c, listener))
}

/// A security rule or an agent's own budget can let single requests past the
/// rate limits, or a rule can keep their denial out of the log.
fn client_may_be_exempt(rt: &RuntimeBundle, listener: Option<i64>) -> bool {
    let gov = &rt.raw.governance;
    rt.limit_bypass.on(listener)
        || gov.http_governed(listener, None)
        || (gov.enabled && !gov.http.governed_backend_ids.is_empty())
}

/// Cache a rate-limit deny until the *remaining* deadline. Without a known
/// remaining TTL we leave the verdict uncached so Angie cannot outlive the
/// limiter/ban.
fn maybe_cache_rate_deny(v: Verdict, whole: bool, remaining_secs: Option<u64>, no_log: bool) -> Verdict {
    let mut v = match remaining_secs.filter(|&s| whole && s > 0) {
        Some(secs) => make_cacheable(v, secs.min(VERDICT_CACHE_TTL_CAP_SECS.into()) as u32),
        None => v,
    };
    if no_log {
        keep_out_of_log(&mut v);
    }
    v
}

/// "Suppress Request Log" of a rule or rate limit, whatever the answer is.
fn keep_out_of_log(v: &mut Verdict) {
    if !v.vars.iter().any(|(k, _)| k == "no_log") {
        v.vars.push(("no_log".into(), "1".into()));
    }
}

/// Opt large allow replacements into BODY-frame streaming.
fn maybe_stream_replacement(v: &mut Verdict) {
    if v.action != "allow" || v.body_stream {
        return;
    }
    let req_len = v.req_body.as_ref().map(|b| b.len()).unwrap_or(0);
    let res_len = v.res_body.as_ref().map(|b| b.len()).unwrap_or(0);
    if req_len > BODY_STREAM_THRESHOLD || res_len > BODY_STREAM_THRESHOLD {
        v.body_stream = true;
    }
}

/// What the log says was done for a denial of the WAF. A signature can redirect, too.
fn waf_action_of(v: &Verdict) -> EvAction {
    match v.action.as_str() {
        "redirect" => EvAction::Redirect,
        _ => EvAction::Deny(v.status.unwrap_or(403) as u16),
    }
}

/// Request-aware early body-cap check used by `early_verdict`.
/// Only applies feature-specific caps when that feature would actually
/// enforce them later (Armor scope / fingerprint content-type gates).
/// Returns `(declared_len, max)` when the request should be denied 413.
fn early_body_over_cap(rt: &RuntimeBundle, req: &Request) -> Option<(u64, u64)> {
    let declared = crate::modules::request_body_len(req);
    let listener_opted = var_of(req, "api_armor").is_some_and(|v| v == "1" || v == "true");
    if rt.armor.gated(req, listener_opted) {
        let max = rt.raw.api_armor.max_body_bytes;
        if max > 0 && declared > max {
            return Some((declared, max));
        }
        if let Some(sent) = cut_body(rt, req) {
            return Some((declared, sent as u64));
        }
    }
    let fp_cfg = &rt.raw.req_fp;
    if fp_cfg.enabled && fp_cfg.enforce_max_body && fp_cfg.max_body_bytes > 0 {
        use crate::modules::armor::fingerprint as fp;
        if fp::is_fp_body(req) && declared > fp_cfg.max_body_bytes {
            return Some((declared, fp_cfg.max_body_bytes));
        }
    }
    None
}

/// How much the agent gets of this body, when that is not all of it but
/// enough for the WAF (`body_prefix`), or a security rule may skip the WAF.
/// What needs the whole body refuses it.
fn cut_body(rt: &RuntimeBundle, req: &Request) -> Option<usize> {
    if !req.body_truncated {
        return None;
    }
    let skippable = || rt.waf_bypass.on(PolicyAgent::listener_id(req)).then_some(req.body.len());
    rt.waf.body_prefix(req).or_else(skippable)
}

pub struct PolicyAgent {
    bundle: ArcSwap<RuntimeBundle>,
    /// sha256 of the last successfully applied bundle bytes — SIGHUP /
    /// mtime watcher skip a full CRS rebuild when Apply wrote identical
    /// content (or when HUP races the watcher after the same write).
    bundle_hash: Mutex<Option<[u8; 32]>>,
    /// Held during [`PolicyAgent::reload_from_path`].
    reloading: Mutex<()>,
    reload_stats: ReloadStats,
    /// Async response taps streamed through `body_sink`.
    pub(crate) taps: Arc<crate::modules::tap::TapCounters>,
    pub events: EventLog,
    pub bans: Arc<BanTables>,
    /// XDP host-defense mirror: pushes bans/JA4T/CIDR denies into the
    /// `xdp-guard` sidecar's pinned maps (inert unless enabled in the bundle).
    pub xdp: Arc<crate::modules::xdp::XdpMirror>,
    pub limits: Arc<RateLimiter>,
    /// CrowdSec LAPI/CTI signal engine — agent-owned so reloads reconfigure
    /// without dropping the stream mid-request.
    pub crowdsec: Arc<CrowdsecEngine>,
    /// JWKS key sets for asymmetric API Armor JWT policies — agent-owned so a
    /// bundle reload keeps the warm cache (like `crowdsec`/`health`).
    pub jwks: Arc<corex_jwks::JwksCache>,
    /// Verified-bot rDNS + Web Bot Auth key-directory caches — agent-owned
    /// so reloads keep them warm.
    pub bot_verifier: Arc<crate::modules::verified_bots::BotVerifier>,
    /// Agent-governance auth caches, WBA key rings and in-flight budget
    /// reservations — agent-owned so reloads keep them.
    pub governance: Arc<crate::modules::governance::GovRuntime>,
    /// Who is logged in to the applications behind us.
    logins: crate::modules::logins::Logins,
    /// Requests that a security rule let past the WAF. The WAF reads the
    /// request again with its response, and would refuse that one.
    past_waf: Recent<Rid, ()>,
    /// Objects each user asked for, for enumeration rules.
    tally: crate::modules::tally::Tally,
    /// Object identifiers that pages have shown each user.
    shown: crate::modules::shown::Memory,
    /// Repeat windows of log-only business-logic findings.
    logic_repeats: crate::modules::logic::Repeats,
    /// API discovery aggregate — agent-owned so reloads keep the inventory.
    pub discovery_core: Arc<crate::modules::armor::discovery::DiscoveryCore>,
    /// Live CONTROL channels — one per engine conn (several workers).
    /// Bans in the engine's shared zone need one successful push; extra
    /// sends are idempotent, dead senders get pruned on send.
    pushers: Arc<Mutex<Vec<ControlSender>>>,
    /// Places in the tarpit, see [`TARPIT_MAX`].
    tarpit: Semaphore,
    /// Places for the WAF's checks of large bodies.
    heavy: Heavy,
    /// Active-check state — agent-owned so reloads don't flap servers.
    pub(crate) health: Arc<crate::modules::prober::HealthRegistry>,
    /// Page Protect runtime tables — agent-owned so bundle reloads don't
    /// wipe validated beacon trust or in-flight cxids.
    page_protect_state: Arc<PageProtectState>,
    /// Process-local identity — changes every agent start so the control
    /// plane can detect restarts and re-seed beacon trust.
    boot_id: String,
    /// Wall-clock process start — debug `/debug/stats` uptime.
    started_at: Instant,
    /// XNAP listener counters — set once from `Server::stats()` before
    /// `listen`. Absent until the socket is up.
    xnap_stats: Mutex<Option<Arc<ServerStats>>>,
}

/// Everything derived from one PolicyBundle — swapped atomically on
/// reload so in-flight requests finish on a consistent snapshot.
pub(crate) struct RuntimeBundle {
    pub(crate) raw: Arc<PolicyBundle>,
    pub(crate) waf: Waf,
    pub(crate) lists: Lists,
    pub(crate) geoip: GeoIp,
    pub(crate) armor: Armor,
    pub(crate) discovery: crate::modules::armor::discovery::Discovery,
    pub(crate) captcha: Captcha,
    pub(crate) transforms: Transforms,
    pub(crate) page_protect: PageProtect,
    pub(crate) rules: Rules,
    pub(crate) risk: CompiledRisk,
    pub(crate) bots: crate::modules::verified_bots::CompiledBots,
    pub(crate) leak_watch: crate::modules::leak_watch::LeakWatch,
    pub(crate) logic: crate::modules::logic::Logic,
    pub(crate) rate_limits: Vec<RuntimeRateLimit>,
    pub(crate) shared: Option<SharedState>,
    waf_bypass: Bypass,
    limit_bypass: Bypass,
    /// HTTP-plane agent policies compiled from `governance`.
    pub(crate) gov: crate::modules::governance::CompiledGovernance,
    /// Valkey for governance state (revocation, nonces, approvals,
    /// budgets): the shared-state client or the feature client.
    pub(crate) valkey: Option<Arc<crate::modules::state::ValkeyClient>>,
}

pub(crate) struct RuntimeRateLimit {
    advanced_gate: Option<PreparedAst>,
}

impl RuntimeRateLimit {
    fn load(cfg: &RateLimitCfg) -> anyhow::Result<Self> {
        let advanced_gate = if cfg.enabled && cfg.limit_type == crate::config::LimitType::Advanced {
            cfg.expression_ast
                .as_ref()
                .map(|ast| {
                    PreparedAst::compile(ast).map_err(|err| {
                        anyhow::anyhow!(
                            "invalid expression in advanced rate limit '{}' (id {}): {}",
                            cfg.name,
                            cfg.id,
                            err
                        )
                    })
                })
                .transpose()?
        } else {
            None
        };
        Ok(Self { advanced_gate })
    }
}

/// The listeners on which a security rule may let a request past a check, or
/// change what else its denial there does.
#[derive(Default)]
struct Bypass {
    everywhere: bool,
    listeners: std::collections::HashSet<i64>,
}

impl Bypass {
    fn of(bundle: &PolicyBundle, passes: impl Fn(&SecurityRuleCfg) -> bool) -> Self {
        let mut out = Self::default();
        // One for responses comes too late for the request.
        let of_requests = |r: &&SecurityRuleCfg| !rules::ast_is_response(&r.expression_ast);
        for r in bundle.security_rules.iter().filter(|r| r.enabled && passes(r)).filter(of_requests) {
            out.everywhere |= r.listener_ids.is_empty();
            out.listeners.extend(&r.listener_ids);
        }
        out
    }

    fn waf(bundle: &PolicyBundle) -> Self {
        Self::of(bundle, |r| {
            matches!(r.action, RuleAction::Allow | RuleAction::SkipAll | RuleAction::SkipRulesWaf)
        })
    }

    fn rate_limits(bundle: &PolicyBundle) -> Self {
        Self::of(bundle, |r| match r.action {
            RuleAction::Allow | RuleAction::SkipAll | RuleAction::SkipRulesRatelimit => true,
            // The limits still run after these.
            RuleAction::Log | RuleAction::SkipRules | RuleAction::SkipRulesWaf | RuleAction::Challenge => r.no_log,
            _ => false,
        })
    }

    fn on(&self, listener: Option<i64>) -> bool {
        self.everywhere || listener.is_some_and(|id| self.listeners.contains(&id))
    }
}

impl PolicyAgent {
    /// The agent at startup, with the bundle at `path`. It starts empty if
    /// there is none yet, and also if it cannot be read, which counts as a
    /// failed reload. Rules that do not compile are an error.
    ///
    /// Reads the file once: a reload skips the bytes of `bundle_hash`, so they
    /// must be the ones that run, even if the file has changed since.
    pub fn from_path(path: &Path, events_path: Option<&str>) -> anyhow::Result<Self> {
        let raw = std::fs::read(path);
        let missing = matches!(&raw, Err(e) if e.kind() == std::io::ErrorKind::NotFound);
        let hash: Option<[u8; 32]> = raw.as_ref().ok().map(|b| Sha256::digest(b).into());
        let bundle = raw
            .map_err(anyhow::Error::from)
            .and_then(|b| PolicyBundle::from_slice(&b));
        match bundle {
            Ok(bundle) => {
                info!(
                    "loaded policy bundle v{} from {}",
                    bundle.version,
                    path.display()
                );
                let agent = Self::new(bundle, events_path)?;
                *agent.bundle_hash.lock().unwrap() = hash;
                Ok(agent)
            }
            Err(e) => {
                let agent = Self::new(PolicyBundle::default(), events_path)?;
                if missing {
                    info!("no policy bundle at {} yet; starting empty", path.display());
                } else {
                    *agent.reload_stats.bad_hash.lock().unwrap() = hash;
                    let e = agent.reload_failed(e);
                    error!(
                        "policy bundle {} failed to load; starting without rules: {e}",
                        path.display()
                    );
                }
                Ok(agent)
            }
        }
    }

    pub fn new(bundle: PolicyBundle, events_path: Option<&str>) -> anyhow::Result<Self> {
        let rules = Rules::load(&bundle.security_rules)?;
        let risk = CompiledRisk::load(&bundle.risk)?;
        let rate_limits = bundle
            .rate_limits
            .iter()
            .map(RuntimeRateLimit::load)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let health = Arc::new(crate::modules::prober::HealthRegistry::default());
        let page_protect_state = Arc::new(PageProtectState::default());
        let bans = Arc::new(BanTables::default());
        let xdp = crate::modules::xdp::XdpMirror::from_env(&bans);
        xdp.apply(crate::modules::xdp::Applied::from_bundle(&bundle));
        let pushers = Arc::new(Mutex::new(Vec::new()));
        let limits = Arc::new(RateLimiter::default());
        let shared = Self::start_shared(
            &bundle,
            bans.clone(),
            page_protect_state.clone(),
            pushers.clone(),
            limits.clone(),
        );
        // CAPTCHA/transforms are independent of policy-state activation,
        // but can still use the emitted direct/Sentinel topology. That is
        // especially important in Kubernetes HA where the ordinary Valkey
        // service selects both primaries and replicas.
        let feature_valkey = shared.as_ref().map(|s| s.client()).or_else(|| {
            crate::modules::state::ValkeyClient::feature_client_from_state_cfg(&bundle.state_store)
        });
        let (waf_bypass, limit_bypass) = (Bypass::waf(&bundle), Bypass::rate_limits(&bundle));
        let crowdsec = Arc::new(CrowdsecEngine::new());
        crowdsec.mirror_to(xdp.clone());
        crowdsec.reconfigure(&bundle.crowdsec);
        let jwks = crate::modules::armor::new_jwks_cache();
        let discovery_core = crate::modules::armor::discovery::new_core();
        let bot_verifier = Arc::new(crate::modules::verified_bots::BotVerifier::from_env());
        let governance = Arc::new(crate::modules::governance::GovRuntime::default());
        governance.reconfigure(&bundle.governance);
        let rt = Arc::new(RuntimeBundle {
            gov: crate::modules::governance::CompiledGovernance::load(&bundle)?,
            valkey: feature_valkey.clone(),
            bots: crate::modules::verified_bots::CompiledBots::load(&bundle.verified_bots),
            leak_watch: crate::modules::leak_watch::LeakWatch::load(&bundle.leak_watch)?,
            logic: crate::modules::logic::Logic::load(&bundle.business_logic)?,
            waf: Waf::load(&bundle)?,
            lists: Lists::load(&bundle),
            geoip: GeoIp::load(&bundle.geoip_dbs),
            armor: Armor::load_with_jwks(&bundle.api_armor, jwks.clone()),
            discovery: crate::modules::armor::discovery::Discovery::load(
                &bundle.api_armor.api_discovery,
                discovery_core.clone(),
            ),
            captcha: Captcha::load(
                &bundle.captcha,
                bundle.captcha.ja4_enabled,
                feature_valkey.clone(),
            ),
            transforms: Transforms::load(&bundle.resp_transform, feature_valkey.clone()),
            page_protect: PageProtect::load_with_state(
                bundle.page_protect.clone(),
                page_protect_state.clone(),
                shared.clone(),
            )
            .with_valkey(feature_valkey),
            rules,
            risk,
            rate_limits,
            shared,
            waf_bypass,
            limit_bypass,
            raw: Arc::new(bundle),
        });
        rt.armor.spawn_jwks_warmup();
        rt.open_login_store();
        bot_verifier.spawn_warmup(&rt.bots);
        let agent = Self {
            bundle: ArcSwap::from(rt),
            bundle_hash: Mutex::new(None),
            reloading: Mutex::new(()),
            reload_stats: ReloadStats::default(),
            taps: Arc::default(),
            events: EventLog::open(events_path),
            bans,
            xdp,
            limits,
            crowdsec,
            jwks,
            bot_verifier,
            governance,
            logins: Default::default(),
            past_waf: Recent::new(PAST_WAF),
            tally: Default::default(),
            shown: Default::default(),
            logic_repeats: Default::default(),
            discovery_core,
            pushers,
            tarpit: Semaphore::new(TARPIT_MAX),
            heavy: Default::default(),
            health,
            page_protect_state,
            boot_id: format!(
                "{:016x}{:016x}",
                rand::random::<u64>(),
                rand::random::<u64>()
            ),
            started_at: Instant::now(),
            xnap_stats: Mutex::new(None),
        };
        agent.watch_pages();
        agent.restart_probers();
        Ok(agent)
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Attach the XNAP server's stats handle (call once before `listen`).
    pub fn set_xnap_stats(&self, stats: Arc<ServerStats>) {
        *self.xnap_stats.lock().unwrap() = Some(stats);
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Live CONTROL push channels still registered (pruned on send).
    pub fn control_pushers(&self) -> usize {
        let mut pushers = self.pushers.lock().unwrap();
        pushers.retain(|p| !p.is_closed());
        pushers.len()
    }

    pub fn xnap_stats_json(&self) -> serde_json::Value {
        let guard = self.xnap_stats.lock().unwrap();
        let Some(s) = guard.as_ref() else {
            return serde_json::Value::Null;
        };
        json!({
            "conns_accepted": s.conns_accepted(),
            "conns_open": s.conns_open(),
            "accept_errors": s.accept_errors(),
            "tls_errors": s.tls_errors(),
            "protocol_errors": s.protocol_errors(),
            "notify_errors": s.notify_errors(),
            "requests": s.requests(),
            "requests_open": s.requests_open(),
            "taps": s.taps(),
            "taps_open": s.taps_open(),
            "taps_skipped": s.taps_skipped(),
            "oversize_verdicts": s.oversize_verdicts(),
        })
    }

    fn start_shared(
        bundle: &PolicyBundle,
        bans: Arc<BanTables>,
        page_protect_state: Arc<PageProtectState>,
        pushers: Arc<Mutex<Vec<ControlSender>>>,
        limits: Arc<RateLimiter>,
    ) -> Option<SharedState> {
        if std::env::var("POLICY_STATE_SHARED")
            .map(|v| v.eq_ignore_ascii_case("never"))
            .unwrap_or(false)
        {
            return None;
        }
        let hook_pushers = pushers.clone();
        let hook_limits = limits.clone();
        let control_hook = Arc::new(move |event: &StateEvent| match event {
            StateEvent::BanIp { ip, ttl_secs } => {
                Self::push_control_to(
                    &hook_pushers,
                    "ban-ip",
                    &[
                        ("ip", xngin_rs::Value::Str(ip.to_string().into())),
                        ("ttl", xngin_rs::Value::Uint((*ttl_secs).min(86400))),
                    ],
                );
            }
            StateEvent::BanJa4 {
                fingerprint,
                ttl_secs,
            } => {
                Self::push_control_to(
                    &hook_pushers,
                    "ban-ja4",
                    &[
                        ("ja4", xngin_rs::Value::Str(fingerprint.clone().into())),
                        ("ttl", xngin_rs::Value::Uint((*ttl_secs).min(86400))),
                    ],
                );
            }
            StateEvent::ClearRateLimits => hook_limits.clear_all(),
            _ => {}
        });
        SharedState::start(&bundle.state_store, bans, page_protect_state, control_hook)
    }

    /// Periodic maintenance: sweep expired bans, rate-limit windows,
    /// request UIDs, and Page Protect tables, and extend active peer-down
    /// marks before TTL expiry.
    pub fn sweep(&self) {
        self.bans.sweep();
        self.xdp.sweep();
        self.limits.sweep(Duration::from_secs(600));
        self.events.uids.sweep(Duration::from_secs(600));
        self.logins.sweep();
        self.past_waf.sweep(Duration::from_secs(600));
        self.tally.sweep();
        self.crowdsec.sweep();
        self.shown.sweep(self.snapshot().valkey.as_ref());
        self.snapshot().page_protect.sweep();
        crate::modules::prober::refresh_down(&self.health, &self.pushers);
    }

    /// Remember what pages show from now on, for the rules that ask for it.
    fn watch_pages(&self) {
        let rt = self.snapshot();
        self.shown.watch(rt.valkey.as_ref(), &rt.logic.watched());
    }

    /// Run the live bundle's health checks, replacing any running probe set.
    fn restart_probers(&self) {
        crate::modules::prober::restart(&self.health, &self.pushers, || self.snapshot().raw.clone());
    }

    /// Push a CONTROL ban to every live engine conn — prunes senders
    /// whose conns died (shared ban zone makes double-pushes harmless).
    fn push_control_to(
        pushers: &Mutex<Vec<ControlSender>>,
        op: &str,
        fields: &[(&str, xngin_rs::Value)],
    ) {
        pushers.lock().unwrap().retain(|s| s.send(op, fields));
    }

    fn push_control(&self, op: &str, fields: &[(&str, xngin_rs::Value)]) {
        Self::push_control_to(&self.pushers, op, fields);
    }

    /// Agent-side + engine-side ban (CONTROL ban-ip/ban-ja4).
    pub fn ban_ip(&self, ip: IpAddr, ttl: Duration) {
        self.bans.ban_ip(ip, ttl);
        if let Some(shared) = self.snapshot().shared.clone() {
            tokio::spawn(async move {
                shared.publish_ban_ip(ip, ttl).await;
            });
        }
        self.push_control(
            "ban-ip",
            &[
                ("ip", xngin_rs::Value::Str(ip.to_string().into())),
                ("ttl", xngin_rs::Value::Uint(ttl.as_secs().min(86400))),
            ],
        );
    }

    pub fn ban_ja4(&self, fp: &str, ttl: Duration) {
        self.bans.ban_ja4(fp, ttl);
        if let Some(shared) = self.snapshot().shared.clone() {
            let fp = fp.to_string();
            tokio::spawn(async move {
                shared.publish_ban_ja4(&fp, ttl).await;
            });
        }
        self.push_control(
            "ban-ja4",
            &[
                ("ja4", xngin_rs::Value::Str(fp.to_string().into())),
                ("ttl", xngin_rs::Value::Uint(ttl.as_secs().min(86400))),
            ],
        );
    }

    /// TCP-SYN fingerprint ban: agent-side + shared state; the XDP mirror
    /// picks it up through the ban-table observer.
    pub fn ban_ja4t(&self, fp: &str, ttl: Duration) {
        if !self.bans.ban_ja4t(fp, ttl) {
            return;
        }
        if let Some(shared) = self.snapshot().shared.clone() {
            let fp = fp.trim().to_string();
            tokio::spawn(async move {
                shared.publish_ban_ja4t(&fp, ttl).await;
            });
        }
    }

    /// Mirror a tripped rate limit at the edge. Only `block` actions, and only
    /// for keys whose identity the kernel can see: the source address
    /// (never a header-derived key) or the JA4T of the TCP handshake.
    fn mirror_rate_ban(&self, rate_key: &str, action: &str, req: &Request, ttl: Duration) {
        if action != "block" || ttl.is_zero() {
            return;
        }
        if matches!(rate_key, "" | "src" | "ip" | "src_ip" | "src-ip") {
            if self.xdp.wants_rate_ip_bans() {
                if let Some(ip) = src_ip(req) {
                    self.bans.ban_edge_ip(ip, ttl);
                }
            }
        } else if rate_key == "ja4t" && self.xdp.wants_ja4t_bans() {
            if let Some(fp) = req.get("ja4t").filter(|v| !v.is_empty()) {
                self.ban_ja4t(fp, ttl);
            }
        }
    }

    /// `tarpit` where Host Defense takes over: the kernel drops the client for
    /// `ttl`, and nobody holds or answers its requests any more. False if the
    /// kernel only counts, cannot be reached, lets this client through or does
    /// not guard the port it came to, and for limits that go by anything but
    /// the address.
    fn drop_in_kernel(&self, cfg: &RateLimitCfg, req: &Request, ttl: Duration) -> bool {
        if cfg.action != "tarpit" || !rate_limit_is_ip_keyed(cfg) || !self.xdp.wants_rate_ip_bans() {
            return false;
        }
        let Some(ip) = src_ip(req) else { return false };
        let port = crate::modules::request_u64(req, "dst-port").and_then(|p| u16::try_from(p).ok());
        self.bans.ban_edge_ip(ip, ttl) && port.is_some_and(|port| self.xdp.drops_banned_ip(ip, port))
    }

    /// Current bundle snapshot — the debug API reads agent state through
    /// the same Arc in-flight requests use.
    pub(crate) fn snapshot(&self) -> Arc<RuntimeBundle> {
        self.bundle.load_full()
    }

    /// Before the agent exits: have the events queued so far written.
    /// False if that took longer than `limit`.
    pub fn flush_events(&self, limit: Duration) -> bool {
        self.events.flush(limit)
    }

    /// Reopen the event log after rotation without rebuilding CRS engines.
    pub fn reopen_events(&self) {
        self.events.reopen();
    }

    /// Load the GeoIP databases whose file changed. Reads whole files: not on
    /// a thread that requests need.
    pub fn refresh_geoip(&self) {
        self.snapshot().geoip.refresh();
    }

    /// Load bundle bytes from `path`, skip reload when sha256 matches the
    /// last applied content, otherwise swap the runtime bundle.
    ///
    /// A failure keeps the running bundle, counts in `reloads.errors` and
    /// remembers the bytes: the same broken bundle is not compiled again
    /// on every SIGHUP / mtime tick ([`ReloadOutcome::KnownBad`]).
    ///
    /// One at a time: SIGHUP and the watcher often come together. Both would
    /// load the same bundle, or the one that read an older file finish last.
    pub fn reload_from_path(&self, path: &Path) -> anyhow::Result<ReloadOutcome> {
        // A reload that panicked must not prevent the next ones.
        let _reloading = self.reloading.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                return Err(self.reload_failed(e.into()));
            }
        };
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        let st = &self.reload_stats;
        if self.bundle_hash.lock().unwrap().as_ref() == Some(&hash) {
            st.bad_hash.lock().unwrap().take();
            return Ok(ReloadOutcome::Unchanged);
        }
        if st.bad_hash.lock().unwrap().as_ref() == Some(&hash) {
            return Ok(ReloadOutcome::KnownBad);
        }
        let loaded = PolicyBundle::from_slice(&bytes).and_then(|bundle| {
            let version = bundle.version as i64;
            self.reload(bundle).map(|()| version)
        });
        match loaded {
            Ok(version) => {
                *self.bundle_hash.lock().unwrap() = Some(hash);
                st.bad_hash.lock().unwrap().take();
                st.reloads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(ReloadOutcome::Reloaded { version })
            }
            Err(e) => {
                *st.bad_hash.lock().unwrap() = Some(hash);
                Err(self.reload_failed(e))
            }
        }
    }

    /// Returns the error as it may be shown and logged.
    fn reload_failed(&self, e: anyhow::Error) -> anyhow::Error {
        let st = &self.reload_stats;
        st.errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let msg = format!("{e:#}").replace(['\n', '\r'], " ");
        let msg = corex_identity::util::without_strings(&msg);
        *st.last_error.lock().unwrap() = Some((now, msg.clone()));
        anyhow::Error::msg(msg)
    }

    /// `/debug/stats` `reloads`: the control plane reads `errors` /
    /// `last_error` and compares `running_sha256` with the bundle it
    /// wrote to tell whether an apply took effect.
    pub fn reload_stats_json(&self) -> serde_json::Value {
        use std::sync::atomic::Ordering::Relaxed;
        let st = &self.reload_stats;
        let last = st.last_error.lock().unwrap().clone();
        json!({
            "reloads": st.reloads.load(Relaxed),
            "errors": st.errors.load(Relaxed),
            "running_sha256": self.bundle_hash.lock().unwrap().as_ref().map(hex32),
            "pending_bad_sha256": st.bad_hash.lock().unwrap().as_ref().map(hex32),
            "last_error": last.as_ref().map(|(_, m)| m.clone()),
            "last_error_at": last.map(|(t, _)| t),
        })
    }

    /// `/debug/stats` `objects`.
    pub fn tally_stats_json(&self) -> serde_json::Value {
        self.tally.stats_json()
    }

    /// `/debug/stats` `shown`.
    pub fn shown_stats_json(&self) -> serde_json::Value {
        self.shown.stats_json()
    }

    /// `/debug/stats` `logins`.
    pub fn login_stats_json(&self) -> serde_json::Value {
        self.logins.stats_json()
    }

    /// `/debug/stats` `response_taps`.
    pub fn tap_stats_json(&self) -> serde_json::Value {
        self.taps.json()
    }

    /// Swap in a new bundle (SIGHUP / apply) — old snapshot stays alive
    /// until in-flight requests drop it.
    pub fn reload(&self, bundle: PolicyBundle) -> anyhow::Result<()> {
        let rules = Rules::load(&bundle.security_rules)?;
        let risk = CompiledRisk::load(&bundle.risk)?;
        let leak_watch = crate::modules::leak_watch::LeakWatch::load(&bundle.leak_watch)?;
        let logic = crate::modules::logic::Logic::load(&bundle.business_logic)?;
        let rate_limits = bundle
            .rate_limits
            .iter()
            .map(RuntimeRateLimit::load)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let (waf_bypass, limit_bypass) = (Bypass::waf(&bundle), Bypass::rate_limits(&bundle));
        let xdp_applied = crate::modules::xdp::Applied::from_bundle(&bundle);
        let previous = self.snapshot();
        let shared = if previous.shared.is_some() && previous.raw.state_store == bundle.state_store
        {
            previous.shared.clone()
        } else {
            Self::start_shared(
                &bundle,
                self.bans.clone(),
                self.page_protect_state.clone(),
                self.pushers.clone(),
                self.limits.clone(),
            )
        };
        // An unchanged store keeps its open connection: the lookups of
        // logged-in users cannot wait for a new one.
        let same_store = previous.raw.state_store == bundle.state_store;
        let feature_valkey = shared
            .as_ref()
            .map(|s| s.client())
            .or_else(|| previous.valkey.clone().filter(|_| same_store && previous.shared.is_none()))
            .or_else(|| {
                crate::modules::state::ValkeyClient::feature_client_from_state_cfg(&bundle.state_store)
            });
        let rt = Arc::new(RuntimeBundle {
            gov: crate::modules::governance::CompiledGovernance::load(&bundle)?,
            valkey: feature_valkey.clone(),
            bots: crate::modules::verified_bots::CompiledBots::load(&bundle.verified_bots),
            leak_watch,
            logic,
            waf: Waf::load_reusing(&bundle, Some(&previous.waf))?,
            lists: Lists::load(&bundle),
            geoip: GeoIp::load(&bundle.geoip_dbs),
            armor: Armor::load_with_jwks(&bundle.api_armor, self.jwks.clone()),
            discovery: crate::modules::armor::discovery::Discovery::load(
                &bundle.api_armor.api_discovery,
                self.discovery_core.clone(),
            ),
            captcha: Captcha::load(
                &bundle.captcha,
                bundle.captcha.ja4_enabled,
                feature_valkey.clone(),
            ),
            transforms: Transforms::load(&bundle.resp_transform, feature_valkey.clone()),
            page_protect: PageProtect::load_with_state(
                bundle.page_protect.clone(),
                self.page_protect_state.clone(),
                shared.clone(),
            )
            .with_valkey(feature_valkey),
            rules,
            risk,
            rate_limits,
            shared,
            waf_bypass,
            limit_bypass,
            raw: Arc::new(bundle),
        });
        self.crowdsec.reconfigure(&rt.raw.crowdsec);
        self.governance.reconfigure(&rt.raw.governance);
        rt.armor.spawn_jwks_warmup();
        rt.open_login_store();
        self.bot_verifier.spawn_warmup(&rt.bots);
        drop(previous);
        self.bundle.swap(rt);
        self.watch_pages();
        self.xdp.apply(xdp_applied);
        self.restart_probers();
        self.events.reopen();
        Ok(())
    }

    /// Rate-limit primitive with HA shared-state fallback. Strict rules
    /// prefer Valkey; a command failure degrades to the existing local
    /// tables for availability. Local rules intentionally never leave
    /// memory even in HA mode.
    #[allow(clippy::too_many_arguments)]
    async fn rate_check_decision(
        &self,
        rt: &RuntimeBundle,
        ns: crate::modules::ratelimit::Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        consistency: crate::config::RateConsistency,
        algorithm: crate::config::RateAlgorithm,
    ) -> RateDecision {
        if consistency == crate::config::RateConsistency::Strict {
            if let Some(shared) = &rt.shared {
                if let Some(d) = shared
                    .rate_check(ns, rule, key, window_secs, events, limit, algorithm)
                    .await
                {
                    // Keep a warm shadow in the rule's own algorithm so a
                    // later Valkey outage does not fall back to an empty
                    // counter. The fallback is then the same algorithm,
                    // just per-agent instead of cluster-wide.
                    match algorithm {
                        crate::config::RateAlgorithm::Sliding => {
                            self.limits.hit_ns(ns, rule, key, window_secs, limit);
                        }
                        crate::config::RateAlgorithm::Gcra => {
                            self.limits
                                .hit_gcra_ns(ns, rule, key, window_secs, events, limit);
                        }
                    }
                    return d;
                }
            }
        }
        match algorithm {
            crate::config::RateAlgorithm::Sliding => {
                self.limits.check_ns(ns, rule, key, window_secs, limit)
            }
            crate::config::RateAlgorithm::Gcra => {
                self.limits
                    .check_gcra_ns(ns, rule, key, window_secs, events, limit)
            }
        }
    }

    /// Count an event that later requests are judged by. This one does not
    /// wait for it.
    #[allow(clippy::too_many_arguments)]
    fn rate_hit_event(
        &self,
        rt: &RuntimeBundle,
        ns: crate::modules::ratelimit::Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        consistency: crate::config::RateConsistency,
        algorithm: crate::config::RateAlgorithm,
    ) {
        // Strict rules count here as well, using the rule's own algorithm.
        // That is what makes the outage fallback warm.
        match algorithm {
            crate::config::RateAlgorithm::Sliding => {
                self.limits.hit_ns(ns, rule, key, window_secs, limit);
            }
            crate::config::RateAlgorithm::Gcra => {
                self.limits.hit_gcra_ns(ns, rule, key, window_secs, events, limit);
            }
        }
        if consistency == crate::config::RateConsistency::Strict {
            if let Some(shared) = &rt.shared {
                shared.rate_hit_later(ns, rule, key, window_secs, events, limit, algorithm);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn rate_tripped_after(
        &self,
        rt: &RuntimeBundle,
        ns: crate::modules::ratelimit::Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        consistency: crate::config::RateConsistency,
        algorithm: crate::config::RateAlgorithm,
    ) -> Option<u64> {
        if consistency == crate::config::RateConsistency::Strict {
            if let Some(shared) = &rt.shared {
                let out = shared
                    .rate_is_tripped(ns, rule, key, window_secs, events, limit, algorithm)
                    .await;
                if let Some(Some(retry)) = out {
                    return Some(retry);
                }
                // This agent's own events may not have got there yet, and
                // are enough reason if they are over the limit by themselves.
            }
        }
        self.rate_tripped_here(ns, rule, key, window_secs, events, limit, algorithm)
    }

    /// By this agent's own events alone.
    #[allow(clippy::too_many_arguments)]
    fn rate_tripped_here(
        &self,
        ns: crate::modules::ratelimit::Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        algorithm: crate::config::RateAlgorithm,
    ) -> Option<u64> {
        match algorithm {
            crate::config::RateAlgorithm::Sliding => {
                self.limits.is_tripped_ns(ns, rule, key, window_secs, limit)
            }
            crate::config::RateAlgorithm::Gcra => {
                self.limits
                    .is_tripped_gcra_ns(ns, rule, key, window_secs, events, limit)
            }
        }
    }

    /// Agent-side post-trip ban plus best-effort HA replication. The
    /// local insert is deliberately synchronous so the enforcing agent
    /// never depends on Valkey latency.
    fn ban_rate_key(&self, rt: &RuntimeBundle, key: String, ttl: Duration) {
        self.bans.ban_key(key.clone(), ttl);
        if let Some(shared) = rt.shared.clone() {
            tokio::spawn(async move {
                shared.publish_ban_key(&key, ttl).await;
            });
        }
    }

    /// Local trust first; an agent that may not know all that other agents
    /// trust yet consults the central record.
    async fn beacon_trusted(&self, rt: &RuntimeBundle, req: &Request) -> bool {
        if !rt.page_protect.trust_enabled() {
            return false;
        }
        if rt.page_protect.is_trusted(req) {
            return true;
        }
        match (&rt.shared, src_ip(req)) {
            (Some(shared), Some(ip)) => shared.trusted_elsewhere(ip).await,
            _ => false,
        }
    }

    fn listener_id(req: &Request) -> Option<i64> {
        var_of(req, "listener_id")?.parse().ok()
    }

    /// One `"module":"logic"` event line; the control plane stores these in
    /// `logic_events`, not in the WAF metrics.
    fn record_logic(
        &self,
        req: &Request,
        listener: Option<i64>,
        armor: Option<&ArmorData>,
        caller: &Caller,
        hit: &crate::modules::logic::Hit<'_>,
        enforced: bool,
    ) {
        use crate::modules::logic::Action;
        let identity = hit.rule.identity(armor, caller);
        let ip = req.get_ip("src-ip").map(|a| a.to_string()).unwrap_or_default();
        let who = if identity.is_empty() { &ip } else { &identity };
        // An enforced hit is always written: support looks it up by the id
        // on the block page. Not so for a user who is refused everything for
        // a while, or a scan would flood the log: one event says who and why.
        let repeats = match self.logic_repeats.admit(who, hit) {
            Some(n) => n,
            None if enforced && !hit.reason.lasts() => 0,
            None => return,
        };
        let action = match (enforced, hit.rule.action) {
            (true, Action::Challenge) => EvAction::Challenge,
            (true, _) => EvAction::Deny(hit.rule.status),
            _ => EvAction::Allow,
        };
        let claim = |name: &str| armor.and_then(|a| a.claims.get(name)).and_then(|v| v.as_str());
        self.events.record_with(
            req,
            "logic",
            action,
            json!({
                "rule_id": hit.rule.id.to_string(),
                "msg": format!("business logic rule '{}': {}", hit.rule.name, hit.reason.as_str()),
            }),
            Some(json!({
                "logic_rule_id": hit.rule.id,
                "logic_rule": hit.rule.name,
                "reason": hit.reason.as_str(),
                "identity": identity,
                "issuer": claim("iss"),
                "claim": hit.rule.claim(),
                "source": hit.source,
                "object": hit.object.chars().take(128).collect::<String>(),
                "method": req.get("method").unwrap_or(""),
                "listener_id": listener,
                "repeats": repeats,
            })),
        );
    }

    /// What the business-logic stage has to know about the sender.
    fn wanted(
        rt: &RuntimeBundle,
        req: &Request,
        listener: Option<i64>,
        plan: Option<&crate::modules::logic::Plan<'_>>,
        armor: Option<&ArmorData>,
    ) -> Wanted {
        let mut wanted = Wanted::default();
        let cookies = rt.logic.cookies();
        let keyed = || {
            let limits = || rt.raw.rate_limits.iter().filter(|c| c.rate_key == "login");
            limits().any(|c| rl_in_scope(c, listener, req))
                || rt.raw.waf_profiles.values().filter_map(|p| p.rate_limit.as_ref()).any(|r| r.key == "login")
        };
        if !cookies.is_empty() && (plan.is_some_and(|p| p.needs_session) || keyed()) {
            for name in cookies {
                // Two values: no telling which one the application takes.
                if let [value] = crate::modules::params::cookie_values(req, name)[..] {
                    wanted.cookies.push((name.clone(), value.to_string()));
                }
            }
        }
        if let Some(plan) = plan {
            if plan.needs_token {
                wanted.token = crate::modules::logic::token_subject(&rt.logic.names, armor);
            }
            if plan.needs_ip {
                wanted.ip = src_ip(req).map(|ip| crate::modules::logins::ip_subject(&rt.logic.names, ip));
            }
        }
        wanted
    }

    /// The response side of business logic: did the login or the step work,
    /// did the application refuse the object, and which session cookie does
    /// the user have now? Returns the sender's `login` rate-limit key.
    async fn settle_logic(&self, rt: &RuntimeBundle, req: &Request) -> Option<String> {
        use crate::modules::params::{cookie_values, set_cookie};
        let pending = self.logins.take(Rid::of(req));
        if pending.is_none() && rt.logic.cookies().is_empty() {
            return None;
        }
        let valkey = rt.valkey.as_ref();
        let status = crate::modules::request_u64(req, "status").and_then(|s| u16::try_from(s).ok()).unwrap_or(0);
        let uri = req.get("uri").unwrap_or("/");
        let location = req.header("location");
        let mut logged_in: Vec<&str> = Vec::new();
        if let Some(pending) = &pending {
            for (login, user) in &pending.attempts {
                let outcome = if !login.succeeded(uri, status, location) {
                    Outcome::Failed
                } else {
                    let kept = match cookie_values(req, &login.cookie)[..] {
                        [value] => Some(value),
                        _ => None,
                    };
                    match set_cookie(req, &login.cookie).or(kept) {
                        Some(value) => {
                            self.logins.logged_in(valkey, login, value, user.clone(), src_ip(req)).await;
                            logged_in.push(&login.cookie);
                            if user.is_none() && login.wants_username() {
                                Outcome::NoUser
                            } else {
                                Outcome::Ok
                            }
                        }
                        None => Outcome::NoSession,
                    }
                };
                if self.logins.note(login, outcome) {
                    self.record_login(req, login, outcome);
                }
            }
            let done: Vec<_> = pending.proofs.iter().filter(|p| p.step.succeeded(uri, status, location)).collect();
            self.logins.done(valkey, &done).await;
            let mut page: Option<Vec<u8>> = None;
            for ask in &pending.asks {
                let Some(denied) = &ask.denied else { continue };
                if denied.refusal.met(uri, status, location, || page.get_or_insert_with(|| page_prefix(req, REFUSAL_PAGE_MAX))) {
                    self.tally.refused(valkey, ask);
                }
            }
            if let Some(learn) = pending.learn.as_ref().filter(|_| (200..400).contains(&status)) {
                Box::pin(self.learn_page(rt, req, learn, &logged_in)).await;
            }
        }
        for name in rt.logic.cookies().iter().filter(|n| !logged_in.contains(&n.as_str())) {
            if let (Some(new), [old]) = (set_cookie(req, name), &cookie_values(req, name)[..]) {
                if new != *old {
                    self.logins.renewed(valkey, name, old, new).await;
                }
            }
        }
        pending.and_then(|p| p.user_key)
    }

    /// Remember which objects a page shows its user. `logged_in`: cookies of
    /// the logins that this response completes.
    async fn learn_page(
        &self,
        rt: &RuntimeBundle,
        req: &Request,
        learn: &crate::modules::logic::Learn,
        logged_in: &[&str],
    ) {
        use crate::modules::params::{cookie_values, set_cookie};
        let kind = crate::modules::response_header(req, "content-type").unwrap_or_default();
        let kind = kind.split(';').next().unwrap_or("").trim();
        let is_html = ["text/html", "application/xhtml+xml"].iter().any(|t| kind.eq_ignore_ascii_case(t));
        let html = if is_html { page_prefix(req, SHOWN_PAGE_MAX) } else { Vec::new() };
        let page = crate::modules::logic::Page {
            uri: req.get("uri").unwrap_or("/"),
            redirects: [req.header("location"), req.header("refresh").and_then(crate::modules::page::refresh_url)],
            html: &html,
        };
        let shown = rt.logic.shown(&page, learn, Self::listener_id(req));
        if shown.is_empty() {
            return;
        }
        let mut wanted = Wanted::default();
        for name in rt.logic.cookies() {
            let new = set_cookie(req, name).filter(|_| logged_in.contains(&name.as_str()));
            let sent = || match cookie_values(req, name)[..] {
                [value] => Some(value),
                _ => None,
            };
            if let Some(value) = new.or_else(sent) {
                wanted.cookies.push((name.clone(), value.to_string()));
            }
        }
        let caller = self.logins.lookup(rt.valkey.as_ref(), wanted).await;
        self.shown.show(rt.valkey.as_ref(), &rt.logic.pages(shown, &caller)).await;
    }

    /// Tells the control plane that a login definition works, or why not.
    fn record_login(&self, req: &Request, login: &crate::modules::logic::Login, outcome: Outcome) {
        self.events.record_with(
            req,
            "logic",
            EvAction::Allow,
            json!({"msg": format!("login '{}': {}", login.name, outcome.as_str())}),
            Some(json!({
                "logic_login_id": login.id,
                "logic_login_rev": login.rev,
                "reason": outcome.as_str(),
                "method": req.get("method").unwrap_or(""),
                "listener_id": Self::listener_id(req),
            })),
        );
    }

    /// Whether the request was held: not for other actions, or if the tarpit is full.
    async fn tarpit_delay_if(&self, action: &str) -> bool {
        if action != "tarpit" {
            return false;
        }
        let Ok(_place) = self.tarpit.try_acquire() else {
            return false;
        };
        tokio::time::sleep(TARPIT_DELAY).await;
        true
    }

    /// Resolve a rate-limit tracking key — `_rate_key_track_expr`
    /// parity. Unknown keys fall back to src like the old emit did.
    /// On `http-response` streams, header keys read `req-headers`
    /// (the request headers), not the response headers.
    fn rate_key(
        cfg: &crate::config::RateLimitCfg,
        req: &Request,
        rt: &RuntimeBundle,
        armor: Option<&ArmorData>,
        who: &RateWho,
    ) -> String {
        let src_fallback = || {
            crate::modules::rules::src_ip(req)
                .map(|a| a.to_string())
                .unwrap_or_default()
        };
        let ip_fallback = || {
            let ip = src_fallback();
            if ip.is_empty() {
                ip
            } else {
                format!("ip:{ip}")
            }
        };
        match cfg.rate_key.as_str() {
            "principal" => who
                .principal
                .clone()
                .unwrap_or_else(ip_fallback),
            "login" => who.login.clone().unwrap_or_else(ip_fallback),
            "user_id" => verified_user_key(
                req,
                cfg.rate_header.as_deref().unwrap_or("X-User-ID"),
                armor,
                who,
            )
            .unwrap_or_else(ip_fallback),
            "header" => {
                let header_name = cfg.rate_header.as_deref().unwrap_or("X-API-Key");
                // Prefer validated armor identity; otherwise hash so fake keys
                // cannot inflate tables with plaintext material.
                if let Some(id) = armor
                    .filter(|data| {
                        data.auth_valid && data.auth_kind == "api_key" && !data.identity.is_empty()
                    })
                    .map(|data| data.identity.clone())
                {
                    Some(id)
                } else {
                    req_header(req, header_name)
                        .filter(|v| !v.is_empty())
                        .map(|v| format!("h:{}", crate::modules::armor::jwt::hash_api_key(v)))
                }
                .unwrap_or_else(ip_fallback)
            }
            "api_key" => armor
                .filter(|data| {
                    data.auth_valid && data.auth_kind == "api_key" && !data.identity.is_empty()
                })
                .map(|data| data.identity.clone())
                .unwrap_or_else(ip_fallback),
            "graphql_operation" => armor
                .and_then(|data| data.gql.as_ref())
                .filter(|gql| gql.valid && !gql.operation.is_empty())
                .map(|gql| {
                    let name = if gql.operation_name.is_empty() {
                        gql.query_hash.as_str()
                    } else {
                        gql.operation_name.as_str()
                    };
                    format!("gql:{}:{name}", gql.operation)
                })
                .unwrap_or_else(ip_fallback),
            "path" => req
                .get("uri")
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .to_string(),
            "asn" => req
                .get_ip("src-ip")
                .and_then(|ip| rt.geoip.asn_number(&ip))
                .map(|a| format!("asn:{a}"))
                .unwrap_or_else(ip_fallback),
            "ja4" => req
                .get("ja4")
                .filter(|v| !v.is_empty())
                .map(|v| format!("ja4:{v}"))
                .unwrap_or_else(ip_fallback),
            "ja4t" => req
                .get("ja4t")
                .filter(|v| !v.is_empty())
                .map(|v| format!("ja4t:{v}"))
                .unwrap_or_else(ip_fallback),
            _ => src_fallback(),
        }
    }

    /// Same resolution for a `WafRateCfg` (rate_key + rate_header).
    fn waf_rate_key(
        key: &str,
        header: Option<&str>,
        req: &Request,
        rt: &RuntimeBundle,
        armor: Option<&ArmorData>,
        who: &RateWho,
    ) -> String {
        let src_fallback = || {
            crate::modules::rules::src_ip(req)
                .map(|a| a.to_string())
                .unwrap_or_default()
        };
        let ip_fallback = || {
            let ip = src_fallback();
            if ip.is_empty() {
                ip
            } else {
                format!("ip:{ip}")
            }
        };
        match key {
            "principal" => who.principal.clone().unwrap_or_else(ip_fallback),
            "login" => who.login.clone().unwrap_or_else(ip_fallback),
            "user_id" => verified_user_key(req, header.unwrap_or("X-User-ID"), armor, who)
                .unwrap_or_else(ip_fallback),
            "header" => {
                let header_name = header.unwrap_or("X-API-Key");
                if let Some(id) = armor
                    .filter(|data| {
                        data.auth_valid && data.auth_kind == "api_key" && !data.identity.is_empty()
                    })
                    .map(|data| data.identity.clone())
                {
                    Some(id)
                } else {
                    req_header(req, header_name)
                        .filter(|v| !v.is_empty())
                        .map(|v| format!("h:{}", crate::modules::armor::jwt::hash_api_key(v)))
                }
                .unwrap_or_else(ip_fallback)
            }
            "api_key" => armor
                .filter(|data| {
                    data.auth_valid && data.auth_kind == "api_key" && !data.identity.is_empty()
                })
                .map(|data| data.identity.clone())
                .unwrap_or_else(ip_fallback),
            "path" => req
                .get("uri")
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .to_string(),
            "asn" => req
                .get_ip("src-ip")
                .and_then(|ip| rt.geoip.asn_number(&ip))
                .map(|a| format!("asn:{a}"))
                .unwrap_or_else(ip_fallback),
            "ja4" => req
                .get("ja4")
                .filter(|v| !v.is_empty())
                .map(|v| format!("ja4:{v}"))
                .unwrap_or_else(ip_fallback),
            "ja4t" => req
                .get("ja4t")
                .filter(|v| !v.is_empty())
                .map(|v| format!("ja4t:{v}"))
                .unwrap_or_else(ip_fallback),
            _ => src_fallback(),
        }
    }
}

impl RuntimeBundle {
    /// Lookups of logged-in users do not wait for a connection, so have one
    /// before the first request asks.
    fn open_login_store(&self) {
        let (Some(valkey), Ok(rt)) = (self.valkey.clone(), tokio::runtime::Handle::try_current()) else {
            return;
        };
        if !self.logic.is_empty() {
            rt.spawn(async move { valkey.connection().await.is_some() });
        }
    }
}

/// What an [`AgentHandler`] returns.
pub type Answer<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl AgentHandler for PolicyAgent {
    /// Engine conn came up (AGENT_HELLO flushed) — register the CONTROL
    /// channel and replay live bans + peer-down marks so a reloaded or
    /// restarted worker relearns them (CONTROL pushes are engine-local).
    fn on_connect(&self, ctl: &ControlSender) {
        let (ips, ja4s) = self.bans.active_entries();
        for (ip, ttl) in &ips {
            ctl.ban_ip(&ip.to_string(), *ttl);
        }
        for (fp, ttl) in &ja4s {
            ctl.ban_ja4(fp, *ttl);
        }
        crate::modules::prober::register_sender(&self.health, &self.pushers, ctl);
    }

    fn early_verdict<'s, 'r, 'a>(&'s self, req: &'r Request) -> Answer<'a, Option<Verdict>>
    where
        's: 'a,
        'r: 'a,
    {
        boxed(|| self.answer_early(req))
    }

    fn handle<'s, 'r, 'a>(&'s self, req: &'r Request) -> Answer<'a, Verdict>
    where
        's: 'a,
        'r: 'a,
    {
        boxed(|| self.answer(req))
    }
}

impl PolicyAgent {
    /// Fast denies at NOTIFY time — the engine stops streaming the body
    /// as soon as this returns a verdict. WAF phase-1 (protocol/header
    /// rules) can also answer here, cutting phase-2 body inspection short.
    async fn answer_early(&self, req: &Request) -> Option<Verdict> {
        // Response streams are never fail-closed at NOTIFY time on
        // body_truncated or request-side checks. For async response taps
        // (`xngin_response async`), let discovery record the status and stop
        // body copying immediately unless response-body JSON PII is needed.
        let rt = self.snapshot();
        if req.msg == "http-response" {
            if req.async_mode && rt.discovery.on_response_early(req) {
                self.settle_logic(&rt, req).await;
                self.events.uids.forget(req);
                return Some(Verdict::allow());
            }
            return None;
        }
        if let Some(v) = self.answer_captcha(req) {
            return Some(v);
        }
        // Page Protect intercepts (hasher bypass, CSP report, beacon and its script) must
        // pass through to handle() before bans/WAF phase-1 can block them.
        if rt.page_protect.matches_intercept(req) {
            return None;
        }
        let finalize = |mut v: Verdict| {
            let uid = self.events.uids.for_request(req);
            crate::modules::error_pages::apply(&rt.raw.error_pages, req, &mut v, &uid);
            self.answered(req, v, &uid)
        };
        if req.headers_truncated {
            self.events.record(
                req,
                "policy",
                EvAction::Deny(403),
                json!({"msg": "headers truncated"}),
            );
            return Some(finalize(Verdict::deny(403, "policy: headers truncated")));
        }
        if req.body_truncated && cut_body(&rt, req).is_none() {
            self.events.record(
                req,
                "policy",
                EvAction::Deny(403),
                json!({"msg": "body truncated"}),
            );
            return Some(finalize(Verdict::deny(403, "policy: body truncated")));
        }
        // Declared Content-Length over a feature-specific inspect cap —
        // deny before the engine streams the body into the agent.
        if let Some((declared, max)) = early_body_over_cap(&rt, req) {
            self.events.record(
                req,
                "policy",
                EvAction::Deny(413),
                json!({"msg": "body over inspect cap", "body_len": declared, "max": max}),
            );
            return Some(finalize(Verdict::deny(
                413,
                "policy: request body too large",
            )));
        }
        if let Some(ip) = req.get_ip("src-ip") {
            if self.bans.is_banned_ip(&ip) {
                self.events.record(
                    req,
                    "bans",
                    EvAction::Deny(403),
                    json!({"msg": "banned ip"}),
                );
                return Some(finalize(Verdict::deny(403, "policy: banned ip")));
            }
        }
        if let Some(v) = self.fingerprint_ban(req) {
            return Some(finalize(v));
        }
        // Only short-circuit WAF phase 1 here when no security rules can
        // allow/skip WAF; otherwise defer to decide_request so rule ordering holds.
        // Bodyless requests skip early(): handle() runs phase 1 immediately
        // after, so this halves phase-1 CRS work on GET/HEAD traffic.
        if !rt.waf_bypass.on(Self::listener_id(req))
            && (!req.body.is_empty() || req.body_truncated || req.headers_truncated)
        {
            if let Some(mut v) = rt.waf.early(req) {
                let listener = Self::listener_id(req);
                // Who a limit counts it for can take more than is known here.
                if !Self::waf_hits_count_by_address(&rt, listener, req) {
                    return None;
                }
                self.record_waf(req, waf_action_of(&v), &mut v);
                let v = self.count_stopped(req, &rt, listener, Hit::Waf, None, &RateWho::default(), v);
                return Some(finalize(v));
            }
        }
        None
    }

    /// The page of the CAPTCHA and its check, which HAProxy marks. Angie does
    /// not ask about them at all, but HAProxy's filter cannot be left out for a
    /// path. Whoever has to solve it must get there: a rule that asks for it
    /// would else ask again for each of its parts, without an end.
    fn answer_captcha(&self, req: &Request) -> Option<Verdict> {
        if var_of(req, "own").is_none_or(|v| v != "captcha") {
            return None;
        }
        let uid = self.events.uids.for_request(req);
        if req.msg == "http-response" {
            self.events.uids.forget(req);
            return Some(Verdict::allow());
        }
        Some(self.answered(req, Verdict::allow(), &uid))
    }

    async fn answer(&self, req: &Request) -> Verdict {
        if let Some(v) = self.answer_captcha(req) {
            return v;
        }
        // Minted once per request-id — the same uid rides every verdict
        // ($xngin_unique_id → JSON log) and every event line, so the
        // Vector decode fields join access logs to WAF events.
        let uid = self.events.uids.for_request(req);
        let rt = self.snapshot();
        // Response streams run a different pipeline: no request-stage
        // modules, just response-phase rules, WAF phases 3+4, then
        // response transforms on the held body.
        if req.msg == "http-response" {
            rt.discovery.on_response(req);
            // Async response taps (`xngin_response async`) cannot block or
            // rewrite responses; skip CRS phases 3+4 replay and transforms.
            let v = if req.async_mode {
                self.governance.settle(rt.valkey.as_ref(), req);
                self.settle_logic(&rt, req).await;
                Verdict::allow()
            } else {
                let mut v = Box::pin(self.handle_response(&rt, req)).await;
                crate::modules::error_pages::apply(&rt.raw.error_pages, req, &mut v, &uid);
                name_response_waf(&mut v);
                tag_edge(v, &uid)
            };
            self.events.uids.forget(req);
            return v;
        }

        // API discovery: record every in-scope request (denied and
        // unauthenticated included) once the verdict is known.
        let mut disc = if rt.discovery.enabled() && rules::redirected(req).is_none() {
            let opted = var_of(req, "api_armor").is_some_and(|v| v == "1" || v == "true");
            if rt.discovery.scope_all() || rt.armor.gated(req, opted) {
                rt.discovery.begin(
                    req,
                    Self::listener_id(req),
                    crate::modules::armor::request_backend_id(req),
                )
            } else {
                None
            }
        } else {
            None
        };
        let mut armor = None;
        let mut v = self.decide_request(&rt, req, &mut disc, &mut armor).await;
        if let Some(data) = armor {
            rt.armor.learn(req, data, Self::listener_id(req), &uid, v.action != "allow");
        }
        if v.action != "allow" {
            // The application never sees it, so no response will settle it.
            self.logins.take(Rid::of(req));
        }
        if let Some(rec) = disc.take() {
            use crate::modules::armor::discovery::Outcome;
            let outcome = if v.action == "allow" {
                Outcome::Forwarded
            } else {
                Outcome::Replied(v.status.unwrap_or(403).clamp(0, 599) as u16)
            };
            rt.discovery.finish(rec, req, outcome);
        }
        // Mask detokenization rides `req-body`/`req-args` on allows
        // only — a deny never reaches upstream. WAF scanned the
        // pre-detok values, same as the SPOE-vs-filter ordering in
        // the old stack.
        if v.action == "allow" {
            // Not for Page Protect: its sink gets no body, and with one more
            // copy the verdict on a report can outgrow its frame. Nor for
            // the start of a body: it would replace all of it.
            if !v.body_stream
                && !req.body.is_empty()
                && !req.body_truncated
                && rt.transforms.has_token_rules()
                && !rt.page_protect.matches_intercept(req)
            {
                let ct = req.header("content-type").unwrap_or_default();
                v.req_body =
                    Box::pin(rt.transforms.detokenize_request(transforms::backend_id(req), ct, &req.body)).await;
            }
            // detokenize_query — the rebuilt args ride `req-args`
            // (HAProxy `http-request set-query %[var(txn.detok_query)]`
            // parity); the module applies it at verdict time.
            if rt.transforms.has_query_rules() {
                if let Some((_, args)) = req.get("uri").and_then(|u| u.split_once('?')) {
                    v.req_args =
                        Box::pin(rt.transforms.detokenize_query(transforms::backend_id(req), args)).await;
                }
            }
        }
        // errorfile parity — a deny of status N renders the listener's
        // N-page (or the "*" global page) into the verdict body.
        crate::modules::error_pages::apply(&rt.raw.error_pages, req, &mut v, &uid);
        // Cached denies must not carry request-specific error pages
        // (URI/query/referrer) — clients sharing an IP would see each
        // other's rendered page. Keep a generic status-only deny.
        if v.cache_ttl.is_some() {
            v.res_body = None;
            v.body_stream = false;
        }
        self.answered(req, v, &uid)
    }

    /// The finished verdict on a request.
    fn answered(&self, req: &Request, mut v: Verdict, uid: &str) -> Verdict {
        if v.action != "allow" {
            // The engine answers by itself, and opens no response stream.
            self.events.uids.forget(req);
        } else if v.cache_ttl.is_none() {
            self.events.uids.sent(req);
        }
        // HAProxy's filter only tells the agent about them, and its access log
        // takes what the agent sends back. With Angie, they are variables.
        if v.cache_ttl.is_none() && var_of(req, "fingerprints").is_some_and(|on| on == "1") {
            for (field, var) in FINGERPRINTS {
                if let Some(value) = req.get(field).filter(|value| !value.is_empty()) {
                    v.vars.push((var.into(), value.to_string().into()));
                }
            }
        }
        tag_edge(v, uid)
    }
}

/// `$xngin_unique_id` rides every verdict so the JSON log's `unique_id`
/// field populates (the Vector remap splits it back out). Non-allow
/// verdicts get marked edge-generated so the `status_source` field
/// distinguishes policy denies/redirects from upstream statuses
/// (HAProxy `txn.status_source` "haproxy" parity).
fn apply_claim_headers(v: &mut Verdict, set: &[(String, String)], unset: &[String]) {
    for header in unset {
        if !v
            .unset_headers
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(header))
        {
            v.unset_headers.push(header.clone());
        }
    }
    v.set_headers.extend(set.iter().cloned());
}

/// Fields of a request with a fingerprint of the client → names in the log.
const FINGERPRINTS: [(&str, &str); 6] =
    [("ja4", "ja4"), ("ja4l", "ja4l"), ("ja4h", "ja4h"), ("ja4t", "ja4t"), ("h2-fp", "h2fp"), ("h3-fp", "h3fp")];

fn tag_edge(mut v: Verdict, uid: &str) -> Verdict {
    maybe_stream_replacement(&mut v);
    // Vars make a verdict mutable — the engine will not store cache-ttl
    // when any are present. Cacheable denies keep a bare action/status/
    // reason/body (see make_cacheable) so subsequent hits skip the agent.
    if v.cache_ttl.is_some() {
        return v;
    }
    v.vars.push(("unique_id".into(), uid.to_string().into()));
    if v.action != "allow" && !v.vars.iter().any(|(k, _)| k == "status_source") {
        v.vars.push(("status_source".into(), "edge".into()));
    }
    v
}

/// The engine keeps the vars of the request's verdict: of two with the same
/// name, the log shows the first. So what the WAF says of a response that it
/// refuses gets names of its own, which the log prefers (`$cx_waf_action` and
/// others in angie.py). A response that passes says nothing new.
fn name_response_waf(v: &mut Verdict) {
    if v.action == "allow" {
        return;
    }
    for (name, _) in &mut v.vars {
        let own = match name.as_str() {
            "waf_action" => "res_waf_action",
            "waf_anomaly_score" => "res_waf_anomaly_score",
            "waf_rule_id" => "res_waf_rule_id",
            "waf_rules" => "res_waf_rules",
            _ => continue,
        };
        *name = own.into();
    }
}

/// What the access log shows of who sent a request.
fn push_scores(
    vars: &mut crate::modules::Vars,
    beacon_trusted: bool,
    risk: Option<&crate::modules::risk::RiskOutcome<'_>>,
    bot: Option<&crate::modules::verified_bots::BotOutcome>,
) {
    if beacon_trusted {
        vars.push(("beacon_trusted".into(), "1".into()));
    }
    if let Some(risk) = risk {
        risk.push_vars(vars);
    }
    if let Some(bot) = bot {
        vars.extend(bot.verdict_vars());
    }
}

/// Echo routing vars back so the engine's `$xngin_listener_name` /
/// `$xngin_backend_id` log fields resolve (request-side `xngin_var` values
/// only travel agent-ward).
fn echo_routing(vars: &mut crate::modules::Vars, req: &Request) {
    for k in ["listener_name", "listener_id", "backend_id"] {
        if let Some(val) = var_of(req, k) {
            vars.push((k.into(), val.clone()));
        }
    }
}

impl PolicyAgent {
    /// The deny, with its event, for a client whose JA4 or JA4T is banned.
    fn fingerprint_ban(&self, req: &Request) -> Option<Verdict> {
        let banned = |field: &str, is_banned: &dyn Fn(&str) -> bool| {
            req.get(field).is_some_and(|fp| !fp.is_empty() && is_banned(fp))
        };
        let (msg, reason) = if banned("ja4", &|fp| self.bans.is_banned_ja4(fp)) {
            ("banned ja4", "policy: banned ja4")
        } else if banned("ja4t", &|fp| self.bans.is_banned_ja4t(fp)) {
            ("banned ja4t", "policy: banned ja4t")
        } else {
            return None;
        };
        self.events
            .record(req, "bans", EvAction::Deny(403), json!({"msg": msg}));
        Some(Verdict::deny(403, reason))
    }

    /// The risk score, bot and fingerprint of a request that no check may
    /// refuse, only for its line in the access log.
    async fn score_only(&self, rt: &RuntimeBundle, req: &Request, listener: Option<i64>, v: &mut Verdict) {
        use crate::modules::armor::fingerprint as fp;
        let armor = (rt.raw.req_fp.enabled || rt.raw.api_armor.req_fp_enabled || rt.raw.api_armor.enabled)
            .then(|| ArmorData::fp_only(fp::compute(req, fp::Body::Skip)));
        let beacon_trusted = self.beacon_trusted(rt, req).await;
        let crowdsec = src_ip(req).map(|ip| self.crowdsec.lookup(ip));
        let bot = self.bot_verifier.evaluate(&rt.bots, &rt.lists, req).await;
        let ctx = rules::RuleCtx {
            lists: &rt.lists,
            geoip: &rt.geoip,
            armor: armor.as_ref(),
            risk: None,
            beacon_trusted,
            crowdsec: crowdsec.as_ref(),
            bot: bot.as_ref(),
            gov: None,
            logic: Default::default(),
        };
        let risk = rt.risk.enabled().then(|| rt.risk.compute(req, &ctx, listener));
        push_scores(&mut v.vars, beacon_trusted, risk.as_ref(), bot.as_ref());
        if let Some(a) = &armor {
            v.vars.push(("req_fp".into(), a.fp.var()));
        }
        echo_routing(&mut v.vars, req);
    }

    async fn decide_request(
        &self,
        rt: &RuntimeBundle,
        req: &Request,
        disc: &mut Option<crate::modules::armor::discovery::DiscRecord>,
        armor: &mut Option<ArmorData>,
    ) -> Verdict {
        let listener = Self::listener_id(req);
        // API Armor, agent governance and business logic protect applications,
        // and none gets this request. A redirected login is no login either.
        let redirected = rules::redirected(req).is_some();
        let mut skip_ratelimit = false;
        let mut skip_waf = false;

        // 1. ban tables (early_verdict may have caught this already on
        //    the fast path — re-check so handle() is self-contained).
        if let Some(ip) = req.get_ip("src-ip") {
            if self.bans.is_banned_ip(&ip) {
                self.events.record(
                    req,
                    "bans",
                    EvAction::Deny(403),
                    json!({"msg": "banned ip"}),
                );
                return Verdict::deny(403, "policy: banned ip");
            }
        }

        // 1.1 Page Protect early intercepts — old emit order was block
        //    deny → is_pp_hasher → is_csp_report → beacon script and path, all
        //    ending in allow (nginx owns the 204/script responses; the
        //    hasher silently bypasses every security stage).
        if let Some(v) = rt.page_protect.client_hash_intercept(req).await {
            return v;
        }
        if let Some(vars) = rt.page_protect.on_request(req).await {
            let mut v = Verdict::allow();
            v.vars.extend(vars);
            // Not the reports and beacons: what the log keeps of their body
            // leaves no room in the frame.
            if rt.page_protect.is_beacon_script(rules::uri_path(req).unwrap_or_default()) {
                Box::pin(self.score_only(rt, req, listener, &mut v)).await;
            }
            return v;
        }

        // 1.15 fingerprint bans — for requests without a body, for which the
        //    engine asks for no early verdict. After the intercepts, which
        //    these bans do not stop at the early stage either.
        if let Some(v) = self.fingerprint_ban(req) {
            return v;
        }

        // 1.2 cxid generation + beacon-trust lookup — `uuid` ran per
        //    request before use_backend, so every later verdict (deny
        //    included) carries `$xngin_cxid`.
        let beacon_trusted = self.beacon_trusted(rt, req).await;
        let mut pp_vars = Vec::new();
        rt.page_protect.annotate(req, &mut pp_vars).await;

        // 1.5 API Armor — the listener-scoped parse ran BEFORE security
        //    rules in the old emit: its fields resolve for rule
        //    expressions, and its denies (schema 400 / auth 401 /
        //        anomaly 403) fire before rule evaluation.
        let listener_opted = var_of(req, "api_armor").is_some_and(|v| v == "1" || v == "true");
        let mut claim_headers: Vec<(String, String)> = Vec::new();
        let mut strip_headers: Vec<String> = Vec::new();
        *armor = if !redirected && rt.armor.gated(req, listener_opted) {
            let cut = cut_body(rt, req).is_some();
            if cut || rt.armor.body_oversize(req) {
                let msg = match cut {
                    true => "body longer than what the agent gets of it",
                    false => "body over api_armor_max_body_bytes",
                };
                self.events
                    .record(req, "armor", EvAction::Deny(413), json!({"msg": msg}));
                let mut v = Verdict::deny(413, "policy: request body too large");
                // Oversized body — not parsed, so the fp logs query params only.
                v.vars.push((
                    "req_fp".into(),
                    crate::modules::armor::fingerprint::compute(req, crate::modules::armor::fingerprint::Body::Skip).var(),
                ));
                return v;
            }
            // `analyze` is synchronous: make sure the JWKS keys for an
            // asymmetric JWT policy are cached before it runs.
            rt.armor.prefetch_jwks(req, listener).await;
            let mut data = beside(req.body.len(), || rt.armor.analyze(req, listener));
            if let Some(rec) = disc.as_mut() {
                rt.discovery.observe_armor(rec, &data);
            }
            // Auth runs before schema so an unauthenticated client cannot
            // probe endpoint shape from a 400 vs 401 difference.
            if data.policy_matched && !data.auth_valid {
                match data.on_failure.as_str() {
                    "challenge" => {
                        match rt
                            .captcha
                            .challenge_verdict(
                                req,
                                data.policy_id,
                                "api_armor_auth",
                                &data.policy_name,
                                None,
                            )
                            .await
                        {
                            // The challenge satisfied this policy. Credential
                            // claims and the API-key identity stay empty, but
                            // auth.valid must not keep tripping the invalid-auth
                            // preset after the CAPTCHA succeeds.
                            Challenge::Solved => {
                                data.auth_valid = true;
                                data.auth_error.clear();
                            }
                            Challenge::Verdict(mut v) => {
                                self.events.record(
                                    req,
                                    "armor",
                                    EvAction::Challenge,
                                    json!({"msg": format!("auth: {}", data.auth_error)}),
                                );
                                v.vars.push(("req_fp".into(), data.fp.var()));
                                apply_claim_headers(&mut v, &[], &data.strip_headers);
                                return *v;
                            }
                        }
                    }
                    "log_only" => {} // vars only — backend/rules see auth_valid=false
                    _ => {
                        self.events.record(
                            req,
                            "armor",
                            EvAction::Deny(401),
                            json!({"msg": format!("auth: {}", data.auth_error)}),
                        );
                        let mut v = Verdict::deny(
                            401,
                            &format!("policy: auth failed — {}", data.auth_error),
                        );
                        v.vars.push(("req_fp".into(), data.fp.var()));
                        // Always strip configured claim headers on deny so a
                        // client-supplied X-User-Id cannot ride a 401 response
                        // path if the proxy still forwards the request.
                        apply_claim_headers(&mut v, &[], &data.strip_headers);
                        return v;
                    }
                }
            }
            if data.path_rejected {
                self.events.record(
                    req,
                    "armor",
                    EvAction::Deny(400),
                    json!({"msg": "rejected path encoding"}),
                );
                let mut v = Verdict::deny(400, "policy: rejected path encoding");
                v.vars.push(("req_fp".into(), data.fp.var()));
                apply_claim_headers(&mut v, &[], &data.strip_headers);
                return v;
            }
            if data.unsupported_media {
                self.events.record(
                    req,
                    "armor",
                    EvAction::Deny(415),
                    json!({"msg": "unsupported media type"}),
                );
                let mut v = Verdict::deny(415, "policy: unsupported media type");
                v.vars.push(("req_fp".into(), data.fp.var()));
                apply_claim_headers(&mut v, &[], &data.strip_headers);
                return v;
            }
            if !data.schema_valid {
                self.events.record(
                    req,
                    "armor",
                    EvAction::Deny(400),
                    json!({"msg": format!("schema: {}", data.schema_errors)}),
                );
                let mut v = Verdict::deny(400, "policy: api schema validation failed");
                v.vars.push(("req_fp".into(), data.fp.var()));
                apply_claim_headers(&mut v, &[], &data.strip_headers);
                return v;
            }
            if data.profile_anomaly && data.profile_enforce {
                self.events.record(
                    req,
                    "armor",
                    EvAction::Deny(403),
                    json!({"msg": "profile anomaly"}),
                );
                let mut v = Verdict::deny(403, "policy: api profile anomaly");
                v.vars.push(("req_fp".into(), data.fp.var()));
                apply_claim_headers(&mut v, &[], &data.strip_headers);
                // For the list of anomalies.
                *armor = Some(data);
                return v;
            }
            strip_headers = data.strip_headers.clone();
            if data.auth_valid {
                claim_headers = data.claim_headers.clone();
            }
            Some(data)
        } else if rt.raw.req_fp.enabled
            || rt.raw.api_armor.req_fp_enabled
            || rt.raw.api_armor.enabled
        {
            // req_fp parity — fingerprint subfields populate for rules
            // even without the api_armor gate (independent feature flag).
            // is_req_fp_body_oversize parity: bodies over the cap skip
            // param extraction; enforce_max_body upgrades that to a 413.
            // Both child settings are inert unless the parent fingerprint
            // and body-parsing toggles are enabled — stale DB values must
            // not keep rejecting requests after parsing is turned off.
            use crate::modules::armor::fingerprint as fp;
            let cfg = &rt.raw.req_fp;
            let inspect_body = cfg.enabled && cfg.parse_body && !redirected;
            let body_len = crate::modules::request_body_len(req);
            let oversize = inspect_body && cfg.max_body_bytes > 0 && body_len > cfg.max_body_bytes;
            if oversize && cfg.enforce_max_body && fp::is_fp_body(req) {
                self.events.record(
                    req,
                    "req_fp",
                    EvAction::Deny(413),
                    json!({"msg": "body over req_fp_max_body_bytes"}),
                );
                let mut v = Verdict::deny(413, "policy: request body too large");
                v.vars
                    .push(("req_fp".into(), fp::compute(req, fp::Body::Skip).var()));
                return v;
            }
            let whole = inspect_body && !oversize && !req.body_truncated;
            let body = if whole { fp::Body::Parse } else { fp::Body::Skip };
            Some(ArmorData::fp_only(beside(req.body.len(), || fp::compute(req, body))))
        } else {
            None
        };
        let armor_data = &*armor;

        // 1.5b agent governance — opt-in per backend/listener. Authenticates
        //    the agent (Bearer / Web Bot Auth), then scope → agent policies
        //    → approval → budget through the shared corex-identity gate.
        //    A client-sent X-Corex-Principal never reaches upstream.
        if rt.raw.governance.enabled
            && !strip_headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case(corex_identity::assertion::HEADER))
        {
            strip_headers.push(corex_identity::assertion::HEADER.to_string());
        }
        let governed = !redirected && rt
            .raw
            .governance
            .http_governed(listener, crate::modules::armor::request_backend_id(req));
        let gov = if governed {
            use crate::modules::governance::Stage;
            let stage = Box::pin(self.governance.stage(
                &rt.raw,
                &rt.gov,
                rt.valkey.as_ref(),
                &self.jwks,
                &rt.lists,
                &rt.geoip,
                armor_data.as_ref(),
                &self.events,
                req,
                listener,
            ));
            match stage.await {
                Stage::Off => None,
                Stage::Deny(mut v) => {
                    apply_claim_headers(&mut v, &[], &strip_headers);
                    return v;
                }
                Stage::Pass(p) => Some(p),
            }
        } else {
            None
        };
        if let Some(g) = &gov {
            claim_headers.extend(g.set_headers.iter().cloned());
            skip_ratelimit |= g.skip_ratelimit;
        }
        let mut rate_who = gov.as_ref().map(|g| g.who()).unwrap_or_default();

        // 1.55 CrowdSec signal — LAPI/CTI lookup before risk + security rules.
        let crowdsec_hit = src_ip(req).map(|ip| self.crowdsec.lookup(ip));

        // 1.58 verified bots — risk and rules read bot.*.
        let bot_outcome = self.bot_verifier.evaluate(&rt.bots, &rt.lists, req).await;

        // 1.6 risk scoring — HAProxy order: geo/req_fp/armor → risk →
        //    security rules (rules can reference risk.*; risk rules
        //    read armor-derived fields).
        let mut ctx = crate::modules::rules::RuleCtx {
            lists: &rt.lists,
            geoip: &rt.geoip,
            armor: armor_data.as_ref(),
            risk: None,
            beacon_trusted,
            crowdsec: crowdsec_hit.as_ref(),
            bot: bot_outcome.as_ref(),
            gov: gov.as_ref().map(|g| &g.fields),
            logic: Default::default(),
        };

        // 1.59 business logic: before risk and security rules, so an
        //    `allow` rule cannot skip it.
        let plan = beside(req.body.len(), || rt.logic.plan(req, listener, self.bans.any_logic()))
            .filter(|_| !redirected);
        let wanted = Self::wanted(rt, req, listener, plan.as_ref(), armor_data.as_ref());
        let mut caller = self.logins.lookup(rt.valkey.as_ref(), wanted).await;
        rate_who.login = caller.user_key();
        // Only a blocking rule bans, so then there is nothing more to find.
        let held = plan
            .as_ref()
            .and_then(|p| rt.logic.banned(p, &ctx, &caller, |key| self.bans.is_banned_key(key)));
        let mut asks = match &plan {
            Some(plan) if held.is_none() => rt.logic.asks(plan, &ctx, &caller),
            _ => Vec::new(),
        };
        // One wait for a Valkey that does not answer is enough.
        let valkey = rt.valkey.as_ref().filter(|_| !caller.unknown);
        let looks = match &plan {
            Some(plan) if held.is_none() => rt.logic.looks(plan, &ctx, &caller),
            _ => Vec::new(),
        };
        (caller.counts, caller.unseen) = tokio::join!(
            self.tally.count(valkey, &asks),
            self.shown.unseen(rt.valkey.as_ref(), caller.unknown, &looks),
        );
        let hits = match (held, &plan) {
            (Some(held), _) => vec![held],
            (None, Some(plan)) => rt.logic.evaluate(plan, &ctx, &caller),
            (None, None) => Vec::new(),
        };
        ctx.logic = Logic::fields(&hits, &caller);
        for hit in hits {
            use crate::modules::logic::Action;
            let mut deny = match hit.rule.action {
                Action::Log => None,
                Action::Block => {
                    let mut v = Verdict::deny(
                        hit.rule.status as i32,
                        &format!("policy: business logic rule {}", hit.rule.name),
                    );
                    v.vars.push(("rule".into(), hit.rule.name.clone().into()));
                    Some(v)
                }
                Action::Challenge => match rt
                    .captcha
                    .challenge_verdict(req, hit.rule.id, "business_logic", &hit.rule.name, None)
                    .await
                {
                    Challenge::Solved => None,
                    Challenge::Verdict(v) => Some(*v),
                },
            };
            self.record_logic(req, listener, armor_data.as_ref(), &caller, &hit, deny.is_some());
            if let Some(ttl) = hit.rule.ban.filter(|_| hit.reason.earns_ban()) {
                if let Some(key) = hit.rule.ban_key(armor_data.as_ref(), &caller) {
                    self.ban_rate_key(rt, key, ttl);
                }
            }
            if let Some(v) = &mut deny {
                v.vars.extend(pp_vars.iter().cloned());
                if let Some(g) = &gov {
                    v.vars.extend(g.vars.iter().cloned());
                }
                if let Some(a) = &armor_data {
                    v.vars.push(("req_fp".into(), a.fp.var()));
                }
                apply_claim_headers(v, &[], &strip_headers);
            }
            if let Some(v) = deny {
                return v;
            }
        }
        if let Some(plan) = plan {
            let proofs = rt.logic.proofs(&plan, armor_data.as_ref(), &caller);
            let counts_responses = rt.raw.rate_limits.iter().any(|c| {
                c.limit_type == crate::config::LimitType::ResponseCode
                    && c.rate_key == "login"
                    && rl_in_scope(c, listener, req)
            });
            let user_key = rate_who.login.clone().filter(|_| counts_responses);
            asks.retain(|ask| ask.denied.is_some());
            let has_session =
                || rt.logic.cookies().iter().any(|c| !crate::modules::params::cookie_values(req, c).is_empty());
            let learn = (!plan.attempts.is_empty() || has_session()).then(|| rt.logic.learn(&plan)).flatten();
            if self.logins.expect(Rid::of(req), Pending { attempts: plan.attempts, proofs, asks, learn, user_key }) {
                self.events.uids.keep(req);
            }
        }

        let risk_outcome = if rt.risk.enabled() {
            Some(rt.risk.compute(req, &ctx, listener))
        } else {
            None
        };
        ctx.risk = risk_outcome.as_ref();
        // txn.risk.* were visible to the log line even on denies — every
        // post-risk verdict carries them; cxid rides along from 1.2.
        let attach_risk = |mut v: Verdict| {
            v.vars.reserve(VARS);
            v.vars.extend(pp_vars.iter().cloned());
            push_scores(&mut v.vars, beacon_trusted, risk_outcome.as_ref(), bot_outcome.as_ref());
            if let Some(g) = &gov {
                v.vars.extend(g.vars.iter().cloned());
            }
            // req_fp → `$xngin_req_fp` log field. Emitted at request
            // phase — the fingerprint carries no response data, so the
            // response-phase recompute was dropped with it.
            if let Some(a) = &armor_data {
                v.vars.push(("req_fp".into(), a.fp.var()));
            }
            echo_routing(&mut v.vars, req);
            v
        };

        // 2. security rules (first-match-wins, priority order) — emitted
        //    before rate limits today, so skip_* flags gate stage 3.
        // no_log suppresses the entire engine-side request line — carried to
        // the log pipeline as a verdict var, whatever the answer will be.
        let mut no_log = false;
        let mut logged = |rule: &SecurityRuleCfg| {
            no_log |= rule.no_log;
            self.record_logged_rule(req, rule);
        };
        let matched = RuleEngine::evaluate_compiled(&rt.rules, listener, req, &ctx, &mut logged);
        no_log |= matched.as_ref().is_some_and(|(rule, _)| rule.no_log);
        let attach_risk = |mut v: Verdict| {
            if no_log {
                keep_out_of_log(&mut v);
            }
            attach_risk(v)
        };
        // Nor is what the WAF makes of the response a reason to refuse it.
        let past_waf = || {
            if let Some(id) = Rid::of(req).filter(|_| rt.waf.configured()) {
                self.past_waf.insert(id, ());
            }
        };
        if let Some((rule, hit)) = matched {
            let record = |action: EvAction, msg: Arguments| self.record_rule(req, rule, action, msg);
            match hit {
                RuleHit::Block(status, name) => {
                    record(EvAction::Deny(status), format_args!("{name}"));
                    let mut v = Verdict::deny(status as i32, &format!("policy: rule {name}"));
                    v.vars.push(("rule".into(), name.into()));
                    return attach_risk(self.count_stopped(
                        req, rt, listener, Hit::Rule, armor_data.as_ref(), &rate_who, v,
                    ));
                }
                RuleHit::Redirect(url, code) => {
                    record(EvAction::Redirect, format_args!("rule '{}' redirect to {url}", rule.name));
                    return attach_risk(Verdict {
                        action: "redirect".into(),
                        status: Some(code as i32),
                        location: Some(url),
                        ..Default::default()
                    });
                }
                RuleHit::CustomResponse(status, ct, body) => {
                    record(EvAction::Deny(status), format_args!("rule '{}' custom response", rule.name));
                    let v = Verdict {
                        action: "deny".into(),
                        status: Some(status as i32),
                        content_type: Some(ct),
                        body: Some(body.into_bytes()),
                        ..Default::default()
                    };
                    // Others are no refusal, but say a maintenance page.
                    if !(400..500).contains(&status) {
                        return attach_risk(v);
                    }
                    return attach_risk(self.count_stopped(
                        req, rt, listener, Hit::Rule, armor_data.as_ref(), &rate_who, v,
                    ));
                }
                RuleHit::Challenge => {
                    // rule.redirect_url backs both redirect+challenge.
                    let url_override = rule.action_params.get("url").and_then(|v| v.as_str());
                    let mode = ChallengeMode::from_param(
                        rule.action_params.get("mode").and_then(|v| v.as_str()),
                    );
                    match rt
                        .captcha
                        .challenge_verdict_mode(
                            req,
                            rule.id,
                            "security",
                            &rule.name,
                            url_override,
                            mode,
                        )
                        .await
                    {
                        // Who solved it is a person, and still has to keep to
                        // the rate limits and get past the WAF.
                        Challenge::Solved => {}
                        Challenge::Verdict(v) => {
                            record(EvAction::Challenge, format_args!("rule '{}' challenge", rule.name));
                            return attach_risk(*v);
                        }
                    }
                }
                RuleHit::Allow => {
                    record(EvAction::Allow, format_args!("rule '{}' allow", rule.name));
                    past_waf();
                    let mut v = Verdict::allow();
                    apply_claim_headers(&mut v, &claim_headers, &strip_headers);
                    return attach_risk(v);
                }
                RuleHit::Skip {
                    ratelimit,
                    waf,
                    all,
                } => {
                    if all {
                        record(EvAction::Allow, format_args!("rule '{}' skip_all", rule.name));
                        past_waf();
                        let mut v = Verdict::allow();
                        apply_claim_headers(&mut v, &claim_headers, &strip_headers);
                        return attach_risk(v);
                    }
                    skip_ratelimit |= ratelimit;
                    skip_waf |= waf;
                    if waf {
                        past_waf();
                    }
                }
                RuleHit::Log => {}
            }
        }

        // 3. rate limits — sliding-window parity for stick-table
        //    counters. Deny checks run in priority order; `allow`
        //    exempts from all remaining limits but those on hits.
        //    Strict Valkey checks stay sequential so earlier exemptions /
        //    bans / blocks do not charge later counters.
        let mut exempt = skip_ratelimit;
        for (cfg, runtime_limit) in rt.raw.rate_limits.iter().zip(&rt.rate_limits) {
            let on_hits = cfg.limit_type.counts_hits();
            if (exempt && !on_hits) || !rl_in_scope(cfg, listener, req) {
                continue;
            }
            let key = Self::rate_key(cfg, req, rt, armor_data.as_ref(), &rate_who);
            if key.is_empty() {
                continue;
            }
            if let Some(gate) = &runtime_limit.advanced_gate {
                if !gate.eval(req, &ctx, false) {
                    continue;
                }
            }
            // Nothing to count if every request is exempt.
            if !on_hits && cfg.action == "allow" && cfg.events.saturating_add(cfg.burst) == 0 {
                exempt = true;
                continue;
            }
            // Post-trip ban check (sc_get_gpc0(2) gt 0 parity) — scoped
            // per rule and skipped for non-enforcing actions.
            let banned = !matches!(cfg.action.as_str(), "allow" | "log")
                && self.bans.any_key()
                && self.bans.is_banned_key(&rate_ban_key(cfg, &key));
            let over = if banned {
                Some(Over::Banned)
            } else {
                let limit = cfg.events.saturating_add(cfg.burst);
                match cfg.limit_type {
                    LimitType::Basic | LimitType::Advanced => match self
                        .rate_check_decision(
                            rt,
                            Ns::Req,
                            &cfg.name,
                            &key,
                            cfg.window_secs,
                            cfg.events,
                            limit,
                            cfg.consistency,
                            cfg.algorithm,
                        )
                        .await
                    {
                        RateDecision::Pass => None,
                        RateDecision::Trip { retry_after_secs } => Some(Over::Tripped { retry_after_secs }),
                    },
                    // Counted on http-response.
                    LimitType::ResponseCode => self
                        .rate_tripped_after(
                            rt,
                            Ns::RespCode,
                            &cfg.name,
                            &key,
                            cfg.window_secs,
                            cfg.events,
                            limit,
                            cfg.consistency,
                            cfg.algorithm,
                        )
                        .await
                        .map(|retry_after_secs| Over::Tripped { retry_after_secs }),
                    // Checked after the WAF, by check_hit_rate_limits.
                    LimitType::Waf | LimitType::SecurityRule | LimitType::WafOrSecurityRule => None,
                }
            };
            let Some(over) = over else { continue };
            match self.over_limit(rt, req, listener, cfg, &key, over, no_log).await {
                OverLimit::Pass => {}
                OverLimit::Exempt => exempt = true,
                OverLimit::Challenge(v) => return attach_risk(*v),
                OverLimit::Deny(v) => return *v,
            }
        }

        // 4. API Armor — phase 2 (reused crates, schema/profile lookup).

        // 5. WAF — per-listener profile via waf_profile var. An allow
        //    verdict still carries score/rules vars we forward to the
        //    engine's log line ($xngin_waf_* parity). WAF-deny outcomes
        //    feed the `waf`-type rate-limit and profile rate counters
        //    (sc-inc-gpc0/gpc1-on-coraza.action=deny parity).
        if !skip_waf {
            // Angie passes long bodies on where a rule can skip the WAF. This
            // request is not one of those.
            if req.body_truncated && rt.waf_bypass.on(listener) && rt.waf.body_prefix(req).is_none() {
                self.events.record(
                    req,
                    "policy",
                    EvAction::Deny(413),
                    json!({"msg": "request body too long to check"}),
                );
                return attach_risk(Verdict::deny(413, "policy: request body too large"));
            }
            let mut v = match self.waf_verdict(rt, req).await {
                Ok(v) => v,
                Err(unchecked) => return attach_risk(*unchecked),
            };
            if v.action != "allow" {
                v = self.waf_denied(rt, req, v).await;
                if v.action == "deny" {
                    return attach_risk(self.count_stopped(
                        req, rt, listener, Hit::Waf, armor_data.as_ref(), &rate_who, v,
                    ));
                }
                // A challenge or a redirect counts, but starts no block: who
                // can still solve the challenge has to get to see it.
                let stopped = v.action != "allow";
                // Not for who solved the challenge: the limit would refuse
                // what the challenge just let through.
                if stopped || *rt.waf.on_match(req) == OnMatch::Log {
                    self.count_hit(req, rt, listener, Hit::Waf, None, armor_data.as_ref(), &rate_who);
                }
                if stopped {
                    return attach_risk(v);
                }
            }
            // WAF allowed — but a rate limit on hits may still deny.
            if let Some(v) = self
                .check_hit_rate_limits(req, rt, listener, armor_data.as_ref(), &rate_who, true)
                .await
            {
                return attach_risk(v);
            }
            // Carry WAF vars/score through on allow — the final verdict
            // below merges them so $xngin_waf_rules/score stay visible.
            let mut out = v;
            out.vars.push(("policy_agent".into(), "1".into()));
            apply_claim_headers(&mut out, &claim_headers, &strip_headers);
            debug!("allow: {}", req.get("uri").unwrap_or(""));
            return attach_risk(out);
        }
        if let Some(v) = self
            .check_hit_rate_limits(req, rt, listener, armor_data.as_ref(), &rate_who, false)
            .await
        {
            return attach_risk(v);
        }

        // 6. risk scoring → surfaced as a var (risk_score.lua parity).
        //    phase 2: port risk_rules_data.lua evaluation.
        let mut v = Verdict { vars: Vec::with_capacity(2 * VARS), ..Verdict::allow() };
        v.vars.push(("policy_agent".into(), "1".into()));
        apply_claim_headers(&mut v, &claim_headers, &strip_headers);
        debug!("allow: {}", req.get("uri").unwrap_or(""));
        attach_risk(v)
    }
    /// Whether every limit that a WAF hit counts for goes by the address.
    fn waf_hits_count_by_address(rt: &RuntimeBundle, listener: Option<i64>, req: &Request) -> bool {
        let by_address = |key: &str| matches!(key, "" | "src" | "ip" | "src_ip" | "src-ip");
        let profile = var_of(req, "waf_profile").map(|v| v.to_string()).or_else(|| rt.waf.default_profile());
        let own = profile.and_then(|p| rt.raw.waf_profiles.get(&p)?.rate_limit.as_ref());
        own.is_none_or(|l| by_address(&l.key))
            && rt.raw.rate_limits.iter().all(|cfg| {
                !cfg.limit_type.counts_waf_hits() || !rl_in_scope(cfg, listener, req) || by_address(&cfg.rate_key)
            })
    }

    /// Counts a request that is stopped with `v`. Nobody answers it if the
    /// kernel drops the client from now on.
    #[allow(clippy::too_many_arguments)]
    fn count_stopped(
        &self,
        req: &Request,
        rt: &RuntimeBundle,
        listener: Option<i64>,
        hit: Hit,
        armor: Option<&ArmorData>,
        who: &RateWho,
        v: Verdict,
    ) -> Verdict {
        let status = v.status.and_then(|s| u16::try_from(s).ok()).unwrap_or(403);
        if !self.count_hit(req, rt, listener, hit, Some(status), armor, who) {
            return v;
        }
        Verdict {
            action: "deny".into(),
            status: Some(NO_ANSWER),
            body: None,
            content_type: None,
            location: None,
            ..v
        }
    }

    /// Feed the rate limits on hits and the per-profile WafRule rate with a
    /// request that the WAF or a security rule refuses with the status
    /// `stopped`, or with None if the WAF answers it with a challenge or a
    /// redirect, or lets it through with its `log` action. Who gets over a limit
    /// with a refused request is blocked right away: it may never send one that
    /// gets as far as the check of these limits. True if the kernel drops the
    /// client.
    #[allow(clippy::too_many_arguments)]
    fn count_hit(
        &self,
        req: &Request,
        rt: &RuntimeBundle,
        listener: Option<i64>,
        hit: Hit,
        stopped: Option<u16>,
        armor: Option<&ArmorData>,
        who: &RateWho,
    ) -> bool {
        let mut dropped = false;
        for cfg in &rt.raw.rate_limits {
            let counts = match hit {
                Hit::Waf => cfg.limit_type.counts_waf_hits(),
                Hit::Rule => cfg.limit_type.counts_rule_blocks(),
            };
            if !counts || !rl_in_scope(cfg, listener, req) {
                continue;
            }
            let key = Self::rate_key(cfg, req, rt, armor, who);
            let n = cfg.hit_numbers();
            self.rate_hit_event(
                rt,
                Ns::WafEvents,
                &cfg.name,
                &key,
                n.window_secs,
                n.events,
                n.limit,
                cfg.consistency,
                cfg.algorithm,
            );
            if let Some(status) = stopped.filter(|_| !key.is_empty()) {
                dropped |= self.block_after_hit(rt, req, cfg, &key, status);
            }
        }
        if hit == Hit::Rule {
            return dropped;
        }
        // Per-profile WafRule rate limit (gpc1 parity) — counter lives
        // under the profile name the engine selected.
        if let Some(profile) = var_of(req, "waf_profile")
            .map(|v| v.to_string())
            .or_else(|| rt.waf.default_profile())
        {
            if let Some(wr) = rt
                .raw
                .waf_profiles
                .get(&profile)
                .and_then(|p| p.rate_limit.as_ref())
            {
                let key = Self::waf_rate_key(&wr.key, wr.header.as_deref(), req, rt, armor, who);
                let rule = format!("profile:{profile}");
                self.rate_hit_event(
                    rt,
                    Ns::WafEvents,
                    &rule,
                    &key,
                    wr.window_secs,
                    wr.events,
                    wr.events,
                    wr.consistency,
                    wr.algorithm,
                );
                let ban_key = format!("waf_rlb:{profile}:{key}");
                if stopped.is_some()
                    && !key.is_empty()
                    && wr.duration_secs > 0
                    && !self.bans.is_banned_key(&ban_key)
                    && self
                        .rate_tripped_so_far(
                            rt,
                            &rule,
                            &key,
                            wr.window_secs,
                            wr.events,
                            wr.events,
                            wr.consistency,
                            wr.algorithm,
                        )
                        .is_some()
                {
                    let ttl = Duration::from_secs(wr.duration_secs);
                    self.ban_rate_key(rt, ban_key, ttl);
                    self.mirror_rate_ban(&wr.key, &wr.action, req, ttl);
                }
            }
        }
        dropped
    }

    /// Whether hits are over a limit, as far as this agent knows without
    /// asking: nothing may wait here.
    #[allow(clippy::too_many_arguments)]
    fn rate_tripped_so_far(
        &self,
        rt: &RuntimeBundle,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        consistency: crate::config::RateConsistency,
        algorithm: crate::config::RateAlgorithm,
    ) -> Option<u64> {
        let shared = rt.shared.as_ref().filter(|_| consistency == crate::config::RateConsistency::Strict);
        shared
            .and_then(|s| s.rate_trip(Ns::WafEvents, rule, key, window_secs, events, limit, algorithm))
            .or_else(|| self.rate_tripped_here(Ns::WafEvents, rule, key, window_secs, events, limit, algorithm))
    }

    /// Starts the block of a limit on hits if the client is over it with this
    /// request, which is stopped with `status` anyway. True if the kernel drops
    /// the client.
    fn block_after_hit(&self, rt: &RuntimeBundle, req: &Request, cfg: &RateLimitCfg, key: &str, status: u16) -> bool {
        let action = cfg.action.as_str();
        if action == "allow" {
            return false;
        }
        let n = cfg.hit_numbers();
        let ban_key = rate_ban_key(cfg, key);
        if action != "log" {
            if n.ban_secs == 0 {
                return false;
            }
            // Another agent may have made the ban, and the kernel here does not
            // know it.
            if let Some(left) = self.bans.remaining_key_secs(&ban_key) {
                let left = Duration::from_secs(u64::from(left).max(1));
                self.mirror_rate_ban(&cfg.rate_key, action, req, left);
                return self.drop_in_kernel(cfg, req, left);
            }
        }
        let Some(retry_after_secs) = self.rate_tripped_so_far(
            rt,
            &cfg.name,
            key,
            n.window_secs,
            n.events,
            n.limit,
            cfg.consistency,
            cfg.algorithm,
        ) else {
            return false;
        };
        let (kind, name) = (hit_limit_kind(cfg), &cfg.name);
        if action == "log" {
            self.events.record(req, "ratelimit", EvAction::Allow, json!({"msg": format!("{kind} '{name}' tripped (log)")}));
            return false;
        }
        let ttl = Duration::from_secs(n.ban_secs);
        self.ban_rate_key(rt, ban_key, ttl);
        self.mirror_rate_ban(&cfg.rate_key, action, req, ttl);
        let dropped = self.drop_in_kernel(cfg, req, ttl);
        // A challenge is logged with the request that gets it.
        if cfg.log && action != "challenge" {
            let mut detail = json!({
                "msg": format!("{kind} '{name}' tripped"),
                "window_secs": n.window_secs,
                "retry_after_secs": retry_after_secs,
            });
            if dropped {
                detail["dropped_for_secs"] = n.ban_secs.into();
            }
            let status = if dropped { NO_ANSWER as u16 } else { status };
            self.events.record(req, "ratelimit", EvAction::Deny(status), detail);
        }
        dropped
    }

    /// What a rate limit does with a request that is over it. Boxed, as few
    /// requests are.
    #[allow(clippy::too_many_arguments)]
    fn over_limit<'a>(
        &'a self,
        rt: &'a RuntimeBundle,
        req: &'a Request,
        listener: Option<i64>,
        cfg: &'a RateLimitCfg,
        key: &'a str,
        over: Over,
        no_log: bool,
    ) -> Answer<'a, OverLimit> {
        boxed(move || async move {
            let (kind, window_secs, ban_secs, own_status) = match cfg.limit_type {
                LimitType::Basic | LimitType::Advanced => ("rate limit", cfg.window_secs, cfg.duration_secs, 429),
                LimitType::ResponseCode => ("response-code rate limit", cfg.window_secs, cfg.duration_secs, 429),
                LimitType::Waf | LimitType::SecurityRule | LimitType::WafOrSecurityRule => {
                    let n = cfg.hit_numbers();
                    (hit_limit_kind(cfg), n.window_secs, n.ban_secs, 403)
                }
            };
            let name = &cfg.name;
            let ban = |secs: u64| {
                if secs > 0 && matches!(over, Over::Tripped { .. }) {
                    self.ban_rate_key(rt, rate_ban_key(cfg, key), Duration::from_secs(secs));
                }
            };
            match cfg.action.as_str() {
                "allow" => OverLimit::Exempt,
                "log" => {
                    self.events.record(req, "ratelimit", EvAction::Allow, json!({"msg": format!("{kind} '{name}' tripped (log)")}));
                    OverLimit::Pass
                }
                // Until the ban is over, who has not solved it is asked again.
                "challenge" => match rt.captcha.challenge_verdict(req, cfg.id, "rate_limit", name, None).await {
                    // Only this limit is settled.
                    Challenge::Solved => OverLimit::Pass,
                    Challenge::Verdict(mut v) => {
                        if cfg.log {
                            self.events.record(req, "ratelimit", EvAction::Challenge, json!({"msg": format!("{kind} '{name}' challenge")}));
                        }
                        if cfg.no_log {
                            keep_out_of_log(&mut v);
                        }
                        ban(ban_secs);
                        OverLimit::Challenge(v)
                    }
                },
                // block | tarpit — both deny and apply the post-trip ban; tarpit
                // first holds this stream open for TARPIT_DELAY, or leaves the
                // client to the kernel.
                _ => {
                    let (left, for_secs, mut detail) = match over {
                        Over::Banned => {
                            let left = self.bans.remaining_key_secs(&rate_ban_key(cfg, key)).map(u64::from);
                            // Unknown in its last second.
                            (left, left.unwrap_or(1), json!({"msg": format!("{kind} '{name}' ban")}))
                        }
                        Over::Tripped { retry_after_secs } => {
                            ban(if cfg.action == "tarpit" { ban_secs.max(1) } else { ban_secs });
                            self.mirror_rate_ban(&cfg.rate_key, &cfg.action, req, Duration::from_secs(ban_secs));
                            (Some(retry_after_secs), ban_secs, json!({
                                "msg": format!("{kind} '{name}' tripped"),
                                "window_secs": window_secs,
                                "retry_after_secs": retry_after_secs,
                            }))
                        }
                    };
                    // Also for a ban that is known already: another agent, or
                    // this one before a restart, may have made it.
                    let dropped = ban_secs > 0 && self.drop_in_kernel(cfg, req, Duration::from_secs(for_secs));
                    let status = if dropped { NO_ANSWER as u16 } else { cfg.response_code.unwrap_or(own_status) };
                    if cfg.log {
                        if dropped {
                            detail["dropped_for_secs"] = for_secs.into();
                        }
                        self.events.record(req, "ratelimit", EvAction::Deny(status), detail);
                    }
                    let v = Verdict::deny(status as i32, &format!("policy: {kind} {name}"));
                    if dropped {
                        // Not kept by Angie: there is hardly a next request, and
                        // one after the ban was lifted must get through.
                        return OverLimit::Deny(Box::new(maybe_cache_rate_deny(v, false, None, no_log || cfg.no_log)));
                    }
                    // A kept verdict would answer the next requests at once, and
                    // they have to wait as well. In a flood, that is what we want.
                    let held = self.tarpit_delay_if(&cfg.action).await;
                    let ttl = left.filter(|_| !held);
                    let whole = refuses_all_of_client(rt, listener, cfg);
                    OverLimit::Deny(Box::new(maybe_cache_rate_deny(v, whole, ttl, no_log || cfg.no_log)))
                }
            }
        })
    }

    /// Deny checks after the WAF: rate limits on hits + the profile's
    /// WafRule rate, for requests that nothing stopped. With `waf` off, a rule
    /// let the request skip the WAF, and so also what only counts its hits.
    async fn check_hit_rate_limits(
        &self,
        req: &Request,
        rt: &RuntimeBundle,
        listener: Option<i64>,
        armor: Option<&ArmorData>,
        who: &RateWho,
        waf: bool,
    ) -> Option<Verdict> {
        for cfg in &rt.raw.rate_limits {
            let counts = cfg.limit_type.counts_rule_blocks() || (waf && cfg.limit_type == LimitType::Waf);
            if !counts || !rl_in_scope(cfg, listener, req) {
                continue;
            }
            let key = Self::rate_key(cfg, req, rt, armor, who);
            if key.is_empty() {
                continue;
            }
            let n = cfg.hit_numbers();
            if let Some(retry_after_secs) = self
                .rate_tripped_after(
                    rt,
                    Ns::WafEvents,
                    &cfg.name,
                    &key,
                    n.window_secs,
                    n.events,
                    n.limit,
                    cfg.consistency,
                    cfg.algorithm,
                )
                .await
            {
                let over = Over::Tripped { retry_after_secs };
                match self.over_limit(rt, req, listener, cfg, &key, over, false).await {
                    OverLimit::Pass => {}
                    OverLimit::Exempt => break,
                    OverLimit::Challenge(v) | OverLimit::Deny(v) => return Some(*v),
                }
            }
        }
        if !waf {
            return None;
        }
        // Profile-level WafRule rate (deny_status 429 when
        // rate_action=block, else 403 — the old emit's quirk).
        if let Some(profile) = var_of(req, "waf_profile")
            .map(|v| v.to_string())
            .or_else(|| rt.waf.default_profile())
        {
            if let Some(wr) = rt
                .raw
                .waf_profiles
                .get(&profile)
                .and_then(|p| p.rate_limit.as_ref())
            {
                let key = Self::waf_rate_key(&wr.key, wr.header.as_deref(), req, rt, armor, who);
                if !key.is_empty() {
                    let ban_key = format!("waf_rlb:{profile}:{key}");
                    let banned = self.bans.is_banned_key(&ban_key);
                    let retry_after = if banned {
                        None
                    } else {
                        self.rate_tripped_after(
                            rt,
                            Ns::WafEvents,
                            &format!("profile:{profile}"),
                            &key,
                            wr.window_secs,
                            wr.events,
                            wr.events,
                            wr.consistency,
                            wr.algorithm,
                        )
                        .await
                    };
                    let tripped = retry_after.is_some();
                    if banned || tripped {
                        if tripped && wr.duration_secs > 0 {
                            self.ban_rate_key(
                                rt,
                                ban_key.clone(),
                                Duration::from_secs(wr.duration_secs),
                            );
                            self.mirror_rate_ban(
                                &wr.key,
                                &wr.action,
                                req,
                                Duration::from_secs(wr.duration_secs),
                            );
                        }
                        if wr.action == "challenge" {
                            match rt
                                .captcha
                                .challenge_verdict(req, 0, "waf_rate", &profile, None)
                                .await
                            {
                                Challenge::Solved => return None,
                                Challenge::Verdict(v) => {
                                    self.events.record(
                                        req,
                                        "ratelimit",
                                        EvAction::Challenge,
                                        json!({"msg": format!("waf rule rate limit '{profile}' challenge")}),
                                    );
                                    return Some(*v);
                                }
                            }
                        }
                        let status: i32 = if wr.action == "block" { 429 } else { 403 };
                        self.events.record(
                            req,
                            "ratelimit",
                            EvAction::Deny(status as u16),
                            json!({"msg": format!("waf rule rate limit '{profile}' tripped")}),
                        );
                        // Profile WAF rates often key off headers — only
                        // cache when the profile key is IP-scoped.
                        let v = Verdict::deny(status, &format!("policy: waf rule rate {profile}"));
                        let exempt = rt.waf_bypass.on(listener) || client_may_be_exempt(rt, listener);
                        if !exempt && matches!(wr.key.as_str(), "" | "src" | "ip" | "src_ip" | "src-ip") {
                            let remaining = self
                                .bans
                                .remaining_key_secs(&ban_key)
                                .map(|s| s as u64)
                                .or(retry_after);
                            if let Some(secs) = remaining.filter(|&s| s > 0) {
                                return Some(make_cacheable(
                                    v,
                                    (secs as u32).clamp(1, VERDICT_CACHE_TTL_CAP_SECS),
                                ));
                            }
                        }
                        return Some(v);
                    }
                }
            }
        }
        None
    }

    /// What a rule did with a request or response. `msg` has to name the rule:
    /// nothing else in the event does.
    fn record_rule(&self, req: &Request, rule: &SecurityRuleCfg, action: EvAction, msg: Arguments) {
        if rule.log {
            self.events.record(req, "rules", action, json!({"msg": msg.to_string()}));
        }
    }

    /// The match of a rule that does nothing else. It is what the rule is for,
    /// so its "Log Action" switch does not turn it off.
    fn record_logged_rule(&self, req: &Request, rule: &SecurityRuleCfg) {
        let msg = format!("rule '{}' matched (log)", rule.name);
        self.events.record(req, "rules", EvAction::Allow, json!({"msg": msg}));
    }

    /// Log what the WAF said about a request or a held response, with the
    /// rules that it is for.
    fn record_waf(&self, req: &Request, action: EvAction, v: &mut Verdict) {
        let waf::Denial { rule_id, reason, rules, score, noticed } = waf::take_denial(v).unwrap_or_default();
        let unnamed = match req.msg == "http-response" {
            true => "waf response intervention",
            false => "waf intervention",
        };
        let reason = reason.as_deref().or(v.reason.as_deref()).unwrap_or(unnamed);
        let first = rules.first();
        let mut matched: Vec<&str> = rules.iter().map(|r| r.rule_id.as_str()).collect();
        if !rule_id.is_empty() && !matched.contains(&rule_id.as_str()) {
            matched.push(&rule_id);
        }
        let detail = json!({
            "msg": first.and_then(|r| r.msg.as_deref()).unwrap_or(reason),
            "reason": reason,
            "rule_id": matched.first().unwrap_or(&""),
            "severity": first.and_then(|r| r.severity.as_deref()),
            "matched_rules": matched.join(","),
            // For which policy it was.
            "profile": v.vars.iter().find(|(k, _)| k == "waf_profile").map(|(_, p)| p.to_string())
                // One that is missing is not in the answer.
                .or_else(|| var_of(req, "waf_profile").map(|p| p.to_string())),
            "rules": rules,
            "score": score.map(|(score, _)| score),
            "threshold": score.map(|(_, from)| from),
            "noticed": noticed,
        });
        self.events.record(req, "waf", action, detail);
    }

    /// What becomes of a request or a held response that the WAF denies with
    /// `v`: the action of its WAF rule decides. After an allow, the checks
    /// that follow the WAF still run. Boxed, as few requests get here and the
    /// others should not carry the state for it.
    fn waf_denied<'a>(
        &'a self,
        rt: &'a RuntimeBundle,
        req: &'a Request,
        mut v: Verdict,
    ) -> Answer<'a, Verdict> {
        Box::pin(async move {
            // And not the WAF itself, as it failed or did not see all of it.
            let by_a_rule = v.action == "deny" && v.vars.iter().any(|(k, _)| k == "waf_rules");
            match rt.waf.on_match(req) {
                OnMatch::Allow | OnMatch::Log => {
                    self.record_waf(req, EvAction::Allow, &mut v);
                    waf::let_through(v)
                }
                OnMatch::Redirect(url) if by_a_rule => {
                    self.record_waf(req, EvAction::Redirect, &mut v);
                    waf::set_waf_action(&mut v, "redirect");
                    Verdict {
                        action: "redirect".into(),
                        status: Some(302),
                        location: Some(url.clone()),
                        ..v
                    }
                }
                // Not for a page that gives something away: that the visitor is
                // no robot does not make it any better.
                OnMatch::Challenge { rule_id, rule_name, url }
                    if by_a_rule && req.msg != "http-response" =>
                {
                    match rt
                        .captcha
                        .challenge_verdict(req, *rule_id, "waf", rule_name, url.as_deref())
                        .await
                    {
                        Challenge::Solved => {
                            self.record_waf(req, EvAction::Allow, &mut v);
                            waf::let_through(v)
                        }
                        Challenge::Verdict(mut page) => {
                            self.record_waf(req, EvAction::Challenge, &mut v);
                            waf::set_waf_action(&mut v, "challenge");
                            page.reason = v.reason;
                            page.score = v.score;
                            page.vars.append(&mut v.vars);
                            *page
                        }
                    }
                }
                _ => {
                    self.record_waf(req, waf_action_of(&v), &mut v);
                    v
                }
            }
        })
    }

    /// The WAF's answer, once it has a place for a large body. `Err` is the
    /// answer when it had none in time and rules could have denied the request.
    async fn waf_verdict(&self, rt: &RuntimeBundle, req: &Request) -> Result<Verdict, Box<Verdict>> {
        let task = rt.waf.task(req);
        let wait = if task.denies { heavy::PATIENCE } else { heavy::BRIEF };
        if let Some(mut v) = self.heavy.run(task.bytes, wait, || rt.waf.evaluate(req)).await {
            // Nobody else hears of it, as it is no denial.
            if waf::is_waived(&v) {
                self.record_waf(req, EvAction::Allow, &mut v);
            }
            return Ok(v);
        }
        let why = "too many large bodies at once: not checked";
        let action = if task.denies { EvAction::Deny(503) } else { EvAction::Allow };
        let profile = var_of(req, "waf_profile").map(|p| p.to_string());
        self.events.record(req, "waf", action, json!({"msg": why, "profile": profile}));
        if task.denies {
            return Err(Box::new(Verdict::deny(503, &format!("waf: {why}"))));
        }
        Ok(rt.waf.undone(req, why))
    }

    /// `http-response` pipeline — response-phase rules, then WAF
    /// phases 3+4 (CRS RESPONSE-9xx). An intervention discards the
    /// held response at the edge.
    /// Leak-watch on a held response (`xngin_response on`): the decoded
    /// body up to `max_decoded`. A hit is logged, and denied under
    /// `action: deny`. A body the scan could not decode passes.
    fn leak_watch_held(
        &self,
        rt: &RuntimeBundle,
        req: &Request,
        listener: Option<i64>,
    ) -> Option<Verdict> {
        let lw = &rt.leak_watch;
        if !lw.in_scope(listener) || req.body.is_empty() {
            return None;
        }
        let (body, capped) = req.decoded_prefix(lw.max_decoded).ok()?;
        let inc = |c: &std::sync::atomic::AtomicU64| {
            c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        };
        inc(&self.taps.held_scanned);
        let (hit, scan) = lw.scan_all(&body);
        let hit = hit?;
        inc(&self.taps.held_leak_hits);
        let status = crate::modules::request_u64(req, "status").and_then(|s| u16::try_from(s).ok());
        let encoding = req
            .headers
            .get("content-encoding")
            .map(|v| v.join(","))
            .unwrap_or_default();
        let truncated = capped || scan.cut || req.body_truncated;
        let detail = crate::modules::tap::leak_detail(&hit, "held", status, &encoding, truncated);
        match lw.action {
            crate::modules::leak_watch::LeakAction::Log => {
                self.events
                    .record(req, "leak_watch", EvAction::Allow, detail);
                None
            }
            crate::modules::leak_watch::LeakAction::Deny(code) => {
                inc(&self.taps.held_leak_denies);
                self.events
                    .record(req, "leak_watch", EvAction::Deny(code), detail);
                Some(Verdict::deny(code as i32, "policy: leak"))
            }
        }
    }

    async fn handle_response(&self, rt: &RuntimeBundle, req: &Request) -> Verdict {
        let mut no_log = false;
        let mut v = self.response_verdict(rt, req, &mut no_log).await;
        if no_log {
            keep_out_of_log(&mut v);
        }
        v
    }

    /// `no_log` becomes true if a matching rule keeps the request out of the log.
    async fn response_verdict(&self, rt: &RuntimeBundle, req: &Request, no_log: &mut bool) -> Verdict {
        let listener = Self::listener_id(req);
        let mut resp_who = self.governance.response_who(req);
        resp_who.login = self.settle_logic(rt, req).await;
        self.governance.settle(rt.valkey.as_ref(), req);

        // Feed response_code rate-limit counters — http-after-response
        // sc-inc-gpc0(3) parity: count matching upstream statuses so
        // the request-time deny check trips on later requests.
        if let Some(status) = crate::modules::request_u64(req, "status") {
            for cfg in &rt.raw.rate_limits {
                if cfg.limit_type != crate::config::LimitType::ResponseCode
                    || !rl_in_scope(cfg, listener, req)
                {
                    continue;
                }
                if status == u64::from(cfg.match_status_code.unwrap_or(404)) {
                    let key = Self::rate_key(cfg, req, rt, None, &resp_who);
                    self.rate_hit_event(
                        rt,
                        Ns::RespCode,
                        &cfg.name,
                        &key,
                        cfg.window_secs,
                        cfg.events,
                        cfg.events.saturating_add(cfg.burst),
                        cfg.consistency,
                        cfg.algorithm,
                    );
                }
            }
        }

        // Response-phase security rules (http.response.* fields).
        // Skip Valkey beacon_trusted when no in-scope response rule needs it;
        // prefer local page_protect trust, then the request-phase var.
        let needs_beacon =
            RuleEngine::response_rules_need_beacon_trusted(&rt.rules, listener);
        let beacon_trusted = if !needs_beacon {
            false
        } else if rt.page_protect.is_trusted(req) {
            true
        } else if let Some(v) = req.get("beacon_trusted") {
            v == "1" || v.eq_ignore_ascii_case("true")
        } else {
            self.beacon_trusted(rt, req).await
        };
        let crowdsec_hit = src_ip(req).map(|ip| self.crowdsec.lookup(ip));
        let bot_outcome = if RuleEngine::response_rules_need_bot(&rt.rules, listener) {
            self.bot_verifier
                .evaluate_response(&rt.bots, &rt.lists, req)
                .await
        } else {
            None
        };
        let ctx = crate::modules::rules::RuleCtx {
            lists: &rt.lists,
            geoip: &rt.geoip,
            armor: None, // armor is request-phase (fingerprint-on-response gap: docs/parity.md)
            risk: None,
            beacon_trusted,
            crowdsec: crowdsec_hit.as_ref(),
            bot: bot_outcome.as_ref(),
            gov: None,
            logic: Default::default(), // request-phase as well
        };
        let mut skip_waf = Rid::of(req).is_some_and(|id| self.past_waf.remove(id).is_some());
        let mut logged = |rule: &SecurityRuleCfg| {
            *no_log |= rule.no_log;
            self.record_logged_rule(req, rule);
        };
        let matched = RuleEngine::evaluate_response_compiled(&rt.rules, listener, req, &ctx, &mut logged);
        if let Some((rule, hit)) = matched {
            *no_log |= rule.no_log;
            let record = |action: EvAction, msg: Arguments| self.record_rule(req, rule, action, msg);
            match hit {
                RuleHit::Block(status, name) => {
                    record(EvAction::Deny(status), format_args!("{name}"));
                    return Verdict::deny(status as i32, &format!("policy: rule {name}"));
                }
                RuleHit::Redirect(url, code) => {
                    record(EvAction::Redirect, format_args!("rule '{}' redirect to {url}", rule.name));
                    return Verdict {
                        action: "redirect".into(),
                        status: Some(code as i32),
                        location: Some(url),
                        ..Default::default()
                    };
                }
                RuleHit::CustomResponse(status, ct, body) => {
                    record(EvAction::Deny(status), format_args!("rule '{}' custom response", rule.name));
                    return Verdict {
                        action: "deny".into(),
                        status: Some(status as i32),
                        content_type: Some(ct),
                        body: Some(body.into_bytes()),
                        ..Default::default()
                    };
                }
                // Past the WAF only: leak watch, headers and transforms are
                // no checks that a rule could skip.
                RuleHit::Allow => skip_waf = true,
                RuleHit::Skip { waf, .. } => skip_waf |= waf,
                // The API refuses it: there is no way back to this response.
                RuleHit::Challenge | RuleHit::Log => {}
            }
        }

        let mut v = if skip_waf {
            Verdict::allow()
        } else {
            match self.waf_verdict(rt, req).await {
                Ok(v) => v,
                Err(unchecked) => return *unchecked,
            }
        };
        if v.action != "allow" {
            v = self.waf_denied(rt, req, v).await;
            if v.action != "allow" {
                return v;
            }
        }
        if let Some(deny) = beside(req.body.len(), || self.leak_watch_held(rt, req, listener)) {
            return deny;
        }

        // CSP headers — `x-set-csp*` parity (per-backend + sampling).
        rt.page_protect.on_response(req, &mut v);
        // Response transforms — filter ordering parity (cache →
        // transform → compression): the transformed body goes out as
        // res_body in the origin's encoding, with the headers that the
        // engine drops from a response whose body is replaced.
        if v.action == "allow" && !v.body_stream && !req.body.is_empty() && !req.body_truncated {
            if let Some(status) =
                crate::modules::request_u64(req, "status").and_then(|s| u16::try_from(s).ok())
            {
                let changed = rt
                    .transforms
                    .transform_response(transforms::backend_id(req), req, status, &req.body)
                    .await;
                if changed.is_some() {
                    v.res_body = changed;
                    // First, so that a header the policy sets wins.
                    v.res_set_headers.splice(0..0, transforms::kept_headers(req));
                }
            }
        }
        v
    }
}

/// What a page that may say "access denied" is searched in.
const REFUSAL_PAGE_MAX: usize = 256 * 1024;

/// About how many variables a verdict carries: room for them at once, rather
/// than growing step by step.
const VARS: usize = 16;

/// How much of a page is read for the identifiers it shows.
const SHOWN_PAGE_MAX: usize = 2 * 1024 * 1024;

fn page_prefix(req: &Request, max: usize) -> Vec<u8> {
    let mut page = req.decoded_prefix(max).map(|(body, _)| body).unwrap_or_default();
    page.truncate(max);
    page
}

/// Is this rate limit in scope for the request? Listener membership
/// (listener_ids or the single listener_id FK), `path_pattern` with
/// path_beg semantics, `method` exact match — the scope conditions the
/// old emit appended to each RL's deny line.
fn rl_in_scope(cfg: &crate::config::RateLimitCfg, listener: Option<i64>, req: &Request) -> bool {
    if !rl_in_scope_of_listener(cfg, listener) {
        return false;
    }
    if let Some(pat) = &cfg.path_pattern {
        if !rules::normal_path(req).unwrap_or_default().starts_with(pat.as_str()) {
            return false;
        }
    }
    if let Some(m) = &cfg.method {
        if !req
            .get("method")
            .is_some_and(|rm| rm.eq_ignore_ascii_case(m))
        {
            return false;
        }
    }
    true
}

fn rl_in_scope_of_listener(cfg: &RateLimitCfg, listener: Option<i64>) -> bool {
    let theirs = if cfg.listener_ids.is_empty() { cfg.listener_id.as_slice() } else { &cfg.listener_ids };
    cfg.enabled && (theirs.is_empty() || listener.is_some_and(|id| theirs.contains(&id)))
}

/// vars KVL accessor — identical to crs_waf's var_of.
fn var_of<'a>(req: &'a Request, name: &str) -> Option<&'a Text> {
    if let Some(xngin_rs::Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k.as_str() == name {
                if let xngin_rs::Value::Str(s) = v {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// `user_id` rate key from a verified identity only: the governance
/// principal's root subject, then the API Armor claim header it set from a
/// validated credential. A client-sent header counts only when nothing on
/// this request strips it (a trusted upstream proxy owns it).
fn verified_user_key(
    req: &Request,
    header: &str,
    armor: Option<&ArmorData>,
    who: &RateWho,
) -> Option<String> {
    if let Some(u) = who.user.as_deref().filter(|u| !u.is_empty()) {
        return Some(format!("u:{u}"));
    }
    if let Some(a) = armor {
        if let Some((_, v)) = a
            .claim_headers
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(header) && !v.is_empty())
        {
            return Some(format!("h:{v}"));
        }
        if a.strip_headers.iter().any(|h| h.eq_ignore_ascii_case(header)) {
            return None;
        }
    }
    req_header(req, header)
        .filter(|v| !v.is_empty())
        .map(|v| format!("h:{v}"))
}

/// Header lookup that stays correct on `http-response` NOTIFYs —
/// `req.headers` there are RESPONSE headers; request headers live in
/// the `req-headers` KVL (same source waf.rs's tx_request uses).
fn req_header<'r>(req: &'r Request, name: &str) -> Option<&'r str> {
    if req.msg == "http-response" {
        if let Some(xngin_rs::Value::Kvl(pairs)) = req.fields.get("req-headers") {
            for (k, v) in pairs {
                if k.eq_ignore_ascii_case(name) {
                    if let xngin_rs::Value::Str(s) = v {
                        return Some(s);
                    }
                }
            }
        }
        None
    } else {
        req.headers
            .get(&name.to_lowercase())
            .and_then(|v| v.last())
            .map(Text::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PolicyBundle, RateLimitCfg};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use xngin_rs::Value;

    #[test]
    fn check_bundle_rejects_waf_profiles_the_runtime_would_drop() {
        use crate::config::WafProfile;
        let profile = |directives: Option<&str>, conf_path: Option<&str>| WafProfile {
            directives: directives.map(String::from),
            conf_path: conf_path.map(String::from),
            ..Default::default()
        };
        let with = |name: &str, p: WafProfile| {
            let mut b = PolicyBundle::default();
            b.waf_profiles.insert(name.into(), p);
            b
        };

        // runtime still loads (and skips) them; the offline check refuses
        let missing = with("edge", profile(None, Some("/nonexistent/waf.conf")));
        assert!(Waf::load(&missing).unwrap().profile_count() == 0);
        let e = check_bundle(&missing).unwrap_err().to_string();
        assert!(e.contains("profile 'edge'"), "{e}");

        let no_source = with("bare", profile(None, None));
        assert!(check_bundle(&no_source)
            .unwrap_err()
            .to_string()
            .contains("profile 'bare'"));

        let ok = with("ok", profile(Some("SecRuleEngine On"), None));
        assert_eq!(check_bundle(&ok).unwrap().waf_profiles, 1);
    }

    #[tokio::test]
    async fn a_reload_does_not_lose_a_running_waf_profile() {
        let bundle = |profiles: &[(&str, &str)]| {
            let profiles: serde_json::Map<_, _> = profiles
                .iter()
                .map(|(name, rules)| (name.to_string(), json!({ "directives": rules })))
                .collect();
            PolicyBundle::from_slice(json!({ "waf_profiles": profiles }).to_string().as_bytes())
                .unwrap()
        };
        let (good, broken) = ("SecRuleEngine On", "SecRule BROKEN \"@rx (\" \"id:1\"");
        let agent = PolicyAgent::new(bundle(&[("a", good), ("b", broken)]), None).unwrap();

        let e = agent.reload(bundle(&[("a", broken), ("b", broken)])).unwrap_err();
        let e = e.to_string();
        assert!(e.contains("profile 'a'") && !e.contains("profile 'b'"), "{e}");
        assert_eq!(agent.bundle.load().waf.profile_count(), 1);

        // One that never ran is skipped, and one that is gone is not lost.
        agent.reload(bundle(&[("a", good), ("b", broken)])).unwrap();
        agent.reload(bundle(&[("b", broken)])).unwrap();
        assert_eq!(agent.bundle.load().waf.profile_count(), 0);
    }

    #[tokio::test]
    async fn the_bundle_at_startup() {
        let path = std::env::temp_dir().join(format!("cxpa-startup-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let start = |text: Option<&str>| {
            if let Some(text) = text {
                std::fs::write(&path, text).unwrap();
            }
            let agent = PolicyAgent::from_path(&path, None).unwrap();
            let stats = agent.reload_stats_json();
            (agent, stats)
        };
        let sha = |text: &str| hex32(&Sha256::digest(text).into());
        let (one, two) = (r#"{"version":1}"#, r#"{"version":2}"#);

        // Not written yet: nothing failed.
        let (agent, stats) = start(None);
        assert_eq!(stats["running_sha256"], json!(null));
        assert_eq!(stats["errors"], 0);
        std::fs::write(&path, one).unwrap();
        let loaded = agent.reload_from_path(&path).unwrap();
        assert_eq!(loaded, ReloadOutcome::Reloaded { version: 1 });

        let (agent, stats) = start(Some(one));
        assert_eq!(stats["running_sha256"], sha(one));
        assert_eq!(stats["pending_bad_sha256"], json!(null));
        let again = agent.reload_from_path(&path).unwrap();
        assert_eq!(again, ReloadOutcome::Unchanged);

        let broken = r#"{"version":"s3cret \" s3cret"}"#;
        let (agent, stats) = start(Some(broken));
        assert_eq!(stats["running_sha256"], json!(null));
        assert_eq!(stats["pending_bad_sha256"], sha(broken));
        assert_eq!(stats["errors"], 1);
        let error = stats["last_error"].as_str().unwrap();
        assert!(error.contains("invalid type: string"), "{error}");
        assert!(!error.contains("s3cret"), "{error}");
        let again = agent.reload_from_path(&path).unwrap();
        assert_eq!(again, ReloadOutcome::KnownBad);
        std::fs::write(&path, two).unwrap();
        let repaired = agent.reload_from_path(&path).unwrap();
        assert_eq!(repaired, ReloadOutcome::Reloaded { version: 2 });
        let stats = agent.reload_stats_json();
        assert_eq!(stats["running_sha256"], sha(two));
        assert_eq!(stats["pending_bad_sha256"], json!(null));

        // The error of a reload goes to the log.
        std::fs::write(&path, r#"{"rate_limits":"s3cret"}"#).unwrap();
        let error = agent.reload_from_path(&path).unwrap_err().to_string();
        assert!(error.contains("expected a sequence"), "{error}");
        let shown = agent.reload_stats_json()["last_error"].to_string();
        assert!(!error.contains("s3cret") && !shown.contains("s3cret"), "{error} {shown}");

        // There, but not readable as a file.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let (_, stats) = start(None);
        std::fs::remove_dir(&path).unwrap();
        assert_eq!(stats["running_sha256"], json!(null));
        assert_eq!(stats["errors"], 1);
    }

    #[tokio::test]
    async fn reloads_at_the_same_time_load_a_bundle_once() {
        let path = std::env::temp_dir().join(format!("cxpa-reloads-{}.json", std::process::id()));
        let agent = PolicyAgent::new(PolicyBundle::default(), None).unwrap();
        for version in 1..=50 {
            std::fs::write(&path, format!(r#"{{"version":{version}}}"#)).unwrap();
            let start = std::sync::Barrier::new(4);
            let reload = || {
                start.wait();
                agent.reload_from_path(&path).unwrap()
            };
            let outcomes: Vec<_> = std::thread::scope(|s| {
                let threads: Vec<_> = (0..4).map(|_| s.spawn(reload)).collect();
                threads.into_iter().map(|t| t.join().unwrap()).collect()
            });
            let loaded = outcomes.iter().filter(|o| **o != ReloadOutcome::Unchanged);
            assert_eq!(loaded.count(), 1, "{outcomes:?}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    fn rate_limited_agent(action: &str) -> Arc<PolicyAgent> {
        let mut bundle = PolicyBundle::default();
        let cfg = RateLimitCfg {
            enabled: true,
            name: format!("rl-{action}"),
            // events=0 trips on the first counted request.
            events: 0,
            window_secs: 60,
            action: action.into(),
            duration_secs: 60,
            ..Default::default()
        };
        bundle.rate_limits.push(cfg);
        Arc::new(PolicyAgent::new(bundle, None).expect("agent"))
    }

    fn http_request() -> Request {
        let mut fields = xngin_rs::Map::new();
        fields.insert("src-ip".into(), Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1)));
        fields.insert("method".into(), Value::Str("GET".into()));
        fields.insert("uri".into(), Value::Str("/".into()));
        fields.insert("host".into(), Value::Str("example.test".into()));
        Request {
            msg: "http-request".into(),
            fields,
            ..Default::default()
        }
    }

    fn logic_bundle(action: &str) -> PolicyBundle {
        serde_json::from_value(json!({
            "api_armor": {"enabled": true, "auth_policies": [{
                "id": 1, "name": "web", "enabled": true, "auth_type": "jwt", "on_failure": "log_only",
                "jwt_secret": "s3cret", "jwt_cookie": "sid", "jwt_require_exp": false,
            }]},
            "business_logic": {"rules": [{
                "id": 5, "name": "own-invoices", "enabled": true, "path": "/invoice.php", "claim": "sub",
                "object_refs": [{"source": "query", "name": "user"}], "action": action, "status_code": 404,
            }]},
            // An allow-everything rule must not switch the check off.
            "security_rules": [{
                "id": 1, "name": "allow-all", "enabled": true, "action": "allow",
                "expression_ast": {"type": "literal", "value": true},
            }],
        }))
        .unwrap()
    }

    fn logic_request(user: &str, sub: Option<impl serde::Serialize>) -> Request {
        let mut req = http_request();
        req.fields.insert("uri".into(), Value::Str(format!("/invoice.php?user={user}").into()));
        let vars = vec![("listener_id".into(), Value::Str("1".into())), ("api_armor".into(), Value::Str("1".into()))];
        req.fields.insert("vars".into(), Value::Kvl(vars));
        if let Some(sub) = sub {
            let token = jsonwebtoken::encode(
                &jsonwebtoken::Header::default(),
                &json!({"sub": sub, "iss": "https://idp"}),
                &jsonwebtoken::EncodingKey::from_secret(b"s3cret").unwrap(),
            )
            .unwrap();
            req.headers.insert("cookie".into(), vec![format!("sid={token}").into()]);
        }
        req
    }

    #[tokio::test]
    async fn business_logic_runs_before_allow_rules() {
        let agent = PolicyAgent::new(logic_bundle("block"), None).unwrap();
        assert_eq!(agent.handle(&logic_request("alice", Some("alice"))).await.action, "allow");
        let v = agent.handle(&logic_request("bob", Some("alice"))).await;
        assert_eq!((v.action.as_str(), v.status), ("deny", Some(404)));
        assert!(v.vars.contains(&("rule".into(), "own-invoices".into())));
        // No verified token: the application may still trust the parameter.
        assert_eq!(agent.handle(&logic_request("bob", None::<&str>)).await.action, "deny");
        let mut forged = logic_request("bob", None::<&str>);
        forged.headers.insert("cookie".into(), vec!["sid=eyJhbGciOiJub25lIn0.eyJzdWIiOiJib2IifQ.".into()]);
        assert_eq!(agent.handle(&forged).await.action, "deny");

        // Reload keeps the rule; a bundle without it lets the request through.
        agent.reload(PolicyBundle::default()).unwrap();
        assert_eq!(agent.handle(&logic_request("bob", Some("alice"))).await.action, "allow");
    }

    /// The business-logic events once there are `n`, or after a second.
    async fn logic_events(path: &std::path::Path, n: usize) -> Vec<serde_json::Value> {
        events_of("logic", path, n).await
    }

    async fn events_of(module: &str, path: &std::path::Path, n: usize) -> Vec<serde_json::Value> {
        events_when(module, path, |events| events.len() >= n).await
    }

    async fn events_when(
        module: &str,
        path: &std::path::Path,
        complete: impl Fn(&[serde_json::Value]) -> bool,
    ) -> Vec<serde_json::Value> {
        let mut lines: Vec<serde_json::Value> = Vec::new();
        for _ in 0..200 {
            lines = std::fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .filter(|l: &serde_json::Value| l["module"] == module)
                .collect();
            if complete(&lines) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        std::fs::remove_file(path).ok();
        lines
    }

    #[tokio::test]
    async fn business_logic_log_mode_writes_one_event_per_window() {
        let path = std::env::temp_dir().join(format!("pa-logic-{}.log", rand::random::<u64>()));
        let agent = PolicyAgent::new(logic_bundle("log"), path.to_str()).unwrap();
        for _ in 0..3 {
            assert_eq!(agent.handle(&logic_request("bob", Some("alice"))).await.action, "allow");
        }
        assert_eq!(agent.handle(&logic_request("carol", Some("alice"))).await.action, "allow");
        // A numeric subject names the user just the same.
        assert_eq!(agent.handle(&logic_request("7", Some(7))).await.action, "allow");
        assert_eq!(agent.handle(&logic_request("8", Some(7))).await.action, "allow");
        let lines = logic_events(&path, 3).await;
        let objects: Vec<_> = lines.iter().map(|l| l["object"].as_str().unwrap()).collect();
        assert_eq!(objects, ["bob", "carol", "8"]);
        assert_eq!(lines[2]["identity"], "jwt:7");
        let l = &lines[0];
        assert_eq!((l["action"].as_str(), l["reason"].as_str()), (Some("pass"), Some("mismatch")));
        assert_eq!((l["identity"].as_str(), l["issuer"].as_str()), (Some("jwt:alice"), Some("https://idp")));
        assert_eq!((l["logic_rule_id"].as_i64(), l["source"].as_str()), (Some(5), Some("query:user")));
    }

    /// A PHP application with a login form and pages by customer number.
    fn login_bundle(rules: serde_json::Value, more: serde_json::Value) -> PolicyBundle {
        let mut bundle = json!({"business_logic": {
            "logins": [{"id": 3, "name": "shop", "enabled": true, "path": "/login.php",
                "username_field": "user", "session_cookie": "PHPSESSID"}],
            "rules": rules,
        }});
        bundle.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        serde_json::from_value(bundle).unwrap()
    }

    fn own_records(action: &str) -> serde_json::Value {
        json!({"id": 1, "name": "own-records", "enabled": true, "path": "/customer.php", "rule_type": "login_match",
            "login_ids": [3], "object_refs": [{"source": "query", "name": "name"}], "action": action})
    }

    struct Browser<'a> {
        agent: &'a PolicyAgent,
        cookie: Option<String>,
        /// What the application's pages say.
        page: &'static str,
        n: u64,
        /// So many others send requests that each response comes late.
        busy: bool,
        /// Of the last request that was answered.
        uid: String,
    }

    impl Browser<'_> {
        fn request(&mut self, method: &str, uri: &str, body: &str) -> Request {
            self.n = rand::random();
            let mut req = http_request();
            let text = |s: &str| Value::Str(s.to_string().into());
            req.fields.insert("method".into(), text(method));
            req.fields.insert("uri".into(), text(uri));
            req.fields.insert("request-id".into(), text(&format!("{:x}", self.n)));
            req.fields.insert("vars".into(), Value::Kvl(vec![("listener_id".into(), text("1"))]));
            if !body.is_empty() {
                req.headers.insert("content-type".into(), vec!["application/x-www-form-urlencoded".into()]);
                req.fields.insert("body-len".into(), Value::Uint(body.len() as u64));
                req.body = body.as_bytes().to_vec();
            }
            if let Some(c) = &self.cookie {
                req.headers.insert("cookie".into(), vec![format!("PHPSESSID={c}").into()]);
            }
            req
        }

        async fn get(&mut self, uri: &str) -> String {
            let req = self.request("GET", uri, "");
            self.agent.handle(&req).await.action.into_string()
        }

        /// A request and the application's answer to it.
        async fn exchange(&mut self, req: Request, status: u64, headers: &[(&str, &str)], tap: bool) {
            let v = self.agent.handle(&req).await;
            assert_eq!(v.action, "allow");
            self.uid = v.vars.iter().find(|(k, _)| k == "unique_id").unwrap().1.to_string();
            if self.busy {
                self.agent.events.uids.flood();
            }
            let mut resp = Request { msg: "http-response".into(), async_mode: tap, ..Default::default() };
            for f in ["method", "uri", "request-id", "src-ip", "vars"] {
                resp.fields.insert(f.into(), req.fields[f].clone());
            }
            resp.fields.insert("status".into(), Value::Uint(status));
            resp.body = self.page.into();
            let sent = req.headers.iter().flat_map(|(k, vs)| vs.iter().map(move |v| (k.clone(), Value::Str(v.clone()))));
            resp.fields.insert("req-headers".into(), Value::Kvl(sent.collect()));
            for (k, v) in headers {
                // The engine sends this one as a field.
                if *k == "content-type" {
                    resp.fields.insert(k.to_string().into(), Value::Str(v.to_string().into()));
                    continue;
                }
                resp.headers.entry(k.to_string().into()).or_default().push(v.to_string().into());
            }
            if tap {
                assert_eq!(self.agent.early_verdict(&resp).await.unwrap().action, "allow");
            } else {
                assert_eq!(self.agent.handle(&resp).await.action, "allow");
            }
            if let Some(c) = crate::modules::params::set_cookie(&resp, "PHPSESSID") {
                self.cookie = Some(c.to_string());
            }
        }

        async fn login(&mut self, user: &str, session: &str) {
            let req = self.request("POST", "/login.php", &format!("user={user}&password=x"));
            let set = format!("PHPSESSID={session}; path=/; HttpOnly");
            self.exchange(req, 302, &[("location", "/home.php"), ("set-cookie", &set)], false).await;
        }
    }

    fn browser(agent: &PolicyAgent) -> Browser<'_> {
        Browser { agent, cookie: None, page: "", n: 0, busy: false, uid: String::new() }
    }

    #[tokio::test]
    async fn a_login_counts_however_late_its_response_comes() {
        for tap in [false, true] {
            let path = std::env::temp_dir().join(format!("pa-late-{}.log", rand::random::<u64>()));
            let bundle = login_bundle(json!([own_records("block")]), json!({}));
            let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
            let mut b = browser(&agent);
            b.busy = true;
            let req = b.request("POST", "/login.php", "user=alice&password=x");
            b.exchange(req, 302, &[("location", "/home.php"), ("set-cookie", "PHPSESSID=s1")], tap).await;
            let events = logic_events(&path, 1).await;
            assert_eq!(events[0]["reason"], "login_ok");
            assert_eq!(events[0]["unique_id"], b.uid, "the event of the response joins its request");
            assert_eq!(b.get("/customer.php?name=alice").await, "allow");
            assert_eq!(b.get("/customer.php?name=bob").await, "deny");
        }
    }

    #[tokio::test]
    async fn php_login_decides_whose_records_a_session_may_open() {
        let agent = PolicyAgent::new(login_bundle(json!([own_records("block")]), json!({})), None).unwrap();
        let mut b = browser(&agent);
        assert_eq!(b.get("/customer.php?name=alice").await, "deny");
        // The form's own page sets a session; a wrong password keeps it.
        let form = b.request("GET", "/login.php", "");
        b.exchange(form, 200, &[("set-cookie", "PHPSESSID=anon; path=/")], false).await;
        let wrong = b.request("POST", "/login.php", "user=alice&password=no");
        b.exchange(wrong, 302, &[("location", "/login.php?error=1")], false).await;
        assert_eq!(b.get("/customer.php?name=alice").await, "deny");

        b.login("alice", "s1").await;
        assert_eq!(b.get("/customer.php?name=alice").await, "allow");
        assert_eq!(b.get("/customer.php?name=bob").await, "deny");
        assert_eq!(b.get("/customer.php?name=alice&name=bob").await, "deny");
        // The application changes the session ID on an ordinary page.
        let page = b.request("GET", "/home.php", "");
        b.exchange(page, 200, &[("set-cookie", "PHPSESSID=s2")], false).await;
        assert_eq!(b.cookie.as_deref(), Some("s2"));
        assert_eq!(b.get("/customer.php?name=alice").await, "allow");
        assert_eq!(b.get("/customer.php?name=bob").await, "deny");
        // The identity is in the session, not in a cookie anyone can write.
        b.cookie = Some("s3".into());
        assert_eq!(b.get("/customer.php?name=alice").await, "deny");
        b.cookie = Some("s2; PHPSESSID=s3".into());
        assert_eq!(b.get("/customer.php?name=alice").await, "deny");

        // An application that keeps the session ID at login.
        let mut c = browser(&agent);
        c.cookie = Some("fixed".into());
        let req = c.request("POST", "/login.php", "user=carol&password=x");
        c.exchange(req, 302, &[("location", "home.php")], false).await;
        assert_eq!(c.get("/customer.php?name=carol").await, "allow");
        // Learned from a tap as well, and kept over a reload.
        let mut d = browser(&agent);
        let req = d.request("POST", "/login.php", "user=dave&password=x");
        d.exchange(req, 302, &[("location", "/"), ("set-cookie", "PHPSESSID=d1")], true).await;
        agent.reload(login_bundle(json!([own_records("block")]), json!({}))).unwrap();
        assert_eq!(d.get("/customer.php?name=dave").await, "allow");
        assert_eq!(d.get("/customer.php?name=carol").await, "deny");
    }

    #[tokio::test]
    async fn sequence_rules_need_every_step_through_the_agent() {
        let rule = json!([{"id": 2, "name": "otp-first", "enabled": true, "rule_type": "sequence",
            "path": "/customer.php", "action": "block", "status_code": 401, "login_ids": [3], "steps": [
                {"kind": "login", "within_seconds": 900},
                {"kind": "request", "methods": ["POST"], "path": "/otp.php", "statuses": [302], "within_seconds": 900},
            ]}]);
        // A rule that blocks the step itself: nothing is recorded then.
        let blocker = json!({"security_rules": [{"id": 1, "name": "no-bots", "enabled": true, "action": "block",
            "expression_ast": {"type": "compare", "field": "http.request.user_agent", "op": "=", "value": "bot"}}]});
        let agent = PolicyAgent::new(login_bundle(rule, blocker), None).unwrap();
        let mut b = browser(&agent);
        b.login("alice", "s1").await;
        let page = b.request("GET", "/customer.php", "");
        assert_eq!(agent.handle(&page).await.status, Some(401));
        let wrong = b.request("POST", "/otp.php", "code=1");
        b.exchange(wrong, 302, &[("location", "/otp.php?retry")], false).await;
        assert_eq!(b.get("/customer.php").await, "deny");
        let mut blocked = b.request("POST", "/otp.php", "code=2");
        blocked.headers.insert("user-agent".into(), vec!["bot".into()]);
        assert_eq!(agent.handle(&blocked).await.action, "deny");
        assert_eq!(agent.login_stats_json()["pending"], 0);
        let right = b.request("POST", "/otp.php", "code=2");
        b.exchange(right, 302, &[("location", "/home.php")], false).await;
        assert_eq!(b.get("/customer.php").await, "allow");
        // The steps belong to the login: a new one starts over.
        b.login("alice", "s9").await;
        assert_eq!(b.get("/customer.php").await, "deny");
    }

    #[tokio::test]
    async fn limits_and_bans_follow_the_user_not_the_session() {
        let limit = json!({"rate_limits": [{"id": 1, "name": "per-user", "enabled": true, "rate_key": "login",
            "events": 2, "window_secs": 60, "action": "block", "consistency": "local", "path_pattern": "/search.php"}]});
        let mut rule = own_records("block");
        rule["ban_seconds"] = json!(60);
        let agent = PolicyAgent::new(login_bundle(json!([rule]), limit), None).unwrap();
        let mut b = browser(&agent);
        b.login("alice", "s1").await;
        assert_eq!(b.get("/search.php?q=1").await, "allow");
        assert_eq!(b.get("/search.php?q=2").await, "allow");
        b.login("Alice", "s2").await;
        assert_eq!(b.get("/search.php?q=3").await, "deny");
        // Same address, other user.
        let mut other = browser(&agent);
        other.login("bob", "b1").await;
        assert_eq!(other.get("/search.php?q=1").await, "allow");

        assert_eq!(b.get("/home.php").await, "allow");
        assert_eq!(b.get("/customer.php?name=bob").await, "deny");
        assert_eq!(b.get("/home.php").await, "deny");
        b.cookie = None;
        assert_eq!(b.get("/home.php").await, "allow");
        b.login("ALICE", "s3").await;
        assert_eq!(b.get("/home.php").await, "deny");
        assert_eq!(other.get("/home.php").await, "allow");
    }

    /// Records by number, which no rule can compare with the user's name.
    fn scan_rule(more: serde_json::Value) -> serde_json::Value {
        let mut rule = json!({"id": 4, "name": "no-scans", "enabled": true, "path": "/invoice.php",
            "rule_type": "enumeration", "login_ids": [3], "object_refs": [{"source": "param", "name": "id"}],
            "window_seconds": 60, "max_objects": 3, "action": "block"});
        rule.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        rule
    }

    #[tokio::test]
    async fn a_user_may_open_only_so_many_records() {
        let agent = PolicyAgent::new(login_bundle(json!([scan_rule(json!({}))]), json!({})), None).unwrap();
        let mut b = browser(&agent);
        // Visitors are not counted: nothing tells them apart.
        for id in 0..9 {
            assert_eq!(b.get(&format!("/invoice.php?id={id}")).await, "allow");
        }
        b.login("alice", "s1").await;
        for id in [1, 2, 2, 1, 3] {
            assert_eq!(b.get(&format!("/invoice.php?id={id}")).await, "allow");
        }
        // Another login, another spelling, another way to send it.
        b.login("ALICE", "s2").await;
        let post = b.request("POST", "/invoice.php", "id=4");
        assert_eq!(agent.handle(&post).await.action, "deny");
        assert_eq!(b.get("/invoice.php?id=1").await, "deny");
        // Only this page, only when it names a record, and only this user.
        assert_eq!(b.get("/invoice.php").await, "allow");
        assert_eq!(b.get("/home.php?id=4").await, "allow");
        let mut other = browser(&agent);
        other.login("bob", "b1").await;
        assert_eq!(other.get("/invoice.php?id=4").await, "allow");
        // Many at once are no way around it.
        let ids: Vec<String> = (0..50).map(|i| format!("id[]={i}")).collect();
        assert_eq!(other.get(&format!("/invoice.php?{}", ids.join("&"))).await, "deny");
        // Kept over a reload.
        agent.reload(login_bundle(json!([scan_rule(json!({}))]), json!({}))).unwrap();
        assert_eq!(b.get("/invoice.php?id=1").await, "deny");
        assert_eq!(agent.tally_stats_json(), json!({"sets": 2, "ids": 8}));
    }

    fn shown_rule(more: serde_json::Value) -> serde_json::Value {
        let mut rule = json!({"id": 5, "name": "shown-only", "enabled": true, "path": "/invoice.php",
            "rule_type": "unseen", "login_ids": [3], "object_refs": [{"source": "param", "name": "id"}],
            "action": "block"});
        rule.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        rule
    }

    const HTML: (&str, &str) = ("content-type", "text/html; charset=UTF-8");

    impl Browser<'_> {
        /// Open a page that says `page`.
        async fn view(&mut self, uri: &str, page: &'static str) {
            let req = self.request("GET", uri, "");
            self.page = page;
            self.exchange(req, 200, &[HTML], false).await;
        }
    }

    #[tokio::test]
    async fn a_user_may_open_only_what_a_page_has_shown_them() {
        let agent = PolicyAgent::new(login_bundle(json!([shown_rule(json!({}))]), json!({})), None).unwrap();
        let mut b = browser(&agent);
        // Nobody to remember it for.
        assert_eq!(b.get("/invoice.php?id=7").await, "allow");
        b.login("alice", "s1").await;
        assert_eq!(b.get("/invoice.php?id=5").await, "deny");
        b.view(
            "/invoices.php",
            r#"<a href="invoice.php?id=5&amp;pdf=1">5</a><form action=/invoice.php method=post>
            <select name=id><option value=A6></select></form><a href="/order.php?id=8">8</a>"#,
        )
        .await;
        for (uri, want) in [
            ("/invoice.php?id=5", "allow"),
            ("/invoice.php?id=a6", "allow"),
            ("/invoice.php?id=8", "deny"),
            ("/invoice.php?id=5&id=6", "deny"),
            ("/invoice.php/x?id=6", "deny"),
            ("/invoice.php", "allow"),
            ("/order.php?id=9", "allow"),
        ] {
            assert_eq!(b.get(uri).await, want, "{uri}");
        }
        let post = b.request("POST", "/invoice.php", "id=A6");
        assert_eq!(agent.handle(&post).await.action, "allow");
        // A new one is shown by the redirect to it.
        let create = b.request("POST", "/new.php", "amount=9");
        b.exchange(create, 302, &[("location", "invoice.php?id=77")], false).await;
        assert_eq!(b.get("/invoice.php?id=77").await, "allow");
        // The list is the user's, in every session, and nobody else's.
        b.login("ALICE", "s2").await;
        assert_eq!(b.get("/invoice.php?id=77").await, "allow");
        let mut other = browser(&agent);
        other.login("bob", "b1").await;
        assert_eq!(other.get("/invoice.php?id=77").await, "deny");
        // Kept over a reload, but not when the rule reads something else.
        agent.reload(login_bundle(json!([shown_rule(json!({"action": "log"}))]), json!({}))).unwrap();
        agent.reload(login_bundle(json!([shown_rule(json!({}))]), json!({}))).unwrap();
        assert_eq!(b.get("/invoice.php?id=5").await, "allow");
        assert_eq!(b.get("/invoice.php?id=6").await, "deny");
        assert_eq!(agent.shown_stats_json(), json!({"rules": 1, "lists": 1, "ids": 3}));
    }

    #[tokio::test]
    async fn a_page_that_repeats_a_link_from_the_request_shows_nothing() {
        let agent = PolicyAgent::new(login_bundle(json!([shown_rule(json!({}))]), json!({})), None).unwrap();
        let mut b = browser(&agent);
        let link = "<a href='/invoice.php?id=1002'>back</a>";
        // Where to go after the login.
        let next = b.request("POST", "/login.php", "user=eve&next=%2Finvoice.php%3Fid%3D1002");
        let sent = [("location", "/invoice.php?id=1002"), ("set-cookie", "PHPSESSID=e1")];
        b.exchange(next, 302, &sent, false).await;
        assert_eq!(b.get("/invoice.php?id=1002").await, "deny");
        for uri in [
            "/search.php?q=/invoice.php?id=1002",
            "/help.php?back=INVOICE.php%253Fid%253D1002",
            "/help.php?back[]=https://shop.example/invoice.php?id=1002%26x",
            "/help.php?back=/invoice.php%26%2363;id=%26%2349;002",
        ] {
            b.view(uri, link).await;
            assert_eq!(b.get("/invoice.php?id=1002").await, "deny", "{uri}");
        }
        for (name, value) in [("referer", "https://shop.example/invoice.php?id=1002"), ("cookie", "PHPSESSID=e1; last=%2Finvoice.php%3Fid%3D1002")] {
            let mut req = b.request("GET", "/help.php", "");
            req.headers.insert(name.into(), vec![value.into()]);
            b.exchange(req, 200, &[HTML], false).await;
            assert_eq!(b.get("/invoice.php?id=1002").await, "deny", "{name}");
        }
        // A body nobody can read may hold one as well.
        let mut req = b.request("POST", "/help.php", "{\"a\": 1");
        req.headers.insert("content-type".into(), vec!["application/json".into()]);
        b.exchange(req, 200, &[HTML], false).await;
        assert_eq!(b.get("/invoice.php?id=1002").await, "deny");
        // Another identifier in the same page is news, and so is the same one
        // on the page of the customer it belongs to.
        b.view("/search.php?q=/invoice.php?id=10", link).await;
        assert_eq!(b.get("/invoice.php?id=1002").await, "allow");
        b.view("/customer.php?id=1003", "<a href='/invoice.php?id=1003'>").await;
        assert_eq!(b.get("/invoice.php?id=1003").await, "allow");
    }

    #[tokio::test]
    async fn only_pages_that_worked_show_something() {
        let agent = PolicyAgent::new(login_bundle(json!([shown_rule(json!({}))]), json!({})), None).unwrap();
        let mut b = browser(&agent);
        let link = "<a href='/invoice.php?id=5'>";
        // The answer to the login may be the list itself.
        let req = b.request("POST", "/login.php", "user=carl");
        b.page = "<a href='/invoice.php?id=4'>";
        b.exchange(req, 302, &[("location", "/home.php"), ("set-cookie", "PHPSESSID=c1"), HTML], false).await;
        assert_eq!(b.get("/invoice.php?id=4").await, "allow");
        b.page = link;
        for (status, kind) in [(404, HTML), (500, HTML), (200, ("content-type", "text/plain")), (200, ("x", "y"))] {
            let req = b.request("GET", "/list.php", "");
            b.exchange(req, status, &[kind], false).await;
            assert_eq!(b.get("/invoice.php?id=5").await, "deny", "{status} {kind:?}");
        }
        let req = b.request("GET", "/list.php", "");
        b.exchange(req, 200, &[("refresh", "0;url=/invoice.php?id=5")], false).await;
        assert_eq!(b.get("/invoice.php?id=5").await, "allow");
    }

    #[tokio::test]
    async fn a_rule_that_logs_is_not_satisfied_by_the_page_it_let_through() {
        let rule = shown_rule(json!({"action": "log", "path": "/index.php",
            "conditions": [{"source": "query", "name": "page", "value": "invoice"}]}));
        let agent = PolicyAgent::new(login_bundle(json!([rule]), json!({})), None).unwrap();
        let mut b = browser(&agent);
        b.login("alice", "s1").await;
        let ids = || agent.shown_stats_json()["ids"].clone();
        let own = "<form action='?page=invoice&id=9'><a href='/?page=invoice&id=5'><a href='/index.php?page=order&id=6'>";
        b.view("/index.php?page=invoice&id=9", own).await;
        assert_eq!(ids(), 1);
        b.view("/?page=invoices", own).await;
        assert_eq!(ids(), 2);
    }

    #[tokio::test]
    async fn a_page_does_not_vouch_for_what_was_asked_before_the_rule_judged() {
        let agent = PolicyAgent::new(login_bundle(json!([]), json!({})), None).unwrap();
        let mut b = browser(&agent);
        b.login("alice", "s1").await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        agent.reload(login_bundle(json!([shown_rule(json!({}))]), json!({}))).unwrap();
        // She was signed in before the rule, so this is let through. The page
        // links to itself and to another one.
        let page = "<a href='/invoice.php?id=1002&print=1'></a><a href='/invoice.php?id=1003'></a>";
        b.view("/invoice.php?id=1002", page).await;
        b.login("alice", "s2").await;
        assert_eq!(b.get("/invoice.php?id=1002").await, "deny");
        assert_eq!(b.get("/invoice.php?id=1003").await, "allow");
    }

    #[tokio::test]
    async fn refused_records_count_however_the_application_says_no() {
        let rule = |more| {
            let mut rule = scan_rule(json!({"max_objects": 0, "max_denied": 2}));
            rule.as_object_mut().unwrap().extend(serde_json::Map::clone(serde_json::Value::as_object(&more).unwrap()));
            login_bundle(json!([rule]), json!({}))
        };
        type Answer = (u64, &'static [(&'static str, &'static str)], &'static str);
        let cases: [(serde_json::Value, Answer, Answer); 3] = [
            (json!({}), (404, &[], ""), (200, &[], "access denied")),
            (
                json!({"denied_statuses": [], "denied_location": "/error.php"}),
                (302, &[("location", "error.php?why=1")], ""),
                (302, &[("location", "/home.php")], ""),
            ),
            (
                json!({"denied_statuses": [], "denied_texts": ["Access denied"]}),
                (200, &[], "<h1>ACCESS DENIED</h1>"),
                (404, &[], "<h1>Invoice</h1>"),
            ),
        ];
        for (more, no, yes) in cases {
            let agent = PolicyAgent::new(rule(more.clone()), None).unwrap();
            let mut b = browser(&agent);
            b.login("alice", "s1").await;
            for (id, (status, headers, page)) in [(1, yes), (2, yes), (3, yes), (4, yes), (5, no), (5, no), (6, no), (7, no)] {
                b.page = page;
                let req = b.request("GET", &format!("/invoice.php?id={id}"), "");
                b.exchange(req, status, headers, false).await;
            }
            assert_eq!(b.get("/invoice.php?id=1").await, "deny", "{more}");
        }
    }

    #[tokio::test]
    async fn a_scan_is_one_event_and_can_ban_the_user() {
        let path = std::env::temp_dir().join(format!("pa-scan-{}.log", rand::random::<u64>()));
        let rules = json!([scan_rule(json!({"ban_seconds": 60}))]);
        let agent = PolicyAgent::new(login_bundle(rules, json!({})), path.to_str()).unwrap();
        let mut b = browser(&agent);
        b.login("alice", "s1").await;
        for id in 0..30 {
            assert_eq!(b.get(&format!("/invoice.php?id={id}")).await, if id < 3 { "allow" } else { "deny" });
        }
        assert_eq!(b.get("/home.php").await, "deny");
        let mut other = browser(&agent);
        other.login("bob", "b1").await;
        for id in 0..4 {
            other.get(&format!("/invoice.php?id={id}")).await;
        }
        let events = logic_events(&path, 4).await;
        let told: Vec<_> = events
            .iter()
            .filter(|e| e["logic_rule_id"] == 4)
            .map(|e| [&e["identity"], &e["reason"], &e["object"], &e["action"]].map(|v| v.as_str().unwrap()))
            .collect();
        let want = [
            ["login:alice", "too_many_objects", "3", "deny"],
            ["login:alice", "banned", "", "deny"],
            ["login:bob", "too_many_objects", "3", "deny"],
        ];
        assert_eq!(told, want);
    }

    #[tokio::test]
    async fn risk_scoring_and_security_rules_see_what_was_found() {
        let field = |name: &str, field: &str, op: &str, value: serde_json::Value, status: u64| {
            json!({"id": status, "name": name, "enabled": true, "action": "block", "status": status,
                "expression_ast": {"type": "compare", "field": field, "op": op, "value": value}})
        };
        let more = json!({"security_rules": [
            field("scan", "bola.flagged", "=", json!(true), 470),
            field("many", "bola.distinct_objects", ">=", json!(3), 471),
            field("order", "sequence.violated", "=", json!(true), 472),
        ]});
        let rules = json!([
            scan_rule(json!({"action": "log"})),
            {"id": 5, "name": "login-first", "enabled": true, "rule_type": "sequence", "path": "/export.php",
             "login_ids": [3], "steps": [{"kind": "login", "within_seconds": 60}]},
        ]);
        let agent = PolicyAgent::new(login_bundle(rules, more), None).unwrap();
        let mut b = browser(&agent);
        let page = b.request("GET", "/export.php", "");
        assert_eq!(agent.handle(&page).await.status, Some(472));
        b.login("alice", "s1").await;
        assert_eq!(b.get("/export.php").await, "allow");
        for (id, status) in [(1, None), (2, None), (3, Some(471)), (4, Some(470)), (1, Some(470))] {
            let page = b.request("GET", &format!("/invoice.php?id={id}"), "");
            assert_eq!(agent.handle(&page).await.status, status, "{id}");
        }
        assert_eq!(b.get("/home.php").await, "allow");
    }

    #[tokio::test]
    async fn a_scan_is_counted_per_token_subject_and_issuer() {
        let mut bundle = logic_bundle("log");
        let rule = scan_rule(json!({"login_ids": [], "object_refs": [{"source": "query", "name": "user"}]}));
        bundle.business_logic.rules = vec![serde_json::from_value(rule).unwrap()];
        let agent = PolicyAgent::new(bundle, None).unwrap();
        for (user, action) in [("a", "allow"), ("b", "allow"), ("c", "allow"), ("d", "deny")] {
            assert_eq!(agent.handle(&logic_request(user, Some("alice"))).await.action, action, "{user}");
        }
        assert_eq!(agent.handle(&logic_request("a", Some("bob"))).await.action, "allow");
        for user in ["a", "b", "c", "d", "e"] {
            assert_eq!(agent.handle(&logic_request(user, None::<&str>)).await.action, "allow");
        }
    }

    #[tokio::test]
    async fn login_events_say_who_and_whether_the_login_works() {
        let path = std::env::temp_dir().join(format!("pa-login-{}.log", rand::random::<u64>()));
        let agent = PolicyAgent::new(login_bundle(json!([own_records("log")]), json!({})), path.to_str()).unwrap();
        let mut b = browser(&agent);
        b.login("alice", "s1").await;
        b.login("alice", "s2").await;
        let req = b.request("POST", "/login.php", "password=x");
        b.exchange(req, 302, &[("location", "/home.php")], false).await;
        let mut nosession = browser(&agent);
        let req = nosession.request("POST", "/login.php", "user=x");
        nosession.exchange(req, 302, &[("location", "/home.php")], false).await;
        b.login("alice", "s4").await;
        assert_eq!(b.get("/customer.php?name=bob").await, "allow");
        let lines = logic_events(&path, 4).await;
        let reasons: Vec<_> = lines.iter().map(|l| l["reason"].as_str().unwrap()).collect();
        assert_eq!(reasons, ["login_ok", "login_no_user", "login_no_session", "mismatch"]);
        assert_eq!((lines[0]["logic_login_id"].as_i64(), lines[0]["identity"].as_str()), (Some(3), None));
        assert!(!lines[0].to_string().contains("alice"));
        assert_eq!((lines[3]["identity"].as_str(), lines[3]["object"].as_str()), (Some("login:alice"), Some("bob")));
    }

    fn json_body_request() -> Request {
        let mut req = http_request();
        req.fields
            .insert("method".into(), Value::Str("POST".into()));
        req.fields.insert("body-len".into(), Value::Uint(64));
        req.headers.insert(
            "content-type".into(),
            vec!["application/vnd.api+json; charset=utf-8".into()],
        );
        req.body = br#"{"token":"1234567890"}"#.to_vec();
        req
    }

    fn req_fp_agent(parse_body: bool, max_body_bytes: u64) -> Arc<PolicyAgent> {
        let bundle = PolicyBundle {
            req_fp: crate::config::ReqFpCfg {
                enabled: true,
                parse_body,
                max_body_bytes,
                enforce_max_body: true,
            },
            ..Default::default()
        };
        Arc::new(PolicyAgent::new(bundle, None).expect("agent"))
    }

    #[tokio::test]
    async fn verified_bot_vars_and_spoof_rule_follow_the_bundle() {
        let mut bundle: PolicyBundle = serde_json::from_value(json!({
            "lists": {"network:corex_googlebot": {"name": "corex_googlebot", "kind": "network",
                                                  "entries": ["66.249.64.0/19"]}},
            "verified_bots": [{"slug": "googlebot", "name": "Googlebot", "category": "search",
                               "ua_patterns": ["Googlebot"], "list_names": ["corex_googlebot"]}]
        }))
        .unwrap();
        bundle.security_rules.push(crate::config::SecurityRuleCfg {
            name: "spoofed-bot".into(),
            enabled: true,
            expression_ast: json!({"type":"and","children":[
                {"type":"bool_field","field":"bot.matched"},
                {"type":"not","child":{"type":"bool_field","field":"bot.verified"}}]}),
            action: crate::config::RuleAction::Block,
            status: 403,
            ..Default::default()
        });
        let agent = PolicyAgent::new(bundle, None).expect("agent");
        let var = |v: &Verdict, k: &str| {
            v.vars
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, val)| val.clone())
        };

        let mut real = http_request();
        real.fields
            .insert("src-ip".into(), Value::Ipv4(Ipv4Addr::new(66, 249, 66, 1)));
        real.headers
            .insert("user-agent".into(), vec!["Googlebot/2.1".into()]);
        let v = agent.handle(&real).await;
        assert_eq!(v.action, "allow");
        assert_eq!(var(&v, "bot_verified").as_deref(), Some("1"));
        assert_eq!(var(&v, "bot_method").as_deref(), Some("ip_feed"));
        assert_eq!(var(&v, "bot_slug").as_deref(), Some("googlebot"));

        let mut spoof = http_request();
        spoof
            .headers
            .insert("user-agent".into(), vec!["Googlebot/2.1".into()]);
        let v = agent.handle(&spoof).await;
        assert_eq!(v.action, "deny");
        assert_eq!(var(&v, "bot_verified").as_deref(), Some("0"));

        let v = agent.handle(&http_request()).await;
        assert_eq!(v.action, "allow");
        assert_eq!(var(&v, "bot_slug"), None);
    }

    #[tokio::test]
    async fn response_rules_see_bot_fields() {
        let mut bundle: PolicyBundle = serde_json::from_value(json!({
            "lists": {"network:corex_googlebot": {"name": "corex_googlebot", "kind": "network",
                                                  "entries": ["66.249.64.0/19"]}},
            "verified_bots": [{"slug": "googlebot", "name": "Googlebot", "category": "search",
                               "ua_patterns": ["Googlebot"], "list_names": ["corex_googlebot"]}]
        }))
        .unwrap();
        bundle.security_rules.push(crate::config::SecurityRuleCfg {
            name: "verified-bot-404".into(),
            enabled: true,
            expression_ast: json!({"type":"and","children":[
                {"type":"bool_field","field":"bot.verified"},
                {"type":"compare","field":"http.response.status_code","op":"=","value":404}]}),
            action: crate::config::RuleAction::Block,
            status: 410,
            ..Default::default()
        });
        let agent = PolicyAgent::new(bundle, None).expect("agent");
        let response = |ua: &str| {
            let mut r = http_request();
            r.msg = "http-response".into();
            r.fields
                .insert("src-ip".into(), Value::Ipv4(Ipv4Addr::new(66, 249, 66, 1)));
            r.fields.insert("status".into(), Value::Str("404".into()));
            r.fields.insert(
                "req-headers".into(),
                Value::Kvl(vec![("User-Agent".into(), Value::Str(ua.to_string().into()))]),
            );
            r
        };
        let v = agent.handle(&response("Googlebot/2.1")).await;
        assert_eq!((v.action.as_str(), v.status), ("deny", Some(410)));
        assert_eq!(agent.handle(&response("Mozilla/5.0")).await.action, "allow");
    }

    /// A held `http-response` as the engine sends it: `status` is a
    /// UINT32 on the wire, which the SDK decodes to `Value::Uint`.
    fn http_response(status: u64) -> Request {
        let mut r = http_request();
        r.msg = "http-response".into();
        r.fields.insert("status".into(), Value::Uint(status));
        r
    }

    #[tokio::test]
    async fn response_code_limit_counts_wire_uint_status() {
        let bundle = PolicyBundle {
            rate_limits: vec![RateLimitCfg {
                enabled: true,
                name: "rl-401".into(),
                limit_type: crate::config::LimitType::ResponseCode,
                match_status_code: Some(401),
                events: 1,
                window_secs: 60,
                action: "block".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let agent = PolicyAgent::new(bundle, None).expect("agent");

        // Other statuses never count.
        for _ in 0..3 {
            agent.handle(&http_response(200)).await;
        }
        agent.handle(&http_response(401)).await;
        assert_eq!(agent.handle(&http_request()).await.action, "allow");

        agent.handle(&http_response(401)).await;
        let v = agent.handle(&http_request()).await;
        assert_eq!((v.action.as_str(), v.status), ("deny", Some(429)));
    }

    #[tokio::test]
    async fn response_transform_runs_on_wire_uint_status() {
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "resp_transform": {"enabled": true, "rules": [{
                "name": "redact", "enabled": true, "transform_type": "replace",
                "find_regex": "secret", "replace_string": "public"}]}
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, None).expect("agent");
        let response = |status: u64| Request {
            body: b"a secret".to_vec(),
            ..http_response(status)
        };

        let v = agent.handle(&response(200)).await;
        assert_eq!(v.action, "allow");
        assert_eq!(v.res_body.as_deref(), Some(b"a public".as_slice()));
        // Only 2xx bodies are transformed.
        assert_eq!(agent.handle(&response(500)).await.res_body, None);
    }

    /// The engine drops these headers when a verdict replaces the body, so a
    /// rewritten gzip page without them is unreadable.
    #[tokio::test]
    async fn transformed_response_keeps_the_origin_headers() {
        use std::io::{Read, Write};
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "resp_transform": {"enabled": true, "rules": [{
                "name": "redact", "enabled": true, "transform_type": "replace",
                "find_regex": "secret", "replace_string": "public"}]}
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, None).expect("agent");
        let response = |page: &str| {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gz.write_all(page.as_bytes()).unwrap();
            let mut r = Request { body: gz.finish().unwrap(), ..http_response(200) };
            r.fields.insert("content-type".into(), Value::Str("text/html; charset=utf-8".into()));
            for (name, values) in [
                ("content-encoding", vec!["gzip"]),
                ("cache-control", vec!["no-store"]),
                ("expires", vec!["Thu, 01 Jan 1970 00:00:00 GMT", "0"]),
                ("vary", vec!["Accept-Encoding", "Cookie"]),
                ("set-cookie", vec!["a=1; Path=/", "b=2; Path=/"]),
                ("etag", vec!["\"x\""]),
                ("content-digest", vec!["sha-256=:AA==:"]),
            ] {
                let values: Vec<Text> = values.into_iter().map(Into::into).collect();
                r.headers.insert(name.into(), values);
            }
            r
        };

        let v = agent.handle(&response("a secret")).await;
        let mut page = String::new();
        flate2::read::GzDecoder::new(v.res_body.as_deref().unwrap())
            .read_to_string(&mut page)
            .unwrap();
        assert_eq!(page, "a public");
        let sent: Vec<(&str, &str)> =
            v.res_set_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(
            sent,
            [
                ("content-type", "text/html; charset=utf-8"),
                ("content-encoding", "gzip"),
                ("cache-control", "no-store"),
                ("expires", "0"), // no list: the last one, not joined
                ("vary", "Accept-Encoding, Cookie"),
                ("set-cookie", "a=1; Path=/"),
                ("set-cookie", "b=2; Path=/"),
            ]
        );

        // An unchanged page keeps its body, and with it its headers.
        let v = agent.handle(&response("nothing here")).await;
        assert_eq!(v.res_body, None);
        assert!(v.res_set_headers.is_empty());
    }

    #[tokio::test]
    async fn req_fp_enforcement_is_inert_when_fingerprinting_is_disabled() {
        let mut bundle = PolicyBundle {
            req_fp: crate::config::ReqFpCfg {
                enabled: false,
                parse_body: true,
                max_body_bytes: 8,
                enforce_max_body: true,
            },
            ..Default::default()
        };
        // API Armor can make the fp-only branch reachable even when the
        // standalone fingerprint flag is off; stale child settings still
        // must not reject traffic outside the Armor gate.
        bundle.api_armor.enabled = true;
        let agent = PolicyAgent::new(bundle, None).expect("agent");
        let v = agent.handle(&json_body_request()).await;
        assert_eq!(v.action, "allow");
    }

    #[tokio::test]
    async fn req_fp_enforcement_denies_oversize_json_when_parsing_is_enabled() {
        let agent = req_fp_agent(true, 8);
        let v = agent.handle(&json_body_request()).await;
        assert_eq!(v.action, "deny");
        assert_eq!(v.status, Some(413));
    }

    #[tokio::test]
    async fn req_fp_enforcement_is_inert_when_body_parsing_is_disabled() {
        let agent = req_fp_agent(false, 8);
        let v = agent.handle(&json_body_request()).await;
        assert_eq!(v.action, "allow");
    }

    #[tokio::test]
    async fn req_fp_zero_max_body_size_means_unlimited() {
        let agent = req_fp_agent(true, 0);
        let v = agent.handle(&json_body_request()).await;
        assert_eq!(v.action, "allow");
    }

    #[tokio::test]
    async fn req_fp_does_not_parse_truncated_body_prefixes() {
        let agent = req_fp_agent(true, 1024);
        let mut req = json_body_request();
        req.body_truncated = true;
        let v = agent.handle(&req).await;
        assert_eq!(v.action, "allow");
        let fp = v
            .vars
            .iter()
            .find(|(k, _)| k == "req_fp")
            .map(|(_, fp)| fp.as_str());
        let expected = crate::modules::armor::fingerprint::compute(&req, crate::modules::armor::fingerprint::Body::Skip);
        assert_eq!(fp, Some(expected.partial()));
    }

    #[tokio::test(start_paused = true)]
    async fn tarpit_trip_holds_the_stream_before_denying() {
        let agent = rate_limited_agent("tarpit");
        let req = http_request();
        let task = tokio::spawn(async move { agent.handle(&req).await });

        tokio::time::advance(TARPIT_DELAY - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "tarpit denied before the hold elapsed");

        tokio::time::advance(Duration::from_millis(1)).await;
        let verdict = task.await.expect("verdict task");
        assert_eq!(verdict.action, "deny");
        assert_eq!(verdict.status, Some(429));
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_into_the_tarpit_leaves_room_for_others() {
        let agent = rate_limited_agent("tarpit");
        let held: Vec<_> = (0..TARPIT_MAX)
            .map(|_| {
                let agent = agent.clone();
                tokio::spawn(async move { agent.handle(&http_request()).await })
            })
            .collect();
        let began = tokio::time::Instant::now();
        while agent.tarpit.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        assert!(held.iter().all(|task| !task.is_finished()));
        let v = agent.handle(&http_request()).await;
        assert_eq!((v.action.as_str(), v.status), ("deny", Some(429)));
        assert_eq!(began.elapsed(), Duration::ZERO);
        assert!(v.cache_ttl.is_some(), "Angie can answer the rest of the flood by itself");
        for task in held {
            assert_eq!(task.await.unwrap().status, Some(429));
        }
        assert_eq!(began.elapsed(), TARPIT_DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn tarpit_ban_hits_are_also_held() {
        let agent = rate_limited_agent("tarpit");
        // Must match `rlb:{name}:{rate_key}` used by the ban path.
        agent.bans.ban_key(
            "rlb:rl-tarpit:192.0.2.1".to_string(),
            Duration::from_secs(60),
        );
        let req = http_request();
        let task = tokio::spawn(async move { agent.handle(&req).await });

        tokio::time::advance(TARPIT_DELAY - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "post-trip ban denied before the hold elapsed"
        );

        tokio::time::advance(Duration::from_millis(1)).await;
        let verdict = task.await.expect("verdict task");
        assert_eq!(verdict.action, "deny");
        assert_eq!(verdict.status, Some(429));
        // Angie would answer the next ones without the hold.
        assert_eq!(verdict.cache_ttl, None);
    }

    #[tokio::test(start_paused = true)]
    async fn block_trip_is_not_delayed() {
        let agent = rate_limited_agent("block");
        let req = http_request();
        let task = tokio::spawn(async move { agent.handle(&req).await });

        tokio::task::yield_now().await;
        assert!(task.is_finished(), "plain block inherited the tarpit hold");
        let verdict = task.await.expect("verdict task");
        assert_eq!(verdict.action, "deny");
        assert_eq!(verdict.status, Some(429));
        assert_eq!(verdict.cache_ttl, Some(60));
        assert!(
            verdict.vars.is_empty(),
            "cacheable denies must not carry vars"
        );
    }

    #[test]
    fn make_cacheable_strips_mutable_fields_and_caps_ttl() {
        let mut v = Verdict::deny(429, "policy: rate limit x");
        v.vars.push(("unique_id".into(), "abc".into()));
        v.set_headers.push(("x-a".into(), "1".into()));
        v.req_body = Some(b"x".to_vec());
        let out = make_cacheable(v, 10_000);
        assert_eq!(out.cache_ttl, Some(VERDICT_CACHE_TTL_CAP_SECS));
        assert!(out.vars.is_empty());
        assert!(out.set_headers.is_empty());
        assert!(out.req_body.is_none());
        assert_eq!(out.action, "deny");
        assert_eq!(out.status, Some(429));
    }

    #[test]
    fn maybe_stream_replacement_flags_large_allow_bodies() {
        let mut small = Verdict::allow();
        small.req_body = Some(vec![0u8; BODY_STREAM_THRESHOLD]);
        maybe_stream_replacement(&mut small);
        assert!(!small.body_stream);

        let mut large = Verdict::allow();
        large.res_body = Some(vec![0u8; BODY_STREAM_THRESHOLD + 1]);
        maybe_stream_replacement(&mut large);
        assert!(large.body_stream);

        let mut deny = Verdict::deny(403, "x");
        deny.body = Some(vec![0u8; BODY_STREAM_THRESHOLD + 1]);
        maybe_stream_replacement(&mut deny);
        assert!(
            !deny.body_stream,
            "deny pages stream via the SDK frame path"
        );
    }

    #[tokio::test]
    async fn early_verdict_skips_responses_and_page_protect_and_renders_error_page() {
        use crate::config::{ErrorPageCfg, HasherCfg, PageProtectCfg};
        let mut bundle = PolicyBundle {
            page_protect: PageProtectCfg {
                enabled: true,
                hasher: HasherCfg {
                    user_agent: "CoreX-Hasher".into(),
                    token: "hasher-secret".into(),
                    header: "x-corex-internal".into(),
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let mut by_code = HashMap::new();
        by_code.insert(
            "403".into(),
            ErrorPageCfg {
                content_type: "text/html".into(),
                content: "<h1>Denied {{ client_ip }}</h1>".into(),
            },
        );
        bundle.error_pages.insert("*".into(), by_code);

        let agent = PolicyAgent::new(bundle, None).unwrap();
        agent.bans.ban_ip(
            std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            Duration::from_secs(60),
        );

        // 1. Response tap with body_truncated must NOT be denied by early_verdict
        let mut resp_tap = http_request();
        resp_tap.msg = "http-response".into();
        resp_tap.body_truncated = true;
        assert!(agent.early_verdict(&resp_tap).await.is_none());

        // Trimmed request heads are incomplete inspection — deny like a
        // truncated body, except on response streams.
        let mut trimmed = http_request();
        trimmed.headers_truncated = true;
        let trimmed_v = agent.early_verdict(&trimmed).await.unwrap();
        assert_eq!(trimmed_v.action, "deny");
        assert_eq!(trimmed_v.status, Some(403));

        // 2. Hasher bypass (UA + token) must NOT be denied by early_verdict.
        //    Empty token fails closed — UA alone is not enough.
        let mut hasher_req = http_request();
        hasher_req
            .headers
            .insert("user-agent".into(), vec!["CoreX-Hasher".into()]);
        hasher_req
            .headers
            .insert("x-corex-internal".into(), vec!["hasher-secret".into()]);
        assert!(agent.early_verdict(&hasher_req).await.is_none());

        // 3. Normal banned request gets custom error page in early_verdict
        let v = agent.early_verdict(&http_request()).await.unwrap();
        assert_eq!(v.action, "deny");
        assert_eq!(v.status, Some(403));
        assert_eq!(
            String::from_utf8(v.body.unwrap()).unwrap(),
            "<h1>Denied 192.0.2.1</h1>"
        );
    }

    #[tokio::test]
    async fn async_response_tap_records_discovery_without_running_response_pipeline() {
        let mut bundle = PolicyBundle::default();
        bundle.api_armor.api_discovery = crate::config::ApiDiscoveryCfg {
            enabled: true,
            scope: "all".into(),
            max_endpoints: 100,
            flush_secs: 3600,
            pii: crate::config::ApiDiscoveryPiiCfg {
                request: false,
                response: true,
                sample_rate: 1.0,
                max_bytes: 4096,
            },
            ..Default::default()
        };
        // A response-phase rule (`http.response.status_code == 200`) that
        // blocks held responses with 451, proving async taps skip handle_response.
        bundle.security_rules.push(crate::config::SecurityRuleCfg {
            id: 1,
            name: "block-resp".into(),
            enabled: true,
            action: crate::config::RuleAction::Block,
            status: 451,
            expression_ast: serde_json::json!({
                "type": "compare",
                "field": "http.response.status_code",
                "op": "=",
                "value": 200
            }),
            ..Default::default()
        });
        let agent = PolicyAgent::new(bundle, None).unwrap();

        // Non-JSON response tap: early_verdict records status and answers allow
        // to stop body copying.
        let mut req1 = http_request();
        req1.fields
            .insert("request-id".into(), xngin_rs::Value::Str("tap-1".into()));
        let _ = agent.handle(&req1).await;

        let mut html_tap = http_request();
        html_tap.msg = "http-response".into();
        html_tap.async_mode = true;
        html_tap
            .fields
            .insert("request-id".into(), xngin_rs::Value::Str("tap-1".into()));
        html_tap
            .fields
            .insert("status".into(), xngin_rs::Value::Str("200".into()));
        html_tap
            .headers
            .insert("content-type".into(), vec!["text/html".into()]);
        let early = agent.early_verdict(&html_tap).await.unwrap();
        assert_eq!(early.action, "allow");

        // JSON response tap: early_verdict keeps body open, and handle() scans
        // PII then returns plain allow without running response-phase rules.
        let mut req2 = http_request();
        req2.fields
            .insert("request-id".into(), xngin_rs::Value::Str("tap-2".into()));
        let _ = agent.handle(&req2).await;

        let mut json_tap = http_request();
        json_tap.msg = "http-response".into();
        json_tap.async_mode = true;
        json_tap
            .fields
            .insert("request-id".into(), xngin_rs::Value::Str("tap-2".into()));
        json_tap
            .fields
            .insert("status".into(), xngin_rs::Value::Str("200".into()));
        json_tap
            .headers
            .insert("content-type".into(), vec!["application/json".into()]);
        assert!(agent.early_verdict(&json_tap).await.is_none());
        json_tap.body = br#"{"email":"alice@example.com"}"#.to_vec();
        let v = agent.handle(&json_tap).await;
        assert_eq!(v.action, "allow");
        assert_eq!(agent.discovery_core.stats_json()["responses"], 2);

        // Contrast: a held response (`async_mode = false`) DOES run the 451 rule.
        let mut held = http_request();
        held.msg = "http-response".into();
        held.fields
            .insert("status".into(), xngin_rs::Value::Str("200".into()));
        let hv = agent.handle(&held).await;
        assert_eq!(hv.action, "deny");
        assert_eq!(hv.status, Some(451));
    }

    #[tokio::test]
    async fn rate_limit_bans_are_rule_scoped_and_missing_header_falls_back_to_ip() {
        let bundle = PolicyBundle {
            rate_limits: vec![
                RateLimitCfg {
                    enabled: true,
                    name: "rl-a".into(),
                    path_pattern: Some("/a".into()),
                    rate_key: "api_key".into(),
                    events: 0,
                    window_secs: 60,
                    action: "block".into(),
                    duration_secs: 60,
                    ..Default::default()
                },
                RateLimitCfg {
                    enabled: true,
                    name: "rl-b".into(),
                    path_pattern: Some("/b".into()),
                    rate_key: "api_key".into(),
                    events: 10,
                    window_secs: 60,
                    action: "block".into(),
                    duration_secs: 60,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let agent = PolicyAgent::new(bundle, None).unwrap();

        // Trip rl-a from IP 1 without X-API-Key
        let mut req_a = http_request();
        req_a.fields.insert("uri".into(), Value::Str("/a".into()));
        assert_eq!(agent.handle(&req_a).await.action, "deny");

        // Different rule rl-b from same IP must NOT be banned by rl-a's ban
        let mut req_b = http_request();
        req_b.fields.insert("uri".into(), Value::Str("/b".into()));
        assert_eq!(agent.handle(&req_b).await.action, "allow");

        // Different IP without X-API-Key must NOT collide on empty "" key,
        // and a literal header value matching the IP must NOT collide with the IP fallback.
        assert!(!agent.bans.is_banned_key("rlb:rl-a:ip:192.0.2.2"));
        assert!(!agent.bans.is_banned_key("rlb:rl-a:h:192.0.2.1"));
        assert!(agent.bans.is_banned_key("rlb:rl-a:ip:192.0.2.1"));
    }

    fn xdp_bundle(rate_key: &str, action: &str, mirror_ip_bans: bool) -> PolicyBundle {
        PolicyBundle {
            rate_limits: vec![RateLimitCfg {
                enabled: true,
                name: "rl-flood".into(),
                rate_key: rate_key.into(),
                events: 0,
                window_secs: 60,
                action: action.into(),
                duration_secs: 120,
                ..Default::default()
            }],
            xdp: crate::config::XdpCfg {
                enabled: true,
                mirror_ip_bans,
                // keep the writer away from any real bpffs on a dev host
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn ip_keyed_block_trip_is_mirrored_as_an_edge_only_ban() {
        let agent = PolicyAgent::new(xdp_bundle("src", "block", true), None).unwrap();
        assert_eq!(agent.handle(&http_request()).await.action, "deny");
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let edge = agent.bans.active_edge_ips();
        assert!(edge.iter().any(|(i, ttl)| *i == ip && ttl.as_secs() > 60));
        // The agent keeps its own per-rule verdict; no blanket 403 ban.
        assert!(!agent.bans.is_banned_ip(&ip));
    }

    /// An agent whose kernel maps are in memory. The sidecar allows 10.0.0.0/8.
    fn agent_on_maps(bundle: PolicyBundle) -> (Arc<PolicyAgent>, corex_xdp::mem::MemSource) {
        use crate::modules::xdp::{Applied, XdpMirror};
        let mem = corex_xdp::mem::MemSource::new();
        corex_xdp::XdpMaps::new(Box::new(mem.clone()), Duration::from_secs(60))
            .put_net(corex_xdp::NetSet::Allow, "10.0.0.0/8".parse().unwrap(), None, 0, corex_xdp::REASON_ALLOW)
            .unwrap();
        let applied = Applied::from_bundle(&bundle);
        let mut agent = PolicyAgent::new(bundle, None).unwrap();
        // The table tells its bans to the first one it was given.
        agent.bans = Arc::new(BanTables::default());
        let maps = mem.clone();
        agent.xdp = XdpMirror::with_source(&agent.bans, move || Box::new(maps.clone()));
        agent.xdp.apply(applied);
        until(|| agent.xdp.status_json()["available"] == true);
        (Arc::new(agent), mem)
    }

    /// Waits for the thread that writes the maps.
    fn until(f: impl Fn() -> bool) {
        for _ in 0..400 {
            if f() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("not reached in time");
    }

    fn enforcing(rate_key: &str, action: &str) -> PolicyBundle {
        let mut bundle = xdp_bundle(rate_key, action, true);
        bundle.xdp.mode = crate::config::XdpMode::Enforce;
        bundle
    }

    fn https_request() -> Request {
        let mut req = http_request();
        req.fields.insert("dst-port".into(), Value::Uint(443));
        req
    }

    #[tokio::test(start_paused = true)]
    async fn tarpit_leaves_the_client_to_the_kernel_without_an_answer() {
        let (agent, mem) = agent_on_maps(enforcing("src", "tarpit"));
        let began = tokio::time::Instant::now();
        // The second one was on its way when the ban was made.
        for hit in ["trip", "ban"] {
            let v = agent.handle(&https_request()).await;
            assert_eq!((v.action.as_str(), v.status), ("deny", Some(NO_ANSWER)), "{hit}");
            assert_eq!((v.body, v.cache_ttl), (None, None), "{hit}");
        }
        assert_eq!(began.elapsed(), Duration::ZERO, "nothing is held");
        until(|| mem.dump(corex_xdp::MAP_BAN_V4).len() == 1);
        let (key, val) = mem.dump(corex_xdp::MAP_BAN_V4).remove(0);
        assert_eq!(key, [192, 0, 2, 1]);
        let val = corex_xdp::Val::from_bytes(&val).unwrap();
        // The clock of these maps stands still at one second.
        assert_eq!(val.expires_ns, 1_000_000_000 + 120 * 1_000_000_000, "until the ban ends");

        // Lifted: the kernel lets it through again, and so do we.
        agent.bans.clear_all();
        until(|| mem.dump(corex_xdp::MAP_BAN_V4).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_tarpit_ban_of_another_agent_gets_to_the_kernel_with_the_next_request() {
        let (agent, mem) = agent_on_maps(enforcing("src", "tarpit"));
        agent.bans.ban_key("rlb:rl-flood:192.0.2.1", Duration::from_secs(90));
        assert_eq!(agent.handle(&https_request()).await.status, Some(NO_ANSWER));
        until(|| mem.dump(corex_xdp::MAP_BAN_V4).len() == 1);
        let (_, ttl) = agent.bans.active_edge_ips()[0];
        assert!((80..=90).contains(&ttl.as_secs()), "{ttl:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn tarpit_holds_and_answers_where_the_kernel_does_not_drop() {
        let from = |ip: [u8; 4]| {
            let mut req = https_request();
            req.fields.insert("src-ip".into(), Value::Ipv4(ip.into()));
            req
        };
        let to_port = |port: u64| {
            let mut req = http_request();
            req.fields.insert("dst-port".into(), Value::Uint(port));
            req
        };
        let changed = |change: fn(&mut PolicyBundle)| {
            let mut bundle = enforcing("src", "tarpit");
            change(&mut bundle);
            bundle
        };
        let cases = [
            ("only counts", changed(|b| b.xdp.mode = crate::config::XdpMode::Monitor), https_request()),
            ("sees a load balancer", changed(|b| b.xdp.mirror_ip_bans = false), https_request()),
            ("is not told about limits", changed(|b| b.xdp.mirror_rate_bans = false), https_request()),
            ("has no time to go by", changed(|b| b.rate_limits[0].duration_secs = 0), https_request()),
            ("allows it, by the bundle", changed(|b| b.xdp.allow_cidrs = vec!["192.0.2.0/24".into()]), https_request()),
            ("allows it, by the sidecar", changed(|_| {}), from([10, 1, 2, 3])),
            ("knows no headers", changed(|b| b.rate_limits[0].rate_key = "header".into()), https_request()),
            ("does not guard the port", changed(|_| {}), to_port(8443)),
            ("guards other ports", changed(|b| b.xdp.ports = vec![8443]), https_request()),
        ];
        for (kernel, bundle, req) in cases {
            let (agent, _mem) = agent_on_maps(bundle);
            let began = tokio::time::Instant::now();
            let v = agent.handle(&req).await;
            assert_eq!((v.action.as_str(), v.status), ("deny", Some(429)), "{kernel}");
            assert_eq!(began.elapsed(), TARPIT_DELAY, "{kernel}");
        }
    }

    #[tokio::test]
    async fn block_still_answers_when_the_kernel_takes_over() {
        let (agent, mem) = agent_on_maps(enforcing("src", "block"));
        assert_eq!(agent.handle(&https_request()).await.status, Some(429));
        until(|| mem.dump(corex_xdp::MAP_BAN_V4).len() == 1);
    }

    #[tokio::test]
    async fn header_keyed_trip_is_never_mirrored_even_if_the_value_is_an_ip() {
        let agent = PolicyAgent::new(xdp_bundle("header", "block", true), None).unwrap();
        let mut req = http_request();
        req.headers
            .insert("x-api-key".into(), vec!["203.0.113.50".into()]);
        assert_eq!(agent.handle(&req).await.action, "deny");
        assert!(agent.bans.active_edge_ips().is_empty());
    }

    #[tokio::test]
    async fn realip_deployments_and_disabled_xdp_do_not_collect_edge_bans() {
        let agent = PolicyAgent::new(xdp_bundle("src", "block", false), None).unwrap();
        assert_eq!(agent.handle(&http_request()).await.action, "deny");
        assert!(agent.bans.active_edge_ips().is_empty());

        let mut off = xdp_bundle("src", "block", true);
        off.xdp.enabled = false;
        let agent = PolicyAgent::new(off, None).unwrap();
        assert_eq!(agent.handle(&http_request()).await.action, "deny");
        assert!(agent.bans.active_edge_ips().is_empty());
    }

    #[tokio::test]
    async fn non_block_actions_are_not_mirrored() {
        let agent = PolicyAgent::new(xdp_bundle("src", "log", true), None).unwrap();
        let _ = agent.handle(&http_request()).await;
        assert!(agent.bans.active_edge_ips().is_empty());
    }

    #[tokio::test]
    async fn ja4t_ban_denies_at_early_verdict_and_ja4t_rate_key_resolves() {
        let agent = PolicyAgent::new(PolicyBundle::default(), None).unwrap();
        let fp = "64240_2-4-8-1-3_1460_7";
        let mut req = http_request();
        req.fields.insert("ja4t".into(), Value::Str(fp.into()));
        assert!(agent.early_verdict(&req).await.is_none());
        agent.ban_ja4t(fp, Duration::from_secs(60));
        let v = agent.early_verdict(&req).await.unwrap();
        assert_eq!(v.status, Some(403));
        // junk is refused rather than stored
        agent.ban_ja4t("nonsense", Duration::from_secs(60));
        assert_eq!(agent.bans.active_ja4ts().len(), 1);

        let cfg = RateLimitCfg {
            rate_key: "ja4t".into(),
            ..Default::default()
        };
        let rt = agent.snapshot();
        assert_eq!(
            PolicyAgent::rate_key(&cfg, &req, &rt, None, &RateWho::default()),
            format!("ja4t:{fp}")
        );
    }

    #[tokio::test]
    async fn fingerprint_bans_deny_requests_without_a_body() {
        use crate::config::{ErrorPageCfg, PageProtectCfg};
        let page = ErrorPageCfg { content: "<h1>Denied</h1>".into(), ..Default::default() };
        let bundle = PolicyBundle {
            page_protect: PageProtectCfg {
                enabled: true,
                report_path: "/_csp-report".into(),
                ..Default::default()
            },
            error_pages: HashMap::from([("*".into(), HashMap::from([("403".into(), page)]))]),
            ..Default::default()
        };
        let path = std::env::temp_dir().join(format!("pa-fp-bans-{}", rand::random::<u64>()));
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        let with = |field: &str, fp: &str| {
            let mut req = http_request();
            req.fields.insert(field.to_string().into(), Value::Str(fp.to_string().into()));
            req
        };
        let ja4 = with("ja4", "t13d1516h2_8af36bd11f42_ab1cd2ef3");
        let ja4t = with("ja4t", "64240_2-4-8-1-3_1460_7");
        for req in [&ja4, &ja4t] {
            assert_eq!(agent.handle(req).await.action, "allow");
        }
        agent.ban_ja4("t13d1516h2_8af36bd11f42_ab1cd2ef3", Duration::from_secs(60));
        agent.ban_ja4t("64240_2-4-8-1-3_1460_7", Duration::from_secs(60));

        // The engine asks for an early verdict only if there is a body.
        for (req, reason) in [(&ja4, "policy: banned ja4"), (&ja4t, "policy: banned ja4t")] {
            let v = agent.handle(req).await;
            let early = agent.early_verdict(req).await.unwrap();
            for v in [v, early] {
                assert_eq!((v.action.as_str(), v.status), ("deny", Some(403)));
                assert_eq!(v.reason.as_deref(), Some(reason));
                assert_eq!(v.body.as_deref(), Some(&b"<h1>Denied</h1>"[..]));
            }
        }
        let other = with("ja4t", "65535_2-1-3-1-1-4_1460_6");
        assert_eq!(agent.handle(&other).await.action, "allow");

        // A banned browser can still report, as before.
        let mut report = with("ja4t", "64240_2-4-8-1-3_1460_7");
        report.fields.insert("uri".into(), Value::Str("/_csp-report".into()));
        report.body = b"{}".to_vec();
        assert!(agent.early_verdict(&report).await.is_none());
        let v = agent.handle(&report).await;
        assert_eq!(v.action, "allow");
        assert!(v.vars.iter().any(|(k, _)| k == "csp_report"));

        let events = events_of("bans", &path, 4).await;
        let said: Vec<_> = events
            .iter()
            .map(|e| (e["module"].as_str().unwrap(), e["msg"].as_str().unwrap(), e["status"].as_u64()))
            .collect();
        let of = |msg| ("bans", msg, Some(403));
        assert_eq!(
            said,
            [of("banned ja4"), of("banned ja4"), of("banned ja4t"), of("banned ja4t")]
        );
    }

    /// A browser needs the beacon script to earn beacon trust, so a rule
    /// against browsers without it must not block the script. Bans still do.
    #[tokio::test]
    async fn no_rule_blocks_the_beacon_script() {
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "page_protect": {"enabled": true, "beacon": {
                "enabled": true, "trust_enabled": true,
                "beacon_path": "/_cx-assets", "beacon_script_path": "/_cx-assets.js",
            }},
            "security_rules": [{
                "id": 1, "name": "untrusted", "action": "block", "status": 403, "enabled": true,
                "expression_ast": {"type": "compare", "field": "ip.beacon_trusted", "op": "=", "value": 0},
            }],
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let get = |uri: &str| {
            let mut req = http_request();
            req.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
            req
        };
        assert_eq!(agent.handle(&get("/app.js")).await.status, Some(403));
        let script = get("/_cx-assets.js?v=39c3dd61");
        assert!(agent.early_verdict(&script).await.is_none());
        assert_eq!(agent.handle(&script).await.action, "allow");

        agent.bans.ban_ip(script.get_ip("src-ip").unwrap(), Duration::from_secs(60));
        assert_eq!(agent.handle(&script).await.status, Some(403));
    }

    /// The access log shows who fetches the beacon script like for any other
    /// request, but whatever the score is, the script is served.
    #[tokio::test]
    async fn the_beacon_script_is_scored_but_never_refused() {
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "page_protect": {"enabled": true, "report_path": "/_csp-report", "beacon": {
                "enabled": true, "trust_enabled": true, "signing_key": "k",
                "beacon_path": "/_cx-assets", "beacon_script_path": "/_cx-assets.js",
            }},
            "req_fp": {"enabled": true},
            "risk": {"enabled": true, "rulesets": ["default"], "rules": [{
                "id": 1, "name": "bot without proof", "ruleset": "default", "points": 40, "log": true, "enabled": true,
                "listener_ids": [7],
                "expression_ast": {"type": "and", "children": [
                    {"type": "bool_field", "field": "bot.matched"},
                    {"type": "not", "child": {"type": "bool_field", "field": "bot.verified"}},
                ]},
            }]},
            "verified_bots": [{"slug": "googlebot", "name": "Googlebot", "ua_patterns": ["Googlebot"]}],
            "security_rules": [{
                "id": 1, "name": "risky", "action": "block", "status": 403, "enabled": true,
                "expression_ast": {"type": "compare", "field": "risk.score", "op": ">=", "value": 40},
            }],
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let get = |uri: &str| {
            let mut req = http_request();
            req.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
            let vars = [("listener_id", "7"), ("listener_name", "web")];
            let vars = vars.map(|(k, v)| (k.into(), Value::Str(v.into()))).to_vec();
            req.fields.insert("vars".into(), Value::Kvl(vars));
            req.headers.insert("user-agent".into(), vec!["Googlebot/2.1".into()]);
            req
        };
        let var = |v: &Verdict, name: &str| v.vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.to_string());

        let page = agent.handle(&get("/")).await;
        assert_eq!(page.status, Some(403));
        let script = agent.handle(&get("/_cx-assets.js?v=39c3dd61")).await;
        assert_eq!(script.action, "allow");
        for name in ["risk_score", "risk_rules_hit", "risk_hit_density", "bot_slug", "bot_verified", "listener_name"] {
            assert_eq!(var(&script, name), var(&page, name), "{name}");
        }
        assert_eq!(var(&script, "risk_score").as_deref(), Some("40"));
        assert!(var(&script, "req_fp").is_some_and(|fp| !fp.is_empty()));
        assert!(var(&script, "unique_id").is_some());
        // It is no page that could earn trust.
        assert_eq!(var(&script, "cxid"), None);

        // A report fills the frame of the verdict by itself.
        let mut report = get("/_csp-report");
        report.body = b"{}".to_vec();
        assert_eq!(var(&agent.handle(&report).await, "risk_score"), None);
    }

    #[tokio::test]
    async fn masked_values_in_a_report_do_not_add_a_second_copy_of_it() {
        const KEY: &str = "TEST_POLICY_AGENT_REPORT_KEY";
        std::env::set_var(KEY, "0123456789abcdef0123456789abcdef");
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "page_protect": {"enabled": true, "report_path": "/_csp-report"},
            "resp_transform": {"enabled": true, "rules": [{
                "name": "mask", "enabled": true, "transform_type": "mask",
                "mask_mode": "detector", "detector": "email", "token_mode": "encrypt", "encrypt_key_env": KEY, "max_body_size": 1 << 20,
            }]},
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let key = transforms::get_aes_key(KEY).unwrap();
        let token = transforms::aes_encrypt(&key, b"alice").unwrap();
        // Two copies of this do not fit into a frame, and each one alone is
        // too small to be streamed.
        let mut req = http_request();
        req.body = format!("{} ENC_{token}", "x".repeat(8_160)).into_bytes();
        let v = agent.handle(&req).await;
        assert!(v.req_body.is_some_and(|b| b.ends_with(b" alice")));

        req.fields.insert("uri".into(), Value::Str("/_csp-report".into()));
        let v = agent.handle(&req).await;
        assert_eq!(v.action, "allow");
        assert!(v.vars.iter().any(|(k, _)| k == "csp_report"));
        assert!(v.req_body.is_none());
        std::env::remove_var(KEY);
    }

    /// Angie marks a body that is too long for the agent before it sends the
    /// start of it. Where a WAF rule lets large uploads through, that start is
    /// enough for the WAF, but for nothing that needs the whole body.
    #[tokio::test]
    async fn only_the_waf_is_content_with_the_start_of_a_body() {
        const KEY: &str = "TEST_POLICY_AGENT_UPLOAD_KEY";
        std::env::set_var(KEY, "0123456789abcdef0123456789abcdef");
        let agent = |prefix: Option<usize>, armor: bool| {
            let bundle: PolicyBundle = serde_json::from_value(json!({
                "waf_default_profile": "default",
                "waf_profiles": {"default": {
                    "directives": "SecRuleEngine On\nSecRequestBodyAccess On\n\
                        SecRule ARGS \"@contains evil\" \"id:1,phase:2,deny,status:403\"",
                    "body_prefix": prefix,
                }},
                "api_armor": {"enabled": armor},
                "resp_transform": {"enabled": true, "rules": [{
                    "name": "mask", "enabled": true, "transform_type": "mask",
                    "mask_mode": "detector", "detector": "email", "token_mode": "encrypt", "encrypt_key_env": KEY, "max_body_size": 1 << 20,
                }]},
            }))
            .unwrap();
            PolicyAgent::new(bundle, None).unwrap()
        };
        let token = transforms::aes_encrypt(&transforms::get_aes_key(KEY).unwrap(), b"alice").unwrap();
        let announced = || {
            let mut req = http_request();
            req.fields.insert("method".into(), Value::Str("POST".into()));
            req.fields.insert("body-len".into(), Value::Uint(5_000_000));
            req.fields.insert(
                "vars".into(),
                Value::Kvl(vec![("api_armor".into(), Value::Str("1".into()))]),
            );
            req.headers
                .insert("content-type".into(), vec!["application/x-www-form-urlencoded".into()]);
            req.body_truncated = true;
            req
        };
        let with_body = |body: &str| {
            let mut req = announced();
            req.body = body.as_bytes().to_vec();
            req
        };
        let start = format!("who=ENC_{token}&b=");

        let on = agent(Some(start.len()), false);
        assert!(on.early_verdict(&announced()).await.is_none());
        let v = on.handle(&with_body(&start)).await;
        assert_eq!((v.action.as_str(), v.status), ("allow", None), "{v:?}");
        // Its place is taken by nothing: that would be the whole upload's.
        assert!(v.req_body.is_none());
        let mut whole = with_body(&start);
        whole.body_truncated = false;
        assert!(on.handle(&whole).await.req_body.is_some_and(|b| b == b"who=alice&b="));
        let v = on.handle(&with_body(&format!("{start}evil"))).await;
        assert_eq!((v.action.as_str(), v.status), ("deny", Some(403)));
        // Nothing of the body came.
        let v = on.handle(&announced()).await;
        assert_eq!((v.action.as_str(), v.status), ("deny", Some(403)));

        let off = agent(None, false);
        assert_eq!(off.early_verdict(&announced()).await.unwrap().status, Some(403));
        assert_eq!(off.handle(&with_body(&start)).await.status, Some(403));

        let api = agent(Some(start.len()), true);
        assert_eq!(api.early_verdict(&announced()).await.unwrap().status, Some(413));
        assert_eq!(api.handle(&with_body(&start)).await.status, Some(413));
        std::env::remove_var(KEY);
    }

    /// Checking large bodies takes long, so only some get a place at a time.
    #[tokio::test(start_paused = true)]
    async fn only_what_the_waf_checks_waits_for_a_place() {
        let rules = "SecRequestBodyAccess On\nSecResponseBodyAccess On\n\
            SecResponseBodyMimeType text/html\n\
            SecRule ARGS \"@contains evil\" \"id:1,phase:2,deny,status:403\"";
        let profile = |engine: &str| json!({"directives": format!("{rules}\nSecRuleEngine {engine}")});
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "default",
            "waf_profiles": {
                "default": {"directives": "SecRuleEngine Off"},
                "on": profile("On"),
                "detect": profile("DetectionOnly"),
                "allow": {"directives": format!("{rules}\nSecRuleEngine On"), "action": "allow"},
                // such a rule makes others deny
                "detect_some": {"directives": format!("{rules}\n\
                    SecRule REQUEST_URI \"@beginsWith /admin\" \"id:2,phase:1,pass,nolog,ctl:ruleEngine=On\"\n\
                    SecRuleEngine DetectionOnly")},
            },
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let with = |mut req: Request, profile: &str, ct: &str, len: usize| {
            let vars = vec![("waf_profile".into(), Value::Str(profile.to_string().into()))];
            req.fields.insert("vars".into(), Value::Kvl(vars));
            req.headers.insert("content-type".into(), vec![ct.to_string().into()]);
            req.body = vec![b'x'; len];
            req
        };
        let upload = |profile: &str, len| {
            let mut req = with(http_request(), profile, "application/x-www-form-urlencoded", len);
            req.fields.insert("method".into(), Value::Str("POST".into()));
            req
        };
        let page = |ct: &str| with(http_response(200), "on", ct, 64 * 1024);

        let taken = agent.heavy.fill();
        for (what, req, status, waited) in [
            ("no WAF rule", upload("", 64 * 1024), None, 0),
            ("small", upload("on", 1024), None, 0),
            ("medium", upload("on", 4 * 1024), Some(503), 5),
            ("large", upload("on", 64 * 1024), Some(503), 5),
            ("detection only", upload("detect", 64 * 1024), None, 1),
            ("detection only, but some", upload("detect_some", 64 * 1024), Some(503), 5),
            ("nothing is blocked", upload("allow", 64 * 1024), None, 1),
            ("a page that rules read", page("text/html"), Some(503), 5),
            ("an image", page("image/png"), None, 0),
        ] {
            let t = tokio::time::Instant::now();
            let v = agent.handle(&req).await;
            assert_eq!((v.status, t.elapsed().as_secs()), (status, waited), "{what}: {v:?}");
        }
        let passed = agent.handle(&upload("detect", 64 * 1024)).await;
        assert_eq!(passed.reason.as_deref(), Some("too many large bodies at once: not checked"));

        drop(taken);
        for profile in ["on", "detect", "detect_some"] {
            let t = tokio::time::Instant::now();
            let v = agent.handle(&upload(profile, 64 * 1024)).await;
            assert_eq!((v.status, v.reason, t.elapsed().as_secs()), (None, None, 0), "{profile}");
        }
    }

    const WAF_PAGE: &str = "https://example.test/sorry";

    /// A WAF profile per action of a WAF rule, all with the same rules.
    fn waf_actions_agent(valkey: Option<String>, events: &std::path::Path) -> PolicyAgent {
        let profile = |action: &str, more: serde_json::Value| {
            let mut p = json!({"action": action, "rule_id": 7, "rule_name": "shop", "directives":
                "SecRequestBodyAccess On\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/html\n\
                 SecRule REQUEST_HEADERS:x-tool \"@contains evil\" \"id:1,phase:1,deny,status:403,msg:'tool'\"\n\
                 SecRule ARGS \"@contains evil\" \"id:2,phase:2,deny,status:403,msg:'args'\"\n\
                 SecRule ARGS \"@contains hidden\" \"id:4,phase:2,deny,status:404,msg:'own'\"\n\
                 SecRule RESPONSE_BODY \"@contains secret\" \"id:3,phase:4,deny,status:403,msg:'leak'\"\n\
                 SecRuleEngine On"});
            p.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            p
        };
        let limit = json!({"rate_limit": {"events": 2, "window_secs": 60, "key": "src", "action": "block"}});
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "captcha": {"challenge_path": "/captcha", "valkey_url": valkey},
            "waf_default_profile": "none",
            "waf_profiles": {
                "none": {"directives": "SecRuleEngine Off"},
                "block": profile("block", json!({})),
                "unknown": profile("explode", json!({})),
                "allow": profile("allow", json!({})),
                "log": profile("log", json!({})),
                "redirect": profile("redirect", json!({"redirect_url": WAF_PAGE})),
                "redirect_nowhere": profile("redirect", json!({})),
                "challenge": profile("challenge", json!({})),
                "block_429": profile("block", json!({"status": 429})),
                "block_200": profile("block", json!({"status": 200})),
                "allow_429": profile("allow", json!({"status": 429})),
                "redirect_429": profile("redirect", json!({"redirect_url": WAF_PAGE, "status": 429})),
                "redirect_nowhere_429": profile("redirect", json!({"status": 429})),
                "challenge_429": profile("challenge", json!({"status": 429})),
                "allow_limited": profile("allow", limit.clone()),
                "log_limited": profile("log", limit.clone()),
                "challenge_limited": profile("challenge", limit),
            },
        }))
        .unwrap();
        PolicyAgent::new(bundle, events.to_str()).unwrap()
    }

    fn waf_req(mut req: Request, profile: &str, uri: &str) -> Request {
        let vars = vec![("waf_profile".into(), Value::Str(profile.to_string().into()))];
        req.fields.insert("vars".into(), Value::Kvl(vars));
        req.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
        req
    }

    fn events_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("pa-waf-{}.log", rand::random::<u64>()))
    }

    /// The action of a WAF rule never came to the agent, and every one blocked.
    #[tokio::test]
    async fn a_waf_rule_does_what_its_action_says() {
        let path = events_path();
        let agent = waf_actions_agent(None, &path);
        let var = |v: &Verdict, name: &str| {
            let of: Vec<_> = v.vars.iter().filter(|(k, _)| k == name).map(|(_, v)| v.to_string()).collect();
            assert!(of.len() < 2, "{name} twice: {of:?}");
            of.first().cloned().unwrap_or_default()
        };
        let cases = [
            ("block", "deny", Some(403), None, "deny", "deny"),
            ("unknown", "deny", Some(403), None, "deny", "deny"),
            ("allow", "allow", None, None, "pass", "pass"),
            ("log", "allow", None, None, "pass", "pass"),
            ("redirect", "redirect", Some(302), Some(WAF_PAGE), "redirect", "redirect"),
            ("redirect_nowhere", "deny", Some(403), None, "deny", "deny"),
            ("challenge", "redirect", Some(302), Some("/captcha?cid="), "challenge", "challenge"),
        ];
        for (profile, action, status, location, waf_action, _) in cases {
            let v = agent.handle(&waf_req(http_request(), profile, "/?q=evil")).await;
            let said = (v.action.as_str(), v.status, v.location.as_deref());
            assert_eq!(said, (action, status, location), "{profile}");
            assert_eq!(var(&v, "waf_action"), waf_action, "{profile}");
            assert_eq!(var(&v, "waf_rules"), "2", "{profile}");
            assert_eq!(v.reason.as_deref(), Some("args"), "{profile}");
            let harmless = agent.handle(&waf_req(http_request(), profile, "/?q=good")).await;
            assert_eq!((harmless.action.as_str(), harmless.reason), ("allow", None), "{profile}");

            // An upload is refused before it is here, but only to block it.
            let mut upload = waf_req(http_request(), profile, "/");
            upload.fields.insert("method".into(), Value::Str("POST".into()));
            upload.headers.insert("x-tool".into(), vec!["evil".into()]);
            upload.body = b"a=b".to_vec();
            let early = agent.early_verdict(&upload).await;
            assert_eq!(early.is_some(), action == "deny", "{profile}: {early:?}");
            if early.is_none() {
                assert_eq!(agent.handle(&upload).await.action, action, "{profile}");
            }

            // Not a rule but the WAF itself, as it did not see all of it: nobody
            // gets around that with a challenge.
            let mut cut = waf_req(http_request(), profile, "/");
            cut.body = b"a=b".to_vec();
            cut.body_truncated = true;
            let v = agent.handle(&cut).await;
            let passes = ["allow", "log"].contains(&profile);
            assert_eq!(v.action, if passes { "allow" } else { "deny" }, "{profile}: {v:?}");
        }
        let logged: Vec<_> = events_of("waf", &path, 3 * cases.len())
            .await
            .iter()
            .map(|e| [&e["action"], &e["rule_id"]].map(|v| v.as_str().unwrap().to_string()))
            .collect();
        let expected: Vec<_> = cases
            .iter()
            .flat_map(|(.., event)| {
                let cut = if *event == "pass" { "pass" } else { "deny" };
                [[event, "2"], [event, "1"], [cut, ""]].map(|e| e.map(String::from))
            })
            .collect();
        assert_eq!(logged, expected);
    }

    /// The CRS denies with a rule that only adds up scores. The log named that
    /// one alone, and without a severity, so nobody could see what the attack was.
    #[tokio::test]
    async fn the_log_names_the_rules_behind_an_anomaly_score() {
        let path = events_path();
        let crs = "SecRequestBodyAccess On\n\
             SecAction \"id:901000,phase:1,pass,nolog,setvar:tx.score=0\"\n\
             SecRule REQUEST_HEADERS:x-tool \"@contains scan\" \"id:920350,phase:1,pass,log,severity:'WARNING',\
             msg:'Odd header',setvar:tx.score=+3\"\n\
             SecRule REQUEST_URI \"@contains /.env\" \"id:930130,phase:1,pass,log,severity:'CRITICAL',\
             msg:'Restricted File Access Attempt',setvar:tx.score=+5\"\n\
             SecRule TX:score \"@ge 5\" \"id:949110,phase:2,deny,status:403,\
             msg:'Inbound Anomaly Score Exceeded (Total Score: %{tx.score})'\"\n\
             SecRuleEngine On";
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "block",
            "waf_profiles": {
                "block": {"directives": crs, "action": "block"},
                "log": {"directives": crs, "action": "log"},
            },
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        for (profile, action) in [("block", "deny"), ("log", "allow")] {
            let mut req = waf_req(http_request(), profile, "/.env");
            req.headers.insert("x-tool".into(), vec!["scan".into()]);
            let v = agent.handle(&req).await;
            assert_eq!(v.action, action, "{profile}");
            // The proxy gets what it always got.
            let vars: Vec<_> = v.vars.iter().filter(|(k, _)| k.starts_with("waf_rule")).collect();
            assert_eq!(format!("{vars:?}"), r#"[("waf_rules", "949110"), ("waf_rule_id", "949110")]"#);
        }
        for (e, action) in events_of("waf", &path, 2).await.iter().zip(["deny", "pass"]) {
            assert_eq!((&e["action"], &e["rule_id"]), (&json!(action), &json!("930130")));
            assert_eq!((&e["severity"], &e["msg"]), (&json!("CRITICAL"), &json!("Restricted File Access Attempt")));
            assert_eq!(e["detail"]["matched_rules"], "930130,920350,949110");
            assert_eq!(e["detail"]["reason"], "Inbound Anomaly Score Exceeded (Total Score: 8)");
            assert_eq!(e["detail"]["rules"], json!([
                {"rule_id": "930130", "severity": "CRITICAL", "msg": "Restricted File Access Attempt"},
                {"rule_id": "920350", "severity": "WARNING", "msg": "Odd header",
                 "target": "REQUEST_HEADERS:x-tool"},
            ]));
        }
    }

    /// An exception for one field needs its name. Its value stays out of the log.
    #[tokio::test]
    async fn the_log_names_the_fields_that_matched() {
        let path = events_path();
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "block",
            "waf_profiles": {"block": {"directives": "SecRequestBodyAccess On\n\
                SecRule ARGS|ARGS_NAMES \"@contains secret\" \"id:100,phase:2,pass,log,msg:'Seen'\"\n\
                SecRule ARGS:/^a/ \"@contains secret\" \"id:101,phase:2,deny,status:403,msg:'Chained',setvar:tx.seen=1,chain\"\n\
                    SecRule REQUEST_METHOD \"@streq GET\" \"chain\"\n\
                    SecRule TX:seen \"@eq 1\" \"t:none\"\n\
                SecRuleEngine On"}},
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        let v = agent.handle(&waf_req(http_request(), "block", "/?a=my-secret&b=secret&c=no")).await;
        assert_eq!(v.action, "deny");
        let e = &events_of("waf", &path, 1).await[0];
        assert_eq!(e["detail"]["profile"], "block");
        let targets: Vec<_> = e["detail"]["rules"].as_array().unwrap().iter().map(|r| &r["target"]).collect();
        assert_eq!(targets, [&json!("ARGS:a"), &json!("ARGS:a")]);
        assert!(!e["detail"].to_string().contains("my-secret"));
    }

    /// A WAF whose signatures cannot be read must not look like no WAF: that let
    /// every request through, and Apply said that all went well.
    #[tokio::test]
    async fn a_waf_that_does_not_load_lets_nothing_through() {
        let bundle = |profiles: serde_json::Value| -> PolicyBundle {
            serde_json::from_value(json!({"waf_default_profile": "default", "waf_profiles": profiles})).unwrap()
        };
        let good = json!({"directives": "SecRuleEngine On\nSecRule ARGS \"@contains evil\" \"id:1,phase:2,deny,status:403\""});
        let broken = json!({"directives": "SecRuleEngine On\nSecRule ARG \"@contains evil\" \"id:1,phase:2,deny,status:403\""});
        let missing = json!({"conf_path": "/nonexistent/waf.conf"});
        let ask = golden_req("default", &json!("/x?q=evil"));

        // From the start, such as after the files of the CRS are gone.
        for bad in [&broken, &missing] {
            let agent = PolicyAgent::new(bundle(json!({"default": bad})), None).unwrap();
            let v = agent.handle(&ask).await;
            assert_eq!((v.action.as_str(), v.status), ("deny", Some(500)), "{bad}");
        }
        let agent = PolicyAgent::new(bundle(json!({})), None).unwrap();
        assert_eq!(agent.handle(&ask).await.action, "allow", "without a WAF");

        // A new configuration with one is refused, and the old one goes on.
        for bad in [&broken, &missing] {
            for old in [json!({}), json!({"default": good})] {
                let agent = PolicyAgent::new(bundle(old.clone()), None).unwrap();
                let before = agent.handle(&ask).await.action;
                for new in [json!({"default": bad}), json!({"default": good, "listener_2": bad})] {
                    let refused = agent.reload(bundle(new.clone())).unwrap_err().to_string();
                    assert!(refused.contains("profile"), "{refused}");
                    assert_eq!(agent.handle(&ask).await.action, before, "{old} -> {new}");
                }
            }
        }
    }

    /// The first condition of a signature can match an innocent field, or every
    /// header there is. The log names the one that a later condition is about.
    #[tokio::test]
    async fn the_log_names_the_field_that_a_later_condition_picks() {
        let start = "\"id:942100,phase:2,deny,status:403,msg:'Attack',capture,t:none,t:lowercase";
        // As in CRS 942440, 932200, 931130, 942570, 942521 and 920450.
        for (rules, field) in [
            (format!("SecRule ARGS \"@rx --\" {start},chain\"\nSecRule MATCHED_VARS \"!@rx ^token\" \"t:none\""), Some("ARGS:Note")),
            (format!("SecRule ARGS \"@rx --\" {start},chain\"\nSecRule MATCHED_VARS \"@rx -\" \"t:none,chain\"\nSecRule MATCHED_VARS \"@rx evil\" \"t:none\""), Some("ARGS:Note")),
            (format!("SecRule ARGS \"@rx (.*)--\" {start},setvar:'tx.p_%{{MATCHED_VAR_NAME}}=.%{{tx.1}}',chain\"\nSecRule TX:/^p_/ \"!@contains token\" \"t:none\""), Some("ARGS:Note")),
            (format!("SecRule ARGS \"@rx --.*\" {start},setvar:'tx.count=+1',setvar:'tx.rest_%{{tx.count}}_%{{matched_var_name}}=%{{tx.0}}',chain\"\nSecRule TX:/^rest_/ \"@contains evil\" \"t:none\""), Some("ARGS:Note")),
            (format!("SecRule ARGS \"@rx (token|call)\" {start},setvar:'tx.word_%{{TX.1}}=%{{TX.1}} within %{{MATCHED_VAR_NAME}}',chain\"\nSecRule TX:word_call \"@rx within\" \"t:none\""), Some("ARGS:Note")),
            (format!("SecRule REQUEST_HEADERS_NAMES \"@rx ^.*$\" {start},setvar:'tx.header_%{{tx.0}}=/%{{tx.0}}/',chain\"\nSecRule TX:/^header_/ \"@within /x-override/ /x-other/\" \"t:none\""), Some("REQUEST_HEADERS_NAMES:x-override")),
            // It cannot be told which one: the last match counts here.
            (format!("SecRule ARGS \"@rx (.*)--\" {start},chain\"\nSecRule TX:1 \"@contains call\" \"t:none\""), None),
            (format!("SecRule ARGS \"@rx --\" {start},chain\"\nSecRule MATCHED_VAR \"@contains call\" \"t:none\""), None),
            // Whatever matched first, the later condition is about something else.
            (format!("SecRule ARGS \"@rx --\" {start},chain\"\nSecRule REQUEST_METHOD \"@streq GET\" \"t:none\""), Some("ARGS:id")),
        ] {
            let path = events_path();
            let agent = |exception: &str| {
                let bundle = json!({"waf_profiles": {"p": {"directives": format!("SecRuleEngine On\n{exception}{rules}\n")}}});
                PolicyAgent::new(serde_json::from_value(bundle).unwrap(), path.to_str()).unwrap()
            };
            let mut req = golden_req("p", &json!("/x?id=token--1&Note=call--evil"));
            req.headers.insert("x-override".into(), vec!["1".into()]);
            assert_eq!(agent("").handle(&req).await.action, "deny", "{rules}");
            let logged = events_of("waf", &path, 1).await[0]["detail"]["rules"][0]["target"].clone();
            assert_eq!(logged.as_str(), field, "{rules}");
            // The exception that is made from it helps, and for this field only.
            if let Some(field) = field.filter(|f| *f != "ARGS:id") {
                let one = agent(&format!("SecAction \"id:990200,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;{field}\"\n"));
                assert_eq!(one.handle(&req).await.action, "allow", "{rules}");
                let mut other = golden_req("p", &json!("/x?id=token--1&Other=call--evil"));
                other.headers.insert("x-other".into(), vec!["1".into()]);
                assert_eq!(one.handle(&other).await.action, "deny", "{rules}");
            }
        }
    }

    /// Upper and lower case count in the name of a field, but the engine stores
    /// it in lower case.
    #[tokio::test]
    async fn the_log_spells_a_field_as_the_request_does() {
        let rules = "SecRuleEngine On\nSecRequestBodyAccess On\n\
            SecRule REQUEST_HEADERS:Content-Type \"@contains json\" \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
            SecRule ARGS|REQUEST_COOKIES \"@rx --.*\" \"id:942100,phase:2,deny,status:403,msg:'Attack',capture,\
            setvar:'tx.count=+1',setvar:'tx.rest_%{tx.count}_%{matched_var_name}=%{tx.0}',chain\"\n\
            SecRule TX:/^rest_/ \"@contains evil\" \"t:none\"\n";
        for (uri, content_type, body, cookie, field) in [
            ("/x?id=token--1&userName=call--evil", "", "", "", Some("ARGS:userName")),
            ("/x?id=token--1&user%5BfirstName%5D=call--evil", "", "", "", Some("ARGS:user[firstName]")),
            ("/x", "application/x-www-form-urlencoded", "id=token--1&Note=note--evil", "", Some("ARGS:Note")),
            ("/x", "application/json", r#"{"id":"token--1","User":{"Notes":["a","b--evil"]}}"#, "", Some("ARGS:json.User.Notes.1")),
            ("/x", "application/json", r#"{"id":"token--1","User" : {"firstName" : "b--evil"}}"#, "", Some("ARGS:json.User.firstName")),
            ("/x?id=token--1", "", "", "a=1; cartId=b--evil", Some("REQUEST_COOKIES:cartId")),
            // Two fields: which one it is about cannot be told.
            ("/x?id=token--1&note=no&Note=call--evil", "", "", "", None),
        ] {
            let path = events_path();
            let agent = |exception: &str| {
                let bundle = json!({"waf_profiles": {"p": {"directives": format!("{exception}{rules}")}}});
                PolicyAgent::new(serde_json::from_value(bundle).unwrap(), path.to_str()).unwrap()
            };
            let mut req = golden_req("p", &json!(uri));
            for (name, value) in [("content-type", content_type), ("cookie", cookie)] {
                if !value.is_empty() {
                    req.headers.insert(name.into(), vec![value.into()]);
                }
            }
            req.body = body.as_bytes().to_vec();
            assert_eq!(agent("").handle(&req).await.action, "deny", "{uri} {body}");
            let logged = events_of("waf", &path, 1).await[0]["detail"]["rules"][0]["target"].clone();
            assert_eq!(logged.as_str(), field, "{uri} {body}");
            if let Some(field) = field {
                let one = agent(&format!("SecAction \"id:990200,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;{field}\"\n"));
                assert_eq!(one.handle(&req).await.action, "allow", "{uri} {body}");
            }
        }
    }

    /// The event log names a field only if an exception for that field helps, and
    /// leaves the rest of the signature on. Else an exception would be made that
    /// does nothing, or one that turns off more than it says.
    #[tokio::test]
    async fn the_log_names_no_field_that_cannot_be_left_out() {
        let chain = |first: &str, second: &str| {
            format!("SecRule {first} \"id:942100,phase:2,deny,status:403,msg:'Attack',chain\"\nSecRule {second} \"t:none\"\n")
        };
        let evil = "\"@contains evil\"";
        for (rules, field) in [
            (chain(&format!("ARGS {evil}"), "REQUEST_METHOD \"@streq GET\""), Some("ARGS:q")),
            (chain(&format!("ARGS {evil}"), &format!("MATCHED_VARS {evil}")), Some("ARGS:q")),
            // Only the first condition of a chain leaves anything out.
            (chain("REQUEST_METHOD \"@streq GET\"", &format!("ARGS {evil}")), None),
            (chain("TX:none|REQUEST_METHOD \"@streq GET\"", &format!("ARGS {evil}")), Some("REQUEST_METHOD")),
            // It is counted all the same.
            (chain("&REQUEST_HEADERS:Accept \"@eq 0\"", &format!("ARGS {evil}")), None),
            ("SecRule &ARGS:q|&ARGS \"@ge 1\" \"id:942100,phase:2,deny,status:403\"\n".to_string(), None),
            (format!("SecRule REQUEST_URI {evil} \"id:942100,phase:2,deny,status:403\"\n"), None),
            (format!("SecRule REQUEST_URI|ARGS {evil} \"id:942100,phase:2,deny,status:403\"\n"), Some("REQUEST_URI")),
        ] {
            let path = events_path();
            let agent = |exception: &str| {
                let bundle = json!({"waf_profiles": {"p": {"directives": format!("SecRuleEngine On\n{exception}{rules}")}}});
                PolicyAgent::new(serde_json::from_value(bundle).unwrap(), path.to_str()).unwrap()
            };
            let req = golden_req("p", &json!("/x?q=evil"));
            assert_eq!(agent("").handle(&req).await.action, "deny", "{rules}");
            let logged = events_of("waf", &path, 1).await[0]["detail"]["rules"][0]["target"].clone();
            assert_eq!(logged.as_str(), field, "{rules}");
            if field == Some("ARGS:q") {
                let one = agent("SecAction \"id:990200,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:q\"\n");
                assert_eq!(one.handle(&req).await.action, "allow", "{rules}");
                assert_eq!(one.handle(&golden_req("p", &json!("/x?r=evil"))).await.action, "deny", "{rules}");
            }
        }
    }

    /// The profile of a WAF policy that uses the CRS, with `signatures` for its files.
    fn with_signatures(directives: &serde_json::Value, signatures: &serde_json::Value) -> serde_json::Value {
        let text = |v: &serde_json::Value| {
            v.as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        let lines = text(directives).into_iter().filter_map(|line| match line.strip_prefix("Include ") {
            Some(file) if file.ends_with("rules/*.conf") => Some(text(signatures).join("\n")),
            Some(_) => None,
            None => Some(line),
        });
        json!({"directives": lines.collect::<Vec<_>>().join("\n") + "\n"})
    }

    /// A request to `profile`: its address, or `{uri, method, ip, headers, form, json}`.
    fn golden_req(profile: &str, of: &serde_json::Value) -> Request {
        let text = |name: &str| of[name].as_str();
        let mut req = waf_req(http_request(), profile, of.as_str().or_else(|| text("uri")).unwrap());
        for (name, value) in of["headers"].as_object().into_iter().flatten() {
            req.headers.insert(name.clone().into(), vec![value.as_str().unwrap().to_string().into()]);
        }
        let form = text("form").map(|b| (b, "application/x-www-form-urlencoded"));
        if let Some((body, kind)) = form.or(text("json").map(|b| (b, "application/json"))) {
            if !req.headers.contains_key("content-type") {
                req.headers.insert("content-type".into(), vec![kind.to_string().into()]);
            }
            req.fields.insert("method".into(), Value::Str("POST".into()));
            req.body = body.as_bytes().to_vec();
        }
        if let Some(method) = text("method") {
            req.fields.insert("method".into(), Value::Str(method.to_string().into()));
        }
        if let Some(ip) = text("ip") {
            req.fields.insert("src-ip".into(), Value::Ipv4(ip.parse().unwrap()));
        }
        req
    }

    /// The response to `req` as the proxy sends it: without the body of `req`.
    fn golden_page(mut req: Request) -> Request {
        let mut sent: Vec<_> = req
            .headers
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k.to_string().into(), Value::Str(v.to_string().into()))))
            .collect();
        if !req.body.is_empty() {
            sent.push(("Content-Length".into(), Value::Str(req.body.len().to_string().into())));
        }
        req.fields.insert("req-headers".into(), Value::Kvl(sent));
        req.fields.insert("status".into(), Value::Uint(200));
        req.msg = "http-response".into();
        req.headers.clear();
        req.body.clear();
        req
    }

    /// The backend tests that these are the directives it makes of these
    /// policies: test_waf_policy_golden.py.
    #[tokio::test]
    async fn exceptions_let_through_only_what_they_are_for() {
        let golden: serde_json::Value =
            serde_json::from_str(include_str!("../../shared/waf-policy-golden.json")).unwrap();
        let cases = golden["cases"].as_array().unwrap();
        let name = |case: &serde_json::Value| case["name"].as_str().unwrap().to_string();
        let profiles: serde_json::Map<_, _> =
            cases.iter().map(|c| (name(c), with_signatures(&c["directives"], &golden["signatures"]))).collect();
        let bundle: PolicyBundle = serde_json::from_value(json!({"waf_profiles": profiles})).unwrap();
        assert_eq!(check_bundle(&bundle).unwrap().waf_profiles, cases.len());
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let mut wrong = Vec::new();
        for case in cases {
            for (answer, action) in [("blocked", "deny"), ("passed", "allow")] {
                for of in case[answer].as_array().unwrap() {
                    let v = agent.handle(&golden_req(&name(case), of)).await;
                    if v.action != action || (action == "deny" && v.status != Some(403)) {
                        wrong.push(format!("{}: {of} is not {answer}: {} {:?} {:?}", name(case), v.action, v.status, v.reason));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // The backend has done the work by the time of the response, so what got
        // through must not be denied then: its body is no longer there, and with
        // it what an exception may depend on.
        for (case, of) in cases.iter().flat_map(|c| c["passed"].as_array().unwrap().iter().map(move |of| (c, of))) {
            let page = golden_page(golden_req(&name(case), of));
            let v = agent.handle(&page).await;
            assert_eq!(v.action, "allow", "{}: the page for {of}: {:?}", name(case), v.reason);
        }
        // Without a body, nothing is missing that could be the reason.
        let page = golden_page(golden_req("no exceptions", &json!("/?q=1%27%20OR%20%271%27%3D%271")));
        assert_eq!(agent.handle(&page).await.action, "deny");
    }

    /// What stayed below the score that denies left no trace. So nobody saw
    /// what the CRS noticed until it blocked somebody.
    #[tokio::test]
    async fn the_log_has_scores_also_of_what_passed() {
        let golden: serde_json::Value =
            serde_json::from_str(include_str!("../../shared/waf-policy-golden.json")).unwrap();
        let cases = golden["cases"].as_array().unwrap();
        let policy = |name: &str| {
            let case = cases.iter().find(|c| c["name"] == name).unwrap();
            with_signatures(&case["directives"], &golden["signatures"])
        };
        let path = events_path();
        let bundle = json!({"waf_profiles": {
            "low": policy("no exceptions"), "high": policy("a score of 10"), "detect": policy("detection only"),
        }});
        let agent = PolicyAgent::new(serde_json::from_value(bundle).unwrap(), path.to_str()).unwrap();
        let sql = "/?q=1%27%20OR%20%271%27%3D%271";
        let both = format!("{sql}&p=%3Cscript%3E");
        for (profile, uri, action) in [
            ("low", "/?q=hello", "allow"),
            ("low", sql, "deny"),
            ("high", sql, "allow"),
            ("high", &both, "deny"),
            ("detect", &both, "allow"),
        ] {
            assert_eq!(agent.handle(&golden_req(profile, &json!(uri))).await.action, action, "{profile} {uri}");
        }
        let logged = events_of("waf", &path, 4).await;
        let logged: Vec<_> = logged
            .iter()
            .map(|e| {
                let d = &e["detail"];
                let of: Vec<_> = ["matched_rules", "score", "threshold", "noticed"].iter().map(|k| d[k].to_string()).collect();
                format!("{} {}", e["action"].as_str().unwrap(), of.join(" "))
            })
            .collect();
        assert_eq!(logged, [
            r#"deny "942100,949110" 5 5 false"#,
            r#"pass "942100" 5 10 true"#,
            r#"deny "941100,942100,949110" 10 10 false"#,
            r#"pass "941100,942100,949110" 10 5 false"#,
        ]);

        // However many there are, what was denied is not pushed out.
        let path = events_path();
        let bundle = json!({"waf_profiles": {"high": policy("a score of 10")}});
        let agent = PolicyAgent::new(serde_json::from_value(bundle).unwrap(), path.to_str()).unwrap();
        let started = std::time::Instant::now();
        for _ in 0..50 {
            agent.handle(&golden_req("high", &json!(sql))).await;
        }
        agent.handle(&golden_req("high", &json!(both))).await;
        // It is the last one to be written.
        let logged = events_when("waf", &path, |events| events.iter().any(|e| e["action"] == "deny")).await;
        let denied = logged.iter().filter(|e| e["action"] == "deny").count();
        // Five in each second that it took a part of.
        let most = 5 * (started.elapsed().as_secs() as usize + 2) + 1;
        assert!(denied == 1 && (6..=most).contains(&logged.len()), "{} events, {denied} denied", logged.len());
    }

    /// The UI makes an exception of the fields in the log. So each has to be a
    /// name that the engine takes, and the exception has to work.
    #[tokio::test]
    async fn an_exception_for_a_logged_field_works() {
        let rules = "SecRequestBodyAccess On\n\
            SecRule REQUEST_HEADERS:Content-Type \"@contains json\" \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
            SecRule REQUEST_BASENAME|REQUEST_HEADERS|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS|ARGS_NAMES|FILES|FILES_NAMES|XML:/* \
            \"@contains evil\" \"id:942100,phase:2,deny,status:403,msg:'Attack',tag:'attack-sqli'\"\nSecRuleEngine On\n";
        let with = |headers: serde_json::Value, body: &str| {
            let mut req = golden_req("p", &json!({"uri": "/x", "method": "POST", "headers": headers}));
            req.body = body.as_bytes().to_vec();
            req
        };
        let of = |v: serde_json::Value| golden_req("p", &v);
        let part = |disposition: &str| {
            let body = format!("--b\r\nContent-Disposition: form-data; {disposition}\r\n\r\nsome evil\r\n--b--\r\n");
            with(json!({"content-type": "multipart/form-data; boundary=b"}), &body)
        };
        for (what, req, field) in [
            ("query", of(json!("/x?q=evil")), "ARGS:q"),
            ("odd name", of(json!("/x?a[b][]=evil")), "ARGS:a[b][]"),
            ("name", of(json!("/x?evil=1")), "ARGS_NAMES:evil"),
            ("path", of(json!("/x/evil")), "REQUEST_BASENAME"),
            ("form", of(json!({"uri": "/x", "form": "a=1&q=evil"})), "ARGS:q"),
            ("json", of(json!({"uri": "/x", "json": r#"{"a": {"b": ["evil"]}}"#})), "ARGS:json.a.b.0"),
            ("cookie", of(json!({"uri": "/x", "headers": {"cookie": "a=1; sid=evil"}})), "REQUEST_HEADERS:cookie"),
            ("header", of(json!({"uri": "/x", "headers": {"user-agent": "evil"}})), "REQUEST_HEADERS:user-agent"),
            ("multipart", part("name=\"note\""), "ARGS:note"),
            ("file", part("name=\"doc\"; filename=\"evil.txt\""), "FILES:doc"),
        ] {
            let path = events_path();
            let agent = |exceptions: &str, log: Option<&str>| {
                let bundle = json!({"waf_profiles": {"p": {"directives": format!("{exceptions}{rules}")}}});
                PolicyAgent::new(serde_json::from_value(bundle).unwrap(), log).unwrap()
            };
            let mut exceptions = String::new();
            // One per field: the log names the first of a rule only.
            for n in 0..5 {
                let v = agent(&exceptions, path.to_str()).handle(&req).await;
                if v.action == "allow" {
                    break;
                }
                let logged = events_of("waf", &path, 1).await[0]["detail"]["rules"][0]["target"].clone();
                let target = logged.as_str().unwrap_or_else(|| panic!("{what}: no field"));
                if n == 0 {
                    assert_eq!(target, field, "{what}");
                }
                exceptions += &format!(
                    "SecRule REQUEST_FILENAME \"@beginsWith /x\" \"id:{},phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;{target}\"\n",
                    990200 + n
                );
            }
            let v = agent(&exceptions, None).handle(&req).await;
            assert_eq!(v.action, "allow", "{what}, with {exceptions}");
        }
    }

    /// Angie keeps the vars of the request, which had passed: so the log said
    /// `pass` of a response that the WAF refused.
    #[tokio::test]
    async fn a_refused_response_has_waf_vars_of_its_own() {
        let agent = waf_actions_agent(None, &events_path());
        let waf_vars = |v: &Verdict| {
            let vars = v.vars.iter().filter(|(k, _)| k.contains("waf_") && k != "waf_profile");
            vars.map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>()
        };
        let page = |profile: &str, body: &str| {
            let mut req = waf_req(http_response(200), profile, "/");
            req.headers.insert("content-type".into(), vec!["text/html".into()]);
            req.body = body.as_bytes().to_vec();
            req
        };
        for (profile, action) in [("block", "deny"), ("redirect", "redirect")] {
            let v = agent.handle(&page(profile, "a secret")).await;
            assert_eq!(v.action, action);
            let mut vars = waf_vars(&v);
            vars.sort();
            let action = format!("res_waf_action={action}");
            assert_eq!(vars, [&action, "res_waf_anomaly_score=0", "res_waf_rule_id=3", "res_waf_rules=3"]);
        }
        // Nothing of this hides what the WAF said of the request.
        for v in [agent.handle(&page("block", "hello")).await, agent.handle(&page("allow", "a secret")).await] {
            assert_eq!(v.action, "allow");
            assert!(waf_vars(&v).iter().all(|var| var.starts_with("waf_")));
        }
        let v = agent.handle(&waf_req(http_request(), "block", "/?q=evil")).await;
        assert!(waf_vars(&v).contains(&"waf_action=deny".to_string()));
    }

    /// A WAF rule set to "Detection only" left no trace: no page showed what it
    /// would have blocked.
    #[tokio::test]
    async fn detection_only_logs_what_it_would_have_blocked() {
        let path = events_path();
        let crs = "SecRequestBodyAccess On\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/html\n\
             SecAction \"id:901000,phase:1,pass,nolog,setvar:tx.in=0,setvar:tx.out=0\"\n\
             SecRule REQUEST_HEADERS:x-tool \"@streq mine\" \"id:1000,phase:1,allow,nolog\"\n\
             SecRule REQUEST_HEADERS:x-tool \"@contains scan\" \"id:920350,phase:1,pass,log,severity:'WARNING',\
             msg:'Odd header',setvar:tx.in=+3\"\n\
             SecRule REQUEST_URI \"@contains /.env\" \"id:930130,phase:1,pass,log,severity:'CRITICAL',\
             msg:'Restricted File Access Attempt',setvar:tx.in=+5\"\n\
             SecRule TX:in \"@ge 5\" \"id:949110,phase:2,deny,status:403,\
             msg:'Inbound Anomaly Score Exceeded (Total Score: %{tx.in})'\"\n\
             SecRule RESPONSE_BODY \"@contains secret\" \"id:950100,phase:4,pass,log,severity:'ERROR',\
             msg:'Leak',setvar:tx.out=+4\"\n\
             SecRule TX:out \"@ge 4\" \"id:959100,phase:4,deny,status:403,msg:'Outbound Anomaly Score Exceeded'\"\n\
             SecRuleEngine ";
        // Whatever the action of the rule: the engine never denies.
        let profile = |engine: &str, action: &str| json!({"directives": format!("{crs}{engine}"), "action": action});
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "detect",
            "waf_profiles": {
                "detect": profile("DetectionOnly", "block"),
                "detect_log": profile("DetectionOnly", "log"),
                "on": profile("On", "block"),
            },
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        let ask = |profile: &str, uri: &str, tool: &str| {
            let mut req = waf_req(http_request(), profile, uri);
            req.headers.insert("x-tool".into(), vec![tool.to_string().into()]);
            req
        };
        let page = |profile: &str, uri: &str, tool: &str, body: &str| {
            let mut req = waf_req(http_response(200), profile, uri);
            req.headers.insert("content-type".into(), vec!["text/html".into()]);
            req.fields.insert(
                "req-headers".into(),
                Value::Kvl(vec![("x-tool".into(), Value::Str(tool.to_string().into()))]),
            );
            req.body = body.as_bytes().to_vec();
            req
        };
        for profile in ["detect", "detect_log"] {
            // Below the threshold, harmless, or let through by an allow rule.
            for (uri, tool) in [("/", "scan"), ("/", ""), ("/.env", "mine")] {
                let v = agent.handle(&ask(profile, uri, tool)).await;
                assert_eq!(v.action, "allow", "{profile} {uri} {tool}");
            }
            let v = agent.handle(&ask(profile, "/.env", "scan")).await;
            assert_eq!((v.action.as_str(), v.reason.as_deref()), ("allow", None), "{profile}");
            // The proxy gets what it always got.
            let vars: Vec<_> =
                v.vars.iter().filter(|(k, _)| k.starts_with("waf_")).map(|(k, v)| format!("{k}={v}")).collect();
            let name = format!("waf_profile={profile}");
            let rules = "waf_rules=901000,920350,930130,949110";
            assert_eq!(vars, [&name, "waf_action=pass", "waf_anomaly_score=0", rules, "waf_rule_id=901000"]);
            // The page of that request is no second event, and a leak names
            // its own rules only.
            assert_eq!(agent.handle(&page(profile, "/.env", "scan", "hello")).await.action, "allow");
            assert_eq!(agent.handle(&page(profile, "/.env", "scan", "a secret")).await.action, "allow");
        }
        // A denied page is not denied for what is odd about its request.
        assert_eq!(agent.handle(&page("on", "/", "scan", "a secret")).await.action, "deny");

        let logged: Vec<_> = events_of("waf", &path, 7)
            .await
            .iter()
            .map(|e| {
                let of = |k: &str| e[k].as_str().unwrap_or("-").to_string();
                if e["detail"]["noticed"] == true {
                    return format!("noticed {}", of("rule_id"));
                }
                let matched = e["detail"]["matched_rules"].as_str().unwrap();
                let reason = e["detail"]["reason"].as_str().unwrap();
                format!("{} {} {} | {matched} | {reason}", of("action"), of("rule_id"), of("severity"))
            })
            .collect();
        let request = "pass 930130 CRITICAL | 930130,920350,949110 | Inbound Anomaly Score Exceeded (Total Score: 8)";
        let leak = "950100 ERROR | 950100,959100 | Outbound Anomaly Score Exceeded";
        let passed = format!("pass {leak}");
        let denied = format!("deny {leak}");
        let below = "noticed 920350";
        assert_eq!(logged, [below, request, &passed, below, request, &passed, &denied]);
    }

    /// The limit was one for all, and what a quiet listener noticed got lost.
    #[tokio::test]
    async fn a_busy_listener_does_not_take_the_log_of_a_quiet_one() {
        let path = events_path();
        let rule = "SecRuleEngine On\nSecRule REQUEST_URI \"@contains odd\" \"id:920350,phase:1,pass,log,msg:'Odd'\"\n";
        let profile = json!({"directives": rule});
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "busy",
            "waf_profiles": {"busy": profile, "quiet": profile},
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        for _ in 0..40 {
            assert_eq!(agent.handle(&waf_req(http_request(), "busy", "/odd")).await.action, "allow");
        }
        assert_eq!(agent.handle(&waf_req(http_request(), "quiet", "/odd")).await.action, "allow");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let logged = events_of("waf", &path, 1).await;
        let of = |name: &str| logged.iter().filter(|e| e["detail"]["profile"] == name).count();
        assert_eq!(of("quiet"), 1);
        // Two seconds' worth at most, if a new one began in between.
        assert!((5..=10).contains(&of("busy")), "{}", of("busy"));
    }

    /// A denial that came before the body did not count for the limit of the
    /// policy, so clients that attack with a body were never stopped.
    #[tokio::test]
    async fn an_early_denial_counts_for_the_limit() {
        for key in ["src", "header"] {
            let bundle: PolicyBundle = serde_json::from_value(json!({
                "waf_default_profile": "shop",
                "waf_profiles": {"shop": {
                    "directives": "SecRequestBodyAccess On\n\
                        SecRule REQUEST_HEADERS:x-tool \"@contains evil\" \"id:1,phase:1,deny,status:403\"\nSecRuleEngine On",
                    "rate_limit": {"events": 2, "window_secs": 60, "key": key, "header": "x-api-key", "action": "block"},
                }},
            }))
            .unwrap();
            let agent = PolicyAgent::new(bundle, None).unwrap();
            let visit = |tool: &str, who: &str| {
                let mut req = waf_req(http_request(), "shop", "/");
                req.headers.insert("x-tool".into(), vec![tool.to_string().into()]);
                req.headers.insert("x-api-key".into(), vec![who.to_string().into()]);
                req
            };
            for _ in 0..3 {
                let mut attack = visit("evil", "one");
                attack.body = b"a=1".to_vec().into();
                let v = match agent.early_verdict(&attack).await {
                    Some(v) => v,
                    None => agent.handle(&attack).await,
                };
                assert_eq!(v.status, Some(403));
            }
            assert_eq!(agent.handle(&visit("none", "one")).await.status, Some(429), "{key}");
            let other = if key == "src" { Some(429) } else { None };
            assert_eq!(agent.handle(&visit("none", "two")).await.status, other, "{key}");
        }
    }

    /// Whoever had solved the challenge was in the list with every request.
    #[tokio::test]
    async fn only_who_is_challenged_is_logged_as_that() {
        let path = events_path();
        let agent = ruled_agent(Some(valkey_with_a_solved_challenge().await), &path, json!({}));
        for cookie in ["_cv=solved", "_cv=solved", "_cv=other"] {
            let mut req = waf_req(http_request(), "on", "/challenge");
            req.headers.insert("cookie".into(), vec![cookie.into()]);
            agent.handle(&req).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(events_of("rules", &path, 1).await.len(), 1);
    }

    /// Visitors saw a challenge, and nothing said why.
    #[tokio::test]
    async fn the_challenge_of_a_waf_limit_is_logged() {
        let path = events_path();
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "captcha": {"challenge_path": "/captcha"},
            "waf_default_profile": "shop",
            "waf_profiles": {"shop": {
                "directives": "SecRule REQUEST_URI \"@contains evil\" \"id:1,phase:1,deny,status:403\"\nSecRuleEngine On",
                "rate_limit": {"events": 1, "window_secs": 60, "key": "src", "action": "challenge"},
            }},
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        for _ in 0..2 {
            agent.handle(&waf_req(http_request(), "shop", "/evil")).await;
        }
        assert_eq!(agent.handle(&waf_req(http_request(), "shop", "/")).await.status, Some(302));
        let logged = events_of("ratelimit", &path, 1).await;
        assert_eq!(logged[0]["action"], "challenge");
    }

    /// The Events tab filters by both.
    #[tokio::test]
    async fn waf_events_name_the_listener_and_what_was_done() {
        let path = events_path();
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "listener_1",
            "waf_profiles": {"listener_1": {"directives":
                "SecRule REQUEST_URI \"@contains old\" \"id:1,phase:1,redirect:'https://example.com/new',status:302\"\nSecRuleEngine On"}},
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        assert_eq!(agent.handle(&waf_req(http_request(), "listener_1", "/old")).await.action, "redirect");
        assert_eq!(agent.handle(&waf_req(http_request(), "listener_9", "/")).await.status, Some(500));
        let logged = events_of("waf", &path, 2).await;
        assert_eq!((&logged[0]["action"], &logged[0]["detail"]["profile"]), (&json!("redirect"), &json!("listener_1")));
        assert_eq!(logged[1]["detail"]["profile"], "listener_9");
    }

    /// A path that leads out of the site, for one. The proxy refuses it without
    /// asking, and only its own page comes here. The log showed an attack
    /// without a path or a host for each of them, and the visitor got a 403.
    #[tokio::test]
    async fn what_the_proxy_could_not_read_is_no_attack() {
        let path = events_path();
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "shop",
            "waf_profiles": {"shop": {"directives":
                "SecRule &REQUEST_HEADERS:Host \"@eq 0\" \"id:920280,phase:1,deny,status:403,msg:'No host'\"\nSecRuleEngine On"}},
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        let page = |uri: &str| {
            let mut req = waf_req(http_request(), "shop", uri);
            req.msg = "http-response".into();
            req.fields.insert("status".into(), Value::Uint(400));
            req.fields.insert("req-headers".into(), Value::Kvl(vec![]));
            req
        };
        assert_eq!(agent.handle(&page("")).await.action, "allow");
        // A page of the application is checked with its request.
        assert_eq!(agent.handle(&page("/")).await.status, Some(403));
        assert_eq!(events_of("waf", &path, 1).await.len(), 1);
    }

    /// The backend's signature for bodies that cannot be read. What the proxy
    /// cut has no end, whoever sent it.
    #[tokio::test]
    async fn a_body_that_cannot_be_read_scores_unless_it_was_cut() {
        let golden: serde_json::Value = serde_json::from_str(include_str!("../../shared/waf-policy-golden.json")).unwrap();
        let lines = golden["cases"][0]["directives"].as_array().unwrap();
        let own: Vec<&str> = lines.iter().filter_map(|l| l.as_str())
            .skip_while(|l| !l.contains("REQBODY_ERROR")).take(2).collect();
        assert_eq!(own.len(), 2);
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "shop",
            "waf_profiles": {"shop": {"body_prefix": 16, "directives": format!(
                "SecRequestBodyAccess On\n{}\n\
                 SecRule TX:inbound_anomaly_score_pl1 \"@ge 5\" \"id:949110,phase:2,deny,status:403\"\nSecRuleEngine On", own.join("\n"))}},
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, None).unwrap();
        for (body, cut, status) in [
            ("{\"a\": \"complete\"}", false, None),
            ("/**/{\"a\": \"complete\"}", false, Some(403)),
            ("{\"a\": \"not complete", false, Some(403)),
            ("{\"a\": \"not complete", true, None),
        ] {
            let mut req = waf_req(http_request(), "shop", "/");
            req.fields.insert("method".into(), Value::Str("POST".into()));
            req.headers.insert("content-type".into(), vec!["application/json".into()]);
            req.body = body.as_bytes().to_vec().into();
            req.body_truncated = cut;
            assert_eq!(agent.handle(&req).await.status, status, "{body} {cut}");
        }
    }

    /// CRS 3 sets what "block" means for requests only. Without the backend's
    /// lines for pages, each signature denied one by itself. Those that are not
    /// from the CRS still do.
    #[tokio::test]
    async fn a_page_is_blocked_from_its_score_with_an_older_crs() {
        let golden: serde_json::Value = serde_json::from_str(include_str!("../../shared/waf-policy-golden.json")).unwrap();
        let lines: Vec<&str> = golden["cases"][0]["directives"].as_array().unwrap().iter().filter_map(|l| l.as_str()).collect();
        let rules = lines.iter().position(|l| l.starts_with("Include") && l.contains("/rules/")).unwrap();
        let defaults = |part: &[&str]| -> String {
            part.iter().filter(|l| l.starts_with("SecDefaultAction")).map(|l| format!("{l}\n")).collect()
        };
        let (before, after) = (defaults(&lines[..rules]), defaults(&lines[rules..]));
        assert!(!before.is_empty() && !after.is_empty());
        let own = "SecRule RESPONSE_BODY \"@contains SQL\" \"id:7,phase:4,block\"";
        for (limit, own, status) in [(4, "", Some(403)), (5, "", None), (5, own, Some(403))] {
            let bundle: PolicyBundle = serde_json::from_value(json!({
                "waf_default_profile": "shop",
                "waf_profiles": {"shop": {"directives": format!(
                    "SecResponseBodyAccess On\nSecResponseBodyMimeType text/html\n{before}\
                     SecDefaultAction \"phase:1,log,auditlog,pass\"\nSecDefaultAction \"phase:2,log,auditlog,pass\"\n\
                     SecRule RESPONSE_BODY \"@contains SQL syntax\" \"id:951100,phase:4,block,setvar:'tx.outbound=+4'\"\n\
                     SecRule TX:outbound \"@ge {limit}\" \"id:959100,phase:4,deny,status:403\"\n{after}{own}\nSecRuleEngine On")}},
            }))
            .unwrap();
            let agent = PolicyAgent::new(bundle, None).unwrap();
            let mut page = waf_req(http_request(), "shop", "/");
            page.msg = "http-response".into();
            page.fields.insert("status".into(), Value::Uint(200));
            page.fields.insert("content-type".into(), Value::Str("text/html".into()));
            page.headers.insert("content-type".into(), vec!["text/html".into()]);
            page.body = b"error in your SQL syntax".to_vec().into();
            assert_eq!(agent.handle(&page).await.status, status, "{limit}");
        }
    }

    /// With the engine On, the same upload is refused. Nothing announced it.
    #[tokio::test]
    async fn detection_logs_a_body_that_is_too_long_to_check() {
        for (engine, action, logged_as, lines) in
            [("On", "deny", "deny", 1), ("DetectionOnly", "allow", "pass", 1), ("Off", "allow", "", 0)]
        {
            let path = events_path();
            let bundle: PolicyBundle = serde_json::from_value(json!({
                "waf_default_profile": "shop",
                "waf_profiles": {"shop": {"directives": format!("SecRequestBodyAccess On\nSecRuleEngine {engine}"), "body_prefix": 131_072}},
            }))
            .unwrap();
            let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
            let mut upload = waf_req(http_request(), "shop", "/upload");
            upload.body = b"a=1".to_vec().into();
            upload.body_truncated = true;
            assert_eq!(agent.handle(&upload).await.action, action, "{engine}");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let logged = events_of("waf", &path, lines).await;
            assert_eq!(logged.len(), lines, "{engine}");
            for event in logged {
                assert_eq!((&event["action"], &event["detail"]["noticed"]), (&json!(logged_as), &json!(false)));
                assert_eq!(event["detail"]["reason"], "waf: request body truncated");
            }
        }
    }

    /// A virtual patch that only detects has rules that let through, and left
    /// no trace: nobody could tell whether it may block.
    #[tokio::test]
    async fn a_patch_that_only_detects_logs_its_matches() {
        let path = events_path();
        let patch = |id: u32, what: &str, phase: u8| {
            format!("SecRule {what}\" \"id:{id},phase:{phase},deny,status:403,log,severity:CRITICAL,msg:'CVE {id}'\"\n")
        };
        let rules = [
            "SecRequestBodyAccess On\nSecAction \"id:901000,phase:1,pass,nolog,setvar:tx.in=0\"\n\
             SecRule REQUEST_HEADERS:x-tool \"@streq mine\" \"id:1000,phase:1,allow,nolog\"\n",
            &patch(9_800_001, "REQUEST_URI \"@contains /cve", 1),
            &patch(9_800_002, "ARGS \"@contains cve", 2),
            &patch(9_800_003, "REQUEST_URI \"@contains /block", 1),
            "SecRuleUpdateActionById 9800001 \"pass\"\nSecRuleUpdateActionById 9800002 \"pass\"\n\
             SecRule REQUEST_HEADERS:x-tool \"@contains scan\" \"id:920350,phase:1,pass,log,severity:'WARNING',\
             msg:'Odd header',setvar:tx.in=+3\"\n\
             SecRule REQUEST_URI \"@contains /.env\" \"id:930130,phase:1,pass,log,severity:'CRITICAL',\
             msg:'Restricted File Access Attempt',setvar:tx.in=+5\"\n\
             SecRule TX:in \"@ge 5\" \"id:949110,phase:2,deny,status:403,msg:'Score %{tx.in}'\"\n\
             SecRuleEngine ",
        ]
        .concat();
        let profile = |engine: &str| json!({"directives": format!("{rules}{engine}"), "detect_rules": [9_800_001, 9_800_002]});
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "waf_default_profile": "on",
            "waf_profiles": {"on": profile("On"), "detect": profile("DetectionOnly")},
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
        for profile in ["on", "detect"] {
            for (uri, tool, denied) in [
                ("/", "", false),
                // Rules of the CRS that let through are still no event.
                ("/", "scan", false),
                ("/cve", "mine", false),
                ("/cve?q=cve", "scan", false),
                ("/cve/.env", "scan", true),
                ("/cve/block", "", true),
            ] {
                let mut req = waf_req(http_request(), profile, uri);
                req.headers.insert("x-tool".into(), vec![tool.to_string().into()]);
                let v = agent.handle(&req).await;
                assert_eq!(v.action == "deny", denied && profile == "on", "{profile} {uri} {tool}: {v:?}");
                assert!(v.vars.iter().all(|(k, _)| k != "waf_denial"), "{v:?}");
            }
            // Nor is the page of a request, which had its event.
            let page = waf_req(http_response(200), profile, "/cve");
            assert_eq!(agent.handle(&page).await.action, "allow", "{profile}");
        }
        let logged: Vec<_> = events_of("waf", &path, 8)
            .await
            .iter()
            .map(|e| {
                let of = |v: &serde_json::Value| v.as_str().unwrap_or("-").to_string();
                let d = &e["detail"];
                format!("{} {} | {} | {}", of(&e["action"]), of(&e["msg"]), of(&d["matched_rules"]), of(&d["reason"]))
            })
            .collect();
        let expected = |stopped: &str| {
            [
                "pass Odd header | 920350 | Odd header".to_string(),
                "pass CVE 9800001 | 9800001,9800002 | CVE 9800001".to_string(),
                format!("{stopped} CVE 9800001 | 9800001,930130,920350,949110 | Score 8"),
                format!("{stopped} CVE 9800003 | 9800003,9800001 | CVE 9800003"),
            ]
        };
        assert_eq!(logged, [expected("deny"), expected("pass")].concat());
    }

    /// The check of a response runs the request's rules again: the page of a
    /// request that got through must not be stopped for it.
    #[tokio::test]
    async fn the_action_of_a_waf_rule_covers_responses() {
        let path = events_path();
        let agent = waf_actions_agent(None, &path);
        let page = |profile: &str, uri: &str, body: &str| {
            let mut req = waf_req(http_response(200), profile, uri);
            req.headers.insert("content-type".into(), vec!["text/html".into()]);
            req.body = body.as_bytes().to_vec();
            req
        };
        for (profile, of_a_match, leak) in [
            ("block", "deny", "deny"),
            ("allow", "allow", "allow"),
            ("log", "allow", "allow"),
            ("redirect", "redirect", "redirect"),
            ("challenge", "allow", "deny"),
        ] {
            assert_eq!(agent.handle(&page(profile, "/", "hello")).await.action, "allow", "{profile}");
            let v = agent.handle(&page(profile, "/?q=evil", "hello")).await;
            assert_eq!(v.action, of_a_match, "{profile}: {v:?}");
            let v = agent.handle(&page(profile, "/", "a secret")).await;
            assert_eq!((v.action.as_str(), v.res_body.is_some()), (leak, false), "{profile}: {v:?}");
            // A request that got through does not take its page past the rules.
            let v = agent.handle(&page(profile, "/?q=evil", "a secret")).await;
            assert_eq!(v.action, leak, "{profile}: {v:?}");
        }
        let logged: Vec<_> = events_of("waf", &path, 12)
            .await
            .iter()
            .map(|e| format!("{} {}", e["action"].as_str().unwrap(), e["rule_id"].as_str().unwrap()))
            .collect();
        // What a request was let through with is in the log since then.
        let expected = [
            ["deny 2", "deny 3", "deny 2"].as_slice(),
            &["pass 3", "pass 3"],
            &["pass 3", "pass 3"],
            &["redirect 2", "redirect 3", "redirect 2"],
            &["deny 3", "deny 3"],
        ];
        assert_eq!(logged, expected.concat());
    }

    /// The rules for a response go by what those for the request left behind,
    /// also by the ones after the match that was let through.
    #[tokio::test]
    async fn the_page_of_a_request_that_got_through_is_checked_as_any_other() {
        let agent = |rules: &str| {
            let bundle: PolicyBundle = serde_json::from_value(json!({
                "waf_default_profile": "default",
                "waf_profiles": {"default": {"action": "challenge", "directives": format!(
                    "SecRequestBodyAccess On\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/html\n\
                     SecRule ARGS \"@contains evil\" \"id:2,phase:1,deny\"\n{rules}\nSecRuleEngine On")}},
            }))
            .unwrap();
            PolicyAgent::new(bundle, None).unwrap()
        };
        let leak = "SecRule RESPONSE_BODY \"@contains secret\" \"id:3,phase:4,deny\"";
        let scored = "SecAction \"id:4,phase:2,pass,nolog,setvar:tx.limit=2\"\n\
                      SecRule TX:limit \"@eq 2\" \"id:5,phase:4,deny,chain\"\n\
                      SecRule RESPONSE_BODY \"@contains secret\"";
        let except = |ctl: &str| format!("SecAction \"id:6,phase:2,pass,nolog,ctl:{ctl}\"\n{leak}");
        let headers = "SecRule RESPONSE_HEADERS:x-debug \"@eq 1\" \"id:7,phase:3,deny\"";
        for (what, rules, denied) in [
            ("no rule for it", "".into(), false),
            ("the body", leak.into(), true),
            ("a header", headers.into(), true),
            ("a value of a request rule", scored.to_string(), true),
            ("an exception", except("ruleRemoveById=3"), false),
            ("the WAF switched off", except("ruleEngine=Off"), false),
        ] {
            let agent = agent(&rules);
            for uri in ["/", "/?q=evil"] {
                let mut page = waf_req(http_response(200), "", uri);
                page.headers.insert("content-type".into(), vec!["text/html".into()]);
                page.headers.insert("x-debug".into(), vec!["1".into()]);
                page.body = b"a secret".to_vec();
                let v = agent.handle(&page).await;
                assert_eq!(v.action == "deny", denied, "{what}, {uri}: {v:?}");
                assert!(!format!("{v:?}").contains("replay"), "{what}, {uri}: {v:?}");
            }
        }
    }

    #[tokio::test]
    async fn what_a_waf_rule_denies_gets_its_status() {
        let path = events_path();
        let agent = waf_actions_agent(None, &path);
        for (profile, matched, own, leak) in [
            ("block", Some(403), Some(404), Some(403)),
            ("block_429", Some(429), Some(404), Some(429)),
            // Angie would answer 403, and the log must not say 200.
            ("block_200", Some(403), Some(404), Some(403)),
            ("allow_429", None, None, None),
            ("redirect_429", Some(302), Some(302), Some(302)),
            ("redirect_nowhere_429", Some(429), Some(404), Some(429)),
            ("challenge_429", Some(302), Some(302), Some(429)),
        ] {
            let get = |uri: &str| waf_req(http_request(), profile, uri);
            assert_eq!(agent.handle(&get("/?q=evil")).await.status, matched, "{profile}");
            assert_eq!(agent.handle(&get("/?q=hidden")).await.status, own, "{profile}");
            let mut page = waf_req(http_response(200), profile, "/");
            page.headers.insert("content-type".into(), vec!["text/html".into()]);
            page.body = b"a secret".to_vec();
            assert_eq!(agent.handle(&page).await.status, leak, "{profile}");

            let mut upload = get("/");
            upload.headers.insert("x-tool".into(), vec!["evil".into()]);
            upload.body = b"a=b".to_vec();
            if let Some(early) = agent.early_verdict(&upload).await {
                assert_eq!(early.status, matched, "{profile}");
            }
        }
        // No rule denied this one.
        let mut cut = waf_req(http_request(), "block_429", "/");
        cut.body = b"a=b".to_vec();
        cut.body_truncated = true;
        assert_eq!(agent.handle(&cut).await.status, Some(403));

        let logged = events_of("waf", &path, 8).await;
        let of_block_429: Vec<_> = logged[4..8].iter().map(|e| e["status"].as_u64().unwrap()).collect();
        assert_eq!(of_block_429, [429, 404, 429, 429]);
    }

    #[tokio::test]
    async fn what_the_waf_stops_or_only_logs_counts_towards_rate_limits() {
        let path = events_path();
        let agent = waf_actions_agent(Some(valkey_with_a_solved_challenge().await), &path);
        for (profile, cookie, limited) in [
            ("allow_limited", "", false),
            ("log_limited", "", true),
            // The visitor solved it: every further match gets through, too.
            ("challenge_limited", "_cv=solved", false),
            ("challenge_limited", "", true),
        ] {
            let request = |uri: &str| {
                let mut req = waf_req(http_request(), profile, uri);
                req.headers.insert("cookie".into(), vec![cookie.to_string().into()]);
                req
            };
            for _ in 0..4 {
                agent.handle(&request("/?q=evil")).await;
            }
            let v = agent.handle(&request("/")).await;
            assert_eq!(v.status, limited.then_some(429), "{profile} {cookie}: {v:?}");
        }
        std::fs::remove_file(&path).ok();
    }

    /// A Valkey that knows one solved challenge: the cookie `_cv=solved` of
    /// [`http_request`]'s visitor.
    async fn valkey_with_a_solved_challenge() -> String {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let key = "cap:_cv:solved";
        let binding: String = <sha2::Sha256 as sha2::Digest>::digest(b"192.0.2.1\n\n")
            .iter()
            .map(|b| format!("{b:02x}"))
            .take(16)
            .collect();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}/0", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                let binding = binding.clone();
                tokio::spawn(async move {
                    let (read, mut write) = conn.into_split();
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(head)) = lines.next_line().await {
                        let mut words = Vec::new();
                        for _ in 0..head.trim_start_matches('*').parse().unwrap_or(0) {
                            let _length = lines.next_line().await;
                            words.push(lines.next_line().await.ok().flatten().unwrap_or_default());
                        }
                        let answer = match words.as_slice() {
                            [get, asked] if get == "GET" && *asked == key => {
                                format!("${}\r\n{binding}\r\n", binding.len())
                            }
                            [get, _] if get == "GET" => "$-1\r\n".into(),
                            _ => "+OK\r\n".into(),
                        };
                        if write.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        url
    }

    #[tokio::test]
    async fn who_solved_the_challenge_of_a_waf_rule_gets_through() {
        let path = events_path();
        let agent = waf_actions_agent(Some(valkey_with_a_solved_challenge().await), &path);
        let with = |cookie: &str| {
            let mut req = waf_req(http_request(), "challenge", "/?q=evil");
            req.headers.insert("cookie".into(), vec![format!("_cv={cookie}").into()]);
            req
        };
        let v = agent.handle(&with("made-up")).await;
        assert_eq!(v.action, "redirect");
        let cid = v.location.unwrap();
        assert!(cid.strip_prefix("/captcha?cid=").is_some_and(|cid| !cid.is_empty()), "{cid}");
        let v = agent.handle(&with("solved")).await;
        assert_eq!((v.action.as_str(), v.location), ("allow", None));
        let logged = events_of("waf", &path, 2).await;
        assert_eq!(logged.iter().map(|e| &e["action"]).collect::<Vec<_>>(), ["challenge", "pass"]);
    }

    /// `waf_actions_agent`'s rules for every listener, behind security rules
    /// of `(path, action)`.
    fn ruled_agent(valkey: Option<String>, events: &std::path::Path, more: serde_json::Value) -> PolicyAgent {
        let on = |path: &str, action: &str| json!({
            "id": 1, "name": action, "enabled": true, "action": action, "log": true,
            "expression_ast": {"type": "compare", "field": "http.request.uri.path", "op": "=", "value": path},
        });
        let mut bundle = json!({
            "captcha": {"challenge_path": "/captcha", "valkey_url": valkey},
            "waf_default_profile": "on",
            "waf_profiles": {"on": {"directives":
                "SecRequestBodyAccess On\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/html\n\
                 SecRule ARGS \"@contains evil\" \"id:2,phase:2,deny,status:403\"\n\
                 SecRule RESPONSE_BODY \"@contains secret\" \"id:3,phase:4,deny,status:403\"\n\
                 SecRuleEngine On"}},
            "security_rules": [
                on("/waf", "skip_rules_waf"), on("/all", "skip_all"), on("/allow", "allow"),
                on("/rules", "skip_rules"), on("/rate", "skip_rules_ratelimit"),
                on("/log", "log"), on("/challenge", "challenge"), on("/block", "block"),
            ],
        });
        bundle.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        PolicyAgent::new(serde_json::from_value(bundle).unwrap(), events.to_str()).unwrap()
    }

    /// The request and the response of one exchange, as `proxy` numbers it.
    fn exchange(proxy: &str, id: &str, uri: &str, page: &str) -> (Request, Request) {
        let of = |mut req: Request| {
            req.fields.insert("request-id".into(), Value::Str(id.to_string().into()));
            req.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
            let vars = vec![
                ("listener_id".into(), Value::Str("7".into())),
                ("proxy".into(), Value::Str(proxy.to_string().into())),
            ];
            req.fields.insert("vars".into(), Value::Kvl(vars));
            req
        };
        let mut response = of(http_response(200));
        response.headers.insert("content-type".into(), vec!["text/html".into()]);
        response.body = page.as_bytes().to_vec();
        (of(http_request()), response)
    }

    /// The WAF reads a request again with its response. So it refused there
    /// what a rule had let past it, and "Skip WAF" had no effect at all.
    #[tokio::test]
    async fn a_rule_that_skips_the_waf_skips_it_for_the_response_too() {
        let agent = ruled_agent(None, &events_path(), json!({}));
        for (n, (path, skips)) in [
            ("/waf", true), ("/all", true), ("/allow", true),
            ("/rules", false), ("/rate", false), ("/log", false), ("/", false),
        ]
        .into_iter()
        .enumerate()
        {
            let want = if skips { ("allow", None) } else { ("deny", Some(403)) };
            let id = format!("9-{n}");
            let (request, response) = exchange("a", &id, &format!("{path}?q=evil"), "a secret");
            let v = agent.handle(&request).await;
            assert_eq!((v.action.as_str(), v.status), want, "request {path}");
            // Another proxy numbers its requests the same.
            let (_, other) = exchange("b", &id, "/?q=good", "a secret");
            assert_eq!(agent.handle(&other).await.status, Some(403), "{path}");
            let v = agent.handle(&response).await;
            assert_eq!((v.action.as_str(), v.status), want, "response {path}");
            // What was let past is over with that response.
            assert_eq!(agent.handle(&response).await.status, Some(403), "{path}");
        }
    }

    #[tokio::test]
    async fn response_rules_do_what_their_action_says() {
        let rule = |action: &str, params: serde_json::Value| json!({
            "security_rules": [{
                "id": 1, "name": "r", "enabled": true, "action": action, "status": 503, "action_params": params,
                "expression_ast": {"type": "compare", "field": "http.response.status_code", "op": "=", "value": 200},
            }],
            "resp_transform": {"enabled": true, "rules": [{
                "name": "mask", "enabled": true, "transform_type": "replace",
                "find_regex": "mask-me", "replace_string": "***"}]},
        });
        for (action, want) in [
            ("skip_rules_waf", None), ("skip_all", None), ("allow", None),
            ("skip_rules", Some(403)), ("log", Some(403)), ("block", Some(503)),
        ] {
            let agent = ruled_agent(None, &events_path(), rule(action, json!({})));
            let (_, response) = exchange("a", "1-1", "/", "a secret mask-me");
            let v = agent.handle(&response).await;
            assert_eq!(v.status, want, "{action}: {v:?}");
            if want.is_none() {
                // Only the WAF is skipped: the page is still changed.
                assert_eq!(v.res_body.as_deref(), Some(&b"a secret ***"[..]), "{action}");
            }
        }
        let page = json!({"body": "<h1>later</h1>", "content_type": "text/html"});
        let agent = ruled_agent(None, &events_path(), rule("custom_response", page));
        let v = agent.handle(&exchange("a", "1-1", "/", "a secret").1).await;
        assert_eq!((v.action.as_str(), v.status), ("deny", Some(503)));
        assert_eq!(v.body.as_deref(), Some(&b"<h1>later</h1>"[..]));
    }

    /// One rule that only logs made the agent refuse the whole bundle.
    #[tokio::test]
    async fn a_rule_that_logs_is_recorded_and_stops_nothing() {
        let path = events_path();
        let any = json!({"type": "literal", "value": true});
        let agent = ruled_agent(None, &path, json!({"security_rules": [
            {"id": 1, "name": "watch", "enabled": true, "action": "log", "log": false, "expression_ast": any},
            {"id": 2, "name": "stop", "enabled": true, "action": "block", "log": true, "status": 451, "priority": 1,
             "expression_ast": any},
        ]}));
        assert_eq!(agent.handle(&http_request()).await.status, Some(451));
        let events = events_of("rules", &path, 2).await;
        let said: Vec<_> = events.iter().map(|e| (&e["action"], &e["detail"]["msg"])).collect();
        assert_eq!(said, [(&json!("pass"), &json!("rule 'watch' matched (log)")), (&json!("deny"), &json!("stop"))]);
    }

    /// Of two rules that challenge, the events did not say which one it was.
    #[tokio::test]
    async fn the_event_of_a_rule_names_it() {
        let any = json!({"type": "literal", "value": true});
        let answered = json!({"type": "compare", "field": "http.response.status_code", "op": "=", "value": 200});
        let to_page = "rule 'r 1' redirect to /moved";
        let cases = [
            ("block", &any, "deny", "r 1"),
            ("redirect", &any, "redirect", to_page),
            ("custom_response", &any, "deny", "rule 'r 1' custom response"),
            ("challenge", &any, "challenge", "rule 'r 1' challenge"),
            ("allow", &any, "pass", "rule 'r 1' allow"),
            ("skip_all", &any, "pass", "rule 'r 1' skip_all"),
            ("block", &answered, "deny", "r 1"),
            ("redirect", &answered, "redirect", to_page),
            ("custom_response", &answered, "deny", "rule 'r 1' custom response"),
        ];
        for (action, ast, result, msg) in cases {
            for log in [true, false] {
                let path = events_path();
                let params = match action {
                    "redirect" => json!({"url": "/moved"}),
                    _ => json!({}),
                };
                let agent = ruled_agent(Some(valkey_with_a_solved_challenge().await), &path, json!({"security_rules": [
                    {"id": 1, "name": "r 1", "enabled": true, "action": action, "log": log, "status": 451,
                     "action_params": params, "expression_ast": ast},
                    // Always recorded, so there is an event to wait for.
                    {"id": 2, "name": "last", "enabled": true, "action": "log", "priority": -1, "expression_ast": ast},
                ]}));
                let (request, response) = exchange("a", "1-1", "/", "fine");
                agent.handle(if ast == &any { &request } else { &response }).await;
                let events = events_of("rules", &path, 1 + usize::from(log)).await;
                let said: Vec<_> = events
                    .iter()
                    .map(|e| (e["action"].as_str().unwrap(), e["msg"].as_str().unwrap()))
                    .collect();
                let mut want = vec![("pass", "rule 'last' matched (log)")];
                want.extend(log.then_some((result, msg)));
                assert_eq!(said, want, "{action}, log {log}, {ast}");
            }
        }
    }

    /// "Suppress Request Log" was lost if the rule did not end the checks.
    #[tokio::test]
    async fn a_rule_can_keep_any_answer_out_of_the_log() {
        for action in ["log", "skip_rules", "skip_rules_waf", "skip_all", "allow", "block", "redirect"] {
            for no_log in [true, false] {
                let agent = ruled_agent(None, &events_path(), json!({"security_rules": [
                    {"id": 1, "name": "r", "enabled": true, "action": action, "no_log": no_log,
                     "expression_ast": {"type": "literal", "value": true}},
                ]}));
                let v = agent.handle(&http_request()).await;
                let marks = v.vars.iter().filter(|(k, _)| k == "no_log").count();
                assert_eq!(marks, usize::from(no_log), "{action}");
            }
        }
    }

    /// The denial of a rate limit after the rule, or the rate limit itself, and
    /// rules for responses.
    #[tokio::test]
    async fn denied_requests_and_responses_stay_out_of_the_log_too() {
        let marks = |v: &Verdict| v.vars.iter().filter(|(k, _)| k == "no_log").count();
        let rule = |action: &str, no_log: bool, ast: serde_json::Value| json!([
            {"id": 1, "name": "r", "enabled": true, "action": action, "no_log": no_log, "expression_ast": ast},
        ]);
        let limit = |no_log: bool| json!([
            {"id": 1, "name": "rl", "enabled": true, "events": 0, "window_secs": 60, "no_log": no_log},
        ]);
        let any = json!({"type": "literal", "value": true});
        for (action, by_rule, by_limit, kept) in [
            // Angie would log the next one that the rule is for.
            ("log", true, false, false),
            ("skip_rules", true, false, false),
            ("skip_rules_waf", true, false, false),
            ("log", false, true, true),
            ("log", false, false, true),
        ] {
            let agent = ruled_agent(None, &events_path(), json!({
                "security_rules": rule(action, by_rule, any.clone()), "rate_limits": limit(by_limit)}));
            let v = agent.handle(&exchange("a", "1-1", "/", "").0).await;
            let what = format!("{action} {by_rule} {by_limit}");
            assert_eq!((v.status, marks(&v)), (Some(429), usize::from(by_rule || by_limit)), "{what}");
            assert_eq!(v.cache_ttl.is_some(), kept, "{what}");
        }
        let failed = json!({"type": "compare", "field": "http.response.status_code", "op": "=", "value": 200});
        for action in ["log", "skip_rules_waf", "allow", "block"] {
            for no_log in [true, false] {
                let agent = ruled_agent(None, &events_path(), json!({"security_rules": rule(action, no_log, failed.clone())}));
                let v = agent.handle(&exchange("a", "1-1", "/", "page").1).await;
                assert_eq!(marks(&v), usize::from(no_log), "{action}: {v:?}");
            }
        }
    }

    /// Whoever solved one challenge got past every rate limit and the WAF.
    #[tokio::test]
    async fn a_solved_challenge_does_not_switch_off_the_checks_after_it() {
        let valkey = valkey_with_a_solved_challenge().await;
        let limit = |id: i64, action: &str, events: u64| json!({
            "id": id, "name": format!("rl-{id}"), "enabled": true, "action": action,
            "events": events, "window_secs": 60,
        });
        for (path, limits, action, status) in [
            ("/challenge?q=good", json!([]), "allow", None),
            ("/challenge?q=evil", json!([]), "deny", Some(403)),
            ("/challenge?q=good", json!([limit(1, "block", 0)]), "deny", Some(429)),
            // The challenge of a rate limit.
            ("/?q=good", json!([limit(1, "challenge", 0)]), "allow", None),
            ("/?q=evil", json!([limit(1, "challenge", 0)]), "deny", Some(403)),
            ("/?q=good", json!([limit(1, "challenge", 0), limit(2, "block", 0)]), "deny", Some(429)),
        ] {
            let agent = ruled_agent(Some(valkey.clone()), &events_path(), json!({"rate_limits": limits}));
            let (mut request, _) = exchange("a", "1-1", path, "");
            request.headers.insert("cookie".into(), vec!["_cv=solved".into()]);
            let v = agent.handle(&request).await;
            assert_eq!((v.action.as_str(), v.status), (action, status), "{path} {limits}: {v:?}");
        }
    }

    /// Who was challenged got 429 for as long as the limit lasts, whether they
    /// solved the challenge or not.
    #[tokio::test]
    async fn a_rate_limit_lets_who_solves_its_challenge_go_on() {
        let agent = ruled_agent(Some(valkey_with_a_solved_challenge().await), &events_path(), json!({"rate_limits": [
            {"id": 1, "name": "rl", "enabled": true, "action": "challenge", "events": 1, "window_secs": 60, "duration_secs": 300},
        ]}));
        let visit = async |cookie: &str| {
            let (mut request, _) = exchange("a", "1-1", "/", "");
            request.headers.insert("cookie".into(), vec![cookie.to_string().into()]);
            let v = agent.handle(&request).await;
            (v.action.to_string(), v.status)
        };
        let (passes, asked) = (("allow".to_string(), None), ("redirect".to_string(), Some(302)));
        assert_eq!(visit("").await, passes);
        assert_eq!(visit("").await, asked);
        // Whoever has been over the limit is asked, not refused.
        assert_eq!(visit("").await, asked);
        agent.limits.clear_all();
        assert_eq!(visit("").await, asked, "until the duration is over");
        assert_eq!(visit("_cv=solved").await, passes);
    }

    /// Angie sent redirects without asking, so a scanner got its 301 each time,
    /// whatever the limits said. What Angie asks now must not be challenged on a
    /// listener that only redirects to HTTPS: it does not serve that page.
    #[tokio::test]
    async fn a_redirect_keeps_to_rules_and_limits() {
        for (kind, challenged) in [("https", "allow"), ("rule", "redirect"), ("", "redirect")] {
            let agent = ruled_agent(None, &events_path(), json!({"rate_limits": [{
                "id": 1, "name": "301s", "enabled": true, "limit_type": "response_code", "match_status_code": 301,
                "events": 2, "window_secs": 60, "duration_secs": 300, "action": "block",
            }]}));
            let visit = async |uri: &str| {
                let (mut request, mut response) = exchange("a", "1-1", uri, "");
                response.fields.insert("status".into(), http_response(301).fields["status"].clone());
                for req in [&mut request, &mut response] {
                    set_var(req, "redirect", kind);
                }
                let v = agent.handle(&request).await;
                if v.action == "allow" {
                    agent.handle(&response).await;
                }
                (v.action.to_string(), v.status)
            };
            let refused = |status| ("deny".to_string(), Some(status));
            assert_eq!(visit("/challenge").await.0, challenged, "{kind}");
            assert_eq!(visit("/challenge?q=evil").await, match kind {
                "https" => refused(403),
                _ => ("redirect".into(), Some(302)),
            }, "the challenge must not switch off what comes after it");
            assert_eq!(visit("/?q=evil").await, refused(403), "{kind}");
            for _ in 0..3 {
                visit("/").await;
            }
            assert_eq!(visit("/").await, refused(429), "{kind}");
        }
    }

    #[tokio::test]
    async fn fingerprints_go_back_to_a_proxy_that_asks_for_them() {
        let agent = ruled_agent(None, &events_path(), json!({}));
        for asked in ["1", ""] {
            let (mut request, _) = exchange("a", "1-1", "/", "");
            set_var(&mut request, "fingerprints", asked);
            for (field, value) in [("ja4", "t13d"), ("h2-fp", "1:65536"), ("ja4t", "")] {
                request.fields.insert(field.into(), xngin_rs::Value::Str(value.to_string().into()));
            }
            let v = agent.handle(&request).await;
            let sent: Vec<_> = v.vars.iter().map(|(name, _)| name.to_string())
                .filter(|name| ["ja4", "h2fp", "ja4t"].contains(&name.as_str())).collect();
            assert_eq!(sent, if asked == "1" { vec!["ja4", "h2fp"] } else { vec![] });
        }
    }

    /// HAProxy asks about the CAPTCHA, too. With an answer for its page, nobody
    /// could solve it.
    #[tokio::test]
    async fn the_captcha_is_open_to_everybody_who_has_to_solve_it() {
        let agent = ruled_agent(None, &events_path(), json!({}));
        for (own, passes) in [("captcha", true), ("report", false), ("", false)] {
            for uri in ["/challenge", "/?q=evil"] {
                let (mut request, mut response) = exchange("a", "1-1", uri, "");
                set_var(&mut request, "own", own);
                set_var(&mut response, "own", own);
                assert_eq!(agent.handle(&request).await.action == "allow", passes, "{own} {uri}");
                if passes {
                    let early = agent.early_verdict(&request).await.expect("at once, without its body");
                    assert_eq!(early.action, "allow");
                    assert!(early.vars.iter().any(|(name, _)| name == "unique_id"), "for the access log");
                    assert_eq!(agent.handle(&response).await.action, "allow");
                }
            }
        }
    }

    /// Neither is there an application to protect, nor does it answer: a
    /// redirected login is no login.
    #[tokio::test]
    async fn a_redirect_is_not_checked_for_an_application() {
        let armor = PolicyAgent::new(serde_json::from_value(json!({"api_armor": {"enabled": true, "auth_policies": [{
            "id": 1, "name": "web", "enabled": true, "auth_type": "jwt", "on_failure": "block", "jwt_secret": "s3cret",
        }]}})).unwrap(), None).unwrap();
        let logic = PolicyAgent::new(logic_bundle("block"), None).unwrap();
        let governed = PolicyAgent::new(governed_bundle().0, None).unwrap();
        for kind in ["https", "rule", ""] {
            let expected = if kind.is_empty() { "deny" } else { "allow" };
            let mut req = logic_request("bob", None::<&str>);
            set_var(&mut req, "redirect", kind);
            assert_eq!(armor.handle(&req).await.action, expected, "API Armor, {kind}");
            let mut req = logic_request("bob", Some("alice"));
            set_var(&mut req, "redirect", kind);
            assert_eq!(logic.handle(&req).await.action, expected, "business logic, {kind}");
            let mut req = governed_request("nobody", "/v1/x");
            set_var(&mut req, "redirect", kind);
            assert_eq!(governed.handle(&req).await.action, expected, "agent governance, {kind}");
        }
    }

    /// Limits that count responses or WAF hits refused requests whatever their
    /// action was, also with "log".
    #[tokio::test]
    async fn every_kind_of_rate_limit_does_what_its_action_says() {
        let valkey = valkey_with_a_solved_challenge().await;
        for (kind, own_status) in [
            ("basic", 429), ("response_code", 429), ("waf", 403), ("security_rule", 403), ("waf_or_security_rule", 403),
        ] {
            for (action, code, cookie, want) in [
                ("block", None, "", ("deny", Some(own_status))),
                ("block", Some(418), "", ("deny", Some(418))),
                ("log", None, "", ("allow", None)),
                ("allow", None, "", ("allow", None)),
                ("challenge", None, "", ("redirect", Some(302))),
                ("challenge", None, "_cv=solved", ("allow", None)),
            ] {
                let path = events_path();
                let agent = ruled_agent(Some(valkey.clone()), &path, json!({"rate_limits": [{
                    "id": 1, "name": "rl", "enabled": true, "limit_type": kind, "action": action,
                    "response_code": code, "match_status_code": 404, "events": 1, "window_secs": 60,
                    "duration_secs": 300, "waf_event_threshold": 1, "waf_window_secs": 60, "waf_block_secs": 300,
                }]}));
                let send = async |uri: &str, cookie: &str| {
                    let (mut request, mut response) = exchange("a", "1-1", uri, "");
                    request.headers.insert("cookie".into(), vec![cookie.to_string().into()]);
                    let v = agent.handle(&request).await;
                    if v.action == "allow" {
                        response.fields.insert("status".into(), Value::Uint(404));
                        agent.handle(&response).await;
                    }
                    v
                };
                let what = format!("{kind} {action} {code:?} {cookie}");
                let counted = match kind {
                    "waf" => ["/?q=evil"; 2],
                    "security_rule" => ["/block"; 2],
                    "waf_or_security_rule" => ["/?q=evil", "/block"],
                    _ => ["/"; 2],
                };
                for uri in counted {
                    send(uri, cookie).await;
                }
                // The first one after that may set a ban, which the next one meets.
                for _ in 0..2 {
                    let v = send("/", cookie).await;
                    assert_eq!((v.action.as_str(), v.status), want, "{what}: {v:?}");
                }
                agent.flush_events(Duration::from_secs(5));
                let log = std::fs::read_to_string(&path).unwrap_or_default();
                assert_eq!(log.contains("rate limit 'rl'"), action != "allow" && cookie.is_empty(), "{what}: {log}");
                std::fs::remove_file(&path).ok();
            }
        }
    }

    /// Limits on hits, with Host Defense as `mode` says: more than 2 within a
    /// minute, and then a block for 5.
    fn hits_agent(kind: &str, action: &str, mode: &str) -> (Arc<PolicyAgent>, corex_xdp::mem::MemSource) {
        agent_on_maps(serde_json::from_value(json!({
            "waf_default_profile": "on",
            "waf_profiles": {"on": {"directives":
                "SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS \"@contains evil\" \"id:1,phase:1,deny,status:406\""}},
            "security_rules": [
                {"id": 1, "name": "no", "enabled": true, "action": "block", "log": true, "priority": 1,
                 "expression_ast": {"type": "compare", "field": "http.request.uri.path", "op": "=", "value": "/block"}},
                {"id": 2, "name": "own", "enabled": true, "action": "custom_response", "log": true, "priority": 2,
                 "status": 410, "action_params": {"status": 410, "content_type": "text/plain", "body": "gone"},
                 "expression_ast": {"type": "compare", "field": "http.request.uri.path", "op": "=", "value": "/own"}},
                {"id": 4, "name": "maintenance", "enabled": true, "action": "custom_response", "log": true, "priority": 4,
                 "status": 503, "action_params": {"status": 503, "content_type": "text/plain", "body": "soon"},
                 "expression_ast": {"type": "compare", "field": "http.request.uri.path", "op": "=", "value": "/soon"}},
                {"id": 3, "name": "free", "enabled": true, "action": "skip_rules_ratelimit", "log": true, "priority": 3,
                 "expression_ast": {"type": "compare", "field": "http.request.uri.path", "op": "=", "value": "/free"}},
            ],
            "rate_limits": [
                {"id": 1, "name": "exempt", "enabled": true, "action": "allow", "events": 0, "path_pattern": "/exempt"},
                {"id": 2, "name": "hits", "enabled": true, "limit_type": kind, "action": action, "rate_key": "src", "log": true,
                 "events": 2, "window_secs": 60, "duration_secs": 300,
                 "waf_event_threshold": 2, "waf_window_secs": 60, "waf_block_secs": 300},
            ],
            "xdp": {"enabled": true, "mode": mode, "mirror_ip_bans": true, "mirror_rate_bans": true},
        })).unwrap())
    }

    fn hit(uri: &str) -> Request {
        waf_req(https_request(), "on", uri)
    }

    /// A client that sent nothing but attacks was never blocked: each request
    /// was stopped before it got as far as the limit.
    #[tokio::test]
    async fn who_only_sends_what_is_stopped_gets_blocked_in_the_kernel() {
        const WAF: &str = "/?q=evil";
        for (kind, uris) in [
            ("waf", [WAF; 3]),
            ("security_rule", ["/block"; 3]),
            ("security_rule", ["/own", "/block", "/own"]),
            ("waf_or_security_rule", [WAF, "/block", WAF]),
            ("waf_or_security_rule", ["/block", WAF, "/block"]),
        ] {
            for (action, mode, last_is_answered, in_kernel) in [
                ("tarpit", "enforce", false, true),
                ("block", "enforce", true, true),
                ("tarpit", "monitor", true, true),
                ("challenge", "enforce", true, false),
            ] {
                let what = format!("{kind} {uris:?} {action} {mode}");
                let (agent, mem) = hits_agent(kind, action, mode);
                let own = |uri: &str| Some(match uri { WAF => 406, "/own" => 410, _ => 403 });
                for uri in &uris[..2] {
                    assert_eq!(agent.handle(&hit(uri)).await.status, own(uri), "{what}");
                }
                assert!(agent.bans.active_edge_ips().is_empty() && !agent.bans.any_key(), "{what}: too early");
                let v = agent.handle(&hit(uris[2])).await;
                assert_eq!(v.status, if last_is_answered { own(uris[2]) } else { Some(NO_ANSWER) }, "{what}");
                assert_eq!(v.body.is_some(), last_is_answered && uris[2] == "/own", "{what}");
                assert_eq!(agent.bans.remaining_key_secs("rlb:hits:192.0.2.1"), Some(299), "{what}");
                if in_kernel {
                    until(|| mem.dump(corex_xdp::MAP_BAN_V4).len() == 1);
                    assert_eq!(mem.dump(corex_xdp::MAP_BAN_V4)[0].0, [192, 0, 2, 1], "{what}");
                } else {
                    assert!(agent.bans.active_edge_ips().is_empty(), "{what}");
                }
            }
        }
    }

    /// Who the WAF challenges may be a person that can solve it: that takes
    /// getting the page, however many hits there were.
    #[tokio::test]
    async fn a_challenge_or_redirect_of_the_waf_counts_but_starts_no_block() {
        for waf_action in ["challenge", "redirect"] {
            for (action, refused) in [("tarpit", NO_ANSWER), ("block", 403)] {
                let what = format!("{waf_action} {action}");
                let (agent, _mem) = agent_on_maps(serde_json::from_value(json!({
                    "captcha": {"challenge_path": "/captcha"},
                    "waf_default_profile": "on",
                    "waf_profiles": {"on": {
                        "action": waf_action, "redirect_url": "https://example.test/stopped",
                        "directives": "SecRuleEngine On\nSecRule ARGS \"@contains evil\" \"id:1,phase:1,deny,status:406\"",
                        "rate_limit": {"events": 1, "window_secs": 60, "duration_secs": 300, "key": "src", "action": "block"},
                    }},
                    "rate_limits": [{"id": 2, "name": "hits", "enabled": true, "limit_type": "waf_or_security_rule",
                        "action": action, "rate_key": "src", "events": 2, "window_secs": 60, "duration_secs": 300}],
                    "xdp": {"enabled": true, "mode": "enforce", "mirror_ip_bans": true, "mirror_rate_bans": true},
                })).unwrap());
                for _ in 0..5 {
                    let v = agent.handle(&hit("/?q=evil")).await;
                    assert_eq!((v.action.as_str(), v.location.is_some()), ("redirect", true), "{what}");
                }
                assert!(agent.bans.active_edge_ips().is_empty() && !agent.bans.any_key(), "{what}: too early");
                // They counted all the same.
                assert_eq!(agent.handle(&hit("/")).await.status, Some(refused), "{what}");
                assert!(agent.bans.any_key(), "{what}");
            }
        }
    }

    #[tokio::test]
    async fn a_limit_on_hits_counts_nothing_else() {
        for (kind, other) in [("waf", "/block"), ("security_rule", "/?q=evil"), ("waf_or_security_rule", "/soon")] {
            let (agent, _mem) = hits_agent(kind, "block", "enforce");
            for _ in 0..5 {
                agent.handle(&hit(other)).await;
            }
            assert!(!agent.bans.any_key(), "{kind}");
            assert_eq!(agent.handle(&hit("/")).await.status, None, "{kind}");
        }
    }

    /// Neither an exemption from rate limits nor a rule that skips them is one
    /// from limits on hits, also not while a block goes on.
    #[tokio::test]
    async fn a_block_after_hits_is_for_all_requests() {
        for kind in ["waf", "security_rule", "waf_or_security_rule"] {
            let (agent, _mem) = hits_agent(kind, "block", "monitor");
            for uri in ["/exempt", "/free"] {
                assert_eq!(agent.handle(&hit(uri)).await.status, None, "{kind} {uri}");
            }
            for _ in 0..3 {
                agent.handle(&hit(if kind == "waf" { "/?q=evil" } else { "/block" })).await;
            }
            for uri in ["/", "/exempt", "/free"] {
                assert_eq!(agent.handle(&hit(uri)).await.status, Some(403), "{kind} {uri}");
            }
        }
    }

    /// Another agent made the block. Here, the client may send nothing but what
    /// is stopped before the limits.
    #[tokio::test]
    async fn a_stopped_request_brings_the_block_of_another_agent_to_the_kernel() {
        for (action, status) in [("tarpit", NO_ANSWER), ("block", 403)] {
            let (agent, mem) = hits_agent("security_rule", action, "enforce");
            agent.bans.ban_key("rlb:hits:192.0.2.1", Duration::from_secs(90));
            assert_eq!(agent.handle(&hit("/block")).await.status, Some(status), "{action}");
            until(|| mem.dump(corex_xdp::MAP_BAN_V4).len() == 1);
            let (_, ttl) = agent.bans.active_edge_ips()[0];
            assert!((80..=90).contains(&ttl.as_secs()), "{action}: {ttl:?}");
        }
    }

    /// The WAF stops some requests before their body is there.
    #[tokio::test]
    async fn uploads_that_the_waf_stops_early_count_and_block_too() {
        let (agent, mem) = agent_on_maps(serde_json::from_value(json!({
            "waf_default_profile": "on",
            "waf_profiles": {"on": {"directives":
                "SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS \"@contains evil\" \"id:1,phase:1,deny,status:406\""}},
            "rate_limits": [{"id": 2, "name": "hits", "enabled": true, "limit_type": "waf_or_security_rule",
                "action": "tarpit", "rate_key": "src", "events": 1, "window_secs": 60, "duration_secs": 300}],
            "xdp": {"enabled": true, "mode": "enforce", "mirror_ip_bans": true, "mirror_rate_bans": true},
        })).unwrap());
        let mut upload = hit("/?q=evil");
        upload.body = b"x=1".to_vec();
        for status in [406, NO_ANSWER] {
            assert_eq!(agent.early_verdict(&upload).await.unwrap().status, Some(status));
        }
        until(|| mem.dump(corex_xdp::MAP_BAN_V4).len() == 1);
    }

    /// The limit of a WAF policy has the same reason to start at once.
    #[tokio::test]
    async fn the_limit_of_a_waf_policy_blocks_who_only_sends_attacks() {
        let (agent, mem) = agent_on_maps(serde_json::from_value(json!({
            "waf_default_profile": "on",
            "waf_profiles": {"on": {
                "directives": "SecRuleEngine On\nSecRule ARGS \"@contains evil\" \"id:1,phase:1,deny,status:406\"",
                "rate_limit": {"events": 1, "window_secs": 60, "duration_secs": 300, "key": "src", "action": "block"},
            }},
            "xdp": {"enabled": true, "mode": "enforce", "mirror_ip_bans": true, "mirror_rate_bans": true},
        })).unwrap());
        for blocked in [false, true] {
            assert_eq!(agent.handle(&hit("/?q=evil")).await.status, Some(406));
            assert_eq!(agent.bans.any_key(), blocked);
        }
        until(|| mem.dump(corex_xdp::MAP_BAN_V4).len() == 1);
        assert_eq!(agent.handle(&hit("/")).await.status, Some(429));
    }

    #[tokio::test]
    async fn the_log_names_the_limit_that_blocks_after_hits() {
        for (action, duration, want) in [
            ("block", 300, vec![("deny", 403, "security-rule rate limit 'hits' tripped")]),
            ("log", 300, vec![("pass", 0, "security-rule rate limit 'hits' tripped (log)"); 2]),
            // It only refuses while over the limit, and nothing got as far.
            ("block", 0, vec![]),
        ] {
            let path = events_path();
            let agent = ruled_agent(None, &path, json!({"rate_limits": [{
                "id": 1, "name": "hits", "enabled": true, "limit_type": "security_rule", "action": action, "log": true,
                "events": 1, "window_secs": 60, "duration_secs": duration,
            }]}));
            for _ in 0..3 {
                assert_eq!(agent.handle(&exchange("a", "1-1", "/block", "").0).await.status, Some(403));
            }
            agent.flush_events(Duration::from_secs(5));
            let log = std::fs::read_to_string(&path).unwrap_or_default();
            let of_limit: Vec<serde_json::Value> = log.lines()
                .filter(|l| l.contains("\"ratelimit\""))
                .map(|l| serde_json::from_str(&l[l.find('{').unwrap()..]).unwrap())
                .collect();
            let got: Vec<_> = of_limit.iter()
                .map(|e| (e["action"].as_str().unwrap(), e["status"].as_u64().unwrap_or(0), e["msg"].as_str().unwrap()))
                .collect();
            assert_eq!(got, want, "{action} {duration}: {log}");
            std::fs::remove_file(&path).ok();
        }
    }

    /// It asked Valkey about each request, to learn that 1 is more than 0.
    #[tokio::test]
    async fn an_exemption_counts_nothing() {
        let agent = ruled_agent(None, &events_path(), json!({"rate_limits": [
            {"id": 1, "name": "exempt", "enabled": true, "action": "allow", "events": 0, "window_secs": 60,
             "path_pattern": "/health"},
            {"id": 2, "name": "all", "enabled": true, "action": "block", "events": 0, "window_secs": 60},
        ]}));
        let visit = async |uri: &str| agent.handle(&exchange("a", "1-1", uri, "").0).await.status;
        assert_eq!(visit("/health").await, None);
        assert_eq!(agent.limits.tracked_keys(), 0);
        assert_eq!(visit("/").await, Some(429));
    }

    /// Angie answered 413 for more than 1 MB before the rule was asked. Now it
    /// asks on listeners with such a rule, and only that rule lets them pass.
    #[tokio::test]
    async fn long_uploads_pass_only_where_a_rule_skips_the_waf() {
        let agent = ruled_agent(None, &events_path(), json!({}));
        let upload = |uri: &str| {
            let (mut req, _) = exchange("a", "1-1", uri, "");
            req.fields.insert("method".into(), Value::Str("POST".into()));
            req.headers.insert("content-type".into(), vec!["application/octet-stream".into()]);
            req.body = vec![b'x'; 1024];
            req.body_truncated = true;
            req
        };
        for (path, status) in [("/waf", None), ("/all", None), ("/allow", None), ("/rules", Some(413)), ("/", Some(413))] {
            let req = upload(path);
            assert!(agent.early_verdict(&req).await.is_none(), "{path}");
            assert_eq!(agent.handle(&req).await.status, status, "{path}");
        }
        // Without a rule that could let it pass, nobody waits for the upload.
        for (listener, ast) in [
            (8, json!({"type": "literal", "value": true})),
            (7, json!({"type": "compare", "field": "http.response.status_code", "op": "=", "value": 200})),
        ] {
            let agent = ruled_agent(None, &events_path(), json!({"security_rules": [{
                "id": 1, "name": "r", "enabled": true, "action": "skip_all", "listener_ids": [listener],
                "expression_ast": ast,
            }]}));
            assert_eq!(agent.early_verdict(&upload("/waf")).await.unwrap().status, Some(403), "{ast}");
        }
        // API Armor has to read all of a body.
        let agent = ruled_agent(None, &events_path(), json!({"api_armor": {"enabled": true, "scope": "all"}}));
        let mut req = upload("/waf");
        if let Some(Value::Kvl(vars)) = req.fields.get_mut("vars") {
            vars.push(("api_armor".into(), Value::Str("1".into())));
        }
        assert_eq!(agent.early_verdict(&req).await.unwrap().status, Some(413));
    }

    /// Angie keeps a denial per client and listener: one that is only about
    /// some requests was the answer to all of them.
    #[tokio::test]
    async fn only_a_limit_on_everything_is_answered_by_angie() {
        let limit = |more: serde_json::Value| {
            let mut l = json!({"id": 1, "name": "rl", "enabled": true, "events": 0, "window_secs": 60});
            l.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            l
        };
        let rule = |action: &str, listeners: serde_json::Value| json!([{
            "id": 1, "name": "r", "enabled": true, "action": action, "listener_ids": listeners,
            "expression_ast": {"type": "compare", "field": "http.request.uri.path", "op": "=", "value": "/up"},
        }]);
        let everything = limit(json!({}));
        for (what, rules, limits, kept) in [
            ("everything", json!([]), json!([everything]), true),
            ("a listener", json!([]), json!([limit(json!({"listener_ids": [7]}))]), true),
            ("a path", json!([]), json!([limit(json!({"path_pattern": "/"}))]), false),
            ("a method", json!([]), json!([limit(json!({"method": "GET"}))]), false),
            ("an expression", json!([]), json!([limit(json!({
                "limit_type": "advanced", "expression_ast": {"type": "literal", "value": true}}))]), false),
            ("a rule that skips it", rule("skip_rules_ratelimit", json!([])), json!([everything]), false),
            ("a rule that allows", rule("allow", json!([7])), json!([everything]), false),
            ("a rule elsewhere", rule("skip_all", json!([8])), json!([everything]), true),
            ("a rule that only skips the WAF", rule("skip_rules_waf", json!([])), json!([everything]), true),
            ("a rule for responses", json!([{"id": 1, "name": "r", "enabled": true, "action": "skip_all", "no_log": true,
                "expression_ast": {"type": "compare", "field": "http.response.status_code", "op": "=", "value": 200}}]),
                json!([everything]), true),
            ("a limit that exempts", json!([]), json!([limit(json!({"id": 2, "name": "vip", "action": "allow", "events": 99})), everything]), false),
        ] {
            let agent = ruled_agent(None, &events_path(), json!({"security_rules": rules, "rate_limits": limits}));
            let v = agent.handle(&exchange("a", "1-1", "/", "").0).await;
            assert_eq!((v.status, v.cache_ttl.is_some()), (Some(429), kept), "{what}");
        }
    }

    fn governed_bundle() -> (PolicyBundle, String) {
        let token = "mcp_00ffee11.agent-secret".to_string();
        let hash = bcrypt::hash(&token, 4).unwrap();
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "governance": {
                "enabled": true,
                "teams": [{"id": 1, "slug": "payments"}],
                "identities": [{"id": 9, "team_id": 1, "name": "bot", "kind": "pat",
                                "pat_prefix": "mcp_00ffee11", "pat_hash": hash,
                                "scopes": ["billing:*"]}],
                "bindings": [{"id": 1, "scope": "billing:read", "target_kind": "http",
                              "path_pattern": "/v1/**"}],
                "http": {"governed_listener_ids": [3]},
                "assertion_secret": "s"
            },
            "security_rules": [{"name": "deny-bot", "enabled": true, "action": "block",
                "expression_ast": {"type": "compare", "field": "principal.id", "op": "=", "value": 9}}]
        }))
        .unwrap();
        (bundle, token)
    }

    fn governed_request(token: &str, uri: &str) -> Request {
        let mut req = http_request();
        req.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
        req.fields.insert(
            "vars".into(),
            Value::Kvl(vec![("listener_id".into(), Value::Str("3".into()))]),
        );
        req.headers
            .insert("authorization".into(), vec![format!("Bearer {token}").into()]);
        req.headers
            .insert("x-corex-principal".into(), vec!["forged".into()]);
        req
    }

    #[tokio::test]
    async fn governed_request_carries_principal_into_rules_and_headers() {
        let (mut bundle, token) = governed_bundle();
        bundle.security_rules.clear();
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let v = agent.handle(&governed_request(&token, "/v1/invoices")).await;
        assert_eq!(v.action, "allow");
        assert!(v.unset_headers.iter().any(|h| h == "x-corex-principal"));
        let (_, tok) = v
            .set_headers
            .iter()
            .find(|(k, _)| k == "x-corex-principal")
            .expect("assertion header");
        assert_eq!(corex_identity::assertion::verify("s", tok).unwrap()["cx_iid"], 9);
        assert!(v.vars.iter().any(|(k, val)| k == "principal_id" && val == "9"));
        assert!(v.vars.iter().any(|(k, val)| k == "gov_scope" && val == "billing:read"));

        let (bundle, token) = governed_bundle();
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let v = agent.handle(&governed_request(&token, "/v1/invoices")).await;
        assert_eq!(v.action, "deny", "principal.id rule fires");

        let v = agent.handle(&governed_request("mcp_00ffee11.wrong", "/v1/x")).await;
        assert_eq!(v.status, Some(401));
    }

    #[tokio::test]
    async fn a_governed_response_finds_its_request_however_late_it_comes() {
        let (mut bundle, token) = governed_bundle();
        bundle.security_rules.clear();
        bundle.rate_limits = vec![RateLimitCfg {
            enabled: true,
            name: "errors".into(),
            limit_type: crate::config::LimitType::ResponseCode,
            rate_key: "principal".into(),
            match_status_code: Some(500),
            events: 1,
            window_secs: 60,
            action: "block".into(),
            ..Default::default()
        }];
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let request = |id: &str| {
            let mut req = governed_request(&token, "/v1/invoices");
            req.fields.insert("request-id".into(), Value::Str(id.to_string().into()));
            req
        };
        for id in ["4-1", "4-2"] {
            let req = request(id);
            assert_eq!(agent.handle(&req).await.action, "allow", "{id}");
            agent.events.uids.flood();
            let mut resp = http_response(500);
            for f in ["request-id", "vars", "src-ip"] {
                resp.fields.insert(f.into(), req.fields[f].clone());
            }
            assert_eq!(agent.governance.stats_json()["inflight"], 1);
            agent.handle(&resp).await;
            assert_eq!(agent.governance.stats_json()["inflight"], 0, "settled");
        }
        // Both errors count for this principal.
        assert_eq!(agent.handle(&request("4-3")).await.status, Some(429));
    }

    /// The same request as another proxy sends it, which gives it the same id.
    fn through(proxy: &str, mut req: Request) -> Request {
        req.fields.insert("request-id".into(), Value::Str("17-1".into()));
        set_var(&mut req, "proxy", proxy);
        req
    }

    fn set_var(req: &mut Request, name: &str, value: &str) {
        let mut vars = match req.fields.remove("vars") {
            Some(Value::Kvl(vars)) => vars,
            _ => Vec::new(),
        };
        vars.retain(|(k, _)| k.as_str() != name);
        vars.push((name.to_string().into(), Value::Str(value.to_string().into())));
        req.fields.insert("vars".into(), Value::Kvl(vars));
    }

    fn uid_of(v: &Verdict) -> String {
        v.vars.iter().find(|(k, _)| k == "unique_id").unwrap().1.to_string()
    }

    fn response_to(req: &Request, status: u64, headers: &[(&str, &str)]) -> Request {
        let mut resp = http_response(status);
        for (k, v) in req.fields.iter() {
            resp.fields.insert(k.clone(), v.clone());
        }
        for (k, v) in headers {
            resp.headers.entry(k.to_string().into()).or_default().push(v.to_string().into());
        }
        resp
    }

    #[tokio::test]
    async fn requests_of_two_proxies_keep_unique_ids_of_their_own() {
        let agent = PolicyAgent::new(PolicyBundle::default(), None).unwrap();
        let (a, b) = (through("angie-a", http_request()), through("angie-b", http_request()));
        let (id_a, id_b) = (uid_of(&agent.handle(&a).await), uid_of(&agent.handle(&b).await));
        assert_ne!(id_a, id_b);
        assert_eq!(uid_of(&agent.handle(&response_to(&a, 200, &[])).await), id_a);
        assert_eq!(uid_of(&agent.handle(&response_to(&b, 200, &[])).await), id_b);
    }

    #[tokio::test]
    async fn logins_through_two_proxies_are_not_mixed_up() {
        let agent = PolicyAgent::new(login_bundle(json!([own_records("block")]), json!({})), None).unwrap();
        let mut b = browser(&agent);
        let mut attempt = |proxy: &str, user: &str| {
            through(proxy, b.request("POST", "/login.php", &format!("user={user}&password=x")))
        };
        let (alice, bob) = (attempt("angie-a", "alice"), attempt("angie-b", "bob"));
        for req in [&alice, &bob] {
            assert_eq!(agent.handle(req).await.action, "allow");
        }
        for (req, cookie) in [(&alice, "PHPSESSID=s-a"), (&bob, "PHPSESSID=s-b")] {
            agent.handle(&response_to(req, 302, &[("location", "/home.php"), ("set-cookie", cookie)])).await;
        }
        for (session, user, other) in [("s-a", "alice", "bob"), ("s-b", "bob", "alice")] {
            b.cookie = Some(session.into());
            assert_eq!(b.get(&format!("/customer.php?name={user}")).await, "allow", "{user}");
            assert_eq!(b.get(&format!("/customer.php?name={other}")).await, "deny", "{user}");
        }
    }

    #[tokio::test]
    async fn budgets_of_two_proxies_are_settled_apart() {
        let (mut bundle, token) = governed_bundle();
        bundle.security_rules.clear();
        bundle.rate_limits = vec![RateLimitCfg {
            enabled: true,
            limit_type: crate::config::LimitType::ResponseCode,
            rate_key: "principal".into(),
            match_status_code: Some(500),
            events: 100,
            window_secs: 60,
            action: "block".into(),
            ..Default::default()
        }];
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let inflight = || agent.governance.stats_json()["inflight"].as_u64().unwrap();
        let [a, b] = ["angie-a", "angie-b"].map(|p| through(p, governed_request(&token, "/v1/invoices")));
        for req in [&a, &b] {
            assert_eq!(agent.handle(req).await.action, "allow");
        }
        assert_eq!(inflight(), 2);
        agent.handle(&response_to(&a, 200, &[])).await;
        assert_eq!(inflight(), 1);
        // Its own is settled, so nothing of the other one's is left to take.
        agent.handle(&response_to(&a, 200, &[])).await;
        assert_eq!(inflight(), 1);
        agent.handle(&response_to(&b, 200, &[])).await;
        assert_eq!(inflight(), 0);
    }

    #[tokio::test]
    async fn api_discovery_tells_two_proxies_apart() {
        let mut bundle = PolicyBundle::default();
        bundle.api_armor.api_discovery = crate::config::ApiDiscoveryCfg {
            enabled: true,
            scope: "all".into(),
            ..Default::default()
        };
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let get = |proxy: &str, uri: &'static str| {
            let mut req = http_request();
            req.fields.insert("uri".into(), Value::Str(uri.into()));
            through(proxy, req)
        };
        let (a, b) = (get("angie-a", "/found"), get("angie-b", "/missing"));
        for req in [&a, &b] {
            assert_eq!(agent.handle(req).await.action, "allow");
        }
        agent.handle(&response_to(&a, 200, &[])).await;
        agent.handle(&response_to(&b, 404, &[])).await;
        let mut seen: Vec<_> = agent
            .discovery_core
            .drain_lines()
            .iter()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .map(|l| (l["path"].as_str().unwrap().to_string(), l["status"].clone()))
            .collect();
        seen.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(seen.len(), 2);
        assert_eq!((seen[0].0.as_str(), &seen[0].1["2xx"]), ("/found", &json!(1)));
        assert_eq!((seen[1].0.as_str(), &seen[1].1["4xx"]), ("/missing", &json!(1)));
    }

    #[tokio::test]
    async fn a_response_brings_its_unique_id_back() {
        for tap in [false, true] {
            let path = std::env::temp_dir().join(format!("pa-echo-{}.log", rand::random::<u64>()));
            let bundle = login_bundle(json!([own_records("block")]), json!({}));
            let agent = PolicyAgent::new(bundle, path.to_str()).unwrap();
            let mut b = browser(&agent);
            // As the proxy sends it before there is an ID.
            let mut page = through("angie-a", http_request());
            set_var(&mut page, "unique_id", "");
            let uid = uid_of(&agent.handle(&page).await);
            assert_eq!(agent.events.uids.len(), 0, "nothing to remember");
            let mut resp = response_to(&page, 200, &[]);
            set_var(&mut resp, "unique_id", &uid);
            assert_eq!(uid_of(&agent.handle(&resp).await), uid);
            assert_eq!(agent.events.uids.len(), 0);

            let mut login = through("angie-a", b.request("POST", "/login.php", "user=alice&password=x"));
            set_var(&mut login, "unique_id", "");
            let uid = uid_of(&agent.handle(&login).await);
            agent.events.uids.flood();
            agent.events.uids.sweep(Duration::ZERO);
            agent.events.uids.sweep(Duration::ZERO);
            let mut resp = response_to(&login, 302, &[("location", "/home.php"), ("set-cookie", "PHPSESSID=s1")]);
            set_var(&mut resp, "unique_id", &uid);
            resp.async_mode = tap;
            if tap {
                assert!(agent.early_verdict(&resp).await.is_some());
            } else {
                agent.handle(&resp).await;
            }
            let events = logic_events(&path, 1).await;
            assert_eq!(events[0]["reason"], "login_ok");
            assert_eq!(events[0]["unique_id"], uid);
        }
    }

    #[tokio::test]
    async fn only_an_id_of_the_agent_is_taken_from_a_response() {
        let agent = PolicyAgent::new(PolicyBundle::default(), None).unwrap();
        // The proxy did not wait for the verdict, or something else is in there.
        for other in ["", "-", "x\" y", "0A000001:1F90_6A98_1:12\n"] {
            let req = through("angie-a", http_request());
            let uid = uid_of(&agent.handle(&req).await);
            let mut resp = response_to(&req, 200, &[]);
            set_var(&mut resp, "unique_id", other);
            assert_eq!(uid_of(&agent.handle(&resp).await), uid, "{other:?}");
        }
        // A request gets an ID of its own, whatever it brings.
        let mut req = through("angie-a", http_request());
        set_var(&mut req, "unique_id", "0A000001:1F90_6A98_1:0012");
        assert_ne!(uid_of(&agent.handle(&req).await), "0A000001:1F90_6A98_1:0012");
    }

    #[tokio::test]
    async fn only_requests_that_may_get_a_response_are_remembered() {
        let bundle: PolicyBundle = serde_json::from_value(json!({
            "security_rules": [{"name": "no", "enabled": true, "action": "block",
                "expression_ast": {"type": "compare", "field": "http.request.uri.path", "op": "=", "value": "/no"}}]
        }))
        .unwrap();
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let request = |id: &str, uri: &str| {
            let mut req = http_request();
            req.fields.insert("request-id".into(), Value::Str(id.to_string().into()));
            req.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
            req
        };
        assert_eq!(agent.handle(&request("5-1", "/no")).await.action, "deny");
        assert_eq!(agent.events.uids.len(), 0);
        let req = request("5-2", "/yes");
        assert_eq!(agent.handle(&req).await.action, "allow");
        assert_eq!(agent.events.uids.len(), 1);
        let mut resp = http_response(200);
        resp.fields.insert("request-id".into(), req.fields["request-id"].clone());
        agent.handle(&resp).await;
        assert_eq!(agent.events.uids.len(), 0);
        // Refused before its body is there.
        agent.bans.ban_ip("192.0.2.1".parse().unwrap(), Duration::from_secs(60));
        assert_eq!(agent.early_verdict(&request("5-3", "/yes")).await.unwrap().action, "deny");
        assert_eq!(agent.events.uids.len(), 0);
    }

    #[tokio::test]
    async fn principal_and_user_id_rate_keys_use_verified_identity() {
        let agent = PolicyAgent::new(PolicyBundle::default(), None).unwrap();
        let rt = agent.snapshot();
        let mut req = http_request();
        req.headers.insert("x-user-id".into(), vec!["victim".into()]);
        let who = RateWho { principal: Some("p:9".into()), user: Some("alice".into()), login: None };
        let cfg = |k: &str| RateLimitCfg { rate_key: k.into(), ..Default::default() };
        assert_eq!(PolicyAgent::rate_key(&cfg("principal"), &req, &rt, None, &who), "p:9");
        assert_eq!(PolicyAgent::rate_key(&cfg("user_id"), &req, &rt, None, &who), "u:alice");
        let anon = RateWho::default();
        assert_eq!(
            PolicyAgent::rate_key(&cfg("principal"), &req, &rt, None, &anon),
            "ip:192.0.2.1"
        );
        // Armor strips X-User-ID (claim header) and auth failed: the
        // client-sent value must not become the key.
        let mut armor = ArmorData::fp_only(crate::modules::armor::fingerprint::compute(&req, crate::modules::armor::fingerprint::Body::Skip));
        armor.strip_headers = vec!["X-User-ID".into()];
        assert_eq!(
            PolicyAgent::rate_key(&cfg("user_id"), &req, &rt, Some(&armor), &anon),
            "ip:192.0.2.1"
        );
        armor.claim_headers = vec![("X-User-ID".into(), "bob".into())];
        assert_eq!(
            PolicyAgent::rate_key(&cfg("user_id"), &req, &rt, Some(&armor), &anon),
            "h:bob"
        );
        // No armor on this request: legacy trusted-proxy header.
        assert_eq!(PolicyAgent::rate_key(&cfg("user_id"), &req, &rt, None, &anon), "h:victim");
    }

    #[tokio::test]
    async fn skip_rules_still_runs_rate_limits() {
        use crate::config::{RuleAction, SecurityRuleCfg};
        let mut bundle = PolicyBundle::default();
        bundle.security_rules.push(SecurityRuleCfg {
            name: "skip-rest".into(),
            enabled: true,
            action: RuleAction::SkipRules,
            expression_ast: json!({"type":"literal","value":true}),
            ..Default::default()
        });
        bundle.rate_limits.push(RateLimitCfg {
            enabled: true,
            name: "rl-strict".into(),
            events: 0,
            window_secs: 60,
            action: "block".into(),
            ..Default::default()
        });
        let agent = PolicyAgent::new(bundle, None).unwrap();
        let v = agent.handle(&http_request()).await;
        assert_eq!(v.action, "deny");
        assert_eq!(v.status, Some(429));
    }

    #[tokio::test]
    async fn learning_samples_are_logged_after_the_decision() {
        let dir = std::env::temp_dir().join(format!("pa-learn-{}", rand::random::<u64>()));
        let log = dir.join("profiling.log");
        let agent = |rule: bool| {
            let bundle: PolicyBundle = serde_json::from_value(json!({
                "api_armor": {
                    "enabled": true, "profiling_learning_enabled": true, "profiling_log_path": log,
                    "profile_log_max_body_bytes": 2048,
                    "auth_policies": [{
                        "id": 1, "name": "web", "enabled": true, "auth_type": "jwt", "on_failure": "block",
                        "jwt_secret": "s3cret", "jwt_require_exp": false,
                    }],
                },
                "security_rules": [{
                    "id": 1, "name": "deny-all", "enabled": rule, "action": "block",
                    "expression_ast": {"type": "literal", "value": true},
                }],
            }))
            .unwrap();
            PolicyAgent::new(bundle, None).unwrap()
        };
        let mut req = http_request();
        req.fields.insert("method".into(), Value::Str("post".into()));
        req.fields.insert("uri".into(), Value::Str("/api//orders/../items?x=1".into()));
        let vars = vec![("listener_id".into(), Value::Str("7".into())), ("api_armor".into(), Value::Str("1".into()))];
        req.fields.insert("vars".into(), Value::Kvl(vars));
        req.headers.insert("content-type".into(), vec!["Application/JSON; charset=utf-8".into()]);
        req.body = br#"{"name":"caf\u00e9","tags":["a","b"],"n":1.5}"#.to_vec();
        // Without credentials it is not something to learn from.
        assert_eq!(agent(false).handle(&req).await.status, Some(401));
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &json!({"sub": "u1", "iss": "https://idp"}),
            &jsonwebtoken::EncodingKey::from_secret(b"s3cret").unwrap(),
        )
        .unwrap();
        req.headers.insert("authorization".into(), vec![format!("Bearer {token}").into()]);
        // Neither is what a check after API Armor denies.
        let uri = req.fields.insert("uri".into(), Value::Str("/api/denied".into())).unwrap();
        assert_eq!(agent(true).handle(&req).await.status, Some(403));
        req.fields.insert("uri".into(), uri);
        assert_eq!(agent(false).handle(&req).await.action, "allow");

        let mut lines = Vec::new();
        for _ in 0..200 {
            lines = std::fs::read_to_string(&log).unwrap_or_default().lines().map(String::from).collect();
            if !lines.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(lines.len(), 1);
        let mut sample: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        let fields = sample.as_object_mut().unwrap();
        assert!(fields.remove("ts").unwrap().as_str().unwrap().parse::<u64>().unwrap() > 1_700_000_000);
        fields.retain(|k, _| !k.starts_with("req_fp"));
        assert_eq!(sample, json!({
            "method": "POST", "path": "/api/items", "content_type": "application/json", "listener_id": 7,
            "auth_type": "jwt", "auth_valid": true, "schema_valid": true, "profile_anomaly": false,
            "body_structure": {"is_json": true, "top_keys": ["n", "name", "tags"]},
            "body_sample": {"__armor_shape": true, "node": {"t": "object", "fields": {
                "n": {"t": "number"}, "name": {"t": "string", "len": 4},
                "tags": {"t": "array", "len": 2, "items": {"t": "string", "len": 1}},
            }}},
        }));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn requests_that_differ_from_a_profile_are_logged_with_their_sender() {
        // The last one is denied by a rule, and only what differs is logged then.
        for (enforcement, rule, status) in
            [("log_only", false, None), ("enforce", false, Some(403)), ("log_only", true, Some(403))]
        {
            let dir = std::env::temp_dir().join(format!("pa-anomaly-{}", rand::random::<u64>()));
            let log = dir.join("profiling.log");
            let bundle: PolicyBundle = serde_json::from_value(json!({
                "api_armor": {
                    "enabled": true, "profiling_learning_enabled": true, "profiling_log_path": log,
                    "profiles": [{
                        "method": "POST", "path": "/api/items", "learned": true, "enforcement": enforcement,
                        "dimensions": {"body_structure": {"values": ["[\"name\"]"], "count": 100}},
                    }],
                },
                "security_rules": [{
                    "id": 1, "name": "deny-all", "enabled": rule, "action": "block",
                    "expression_ast": {"type": "literal", "value": true},
                }],
            }))
            .unwrap();
            let agent = PolicyAgent::new(bundle, None).unwrap();
            let mut req = http_request();
            req.fields.insert("method".into(), Value::Str("POST".into()));
            req.fields.insert("uri".into(), Value::Str("/api/items".into()));
            req.fields.insert("src-ip".into(), Value::Ipv4(Ipv4Addr::new(203, 0, 113, 9)));
            req.fields.insert("vars".into(), Value::Kvl(vec![("api_armor".into(), Value::Str("1".into()))]));
            req.headers.insert("content-type".into(), vec!["application/json".into()]);
            let mut uid = String::new();
            for body in [r#"{"name":"a"}"#, r#"{"name":"a","is_admin":true}"#] {
                req.body = body.as_bytes().to_vec();
                let v = agent.handle(&req).await;
                assert_eq!(v.status, status.filter(|_| rule || body.contains("is_admin")), "{enforcement} {body}");
                uid = v.vars.iter().find(|(k, _)| k == "unique_id").unwrap().1.to_string();
            }

            let mut lines: Vec<serde_json::Value> = Vec::new();
            for _ in 0..200 {
                let text = std::fs::read_to_string(&log).unwrap_or_default();
                lines = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
                if lines.last().is_some_and(|l| l["profile_anomaly"] == true) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let differs = lines.pop().unwrap();
            assert_eq!(lines.len(), usize::from(!rule), "{enforcement}");
            for usual in lines {
                assert_eq!(usual["profile_anomaly"], false);
                assert!(usual.get("client_ip").is_none() && usual.get("request_id").is_none(), "{usual}");
            }
            assert_eq!(differs["profile_anomaly"], true);
            assert_eq!(differs["client_ip"], "203.0.113.9");
            assert_eq!(differs["request_id"], uid);
            assert_eq!(differs["body_structure"]["top_keys"], json!(["is_admin", "name"]));
            // What was denied is marked, and has nothing to learn a schema from.
            assert_eq!(differs.get("denied").is_some(), status.is_some());
            assert_eq!(differs.get("body_sample").is_none(), status.is_some());
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[tokio::test]
    async fn page_protect_trust_survives_bundle_reload() {
        use crate::config::{BeaconCfg, PageProtectCfg};
        let make_bundle = || PolicyBundle {
            page_protect: PageProtectCfg {
                enabled: true,
                beacon: BeaconCfg {
                    enabled: true,
                    trust_enabled: true,
                    trust_ttl_secs: 300,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let agent = PolicyAgent::new(make_bundle(), None).unwrap();
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        agent.snapshot().page_protect.seed_trusted(&[ip]);
        assert!(agent.snapshot().page_protect.is_trusted(&http_request()));

        agent.reload(make_bundle()).unwrap();
        assert!(
            agent.snapshot().page_protect.is_trusted(&http_request()),
            "trusted IP must survive bundle reload"
        );
    }

    #[tokio::test]
    async fn strict_rate_limit_is_shared_across_agents_when_configured() {
        // Opt-in integration coverage against a disposable Valkey:
        // POLICY_AGENT_TEST_VALKEY=127.0.0.1:16379.
        let Ok(addr) = std::env::var("POLICY_AGENT_TEST_VALKEY") else {
            return;
        };
        let (host, port) = addr.rsplit_once(':').unwrap_or((addr.as_str(), "6379"));
        let make_bundle = |consistency, name: &str| {
            let mut bundle = PolicyBundle {
                state_store: crate::config::StateStoreCfg {
                    enabled: true,
                    mode: "direct".into(),
                    direct: crate::config::DirectStateStoreCfg {
                        host: host.to_string(),
                        port: port.parse().unwrap_or(6379),
                        db: 0,
                        password: None,
                        username: None,
                    },
                    sentinel: None,
                    connect_timeout_ms: 200,
                    command_timeout_ms: 500,
                    reconcile_interval_secs: 60,
                },
                ..Default::default()
            };
            bundle.rate_limits.push(RateLimitCfg {
                enabled: true,
                name: name.to_string(),
                events: 1,
                burst: 0,
                window_secs: 60,
                action: "block".into(),
                consistency,
                ..Default::default()
            });
            bundle
        };

        // An agent counts for itself if Valkey takes longer than a request may
        // wait, which a busy machine can cause. Only then this is tried again.
        let mut in_time = false;
        for _ in 0..50 {
            let name = format!("strict-share-{:x}", rand::random::<u64>());
            let strict = || make_bundle(crate::config::RateConsistency::Strict, &name);
            let a = Arc::new(PolicyAgent::new(strict(), None).expect("agent a"));
            let b = Arc::new(PolicyAgent::new(strict(), None).expect("agent b"));
            let first = a.handle(&http_request()).await.action;
            let second = b.handle(&http_request()).await.action;
            let fell_back = [&a, &b].iter().any(|agent| {
                agent.snapshot().shared.as_ref().expect("shared state").stats_json()["fallback_ops"] != 0
            });
            if !fell_back {
                assert_eq!(first, "allow");
                assert_eq!(second, "deny");
                in_time = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(in_time, "Valkey never answered in time");

        let name = format!("local-independent-{:x}", rand::random::<u64>());
        let local_a = make_bundle(crate::config::RateConsistency::Local, &name);
        let local_b = make_bundle(crate::config::RateConsistency::Local, &name);
        let a = Arc::new(PolicyAgent::new(local_a, None).expect("agent a"));
        let b = Arc::new(PolicyAgent::new(local_b, None).expect("agent b"));
        assert_eq!(a.handle(&http_request()).await.action, "allow");
        assert_eq!(b.handle(&http_request()).await.action, "allow");
    }

    fn regex_gate_bundle() -> PolicyBundle {
        const RISK_PATTERN: &str = "^(?:GET|precompile-risk-counter-probe)$";
        const RATE_PATTERN: &str = "^(?:GET|precompile-rate-counter-probe)$";
        PolicyBundle {
            risk: crate::config::RiskCfg {
                enabled: true,
                rulesets: vec!["default".into()],
                rules: vec![crate::config::RiskRuleCfg {
                    name: "regex-risk".into(),
                    ruleset: "default".into(),
                    points: 1,
                    enabled: true,
                    expression_ast: json!({
                        "type": "compare",
                        "field": "http.request.method",
                        "op": "~",
                        "value": RISK_PATTERN,
                    }),
                    ..Default::default()
                }],
            },
            rate_limits: vec![RateLimitCfg {
                enabled: true,
                name: "advanced-regex".into(),
                limit_type: crate::config::LimitType::Advanced,
                events: 0,
                window_secs: 60,
                action: "block".into(),
                // Non-IP key so the deny stays uncached and risk vars remain
                // visible for the compile-once assertion below.
                rate_key: "path".into(),
                expression_ast: Some(json!({
                    "type": "compare",
                    "field": "http.request.method",
                    "op": "~",
                    "value": RATE_PATTERN,
                })),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn risk_and_advanced_rate_regexes_compile_only_on_bundle_load() {
        const RISK_PATTERN: &str = "^(?:GET|precompile-risk-counter-probe)$";
        const RATE_PATTERN: &str = "^(?:GET|precompile-rate-counter-probe)$";
        let count = crate::modules::rules::regex_compile_count_for;

        let agent = PolicyAgent::new(regex_gate_bundle(), None).unwrap();
        let after_new_risk = count(RISK_PATTERN);
        let after_new_rate = count(RATE_PATTERN);
        assert!(after_new_risk > 0);
        assert!(after_new_rate > 0);

        agent.reload(regex_gate_bundle()).unwrap();
        let after_reload_risk = count(RISK_PATTERN);
        let after_reload_rate = count(RATE_PATTERN);
        assert!(after_reload_risk > after_new_risk);
        assert!(after_reload_rate > after_new_rate);

        let req = http_request();
        for _ in 0..64 {
            let verdict = agent.handle(&req).await;
            assert_eq!(verdict.action, "deny");
            assert_eq!(verdict.status, Some(429));
        }
        // Rate-limit early returns skip attach_risk; compile counters above
        // already prove the risk/rate regexes were built at load time only.
        assert_eq!(after_reload_risk, count(RISK_PATTERN));
        assert_eq!(after_reload_rate, count(RATE_PATTERN));
    }

    #[tokio::test]
    async fn advanced_rate_limit_gate_controls_whether_counter_fires() {
        let mut bundle = PolicyBundle::default();
        bundle.rate_limits.push(RateLimitCfg {
            enabled: true,
            name: "advanced-post-only".into(),
            limit_type: crate::config::LimitType::Advanced,
            events: 0,
            window_secs: 60,
            action: "block".into(),
            expression_ast: Some(json!({
                "type": "compare",
                "field": "http.request.method",
                "op": "=",
                "value": "POST",
            })),
            ..Default::default()
        });
        let agent = PolicyAgent::new(bundle, None).unwrap();

        assert_eq!(agent.handle(&http_request()).await.action, "allow");
        let mut post = http_request();
        post.fields
            .insert("method".into(), Value::Str("POST".into()));
        let verdict = agent.handle(&post).await;
        assert_eq!(verdict.action, "deny");
        assert_eq!(verdict.status, Some(429));
    }

    #[tokio::test]
    async fn disabled_risk_and_advanced_rate_expressions_are_not_compiled() {
        const DISABLED_PATTERN: &str = "^(?:disabled-expression-compile-probe)$";
        let count = crate::modules::rules::regex_compile_count_for;
        let ast = json!({
            "type": "compare",
            "field": "http.request.method",
            "op": "~",
            "value": DISABLED_PATTERN,
        });
        let mut bundle = PolicyBundle::default();
        bundle.risk.enabled = true;
        bundle.risk.rulesets.push("default".into());
        bundle.risk.rules.push(crate::config::RiskRuleCfg {
            name: "disabled-risk".into(),
            ruleset: "default".into(),
            enabled: false,
            expression_ast: ast.clone(),
            ..Default::default()
        });
        bundle.rate_limits.push(RateLimitCfg {
            name: "disabled-rate".into(),
            enabled: false,
            limit_type: crate::config::LimitType::Advanced,
            expression_ast: Some(ast),
            ..Default::default()
        });

        let before = count(DISABLED_PATTERN);
        PolicyAgent::new(bundle, None).unwrap();
        assert_eq!(before, count(DISABLED_PATTERN));
    }

    fn invalid_regex_ast() -> serde_json::Value {
        json!({
            "type": "compare",
            "field": "http.request.method",
            "op": "~",
            "value": "(?=bad",
        })
    }

    #[tokio::test]
    async fn invalid_expressions_reject_bundle_and_reload_keeps_previous() {
        let mut initial = PolicyBundle::default();
        initial.security_rules.push(crate::config::SecurityRuleCfg {
            name: "bad-security".into(),
            enabled: true,
            expression_ast: invalid_regex_ast(),
            ..Default::default()
        });
        let err = PolicyAgent::new(initial, None)
            .err()
            .expect("invalid initial bundle");
        assert!(err.to_string().contains("security rule 'bad-security'"));

        let agent = PolicyAgent::new(PolicyBundle::default(), None).unwrap();
        let mut bad_security = PolicyBundle::default();
        bad_security
            .security_rules
            .push(crate::config::SecurityRuleCfg {
                name: "bad-security".into(),
                enabled: true,
                expression_ast: invalid_regex_ast(),
                ..Default::default()
            });

        let mut bad_risk = PolicyBundle::default();
        bad_risk.risk.enabled = true;
        bad_risk.risk.rulesets.push("default".into());
        bad_risk.risk.rules.push(crate::config::RiskRuleCfg {
            name: "bad-risk".into(),
            ruleset: "default".into(),
            enabled: true,
            expression_ast: invalid_regex_ast(),
            ..Default::default()
        });

        let mut bad_rate = PolicyBundle::default();
        bad_rate.rate_limits.push(RateLimitCfg {
            name: "bad-rate".into(),
            enabled: true,
            limit_type: crate::config::LimitType::Advanced,
            expression_ast: Some(json!({
                "type": "not",
                "child": invalid_regex_ast(),
            })),
            ..Default::default()
        });

        let mut bad_cidr = PolicyBundle::default();
        bad_cidr
            .security_rules
            .push(crate::config::SecurityRuleCfg {
                name: "bad-cidr".into(),
                enabled: true,
                expression_ast: json!({
                    "type": "compare",
                    "field": "ip.src",
                    "op": "in_net",
                    "value": "10.0.0.0/33",
                }),
                ..Default::default()
            });

        for (bundle, expected) in [
            (bad_security, "security rule 'bad-security'"),
            (bad_risk, "risk rule 'bad-risk'"),
            (bad_rate, "advanced rate limit 'bad-rate'"),
            (bad_cidr, "security rule 'bad-cidr'"),
        ] {
            let err = agent
                .reload(bundle)
                .expect_err("invalid bundle must reload-fail");
            assert!(
                err.to_string().contains(expected),
                "expected '{expected}' in reload error: {err}"
            );
            let current = agent.snapshot();
            assert!(current.raw.security_rules.is_empty());
            assert!(current.raw.rate_limits.is_empty());
            assert!(current.raw.risk.rules.is_empty());
        }
    }
}
