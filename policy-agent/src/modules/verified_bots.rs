//! Verified bots / AI crawlers — the `bot.*` rule fields.
//!
//! Candidate selection is a cheap UA `RegexSet` (or, for UA-less agents, a
//! listed `Signature-Agent` origin); only candidates pay for verification,
//! which runs in cost order — IP feed, forward-confirmed rDNS, Web Bot Auth
//! — and fails open to "unverified". Verification never allows by itself:
//! rules and risk decide what a verified (or spoofed) bot gets.
//!
//! DNS and key-directory lookups run as background cache fills; a request
//! waits on them for at most `VERIFY_BUDGET` in total, so a cold cache
//! scores the request "pending" (unverified, not failed) instead of
//! overrunning the proxy's verdict deadline. So does an IP list without
//! addresses, unless DNS has a clear answer: it cannot tell the bot from
//! someone who only claims to be it.

use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use corex_ssrf::{normalize_ip, SsrfPolicy, SsrfResolver};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use regex::RegexSet;
use tokio::sync::watch;
use web_bot_auth::components::{
    CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters,
};
use web_bot_auth::keyring::{JSONWebKeySet, KeyRing};
use web_bot_auth::message_signatures::SignedMessage;
use web_bot_auth::{SignatureAgentLink, WebBotAuthVerifier};
use xngin_rs::{Map, Request, Text, Values};

use crate::config::VerifiedBotCfg;
use crate::modules::lists::Lists;
use crate::modules::rules::src_ip;

/// Total time one request may wait on cold verification caches. xngin's
/// default verdict deadline is 50 ms and the rest of evaluation must fit too.
const VERIFY_BUDGET: Duration = Duration::from_millis(15);
const RDNS_TIMEOUT: Duration = Duration::from_millis(200);
const RDNS_POSITIVE_TTL: Duration = Duration::from_secs(3600);
const RDNS_NEGATIVE_TTL: Duration = Duration::from_secs(300);
/// Timeouts and resolver errors prove nothing about the client, so they are
/// retried soon rather than held as a failure for `RDNS_NEGATIVE_TTL`.
const RDNS_INCONCLUSIVE_TTL: Duration = Duration::from_secs(30);
/// PTR names forward-confirmed per lookup — bounds work for hostile PTRs.
const RDNS_MAX_NAMES: usize = 3;
const DIR_PATH: &str = "/.well-known/http-message-signatures-directory";
const DIR_TTL: Duration = Duration::from_secs(3600);
const DIR_NEGATIVE_TTL: Duration = Duration::from_secs(300);
/// Last good keys keep verifying through failed refreshes only this long
/// after they were fetched.
const DIR_MAX_STALE: Duration = Duration::from_secs(24 * 3600);
const DIR_FETCH_TIMEOUT: Duration = Duration::from_secs(2);
const DIR_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const DIR_MAX_BYTES: usize = 64 * 1024;
const CACHE_MAX: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMethod {
    IpFeed,
    Rdns,
    WebBotAuth,
}

impl VerifyMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyMethod::IpFeed => "ip_feed",
            VerifyMethod::Rdns => "rdns",
            VerifyMethod::WebBotAuth => "web_bot_auth",
        }
    }
}

/// Per-request result — present only when the request claimed a bot.
#[derive(Debug, Clone, Default)]
pub struct BotOutcome {
    pub slug: String,
    pub name: String,
    pub category: String,
    pub method: Option<VerifyMethod>,
    /// Unverified only because a check could not be made: a lookup was still
    /// running when the budget ran out, or an IP list of the bot has no
    /// addresses and DNS did not settle it. The claim is not known to be false.
    pub pending: bool,
    /// Web Bot Auth: the signature's `keyid` (RFC 7638 JWK thumbprint) and
    /// the key-directory origin that verified it.
    pub key_id: Option<String>,
    pub signature_agent: Option<String>,
}

impl BotOutcome {
    pub fn verified(&self) -> bool {
        self.method.is_some()
    }

    pub fn method_str(&self) -> &'static str {
        self.method.map(VerifyMethod::as_str).unwrap_or("")
    }

    /// `$xngin_bot_*` log vars.
    pub fn verdict_vars(&self) -> crate::modules::Vars {
        let method = if self.pending { "pending" } else { self.method_str() };
        vec![
            ("bot_slug".into(), self.slug.clone().into()),
            (
                "bot_verified".into(),
                if self.verified() { "1" } else { "0" }.into(),
            ),
            ("bot_method".into(), method.into()),
            ("bot_key_id".into(), self.key_id.clone().unwrap_or_default().into()),
        ]
    }
}

/// One verification step on the request path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    Pass,
    Fail,
    /// The lookup ended without an answer (timeout, broken name server).
    NoAnswer,
    /// The cache fill outlived the request's budget.
    Pending,
}

struct BotEntry {
    slug: Arc<str>,
    name: String,
    category: String,
    has_ua: bool,
    rdns_suffixes: Vec<String>,
    /// rDNS cache key — the suffix set, so editing a bot's suffixes drops
    /// trust cached under the old ones.
    rdns_key: Arc<str>,
    list_names: Vec<String>,
    lists_missing: bool,
    signature_agents: Vec<String>,
}

/// Bundle-scoped compiled definitions (rebuilt on every reload).
#[derive(Default)]
pub struct CompiledBots {
    entries: Vec<BotEntry>,
    ua_set: Option<RegexSet>,
    /// RegexSet pattern index → entry index.
    ua_owner: Vec<usize>,
}

impl CompiledBots {
    pub fn load(cfgs: &[VerifiedBotCfg]) -> Self {
        let mut entries = Vec::with_capacity(cfgs.len());
        let mut patterns = Vec::new();
        let mut ua_owner = Vec::new();
        for cfg in cfgs {
            let idx = entries.len();
            let mut has_ua = false;
            for p in &cfg.ua_patterns {
                // The backend validates patterns; a bad one only disables
                // itself so one typo can't drop the whole pack.
                if let Err(err) = regex::Regex::new(p) {
                    tracing::warn!(bot = %cfg.slug, "verified bot UA pattern skipped: {err}");
                    continue;
                }
                patterns.push(p.clone());
                ua_owner.push(idx);
                has_ua = true;
            }
            if !has_ua && !cfg.ua_patterns.is_empty() {
                // Every pattern was invalid — skip rather than turn a UA bot
                // into a Signature-Agent-only one.
                continue;
            }
            let mut rdns_suffixes: Vec<String> = cfg
                .rdns_suffixes
                .iter()
                .map(|s| {
                    let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
                    if s.starts_with('.') { s } else { format!(".{s}") }
                })
                .filter(|s| s.len() > 1)
                .collect();
            rdns_suffixes.sort();
            rdns_suffixes.dedup();
            entries.push(BotEntry {
                slug: Arc::from(cfg.slug.as_str()),
                name: cfg.name.clone(),
                category: cfg.category.clone(),
                has_ua,
                rdns_key: Arc::from(rdns_suffixes.join(",")),
                rdns_suffixes,
                list_names: cfg.list_names.clone(),
                lists_missing: cfg.lists_missing,
                signature_agents: cfg
                    .signature_agents
                    .iter()
                    .filter_map(|s| origin_of(s))
                    .collect(),
            });
        }
        let ua_set = if patterns.is_empty() {
            None
        } else {
            RegexSet::new(&patterns)
                .map_err(|err| tracing::warn!("verified bot UA set disabled: {err}"))
                .ok()
        };
        Self { entries, ua_set, ua_owner }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Distinct allowlisted Signature-Agent origins (directory warmup).
    pub fn signature_origins(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for e in &self.entries {
            for o in &e.signature_agents {
                if !out.contains(o) {
                    out.push(o.clone());
                }
            }
        }
        out
    }

    /// UA match first (lowest entry wins); otherwise a UA-less entry whose
    /// allowlist holds one of the request's Signature-Agent origins.
    fn candidate(&self, ua: Option<&str>, agents: &[String]) -> Option<usize> {
        if let (Some(set), Some(ua)) = (&self.ua_set, ua) {
            if let Some(idx) = set.matches(ua).iter().map(|i| self.ua_owner[i]).min() {
                return Some(idx);
            }
        }
        if agents.is_empty() {
            return None;
        }
        self.entries
            .iter()
            .position(|e| !e.has_ua && e.signature_agents.iter().any(|o| agents.contains(o)))
    }
}

/// `https://host[:port]` for an origin or URL; anything else is rejected.
fn origin_of(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches('"').trim();
    if !s.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return None;
    }
    let authority = s[8..].split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains(char::is_whitespace) {
        return None;
    }
    Some(format!("https://{}", authority.to_ascii_lowercase()))
}

/// Origins named by `Signature-Agent` — the dictionary form
/// (`sig1="https://…"`) and the legacy sf-string form (`"https://…"`).
fn signature_agent_origins(req: &Request) -> Vec<String> {
    let mut out = Vec::new();
    for value in req.headers.get("signature-agent").into_iter().flatten() {
        for member in value.split(',') {
            let item = match member.split_once('=') {
                Some((label, item)) if !label.contains('"') => item,
                _ => member,
            };
            if let Some(o) = origin_of(item) {
                if !out.contains(&o) {
                    out.push(o);
                }
            }
        }
    }
    out
}

fn link_origin(link: &SignatureAgentLink) -> Option<String> {
    match link {
        SignatureAgentLink::Directory(u)
        | SignatureAgentLink::JwksUri(u)
        | SignatureAgentLink::Cimd(u)
        | SignatureAgentLink::LegacyDirectory(u) => origin_of(u),
    }
}

fn header_last<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers.get(name).and_then(|v| v.last()).map(Text::as_str)
}

/// RFC 9421 component lookup over an engine NOTIFY.
struct RequestMessage<'a>(&'a Request);

impl SignedMessage for RequestMessage<'_> {
    fn lookup_component(&self, component: &CoveredComponent) -> Vec<String> {
        let req = self.0;
        let uri = req.get("uri").unwrap_or("/");
        let (path, query) = match uri.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (uri, None),
        };
        let one = |s: Option<String>| s.into_iter().collect::<Vec<_>>();
        match component {
            CoveredComponent::HTTP(HTTPField { name, parameters }) => {
                let values = req.headers.get(name.as_str()).map(|vs| &**vs).unwrap_or_default();
                let key = parameters.0.iter().find_map(|p| match p {
                    HTTPFieldParameters::Key(k) => Some(k.as_str()),
                    _ => None,
                });
                match key {
                    Some(key) => one(dictionary_member(&values.join(", "), key)),
                    None => values.iter().map(|v| v.to_string()).collect(),
                }
            }
            CoveredComponent::Derived(d) => match d {
                DerivedComponent::Authority { .. } => {
                    one(req.get("host").map(|h| h.to_ascii_lowercase()))
                }
                DerivedComponent::Method { .. } => one(req.get("method").map(String::from)),
                DerivedComponent::Path { .. } => vec![path.to_string()],
                DerivedComponent::Query { .. } => vec![format!("?{}", query.unwrap_or(""))],
                DerivedComponent::Scheme { .. } => {
                    vec![crate::modules::rules::visitor_scheme(req).unwrap_or("https").to_ascii_lowercase()]
                }
                DerivedComponent::RequestTarget { .. } => vec![uri.to_string()],
                DerivedComponent::TargetUri { .. } => vec![format!(
                    "{}://{}{}",
                    crate::modules::rules::visitor_scheme(req).unwrap_or("https"),
                    req.get("host").unwrap_or(""),
                    uri
                )],
                _ => Vec::new(),
            },
        }
    }
}

/// Serialized value of one sf-dictionary member (`key=value` → `value`).
fn dictionary_member(dict: &str, key: &str) -> Option<String> {
    dict.split(',').find_map(|m| {
        let (label, value) = m.trim().split_once('=')?;
        (label.trim() == key).then(|| value.trim().to_string())
    })
}

/// A missing name or record is an empty answer; `Err` means the lookup
/// itself failed (timeout, SERVFAIL) and proves nothing.
#[async_trait]
pub trait DnsLookup: Send + Sync {
    async fn ptr(&self, ip: IpAddr) -> anyhow::Result<Vec<String>>;
    /// The addresses of `host` that are of the same family as `like`.
    async fn addrs(&self, host: &str, like: IpAddr) -> anyhow::Result<Vec<IpAddr>>;
}

pub struct HickoryDns(hickory_resolver::TokioResolver);

impl HickoryDns {
    /// System resolver config; `None` (rDNS skipped) when it can't load.
    pub fn from_system() -> Option<Self> {
        let mut builder = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|err| tracing::warn!("verified bots: rDNS disabled: {err}"))
            .ok()?;
        builder.options_mut().timeout = RDNS_TIMEOUT;
        builder.options_mut().attempts = 1;
        builder
            .build()
            .map_err(|err| tracing::warn!("verified bots: rDNS disabled: {err}"))
            .ok()
            .map(Self)
    }
}

#[async_trait]
impl DnsLookup for HickoryDns {
    async fn ptr(&self, ip: IpAddr) -> anyhow::Result<Vec<String>> {
        use hickory_resolver::proto::rr::RData;
        let lookup = match self.0.reverse_lookup(ip).await {
            Ok(lookup) => lookup,
            Err(err) if err.is_no_records_found() => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::PTR(ptr) => Some(ptr.0.to_string()),
                _ => None,
            })
            .collect())
    }

    async fn addrs(&self, host: &str, like: IpAddr) -> anyhow::Result<Vec<IpAddr>> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        // Not `lookup_ip`: it asks for both families, and if one has no
        // address and the query for the other fails, it can report "no address".
        let family = if like.is_ipv6() { RecordType::AAAA } else { RecordType::A };
        // Trailing dot: absolute name, no resolv.conf search-domain expansion.
        match self.0.lookup(format!("{host}."), family).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::A(a) => Some(IpAddr::V4(a.0)),
                    RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                    _ => None,
                })
                .collect()),
            Err(err) if err.is_no_records_found() => Ok(Vec::new()),
            Err(err) => Err(err.into()),
        }
    }
}

#[async_trait]
pub trait KeyDirectory: Send + Sync {
    /// Raw `http-message-signatures-directory` body for `origin`.
    async fn fetch(&self, origin: &str) -> anyhow::Result<Vec<u8>>;
}

/// SSRF-guarded fetch of `{origin}/.well-known/http-message-signatures-directory`.
pub struct HttpKeyDirectory {
    ssrf: SsrfPolicy,
    client: Option<reqwest::Client>,
}

impl HttpKeyDirectory {
    pub fn new(ssrf: SsrfPolicy) -> Self {
        let client = reqwest::Client::builder()
            .timeout(DIR_FETCH_TIMEOUT)
            .connect_timeout(DIR_CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(SsrfResolver::new(ssrf.clone())))
            .build()
            .map_err(|err| tracing::error!("verified bots: key directory client: {err}"))
            .ok();
        Self { ssrf, client }
    }
}

#[async_trait]
impl KeyDirectory for HttpKeyDirectory {
    async fn fetch(&self, origin: &str) -> anyhow::Result<Vec<u8>> {
        let client = self
            .client
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no HTTP client"))?;
        let url = format!("{origin}{DIR_PATH}");
        let (safe, reason) = self.ssrf.is_url_safe(&url).await;
        if !safe {
            anyhow::bail!("SSRF blocked {url}: {reason}");
        }
        let mut resp = client.get(&url).send().await?.error_for_status()?;
        if resp.content_length().is_some_and(|n| n as usize > DIR_MAX_BYTES) {
            anyhow::bail!("{url}: directory too large");
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() > DIR_MAX_BYTES {
                anyhow::bail!("{url}: directory too large");
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

fn parse_keyring(body: &[u8]) -> Option<KeyRing> {
    let set: JSONWebKeySet = serde_json::from_slice(body).ok()?;
    let mut ring = KeyRing::default();
    let imported = ring.import_jwks(set).iter().filter(|e| e.is_none()).count();
    (imported > 0).then_some(ring)
}

/// Last good keyring and when it was fetched.
type GoodKeys = Option<(Arc<KeyRing>, Instant)>;
type Inflight<K, T> = DashMap<K, watch::Receiver<Option<T>>>;

/// Agent-owned verifier — the rDNS and key-directory caches survive
/// bundle reloads (like the JWKS cache).
pub struct BotVerifier {
    dns: OnceLock<Option<Arc<dyn DnsLookup>>>,
    keys: Arc<dyn KeyDirectory>,
    rdns_timeout: Duration,
    verify_budget: Duration,
    dir_max_stale: Duration,
    /// `None`: the lookup ended without an answer.
    rdns_cache: DashMap<(IpAddr, Arc<str>), (Option<bool>, Instant)>,
    rdns_inflight: Inflight<(IpAddr, Arc<str>), Option<bool>>,
    dir_cache: DashMap<String, (GoodKeys, Instant)>,
    dir_inflight: Inflight<String, Option<Arc<KeyRing>>>,
}

impl BotVerifier {
    pub fn from_env() -> Self {
        Self::new(OnceLock::new(), Arc::new(HttpKeyDirectory::new(SsrfPolicy::from_env())), RDNS_TIMEOUT)
    }

    pub fn with_backends(
        dns: Option<Arc<dyn DnsLookup>>,
        keys: Arc<dyn KeyDirectory>,
        rdns_timeout: Duration,
    ) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(dns);
        Self::new(cell, keys, rdns_timeout)
    }

    fn new(
        dns: OnceLock<Option<Arc<dyn DnsLookup>>>,
        keys: Arc<dyn KeyDirectory>,
        rdns_timeout: Duration,
    ) -> Self {
        Self {
            dns,
            keys,
            rdns_timeout,
            verify_budget: VERIFY_BUDGET,
            dir_max_stale: DIR_MAX_STALE,
            rdns_cache: DashMap::new(),
            rdns_inflight: DashMap::new(),
            dir_cache: DashMap::new(),
            dir_inflight: DashMap::new(),
        }
    }

    fn dns(&self) -> Option<&Arc<dyn DnsLookup>> {
        self.dns
            .get_or_init(|| HickoryDns::from_system().map(|d| Arc::new(d) as Arc<dyn DnsLookup>))
            .as_ref()
    }

    /// Prefetch allowlisted key directories so the first signed request
    /// doesn't pay for the fetch.
    pub fn spawn_warmup(self: &Arc<Self>, bots: &CompiledBots) {
        let origins = bots.signature_origins();
        if origins.is_empty() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let this = self.clone();
        handle.spawn(async move {
            for origin in origins {
                this.keyring(&origin).await;
            }
        });
    }

    pub async fn evaluate(
        self: &Arc<Self>,
        bots: &CompiledBots,
        lists: &Lists,
        req: &Request,
    ) -> Option<BotOutcome> {
        self.evaluate_within(bots, lists, req, self.verify_budget).await
    }

    /// Response-phase `bot.*`: the request headers come from `req-headers`
    /// and only cached results count — lookups the request phase started
    /// are not waited on.
    pub async fn evaluate_response(
        self: &Arc<Self>,
        bots: &CompiledBots,
        lists: &Lists,
        resp: &Request,
    ) -> Option<BotOutcome> {
        if bots.is_empty() {
            return None;
        }
        let view = request_view(resp);
        self.evaluate_within(bots, lists, &view, Duration::ZERO).await
    }

    async fn evaluate_within(
        self: &Arc<Self>,
        bots: &CompiledBots,
        lists: &Lists,
        req: &Request,
        budget: Duration,
    ) -> Option<BotOutcome> {
        if bots.is_empty() {
            return None;
        }
        let agents = signature_agent_origins(req);
        let entry = &bots.entries[bots.candidate(header_last(req, "user-agent"), &agents)?];
        let mut out = BotOutcome {
            slug: entry.slug.to_string(),
            name: entry.name.clone(),
            category: entry.category.clone(),
            method: None,
            pending: false,
            key_id: None,
            signature_agent: None,
        };
        let deadline = tokio::time::Instant::now() + budget;
        // Any one proof is enough, so a list that is not there leaves the
        // claim open.
        let mut pending = entry.lists_missing || entry.list_names.iter().any(|l| !lists.has_ips(l));
        if let Some(ip) = src_ip(req).map(normalize_ip) {
            if entry.list_names.iter().any(|l| lists.ip_in(l, &ip)) {
                out.method = Some(VerifyMethod::IpFeed);
                return Some(out);
            }
            if !entry.rdns_suffixes.is_empty() {
                match Box::pin(self.rdns_confirmed(ip, entry, deadline)).await {
                    Check::Pass => {
                        out.method = Some(VerifyMethod::Rdns);
                        return Some(out);
                    }
                    Check::Pending => pending = true,
                    // The operator names its crawlers in DNS, so an address
                    // without such a name is not in the missing list either.
                    Check::Fail => pending = false,
                    Check::NoAnswer => {}
                }
            }
        }
        if !entry.signature_agents.is_empty()
            && req.headers.contains_key("signature")
            && req.headers.contains_key("signature-input")
        {
            match Box::pin(self.wba_verified(req, entry, deadline)).await {
                (Check::Pass, signer) => {
                    out.method = Some(VerifyMethod::WebBotAuth);
                    if let Some((key_id, origin)) = signer {
                        out.key_id = key_id;
                        out.signature_agent = Some(origin);
                    }
                    return Some(out);
                }
                (Check::Pending, _) => pending = true,
                (Check::Fail | Check::NoAnswer, _) => {}
            }
        }
        out.pending = pending;
        Some(out)
    }

    async fn rdns_confirmed(
        self: &Arc<Self>,
        ip: IpAddr,
        entry: &BotEntry,
        deadline: tokio::time::Instant,
    ) -> Check {
        let key = (ip, entry.rdns_key.clone());
        if let Some(hit) = self.rdns_cache.get(&key) {
            if hit.1 > Instant::now() {
                return rdns_check(hit.0);
            }
        }
        let Some(dns) = self.dns().cloned() else {
            return Check::NoAnswer;
        };
        let this = self.clone();
        let suffixes = entry.rdns_suffixes.clone();
        let rx = inflight_rx(&self.rdns_inflight, key.clone(), move |tx| {
            tokio::spawn(async move {
                let result = tokio::time::timeout(
                    this.rdns_timeout,
                    rdns_lookup(dns.as_ref(), ip, &suffixes),
                )
                .await
                .ok()
                .flatten();
                let ttl = match result {
                    Some(true) => RDNS_POSITIVE_TTL,
                    Some(false) => RDNS_NEGATIVE_TTL,
                    None => RDNS_INCONCLUSIVE_TTL,
                };
                bound(&this.rdns_cache);
                this.rdns_cache.insert(key.clone(), (result, Instant::now() + ttl));
                this.rdns_inflight.remove(&key);
                let _ = tx.send(Some(result));
            });
        });
        await_fill(rx, Some(deadline)).await.map_or(Check::Pending, rdns_check)
    }

    async fn wba_verified(
        self: &Arc<Self>,
        req: &Request,
        entry: &BotEntry,
        deadline: tokio::time::Instant,
    ) -> (Check, Option<(Option<String>, String)>) {
        let (origins, key_id): (Vec<String>, Option<String>) = {
            let Ok(verifier) = WebBotAuthVerifier::parse(&RequestMessage(req)) else {
                return (Check::Fail, None);
            };
            let key_id = verifier.get_parsed_label().base.parameters.details.keyid.clone();
            let linked: Vec<String> = verifier
                .get_signature_agents()
                .iter()
                .filter_map(link_origin)
                .collect();
            let origins = if linked.is_empty() {
                entry.signature_agents.clone()
            } else {
                linked
                    .into_iter()
                    .filter(|o| entry.signature_agents.contains(o))
                    .collect()
            };
            (origins, key_id)
        };
        let mut pending = false;
        for origin in origins {
            let ring = match self.keyring_by(&origin, Some(deadline)).await {
                Some(Some(ring)) => ring,
                Some(None) => continue,
                None => {
                    pending = true;
                    continue;
                }
            };
            let verified = WebBotAuthVerifier::parse(&RequestMessage(req))
                .and_then(|v| v.verify(&ring, None))
                .is_ok();
            if verified {
                return (Check::Pass, Some((key_id, origin)));
            }
        }
        (if pending { Check::Pending } else { Check::Fail }, None)
    }

    /// Keyring for `origin`, waiting for a fetch if none is cached.
    async fn keyring(self: &Arc<Self>, origin: &str) -> Option<Arc<KeyRing>> {
        self.keyring_by(origin, None).await.flatten()
    }

    /// `None` when the fetch is still running at `deadline`. With a
    /// deadline (request path), expired-but-usable keys are served while a
    /// background refresh runs.
    async fn keyring_by(
        self: &Arc<Self>,
        origin: &str,
        deadline: Option<tokio::time::Instant>,
    ) -> Option<Option<Arc<KeyRing>>> {
        let now = Instant::now();
        let stale = match self.dir_cache.get(origin) {
            Some(hit) if hit.1 > now => return Some(self.usable(&hit.0, now)),
            Some(hit) => self.usable(&hit.0, now),
            None => None,
        };
        let rx = self.refresh_keyring(origin);
        if deadline.is_some() && stale.is_some() {
            return Some(stale);
        }
        await_fill(rx, deadline).await
    }

    fn usable(&self, good: &GoodKeys, now: Instant) -> Option<Arc<KeyRing>> {
        good.as_ref()
            .filter(|(_, fetched)| now.saturating_duration_since(*fetched) < self.dir_max_stale)
            .map(|(ring, _)| ring.clone())
    }

    fn refresh_keyring(self: &Arc<Self>, origin: &str) -> watch::Receiver<Option<Option<Arc<KeyRing>>>> {
        let this = self.clone();
        let origin = origin.to_string();
        inflight_rx(&self.dir_inflight, origin.clone(), move |tx| {
            tokio::spawn(async move {
                let fetched =
                    match tokio::time::timeout(DIR_FETCH_TIMEOUT, this.keys.fetch(&origin)).await {
                        Ok(Ok(body)) => parse_keyring(&body).map(Arc::new),
                        Ok(Err(err)) => {
                            tracing::warn!(%origin, "verified bots: key directory fetch failed: {err}");
                            None
                        }
                        Err(_) => {
                            tracing::warn!(%origin, "verified bots: key directory fetch timed out");
                            None
                        }
                    };
                let now = Instant::now();
                // A failed refresh keeps the last good keys until they age out.
                let (good, ttl) = match fetched {
                    Some(ring) => (Some((ring, now)), DIR_TTL),
                    None => {
                        let prior = this.dir_cache.get(&origin).and_then(|h| h.0.clone());
                        let fresh_enough = |(_, fetched): &(Arc<KeyRing>, Instant)| {
                            now.saturating_duration_since(*fetched) < this.dir_max_stale
                        };
                        (prior.filter(fresh_enough), DIR_NEGATIVE_TTL)
                    }
                };
                let ring = good.as_ref().map(|(r, _)| r.clone());
                bound(&this.dir_cache);
                this.dir_cache.insert(origin.clone(), (good, now + ttl));
                this.dir_inflight.remove(&origin);
                let _ = tx.send(Some(ring));
            });
        })
    }
}

/// Receiver for the in-flight fill of `key`, starting one (via `start`,
/// which must eventually send) when none is running.
fn inflight_rx<K, T>(
    inflight: &Inflight<K, T>,
    key: K,
    start: impl FnOnce(watch::Sender<Option<T>>),
) -> watch::Receiver<Option<T>>
where
    K: Hash + Eq,
{
    let (rx, tx) = match inflight.entry(key) {
        // A closed channel means the fill task died without sending.
        Entry::Occupied(o) if o.get().has_changed().is_ok() => (o.get().clone(), None),
        e => {
            let (tx, rx) = watch::channel(None);
            e.insert(rx.clone());
            (rx, Some(tx))
        }
    };
    if let Some(tx) = tx {
        start(tx);
    }
    rx
}

async fn await_fill<T: Clone>(
    mut rx: watch::Receiver<Option<T>>,
    deadline: Option<tokio::time::Instant>,
) -> Option<T> {
    let wait = async move { rx.wait_for(Option::is_some).await.ok().and_then(|v| v.clone()) };
    match deadline {
        Some(d) => tokio::time::timeout_at(d, wait).await.ok().flatten(),
        None => wait.await,
    }
}

fn rdns_check(confirmed: Option<bool>) -> Check {
    match confirmed {
        Some(true) => Check::Pass,
        Some(false) => Check::Fail,
        None => Check::NoAnswer,
    }
}

/// PTR → names under an allowed suffix → forward-confirm (A/AAAA must
/// contain the client IP). `None` when a lookup error left it undecided.
async fn rdns_lookup(dns: &dyn DnsLookup, ip: IpAddr, suffixes: &[String]) -> Option<bool> {
    let names = dns.ptr(ip).await.ok()?;
    let names = names
        .iter()
        .map(|n| n.trim_end_matches('.').to_ascii_lowercase())
        .filter(|n| suffixes.iter().any(|s| n.ends_with(s.as_str())))
        .take(RDNS_MAX_NAMES);
    let mut undecided = false;
    for name in names {
        match dns.addrs(&name, ip).await {
            Ok(addrs) if addrs.iter().any(|a| normalize_ip(*a) == ip) => return Some(true),
            Ok(_) => {}
            Err(_) => undecided = true,
        }
    }
    (!undecided).then_some(false)
}

/// The request as the request phase saw it, rebuilt from an
/// `http-response` NOTIFY (whose `headers` are the response's).
fn request_view(resp: &Request) -> Request {
    let mut headers: Map<Values> = Map::new();
    if let Some(xngin_rs::Value::Kvl(pairs)) = resp.fields.get("req-headers") {
        for (k, v) in pairs {
            if let xngin_rs::Value::Str(s) = v {
                headers.entry(k.to_ascii_lowercase().into()).or_default().push(s.clone());
            }
        }
    }
    Request {
        msg: "http-request".into(),
        fields: resp.fields.clone(),
        headers,
        ..Default::default()
    }
}

fn bound<K: std::hash::Hash + Eq, V>(map: &DashMap<K, (V, Instant)>) {
    if map.len() < CACHE_MAX {
        return;
    }
    let now = Instant::now();
    map.retain(|_, v| v.1 > now);
    if map.len() >= CACHE_MAX {
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PolicyBundle;
    use base64::Engine as _;
    use indexmap::IndexMap;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use web_bot_auth::keyring::Algorithm;
    use web_bot_auth::message_signatures::{MessageSigner, UnsignedMessage};
    use xngin_rs::Value;

    const KEY_ID: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";
    const PUBLIC_KEY: [u8; 32] = [
        0x26, 0xb4, 0x0b, 0x8f, 0x93, 0xff, 0xf3, 0xd8, 0x97, 0x11, 0x2f, 0x7e, 0xbc, 0x58, 0x2b,
        0x23, 0x2d, 0xbd, 0x72, 0x51, 0x7d, 0x08, 0x2f, 0xe8, 0x3c, 0xfb, 0x30, 0xdd, 0xce, 0x43,
        0xd1, 0xbb,
    ];
    const PRIVATE_KEY: [u8; 32] = [
        0x9f, 0x83, 0x62, 0xf8, 0x7a, 0x48, 0x4a, 0x95, 0x4e, 0x6e, 0x74, 0x0c, 0x5b, 0x4c, 0x0e,
        0x84, 0x22, 0x91, 0x39, 0xa2, 0x0a, 0xa8, 0xab, 0x56, 0xff, 0x66, 0x58, 0x6f, 0x6a, 0x7d,
        0x29, 0xc5,
    ];

    #[derive(Default)]
    struct MockDns {
        ptr: HashMap<IpAddr, Vec<String>>,
        addrs: HashMap<String, Vec<IpAddr>>,
        delay: Option<Duration>,
        broken: bool,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl DnsLookup for MockDns {
        async fn ptr(&self, ip: IpAddr) -> anyhow::Result<Vec<String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(d) = self.delay {
                tokio::time::sleep(d).await;
            }
            anyhow::ensure!(!self.broken, "SERVFAIL");
            Ok(self.ptr.get(&ip).cloned().unwrap_or_default())
        }
        async fn addrs(&self, host: &str, _like: IpAddr) -> anyhow::Result<Vec<IpAddr>> {
            Ok(self.addrs.get(host).cloned().unwrap_or_default())
        }
    }

    #[derive(Default)]
    struct MockDir {
        bodies: HashMap<String, String>,
        fetched: std::sync::Mutex<Vec<String>>,
        down: std::sync::atomic::AtomicBool,
        delay: Option<Duration>,
    }

    #[async_trait]
    impl KeyDirectory for MockDir {
        async fn fetch(&self, origin: &str) -> anyhow::Result<Vec<u8>> {
            self.fetched.lock().unwrap().push(origin.to_string());
            if let Some(d) = self.delay {
                tokio::time::sleep(d).await;
            }
            if self.down.load(Ordering::SeqCst) {
                anyhow::bail!("503");
            }
            self.bodies
                .get(origin)
                .map(|b| b.clone().into_bytes())
                .ok_or_else(|| anyhow::anyhow!("404"))
        }
    }

    fn jwks() -> String {
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(PUBLIC_KEY);
        format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#)
    }

    fn bot(slug: &str, ua: &[&str], rdns: &[&str], lists: &[&str], sig: &[&str]) -> VerifiedBotCfg {
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect();
        VerifiedBotCfg {
            slug: slug.into(),
            name: slug.into(),
            category: "search".into(),
            ua_patterns: v(ua),
            rdns_suffixes: v(rdns),
            list_names: v(lists),
            lists_missing: false,
            signature_agents: v(sig),
        }
    }

    fn pack() -> CompiledBots {
        CompiledBots::load(&[
            bot("googlebot", &["Googlebot"], &[".googlebot.com"], &["googlebot"], &[]),
            bot("chatgpt-user", &["ChatGPT-User"], &[], &[], &["https://chatgpt.com"]),
            bot("chatgpt-agent", &[], &[], &[], &["https://chatgpt.com"]),
        ])
    }

    fn lists() -> Lists {
        let bundle: PolicyBundle = serde_json::from_value(serde_json::json!({
            "lists": {"network:googlebot": {"name": "googlebot", "kind": "network",
                                            "entries": ["66.249.64.0/19"]}}
        }))
        .unwrap();
        Lists::load(&bundle)
    }

    fn req(ip: &str, headers: &[(&str, &str)]) -> Request {
        Request {
            msg: "http-request".into(),
            fields: [
                ("src-ip", Value::Str(ip.to_string().into())),
                ("host", Value::Str("example.com".into())),
                ("method", Value::Str("GET".into())),
                ("uri", Value::Str("/page?x=1".into())),
                ("scheme", Value::Str("https".into())),
            ]
            .into_iter()
            .collect(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), vec![v.to_string().into()]))
                .collect(),
            body: Vec::new(),
            async_mode: false,
            full_body: false,
            body_truncated: false,
            headers_truncated: false,
        }
    }

    /// Generous budget so wall-clock scheduling can't flake the
    /// non-budget tests.
    fn verifier(dns: MockDns, dir: MockDir) -> (Arc<BotVerifier>, Arc<MockDir>) {
        let dir = Arc::new(dir);
        let mut v = BotVerifier::with_backends(
            Some(Arc::new(dns)),
            dir.clone(),
            Duration::from_millis(200),
        );
        v.verify_budget = Duration::from_secs(5);
        (Arc::new(v), dir)
    }

    /// Signs `@authority` + `signature-agent` the way a WBA client does.
    struct Outgoing {
        agent: String,
        input: String,
        sig: String,
    }

    impl UnsignedMessage for Outgoing {
        fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String> {
            IndexMap::from_iter([
                (
                    CoveredComponent::Derived(DerivedComponent::Authority { req: false }),
                    "example.com".to_string(),
                ),
                (
                    CoveredComponent::HTTP(HTTPField {
                        name: "signature-agent".into(),
                        parameters: web_bot_auth::components::HTTPFieldParametersSet(vec![]),
                    }),
                    self.agent.clone(),
                ),
            ])
        }
        fn register_header_contents(&mut self, input: String, sig: String) {
            self.input = format!("sig1={input}");
            self.sig = format!("sig1={sig}");
        }
    }

    fn signed(agent: &str) -> (String, String, String) {
        let mut msg = Outgoing { agent: agent.into(), input: String::new(), sig: String::new() };
        MessageSigner {
            keyid: KEY_ID.into(),
            nonce: "verified-bots-test".into(),
            tag: "web-bot-auth".into(),
        }
        .generate_signature_headers_content(
            &mut msg,
            Duration::from_secs(60),
            Algorithm::Ed25519,
            &PRIVATE_KEY,
        )
        .unwrap();
        (msg.agent, msg.input, msg.sig)
    }

    #[test]
    fn candidate_prefers_ua_then_signature_agent() {
        let bots = pack();
        let ua = |s: &str| bots.candidate(Some(s), &[]).map(|i| bots.entries[i].slug.to_string());
        assert_eq!(ua("Mozilla/5.0 (compatible; Googlebot/2.1)").as_deref(), Some("googlebot"));
        assert_eq!(ua("Mozilla/5.0 ChatGPT-User/1.0").as_deref(), Some("chatgpt-user"));
        assert_eq!(ua("Mozilla/5.0 Chrome/120"), None);
        let agents = vec!["https://chatgpt.com".to_string()];
        let idx = bots.candidate(Some("Mozilla/5.0 Chrome/120"), &agents).unwrap();
        assert_eq!(&*bots.entries[idx].slug, "chatgpt-agent");
        assert!(bots.candidate(None, &["https://evil.example".to_string()]).is_none());
    }

    #[test]
    fn origins_and_signature_agent_header_forms() {
        assert_eq!(origin_of("https://ChatGPT.com/").as_deref(), Some("https://chatgpt.com"));
        assert_eq!(origin_of("\"https://a.example/jwks.json\"").as_deref(), Some("https://a.example"));
        assert_eq!(origin_of("http://a.example"), None);
        assert_eq!(origin_of("https://user@a.example"), None);
        let r = req("1.2.3.4", &[("signature-agent", r#"sig1="https://chatgpt.com", "https://b.example""#)]);
        assert_eq!(signature_agent_origins(&r), vec!["https://chatgpt.com", "https://b.example"]);
        assert_eq!(
            dictionary_member(r#"agent="https://a", browser="https://b""#, "browser").as_deref(),
            Some(r#""https://b""#)
        );
    }

    #[tokio::test]
    async fn spoofed_ua_unverified_feed_ip_verified() {
        let (v, _) = verifier(MockDns::default(), MockDir::default());
        let bots = pack();
        let lists = lists();
        let ua = [("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")];
        let real = v.evaluate(&bots, &lists, &req("66.249.66.1", &ua)).await.unwrap();
        assert_eq!(real.method, Some(VerifyMethod::IpFeed));
        assert_eq!(real.slug, "googlebot");
        let spoof = v.evaluate(&bots, &lists, &req("203.0.113.9", &ua)).await.unwrap();
        assert!(!spoof.verified() && !spoof.pending);
        assert_eq!(spoof.verdict_vars()[1], ("bot_verified".into(), "0".into()));
        let browser = [("user-agent", "Mozilla/5.0 Chrome/120")];
        assert!(v.evaluate(&bots, &lists, &req("66.249.66.1", &browser)).await.is_none());
    }

    /// Without the operator's ranges nobody can tell a real visit from a fake.
    #[tokio::test]
    async fn visit_is_undecided_while_an_ip_list_is_missing() {
        let bundle: PolicyBundle = serde_json::from_value(serde_json::json!({
            "lists": {
                "network:full": {"name": "full", "kind": "network", "entries": ["192.0.2.0/24"]},
                "network:empty": {"name": "empty", "kind": "network", "entries": []},
            },
            "verified_bots": [
                {"slug": "full", "ua_patterns": ["FullBot"], "list_names": ["full"]},
                {"slug": "empty", "ua_patterns": ["EmptyBot"], "list_names": ["empty"]},
                {"slug": "gone", "ua_patterns": ["GoneBot"], "list_names": ["gone"]},
                {"slug": "half", "ua_patterns": ["HalfBot"], "list_names": ["empty", "full"]},
                {"slug": "off", "ua_patterns": ["OffBot"], "list_names": [], "lists_missing": true},
                {"slug": "none", "ua_patterns": ["NoneBot"], "list_names": []},
            ],
        }))
        .unwrap();
        let (bots, lists) = (CompiledBots::load(&bundle.verified_bots), Lists::load(&bundle));
        let (v, _) = verifier(MockDns::default(), MockDir::default());
        let mut seen = Vec::new();
        for ua in ["FullBot", "EmptyBot", "GoneBot", "HalfBot", "OffBot", "NoneBot"] {
            let r = req("203.0.113.9", &[("user-agent", ua)]);
            let out = v.evaluate(&bots, &lists, &r).await.unwrap();
            assert!(!out.verified(), "{ua}: a missing list proves nothing");
            seen.push((ua, out.pending));
        }
        assert_eq!(seen, [
            ("FullBot", false), ("EmptyBot", true), ("GoneBot", true),
            ("HalfBot", true), ("OffBot", true), ("NoneBot", false),
        ]);
        // An address in the list that is there is still proof.
        let r = req("192.0.2.1", &[("user-agent", "HalfBot")]);
        let out = v.evaluate(&bots, &lists, &r).await.unwrap();
        assert!(out.verified() && !out.pending);
    }

    #[tokio::test]
    async fn dns_still_verifies_while_the_ip_list_is_missing() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut dns = MockDns::default();
        dns.ptr.insert(ip, vec!["crawl.googlebot.com.".into()]);
        dns.addrs.insert("crawl.googlebot.com".into(), vec![ip]);
        let (v, _) = verifier(dns, MockDir::default());
        let lists = Lists::load(&PolicyBundle::default());
        let ua = [("user-agent", "Googlebot/2.1")];
        let real = v.evaluate(&pack(), &lists, &req("203.0.113.7", &ua)).await.unwrap();
        assert_eq!((real.method, real.pending), (Some(VerifyMethod::Rdns), false));
        // A clear answer from DNS is as good as the list, so this is a fake.
        let other = v.evaluate(&pack(), &lists, &req("203.0.113.9", &ua)).await.unwrap();
        assert!(!other.verified() && !other.pending);
    }

    /// Without the list, only a clear answer from DNS may call a visit fake.
    #[tokio::test]
    async fn no_answer_from_dns_does_not_stand_in_for_the_ip_list() {
        let no_lists = Lists::load(&PolicyBundle::default());
        let r = req("203.0.113.9", &[("user-agent", "Googlebot/2.1")]);
        let broken = || Some(Arc::new(MockDns { broken: true, ..Default::default() }) as Arc<dyn DnsLookup>);
        for (dns, why) in [(broken(), "name server broken"), (None, "no resolver")] {
            let mut v = BotVerifier::with_backends(dns, Arc::new(MockDir::default()), RDNS_TIMEOUT);
            v.verify_budget = Duration::from_secs(5);
            let v = Arc::new(v);
            for phase in ["asked", "cached"] {
                let out = v.evaluate(&pack(), &no_lists, &r).await.unwrap();
                assert!(!out.verified() && out.pending, "{why}, {phase}");
            }
            let out = v.evaluate(&pack(), &lists(), &r).await.unwrap();
            assert!(!out.verified() && !out.pending, "{why}: the list settles it");
        }
    }

    /// Answers like a name server: `ok.test.` has an IPv4 address and nothing
    /// else, and the query for the IPv4 address of `flaky.test.` fails.
    async fn name_server() -> HickoryDns {
        use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        use hickory_resolver::proto::op::{Message, ResponseCode};
        use hickory_resolver::proto::rr::{RData, Record, RecordType};

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut udp = ConnectionConfig::udp();
        udp.port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let query = Message::from_vec(&buf[..n]).unwrap();
                let q = query.queries[0].clone();
                let mut reply = query.into_response();
                match (q.name().to_string().as_str(), q.query_type()) {
                    ("ok.test.", RecordType::A) => {
                        let ip = "203.0.113.7".parse::<std::net::Ipv4Addr>().unwrap();
                        reply.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(ip.into())));
                    }
                    ("flaky.test.", RecordType::A) => reply.metadata.response_code = ResponseCode::ServFail,
                    ("ok.test." | "flaky.test.", _) => {}
                    _ => reply.metadata.response_code = ResponseCode::NXDomain,
                }
                socket.send_to(&reply.to_vec().unwrap(), from).await.unwrap();
            }
        });
        let server = NameServerConfig::new("127.0.0.1".parse().unwrap(), true, vec![udp]);
        let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
        let mut builder =
            hickory_resolver::TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().attempts = 1;
        HickoryDns(builder.build().unwrap())
    }

    #[tokio::test]
    async fn a_failed_query_is_not_taken_for_a_name_without_an_address() {
        let dns = name_server().await;
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(dns.addrs("ok.test", ip).await.unwrap(), vec![ip]);
        assert!(dns.addrs("gone.test", ip).await.unwrap().is_empty());
        assert!(dns.addrs("flaky.test", ip).await.is_err(), "there may be an address");
        // An IPv6 client needs an IPv6 address, and the name server says that there is none.
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        assert!(dns.addrs("ok.test", v6).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rdns_forward_confirm_and_cache() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let liar: IpAddr = "203.0.113.8".parse().unwrap();
        let mut dns = MockDns::default();
        dns.ptr.insert(ip, vec!["crawl-203-0-113-7.googlebot.com.".into()]);
        dns.addrs.insert("crawl-203-0-113-7.googlebot.com".into(), vec![ip]);
        // PTR claims googlebot but the forward lookup doesn't come back.
        dns.ptr.insert(liar, vec!["fake.googlebot.com.".into()]);
        dns.addrs.insert("fake.googlebot.com".into(), vec!["198.51.100.1".parse().unwrap()]);
        let dns = Arc::new(dns);
        let mut v = BotVerifier::with_backends(
            Some(dns.clone()),
            Arc::new(MockDir::default()),
            Duration::from_millis(200),
        );
        v.verify_budget = Duration::from_secs(5);
        let v = Arc::new(v);
        let bots = pack();
        let lists = lists();
        let ua = [("user-agent", "Googlebot/2.1")];
        let ok = v.evaluate(&bots, &lists, &req("203.0.113.7", &ua)).await.unwrap();
        assert_eq!(ok.method, Some(VerifyMethod::Rdns));
        let bad = v.evaluate(&bots, &lists, &req("203.0.113.8", &ua)).await.unwrap();
        assert!(!bad.verified());
        let before = dns.calls.load(Ordering::SeqCst);
        v.evaluate(&bots, &lists, &req("203.0.113.7", &ua)).await.unwrap();
        assert_eq!(dns.calls.load(Ordering::SeqCst), before, "cached");
    }

    #[tokio::test(start_paused = true)]
    async fn rdns_timeout_fails_open_to_unverified() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut dns = MockDns::default();
        dns.ptr.insert(ip, vec!["crawl.googlebot.com".into()]);
        dns.addrs.insert("crawl.googlebot.com".into(), vec![ip]);
        dns.delay = Some(Duration::from_secs(5));
        let (v, _) = verifier(dns, MockDir::default());
        let out = v
            .evaluate(&pack(), &lists(), &req("203.0.113.7", &[("user-agent", "Googlebot")]))
            .await
            .unwrap();
        assert!(out.matched_unverified());
        assert!(!out.pending, "the lookup finished (timed out) inside the budget");
        let key = (ip, pack().entries[0].rdns_key.clone());
        let expires = v.rdns_cache.get(&key).unwrap().1;
        assert!(expires <= Instant::now() + RDNS_INCONCLUSIVE_TTL, "timeouts retry soon");
    }

    #[tokio::test(start_paused = true)]
    async fn pending_signature_keys_are_not_a_failure() {
        let mut dir = MockDir::default();
        dir.bodies.insert("https://chatgpt.com".into(), jwks());
        dir.delay = Some(Duration::from_millis(80));
        let v = Arc::new(BotVerifier::with_backends(None, Arc::new(dir), Duration::from_millis(200)));
        let (agent, input, sig) = signed(r#""https://chatgpt.com""#);
        let headers = [
            ("user-agent", "Mozilla/5.0 ChatGPT-User/1.0"),
            ("signature-agent", agent.as_str()),
            ("signature-input", input.as_str()),
            ("signature", sig.as_str()),
        ];
        let r = req("198.51.100.4", &headers);
        let cold = v.evaluate(&pack(), &lists(), &r).await.unwrap();
        assert!(cold.pending && !cold.verified());
        assert_eq!(cold.verdict_vars()[2], ("bot_method".into(), "pending".into()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let warm = v.evaluate(&pack(), &lists(), &r).await.unwrap();
        assert_eq!(warm.method, Some(VerifyMethod::WebBotAuth));
        assert!(!warm.pending);
    }

    #[tokio::test(start_paused = true)]
    async fn response_phase_reads_request_headers_from_cache_only() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut dns = MockDns::default();
        dns.ptr.insert(ip, vec!["crawl.googlebot.com.".into()]);
        dns.addrs.insert("crawl.googlebot.com".into(), vec![ip]);
        dns.delay = Some(Duration::from_millis(80));
        let (v, _) = verifier(dns, MockDir::default());
        let (bots, lists) = (pack(), lists());
        let mut resp = req("203.0.113.7", &[("user-agent", "curl/8")]);
        resp.msg = "http-response".into();
        resp.fields.insert(
            "req-headers".into(),
            Value::Kvl(vec![("User-Agent".into(), Value::Str("Googlebot/2.1".into()))]),
        );
        let started = tokio::time::Instant::now();
        let cold = v.evaluate_response(&bots, &lists, &resp).await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO, "never waits on a lookup");
        assert!(cold.pending);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let warm = v.evaluate_response(&bots, &lists, &resp).await.unwrap();
        assert_eq!(warm.method, Some(VerifyMethod::Rdns));
    }

    #[tokio::test]
    async fn web_bot_auth_valid_signature_verifies() {
        let mut dir = MockDir::default();
        dir.bodies.insert("https://chatgpt.com".into(), jwks());
        let (v, _) = verifier(MockDns::default(), dir);
        let (agent, input, sig) = signed(r#""https://chatgpt.com""#);
        let headers = [
            ("user-agent", "Mozilla/5.0 Chrome/120"),
            ("signature-agent", agent.as_str()),
            ("signature-input", input.as_str()),
            ("signature", sig.as_str()),
        ];
        let out = v.evaluate(&pack(), &lists(), &req("198.51.100.4", &headers)).await.unwrap();
        assert_eq!(out.slug, "chatgpt-agent");
        assert_eq!(out.method, Some(VerifyMethod::WebBotAuth));
        assert_eq!(out.method_str(), "web_bot_auth");
        assert_eq!(out.key_id.as_deref(), Some(KEY_ID));
        assert_eq!(out.signature_agent.as_deref(), Some("https://chatgpt.com"));
        assert!(out.verdict_vars().iter().any(|(k, v)| k == "bot_key_id" && v == KEY_ID));
    }

    #[tokio::test]
    async fn web_bot_auth_expired_signature_unverified() {
        let mut dir = MockDir::default();
        dir.bodies.insert("https://chatgpt.com".into(), jwks());
        let (v, _) = verifier(MockDns::default(), dir);
        // Valid RFC 9421 test-vector signature over @authority, expired 2025.
        let headers = [
            ("user-agent", "Mozilla/5.0 ChatGPT-User/1.0"),
            ("signature-input", r#"sig1=("@authority");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="gubxywVx7hzbYKatLgzuKDllDAIXAkz41PydU7aOY7vT+Mb3GJNxW0qD4zJ+IOQ1NVtg+BNbTCRUMt1Ojr5BgA==";tag="web-bot-auth""#),
            ("signature", "sig1=:uz2SAv+VIemw+Oo890bhYh6Xf5qZdLUgv6/PbiQfCFXcX/vt1A8Pf7OcgL2yUDUYXFtffNpkEr5W6dldqFrkDg==:"),
        ];
        let out = v.evaluate(&pack(), &lists(), &req("198.51.100.4", &headers)).await.unwrap();
        assert_eq!(out.slug, "chatgpt-user");
        assert!(!out.verified());
    }

    #[tokio::test]
    async fn web_bot_auth_unlisted_host_never_fetched() {
        let mut dir = MockDir::default();
        dir.bodies.insert("https://evil.example".into(), jwks());
        let (v, dir) = verifier(MockDns::default(), dir);
        let (agent, input, sig) = signed(r#""https://evil.example""#);
        let headers = [
            ("user-agent", "Mozilla/5.0 ChatGPT-User/1.0"),
            ("signature-agent", agent.as_str()),
            ("signature-input", input.as_str()),
            ("signature", sig.as_str()),
        ];
        let out = v.evaluate(&pack(), &lists(), &req("198.51.100.4", &headers)).await.unwrap();
        assert_eq!(out.slug, "chatgpt-user");
        assert!(!out.verified());
        assert!(dir.fetched.lock().unwrap().is_empty());
        // UA-less agent with an unlisted origin isn't even a candidate.
        let headers = [
            ("signature-agent", agent.as_str()),
            ("signature-input", input.as_str()),
            ("signature", sig.as_str()),
        ];
        assert!(v.evaluate(&pack(), &lists(), &req("198.51.100.4", &headers)).await.is_none());
    }

    #[tokio::test]
    async fn key_directory_failure_is_negatively_cached() {
        let (v, dir) = verifier(MockDns::default(), MockDir::default());
        assert!(v.keyring("https://chatgpt.com").await.is_none());
        assert!(v.keyring("https://chatgpt.com").await.is_none());
        assert_eq!(dir.fetched.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_rdns_returns_within_budget_and_fills_in_background() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut dns = MockDns::default();
        dns.ptr.insert(ip, vec!["crawl-203-0-113-7.googlebot.com.".into()]);
        dns.addrs.insert("crawl-203-0-113-7.googlebot.com".into(), vec![ip]);
        dns.delay = Some(Duration::from_millis(80));
        let dns = Arc::new(dns);
        let v = Arc::new(BotVerifier::with_backends(
            Some(dns.clone()),
            Arc::new(MockDir::default()),
            Duration::from_millis(200),
        ));
        let (bots, lists) = (pack(), lists());
        let r = req("203.0.113.7", &[("user-agent", "Googlebot/2.1")]);
        let started = tokio::time::Instant::now();
        let (a, b) = tokio::join!(v.evaluate(&bots, &lists, &r), v.evaluate(&bots, &lists, &r));
        assert!(started.elapsed() <= VERIFY_BUDGET);
        let (a, b) = (a.unwrap(), b.unwrap());
        assert!(a.matched_unverified() && b.matched_unverified());
        assert!(a.pending && b.pending, "cut short by the budget, not failed");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let warm = v.evaluate(&bots, &lists, &r).await.unwrap();
        assert_eq!(warm.method, Some(VerifyMethod::Rdns));
        assert_eq!(dns.calls.load(Ordering::SeqCst), 1, "one shared lookup");
    }

    #[tokio::test]
    async fn rdns_trust_is_dropped_when_suffixes_change() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut dns = MockDns::default();
        dns.ptr.insert(ip, vec!["crawl.googlebot.com.".into()]);
        dns.addrs.insert("crawl.googlebot.com".into(), vec![ip]);
        let (v, _) = verifier(dns, MockDir::default());
        let lists = lists();
        let r = req("203.0.113.7", &[("user-agent", "Googlebot/2.1")]);
        let before = pack();
        assert_eq!(v.evaluate(&before, &lists, &r).await.unwrap().method, Some(VerifyMethod::Rdns));
        let after = CompiledBots::load(&[bot("googlebot", &["Googlebot"], &[".google.com"], &[], &[])]);
        assert!(!v.evaluate(&after, &lists, &r).await.unwrap().verified());
    }

    #[tokio::test]
    async fn stale_keys_served_only_up_to_max_age() {
        let mut dir = MockDir::default();
        dir.bodies.insert("https://chatgpt.com".into(), jwks());
        let (v, dir) = verifier(MockDns::default(), dir);
        let origin = "https://chatgpt.com";
        assert!(v.keyring(origin).await.is_some());
        dir.down.store(true, Ordering::SeqCst);
        let expire = || v.dir_cache.get_mut(origin).unwrap().1 = Instant::now();
        expire();
        assert!(v.keyring(origin).await.is_some(), "last good keys survive a failed refresh");
        let mut aged = BotVerifier::with_backends(None, dir.clone(), Duration::from_millis(200));
        aged.dir_max_stale = Duration::ZERO;
        let aged = Arc::new(aged);
        dir.down.store(false, Ordering::SeqCst);
        assert!(aged.keyring(origin).await.is_some());
        dir.down.store(true, Ordering::SeqCst);
        aged.dir_cache.get_mut(origin).unwrap().1 = Instant::now();
        assert!(aged.keyring(origin).await.is_none(), "keys past max age are dropped");
    }

    impl BotOutcome {
        fn matched_unverified(&self) -> bool {
            !self.slug.is_empty() && !self.verified()
        }
    }
}
