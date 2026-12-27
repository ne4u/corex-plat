//! CrowdSec LAPI decision cache + optional CTI reputation scoring.
//!
//! Decisions are **signals** for risk/security rules (`crowdsec.*` fields).
//! This module never writes BanTables or pushes CONTROL bans. It does tell the
//! XDP mirror which networks are banned; that one uses them only if the
//! operator turned `mirror_crowdsec` on.
//!
//! Every request looks its address up, so a lookup takes no lock and does
//! not depend on how many decisions there are: polls build a new index on
//! the side and swap it in.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, warn};

use crate::config::CrowdsecCfg;
use crate::modules::xdp::XdpMirror;

const CTI_SMOKE_BASE: &str = "https://cti.api.crowdsec.net/v2/smoke/";

/// CTI requests under way at once. More addresses than this wait for a
/// later request of theirs.
const CTI_PARALLEL: usize = 32;

/// No CTI requests for this long after one failed or was refused.
const CTI_PAUSE: Duration = Duration::from_secs(10);

/// Most decisions that the debug API lists at once.
const SHOWN_MAX: usize = 500;

/// Addresses whose CTI answer is remembered.
const CTI_CACHE_MAX: usize = 200_000;

/// What CrowdSec says about one address.
#[derive(Debug, Clone)]
pub struct CrowdsecHit {
    entry: Option<Arc<Decision>>,
    pub score: i64,
    pub score_source: &'static str,
}

impl CrowdsecHit {
    pub fn none() -> Self {
        Self {
            entry: None,
            score: 0,
            score_source: "none",
        }
    }

    pub fn matched(&self) -> bool {
        self.entry.is_some()
    }

    pub fn decision(&self) -> &str {
        self.entry.as_ref().map_or("", |d| &d.decision_type)
    }

    pub fn scenario(&self) -> &str {
        self.entry.as_ref().map_or("", |d| &d.scenario)
    }

    pub fn origin(&self) -> &str {
        self.entry.as_ref().map_or("", |d| &d.origin)
    }
}

#[derive(Debug)]
struct Decision {
    id: i64,
    scope: String,
    value: String,
    decision_type: Arc<str>,
    scenario: Arc<str>,
    origin: Arc<str>,
    expires_at: Instant,
}

impl Decision {
    /// The addresses it covers; `None` for a scope or value that names none.
    fn net(&self) -> Option<IpNet> {
        match self.scope.as_str() {
            "ip" => self.value.parse::<IpAddr>().ok().map(IpNet::from),
            "range" => self.value.parse().ok(),
            _ => None,
        }
    }

    fn score(&self) -> i64 {
        synthetic_score(true, &self.decision_type).0
    }

    /// From a list that everybody gets, not about a visitor of this site.
    fn is_shared(&self) -> bool {
        self.origin.eq_ignore_ascii_case("capi") || self.origin.starts_with("lists")
    }
}

/// Which decisions the debug API lists.
#[derive(Debug, Default)]
pub struct Search {
    /// An address finds what covers it, other text what contains it.
    pub text: String,
    /// Only this type, unless empty.
    pub decision_type: String,
    /// List none, for those who only want the state.
    pub state_only: bool,
}

impl Search {
    pub fn from_query(query: &str) -> Self {
        let mut out = Self::default();
        // A base is needed to parse; only the query is used.
        if let Ok(url) = reqwest::Url::parse(&format!("http://agent/?{query}")) {
            for (key, value) in url.query_pairs() {
                match &*key {
                    "q" => out.text = value.trim().to_lowercase(),
                    "type" => out.decision_type = value.trim().to_lowercase(),
                    "decisions" => out.state_only = value == "0",
                    _ => {}
                }
            }
        }
        out
    }

    fn finds(&self, d: &Decision, ip: Option<IpAddr>) -> bool {
        if !self.decision_type.is_empty() && *self.decision_type != *d.decision_type {
            return false;
        }
        match ip {
            Some(ip) => d.net().is_some_and(|n| n.contains(&ip)),
            None => {
                self.text.is_empty()
                    || [&*d.value, &*d.scenario, &*d.origin]
                        .iter()
                        .any(|s| s.to_lowercase().contains(&self.text))
            }
        }
    }
}

/// An address as a number that has a next one.
trait Addr: Copy + Ord {
    fn next(self) -> Option<Self>;
}

impl Addr for u32 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl Addr for u128 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

/// The address space cut where a decision starts or ends, so one binary
/// search finds everything that covers an address.
#[derive(Debug)]
struct Spans<T> {
    /// First address of each span; it reaches up to the next one.
    starts: Vec<T>,
    /// Per span: where its decisions are in `members`.
    covers: Vec<(u32, u32)>,
    /// Positions in [`Index::decisions`], strongest first within a span.
    members: Vec<u32>,
}

impl<T> Default for Spans<T> {
    fn default() -> Self {
        Self {
            starts: Vec::new(),
            covers: Vec::new(),
            members: Vec::new(),
        }
    }
}

impl<T: Addr> Spans<T> {
    /// `nets`: first and last address, and the decision. Networks lie within
    /// each other or apart, they never overlap in part.
    fn build(mut nets: Vec<(T, T, u32)>, decisions: &[Arc<Decision>]) -> Self {
        // An outer network before the ones inside it.
        nets.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut out = Self::default();
        // The networks around the current one: last address and decisions.
        let mut open: Vec<(T, (u32, u32))> = Vec::new();
        for group in nets.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
            let (first, last, _) = group[0];
            while open.last().is_some_and(|(end, _)| *end < first) {
                out.close(&mut open);
            }
            let outer = open.last().map_or((0, 0), |(_, c)| *c);
            let mut all: Vec<u32> = group.iter().map(|n| n.2).collect();
            all.extend_from_slice(out.members(outer));
            let cover = out.add_members(all, decisions);
            out.start(first, cover);
            open.push((last, cover));
        }
        while !open.is_empty() {
            out.close(&mut open);
        }
        out
    }

    /// The innermost open network ends: from there on, what is around it.
    fn close(&mut self, open: &mut Vec<(T, (u32, u32))>) {
        let Some((end, _)) = open.pop() else { return };
        if let Some(after) = end.next() {
            self.start(after, open.last().map_or((0, 0), |(_, c)| *c));
        }
    }

    fn start(&mut self, at: T, cover: (u32, u32)) {
        if self.starts.last() == Some(&at) {
            self.covers.pop();
        } else {
            self.starts.push(at);
        }
        self.covers.push(cover);
    }

    /// Keep what a lookup can return: the strongest decision, and weaker
    /// ones only as far as they outlast every stronger one.
    fn add_members(&mut self, mut all: Vec<u32>, decisions: &[Arc<Decision>]) -> (u32, u32) {
        let of = |i: &u32| &decisions[*i as usize];
        all.sort_by_key(|i| std::cmp::Reverse((of(i).score(), of(i).expires_at)));
        let from = self.members.len();
        let mut until = None;
        for i in all {
            if until.is_none_or(|t| of(&i).expires_at > t) {
                until = Some(of(&i).expires_at);
                self.members.push(i);
            }
        }
        (from as u32, self.members.len() as u32)
    }

    fn members(&self, (from, to): (u32, u32)) -> &[u32] {
        &self.members[from as usize..to as usize]
    }

    fn at(&self, addr: T) -> &[u32] {
        match self.starts.partition_point(|s| *s <= addr) {
            0 => &[],
            n => self.members(self.covers[n - 1]),
        }
    }
}

/// All decisions of one LAPI snapshot, by address.
#[derive(Debug, Default)]
struct Index {
    decisions: Vec<Arc<Decision>>,
    v4: Spans<u32>,
    v6: Spans<u128>,
}

impl Index {
    fn build(new: Vec<StreamDecision>, scopes: &[String], now: Instant) -> Self {
        // A list has many addresses with few scenarios and origins.
        let mut names: HashSet<Arc<str>> = HashSet::new();
        let mut name = |s: String| match names.get(s.as_str()) {
            Some(known) => Arc::clone(known),
            None => {
                let s: Arc<str> = s.into();
                names.insert(Arc::clone(&s));
                s
            }
        };
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        let mut decisions = Vec::with_capacity(new.len());
        for d in new {
            let scope = d.scope.to_lowercase();
            if !scopes.contains(&scope) {
                continue;
            }
            let ttl = parse_duration(&d.duration).unwrap_or(Duration::from_secs(3600));
            let decision = Decision {
                id: d.id,
                scope,
                value: d.value,
                decision_type: name(d.dtype.to_lowercase()),
                scenario: name(d.scenario.unwrap_or_default()),
                origin: name(d.origin.unwrap_or_default()),
                expires_at: now
                    .checked_add(ttl)
                    .unwrap_or(now + Duration::from_secs(365 * 24 * 3600)),
            };
            let i = decisions.len() as u32;
            match decision.net() {
                Some(IpNet::V4(n)) => v4.push((n.network().into(), n.broadcast().into(), i)),
                Some(IpNet::V6(n)) => v6.push((n.network().into(), n.broadcast().into(), i)),
                None => {}
            }
            decisions.push(Arc::new(decision));
        }
        Self {
            v4: Spans::build(v4, &decisions),
            v6: Spans::build(v6, &decisions),
            decisions,
        }
    }

    /// The banned networks and until when, those found on this site first, in
    /// the same order for the same networks.
    fn bans(&self) -> Vec<(IpNet, Instant)> {
        let mut nets: HashMap<IpNet, (bool, Instant)> = HashMap::new();
        for d in self.decisions.iter().filter(|d| &*d.decision_type == "ban") {
            let Some(net) = d.net() else { continue };
            let (shared, until) = nets
                .entry(net.trunc())
                .or_insert((true, d.expires_at));
            *shared &= d.is_shared();
            *until = (*until).max(d.expires_at);
        }
        let mut out: Vec<_> = nets.into_iter().collect();
        out.sort_unstable_by_key(|(net, (shared, _))| (*shared, *net));
        out.into_iter().map(|(net, (_, until))| (net, until)).collect()
    }

    /// The strongest decision on `ip` that still runs.
    fn find(&self, ip: IpAddr, now: Instant) -> Option<&Arc<Decision>> {
        let found = match ip {
            IpAddr::V4(a) => self.v4.at(a.into()),
            IpAddr::V6(a) => self.v6.at(a.into()),
        };
        found
            .iter()
            .map(|i| &self.decisions[*i as usize])
            .find(|d| d.expires_at > now)
    }
}

/// Scores of the CTI API by address, and which addresses to ask it about.
struct CtiCache {
    /// Until when: the score, or `None` while asking and for an address the
    /// API does not know.
    seen: DashMap<IpAddr, (Option<i64>, Instant)>,
    slots: Arc<Semaphore>,
    epoch: Instant,
    /// Milliseconds after `epoch` until which nothing is asked.
    paused: AtomicU64,
}

impl CtiCache {
    fn new() -> Self {
        Self {
            seen: DashMap::new(),
            slots: Arc::new(Semaphore::new(CTI_PARALLEL)),
            epoch: Instant::now(),
            paused: AtomicU64::new(0),
        }
    }

    /// `None`: nothing is known and nobody is asking.
    fn get(&self, ip: IpAddr, now: Instant) -> Option<Option<i64>> {
        let seen = self.seen.get(&ip)?;
        (seen.1 > now).then_some(seen.0)
    }

    /// The right to ask about `ip`, unless another request is asking, the
    /// API failed just now, or enough requests are under way.
    fn claim(&self, ip: IpAddr, now: Instant) -> Option<OwnedSemaphorePermit> {
        let ms = now.saturating_duration_since(self.epoch).as_millis() as u64;
        if ms < self.paused.load(Ordering::Relaxed) {
            return None;
        }
        let slot = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        if self.seen.len() >= CTI_CACHE_MAX {
            return None;
        }
        let mut seen = self.seen.entry(ip).or_insert((None, now));
        if seen.1 > now {
            return None;
        }
        // Longer than a request can take.
        *seen = (None, now + Duration::from_secs(30));
        Some(slot)
    }

    fn learned(&self, ip: IpAddr, score: Option<i64>, until: Instant) {
        self.seen.insert(ip, (score, until));
    }

    fn failed(&self, ip: IpAddr, now: Instant) {
        self.seen.remove(&ip);
        let until = now + CTI_PAUSE;
        let ms = until.saturating_duration_since(self.epoch).as_millis() as u64;
        self.paused.store(ms, Ordering::Relaxed);
    }

    fn sweep(&self, now: Instant) {
        self.seen.retain(|_, (_, until)| *until > now);
    }
}

/// What lookups read. Replaced as a whole, so no request waits for a poll.
#[derive(Default)]
struct Live {
    cfg: Arc<CrowdsecCfg>,
    index: Arc<Index>,
}

/// For the poller, reloads and the debug API; no request takes it.
#[derive(Default)]
struct PollState {
    /// Bumped by a reload, which ends the previous poller.
    generation: u64,
    running: bool,
    last_success_at: Option<u64>,
    last_error: Option<String>,
    cti_last_error: Option<String>,
}

pub struct CrowdsecEngine {
    live: ArcSwap<Live>,
    state: Mutex<PollState>,
    cti: CtiCache,
    http: reqwest::Client,
    /// Gets the banned networks after every change.
    xdp: OnceLock<Arc<XdpMirror>>,
}

impl Default for CrowdsecEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CrowdsecEngine {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .user_agent("corex-plat-policy-agent/crowdsec")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            live: ArcSwap::default(),
            state: Mutex::default(),
            cti: CtiCache::new(),
            http,
            xdp: OnceLock::new(),
        }
    }

    /// Tell `xdp` about bans from now on. To be called before `reconfigure`.
    pub fn mirror_to(&self, xdp: Arc<XdpMirror>) {
        let _ = self.xdp.set(xdp);
    }

    fn tell_xdp(&self, bans: Vec<(IpNet, Instant)>) {
        if let Some(xdp) = self.xdp.get() {
            xdp.set_crowdsec_bans(bans);
        }
    }

    /// Apply bundle config and (re)start the LAPI poller when enabled.
    pub fn reconfigure(self: &Arc<Self>, cfg: &CrowdsecCfg) {
        let polls = cfg.enabled && !cfg.lapi_url.is_empty() && !cfg.api_key.is_empty();
        let my_gen = {
            let mut st = self.state.lock().unwrap();
            let old = self.live.load_full();
            // Scope changes need a full resync as well: excluded scopes must
            // leave the index immediately.
            let same = cfg.enabled
                && old.cfg.enabled
                && old.cfg.lapi_url == cfg.lapi_url
                && old.cfg.api_key == cfg.api_key
                && old.cfg.scopes == cfg.scopes;
            if !cfg.enabled {
                st.last_error = None;
            }
            self.live.store(Arc::new(Live {
                cfg: Arc::new(cfg.clone()),
                index: if same { Arc::clone(&old.index) } else { Arc::default() },
            }));
            if !same {
                self.tell_xdp(Vec::new());
            }
            st.running = polls;
            st.generation += 1;
            st.generation
        };
        // A new key may work where the old one was refused.
        self.cti.paused.store(0, Ordering::Relaxed);
        if !polls {
            return;
        }
        let client = if cfg.tls_verify {
            Ok(self.http.clone())
        } else {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .danger_accept_invalid_certs(true)
                .build()
                .map_err(|e| e.to_string())
        };
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            engine.poll_loop(my_gen, client).await;
        });
    }

    async fn poll_loop(self: Arc<Self>, my_gen: u64, client: Result<reqwest::Client, String>) {
        // What the last poll replaced. A lookup may still have been reading
        // it then; by the next poll none is, and freeing it there costs no
        // request anything.
        let mut retired = None;
        loop {
            if self.state.lock().unwrap().generation != my_gen {
                return;
            }
            let polled = match &client {
                Ok(client) => self.poll_once(my_gen, client, &mut retired).await,
                Err(e) => Err(e.clone()),
            };
            if let Err(e) = polled {
                warn!("crowdsec LAPI poll failed: {e}");
                let mut st = self.state.lock().unwrap();
                if st.generation == my_gen {
                    st.last_error = Some(e);
                }
            }
            self.cti.sweep(Instant::now());
            let interval = self.live.load().cfg.poll_interval_secs.max(2);
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    }

    async fn poll_once(
        &self,
        my_gen: u64,
        client: &reqwest::Client,
        retired: &mut Option<Arc<Live>>,
    ) -> Result<(), String> {
        let cfg = Arc::clone(&self.live.load().cfg);
        let base = cfg.lapi_url.trim_end_matches('/');
        // Always request a full snapshot. CrowdSec advances one stream
        // cursor per bouncer key; HA replicas sharing a key would each
        // see different deltas and diverge. startup=true is idempotent
        // and keeps every replica's map complete.
        let endpoint = format!("{base}/v1/decisions/stream?startup=true");
        let resp = client
            .get(&endpoint)
            .header("X-Api-Key", &cfg.api_key)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("LAPI HTTP {}", resp.status()));
        }
        let body = resp.bytes().await.map_err(|e| e.to_string())?;
        // Tens of thousands of decisions take a while to parse and sort:
        // not on a thread that serves traffic.
        let old = retired.take();
        let scopes = cfg.scopes.clone();
        let (index, bans) = tokio::task::spawn_blocking(move || {
            drop(old);
            let body: StreamBody = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            let new = body.new.unwrap_or_default();
            let index = Index::build(new, &scopes, Instant::now());
            let bans = index.bans();
            Ok::<_, String>((index, bans))
        })
        .await
        .map_err(|e| e.to_string())??;

        let mut st = self.state.lock().unwrap();
        if st.generation != my_gen {
            return Ok(()); // a reload asks for something else by now
        }
        debug!("crowdsec LAPI sync ok; decisions={}", index.decisions.len());
        // The full snapshot replaces the index, so filtered-out scopes and
        // deleted decisions cannot linger.
        *retired = Some(self.live.swap(Arc::new(Live {
            cfg,
            index: Arc::new(index),
        })));
        self.tell_xdp(bans);
        st.last_success_at = Some(unix_now());
        st.last_error = None;
        Ok(())
    }

    /// Non-blocking lookup for RuleCtx annotation.
    pub fn lookup(self: &Arc<Self>, ip: IpAddr) -> CrowdsecHit {
        let live = self.live.load();
        if !live.cfg.enabled {
            return CrowdsecHit::none();
        }
        let now = Instant::now();
        let entry = live.index.find(ip, now).cloned();
        if live.cfg.cti_enabled && !live.cfg.cti_api_key.is_empty() {
            match self.cti.get(ip, now) {
                Some(Some(score)) => {
                    return CrowdsecHit {
                        entry,
                        score,
                        score_source: "cti",
                    }
                }
                Some(None) => {}
                // Unknown: the synthetic score for now, CTI in background.
                None => self.warm_cti(ip, now),
            }
        }
        let (score, score_source) = match &entry {
            Some(d) => synthetic_score(true, &d.decision_type),
            None => synthetic_score(false, ""),
        };
        CrowdsecHit {
            entry,
            score,
            score_source,
        }
    }

    fn warm_cti(self: &Arc<Self>, ip: IpAddr, now: Instant) {
        let Some(slot) = self.cti.claim(ip, now) else {
            return;
        };
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            let cfg = Arc::clone(&engine.live.load().cfg);
            let answer = engine.fetch_cti(ip, &cfg.cti_api_key).await;
            let now = Instant::now();
            let error = match answer {
                Ok(score) => {
                    let ttl = Duration::from_secs(cfg.cti_cache_ttl_secs.max(60));
                    engine.cti.learned(ip, score, now + ttl);
                    None
                }
                Err(e) => {
                    engine.cti.failed(ip, now);
                    Some(e)
                }
            };
            engine.state.lock().unwrap().cti_last_error = error;
            drop(slot);
        });
    }

    /// `None`: the API does not know the address, as it is with most
    /// visitors. Asking again on their next request would not change that.
    async fn fetch_cti(&self, ip: IpAddr, key: &str) -> Result<Option<i64>, String> {
        let resp = self
            .http
            .get(format!("{CTI_SMOKE_BASE}{ip}"))
            .header("x-api-key", key)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(format!("CTI HTTP {}", resp.status()));
        }
        let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        Ok(Some(cti_score_from_json(&body)))
    }

    /// Forget expired CTI answers.
    pub fn sweep(&self) {
        self.cti.sweep(Instant::now());
    }

    pub fn status_json(&self, search: &Search) -> serde_json::Value {
        let live = self.live.load_full();
        let now = Instant::now();
        let running: Vec<_> = live
            .index
            .decisions
            .iter()
            .filter(|e| e.expires_at > now)
            .collect();
        let mut by_type: HashMap<&str, usize> = HashMap::new();
        let mut by_origin: HashMap<&str, usize> = HashMap::new();
        for e in &running {
            *by_type.entry(&e.decision_type).or_default() += 1;
            *by_origin.entry(&e.origin).or_default() += 1;
        }
        let ip = search.text.parse().ok();
        let mut found: Vec<_> = running
            .iter()
            .filter(|d| !search.state_only && search.finds(d, ip))
            .collect();
        // Lists are long. What was found on this site would get lost in them.
        found.sort_by_key(|d| d.is_shared());
        let decisions: Vec<_> = found
            .iter()
            .take(SHOWN_MAX)
            .map(|e| {
                let ttl = e.expires_at.saturating_duration_since(now).as_secs();
                json!({
                    "id": e.id,
                    "scope": e.scope,
                    "value": e.value,
                    "type": &*e.decision_type,
                    "scenario": &*e.scenario,
                    "origin": &*e.origin,
                    "ttl_secs": ttl,
                })
            })
            .collect();
        let st = self.state.lock().unwrap();
        json!({
            "enabled": live.cfg.enabled,
            "lapi_url": live.cfg.lapi_url,
            "cti_enabled": live.cfg.cti_enabled && !live.cfg.cti_api_key.is_empty(),
            "last_success_at": st.last_success_at,
            "last_error": st.last_error,
            "cti_last_error": st.cti_last_error,
            "decision_counts": {
                "total": running.len(),
                "by_type": by_type,
                "by_origin": by_origin,
                "found": found.len(),
            },
            "cti_cache_size": self.cti.seen.len(),
            "decisions": decisions,
            "poller_running": st.running,
        })
    }
}

fn synthetic_score(matched: bool, decision_type: &str) -> (i64, &'static str) {
    if !matched {
        return (0, "none");
    }
    let score = match decision_type {
        "ban" => 80,
        "captcha" => 50,
        "throttle" => 25,
        _ => 40,
    };
    (score, "synthetic")
}

fn cti_score_from_json(data: &serde_json::Value) -> i64 {
    if let Some(total) = data
        .pointer("/scores/overall/total")
        .and_then(|v| v.as_f64())
    {
        return clamp_score(total * 20.0);
    }
    if let Some(v) = data
        .pointer("/scores/overall")
        .and_then(|v| v.as_f64())
    {
        return clamp_score(v * 20.0);
    }
    if let Some(v) = data.get("ip_range_score").and_then(|v| v.as_f64()) {
        return clamp_score(v * 20.0);
    }
    0
}

fn clamp_score(v: f64) -> i64 {
    v.round().clamp(0.0, 99.0) as i64
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parse durations as Go writes them: `4h`, `1h30m`, `3h59m59.5s`, `820ms`.
fn parse_duration(s: &str) -> Option<Duration> {
    let mut rest = s;
    if rest.is_empty() {
        return None;
    }
    let mut secs = 0f64;
    // One that is negative has run out.
    while !rest.is_empty() && !rest.starts_with('-') {
        let (number, tail) =
            rest.split_at(rest.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len()));
        let (unit, tail) = tail.split_at(tail.find(|c: char| c.is_ascii_digit()).unwrap_or(tail.len()));
        secs += number.parse::<f64>().ok()?
            * match unit {
                "h" => 3600.0,
                "m" => 60.0,
                // A number without a unit counts as seconds.
                "s" | "" => 1.0,
                "ms" | "us" | "\u{b5}s" | "\u{3bc}s" | "ns" => 0.0,
                _ => return None,
            };
        rest = tail;
    }
    Some(Duration::from_secs((secs as u64).max(1)))
}

#[derive(Debug, Deserialize)]
struct StreamBody {
    new: Option<Vec<StreamDecision>>,
    /// Present on delta responses; ignored for full startup snapshots.
    #[allow(dead_code)]
    deleted: Option<Vec<StreamDecision>>,
}

#[derive(Debug, Deserialize)]
struct StreamDecision {
    id: i64,
    #[serde(default)]
    origin: Option<String>,
    #[serde(rename = "type", default)]
    dtype: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    duration: String,
    #[serde(default)]
    scenario: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_basic() {
        assert_eq!(parse_duration("4h"), Some(Duration::from_secs(4 * 3600)));
        assert_eq!(
            parse_duration("1h30m"),
            Some(Duration::from_secs(3600 + 30 * 60))
        );
        assert_eq!(parse_duration("90s"), Some(Duration::from_secs(90)));
        // Not every version of CrowdSec rounds to seconds.
        let secs = |s: &str| parse_duration(s).map(|d| d.as_secs());
        assert_eq!(secs("3h59m12.505852513s"), Some(3 * 3600 + 59 * 60 + 12));
        assert_eq!(secs("0h0m59.9s"), Some(59));
        assert_eq!(secs("30"), Some(30));
        for soon in ["820.42ms", "12.5\u{b5}s", "0s", "-3h2m1s"] {
            assert_eq!(secs(soon), Some(1), "{soon}");
        }
        for wrong in ["", "h", "4d", "1.2.3s", "soon"] {
            assert_eq!(secs(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn synthetic_map() {
        assert_eq!(synthetic_score(false, ""), (0, "none"));
        assert_eq!(synthetic_score(true, "ban"), (80, "synthetic"));
        assert_eq!(synthetic_score(true, "captcha"), (50, "synthetic"));
    }

    #[test]
    fn cti_score_mapping() {
        let v = json!({"scores":{"overall":{"total":4}},"ip_range_score":1});
        assert_eq!(cti_score_from_json(&v), 80);
        let v2 = json!({"ip_range_score": 3});
        assert_eq!(cti_score_from_json(&v2), 60);
    }

    fn stream(id: i64, dtype: &str, scope: &str, value: &str, duration: &str) -> StreamDecision {
        StreamDecision {
            id,
            origin: Some("CAPI".into()),
            dtype: dtype.into(),
            scope: scope.into(),
            value: value.into(),
            duration: duration.into(),
            scenario: Some(format!("scenario-{id}")),
        }
    }

    fn scopes() -> Vec<String> {
        CrowdsecCfg::default().scopes
    }

    /// The index against the plain scan it replaced: same matches, and of
    /// several running decisions one of the strongest.
    #[test]
    fn index_agrees_with_a_scan() {
        use rand::{RngExt, SeedableRng};
        let mut rnd = rand::rngs::StdRng::seed_from_u64(7);
        let types = ["ban", "captcha", "throttle", "other"];
        for round in 0..60 {
            let mut new = Vec::new();
            for id in 0..rnd.random_range(0..120) {
                let dtype = types[rnd.random_range(0..4)];
                // Few distinct bits, so that networks nest and repeat.
                let v4 = [10, rnd.random_range(0..2), rnd.random_range(0..3), rnd.random_range(0..6)];
                let v4 = std::net::Ipv4Addr::from(v4);
                let v6 = format!("2001:db8:{}::{}", rnd.random_range(0..2), rnd.random_range(0..6));
                let (scope, value) = match rnd.random_range(0..6) {
                    0 | 1 => ("Ip", v4.to_string()),
                    2 => ("ip", v6),
                    3 => ("Range", format!("{v6}/{}", rnd.random_range(0..=128))),
                    _ => ("range", format!("{v4}/{}", rnd.random_range(0..=32))),
                };
                let secs = rnd.random_range(1..5) * 100;
                new.push(stream(id, dtype, scope, &value, &format!("{secs}s")));
            }
            let now = Instant::now();
            let index = Index::build(new, &scopes(), now);
            for at in [0, 100, 250, 500] {
                let at = now + Duration::from_secs(at);
                for _ in 0..200 {
                    let ip: IpAddr = if rnd.random_bool(0.7) {
                        let last = rnd.random_range(0..8);
                        [10, rnd.random_range(0..3), rnd.random_range(0..4), last].into()
                    } else {
                        let (net, host) = (rnd.random_range(0..3), rnd.random_range(0..8));
                        format!("2001:db8:{net}::{host}").parse().unwrap()
                    };
                    let scan = index
                        .decisions
                        .iter()
                        .filter(|d| d.expires_at > at)
                        .filter(|d| d.net().is_some_and(|n| n.contains(&ip)))
                        .map(|d| d.score())
                        .max();
                    let found = index.find(ip, at);
                    assert_eq!(found.map(|d| d.score()), scan, "round {round}, {ip}");
                    assert!(found.is_none_or(|d| {
                        d.expires_at > at && d.net().is_some_and(|n| n.contains(&ip))
                    }));
                }
            }
        }
    }

    #[test]
    fn index_reaches_both_ends_of_the_address_space() {
        let new = vec![
            stream(1, "captcha", "range", "0.0.0.0/0", "4h"),
            stream(2, "ban", "ip", "255.255.255.255", "4h"),
            stream(3, "ban", "ip", "0.0.0.0", "4h"),
            stream(4, "throttle", "range", "::/0", "4h"),
        ];
        let now = Instant::now();
        let index = Index::build(new, &scopes(), now);
        let kind = |ip: &str| {
            let hit = index.find(ip.parse().unwrap(), now);
            hit.map(|d| d.decision_type.to_string()).unwrap_or_default()
        };
        assert_eq!(kind("0.0.0.0"), "ban");
        assert_eq!(kind("0.0.0.1"), "captcha");
        assert_eq!(kind("255.255.255.254"), "captcha");
        assert_eq!(kind("255.255.255.255"), "ban");
        // An IPv4 decision is not about IPv6 clients, nor the reverse.
        assert_eq!(kind("::"), "throttle");
        assert_eq!(kind("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), "throttle");
    }

    #[test]
    fn index_keeps_only_the_configured_scopes() {
        let new = || {
            vec![
                stream(1, "Ban", "Ip", "192.0.2.1", "4h"),
                stream(2, "ban", "Range", "198.51.100.0/24", "4h"),
                stream(3, "ban", "Country", "FR", "4h"),
                stream(4, "ban", "ip", "not an address", "4h"),
            ]
        };
        let now = Instant::now();
        let index = Index::build(new(), &scopes(), now);
        assert_eq!(index.decisions.len(), 3);
        let hit = index.find("192.0.2.1".parse().unwrap(), now).unwrap();
        assert_eq!((&*hit.decision_type, &*hit.scenario), ("ban", "scenario-1"));
        assert!(index.find("198.51.100.9".parse().unwrap(), now).is_some());

        let index = Index::build(new(), &["ip".into()], now);
        assert!(index.find("198.51.100.9".parse().unwrap(), now).is_none());
    }

    #[test]
    fn bans_for_the_kernel_are_the_bans_with_our_own_first() {
        let now = Instant::now();
        let from = |mut d: StreamDecision, origin: &str| {
            d.origin = Some(origin.into());
            d
        };
        let index = Index::build(
            vec![
                stream(1, "ban", "ip", "192.0.2.1", "1h"),
                from(stream(2, "ban", "range", "198.51.100.9/24", "1h"), "crowdsec"),
                // The same address twice: until the later end, and it is one of ours.
                stream(3, "ban", "ip", "203.0.113.7", "4h"),
                from(stream(4, "ban", "ip", "203.0.113.7", "1h"), "cscli"),
                stream(5, "captcha", "ip", "192.0.2.2", "1h"),
                stream(6, "ban", "ip", "nonsense", "1h"),
            ],
            &scopes(),
            now,
        );
        let hour = Duration::from_secs(3600);
        let bans: Vec<_> = index.bans().into_iter().map(|(n, t)| (n.to_string(), t - now)).collect();
        assert_eq!(
            bans,
            [
                ("198.51.100.0/24".to_string(), hour),
                ("203.0.113.7/32".to_string(), 4 * hour),
                ("192.0.2.1/32".to_string(), hour),
            ]
        );
    }

    #[test]
    fn decisions_can_be_searched() {
        let engine = CrowdsecEngine::new();
        let mut new: Vec<_> = (0..600)
            .map(|i| stream(i, "ban", "ip", &format!("10.0.{}.{}", i / 250, i % 250), "4h"))
            .collect();
        new.push(stream(700, "captcha", "range", "192.0.2.0/24", "4h"));
        let mut own = stream(701, "ban", "ip", "192.0.2.9", "4h");
        own.origin = Some("crowdsec".into());
        own.scenario = Some("crowdsecurity/ssh-bf".into());
        new.push(own);
        engine.live.store(Arc::new(Live {
            cfg: Arc::default(),
            index: Arc::new(Index::build(new, &scopes(), Instant::now())),
        }));
        let find = |query: &str| {
            let status = engine.status_json(&Search::from_query(query));
            let ids: Vec<_> = status["decisions"].as_array().unwrap().iter().map(|d| d["id"].as_i64().unwrap()).collect();
            (ids, status["decision_counts"]["found"].as_u64().unwrap(), status["decision_counts"]["total"].as_u64().unwrap())
        };
        // Everything, as far as it is listed, with our own on top.
        let (ids, found, total) = find("");
        assert_eq!((ids.len(), ids[0], found, total), (SHOWN_MAX, 701, 602, 602));
        // An address finds the network around it, and not addresses that only look alike.
        assert_eq!(find("q=192.0.2.9").0, [701, 700]);
        assert_eq!(find("q=10.0.0.1").0, [1]);
        assert_eq!(find("q=192.0.2.9&type=captcha").0, [700]);
        assert_eq!(find("q=SSH-bf").0, [701]);
        assert_eq!(find("q=crowdsecurity%2Fssh").0, [701]);
        assert_eq!(find("type=throttle").1, 0);
        assert_eq!(find("q=%zz").1, 0);
        // The state alone still counts them all.
        assert_eq!(find("decisions=0"), (vec![], 0, 602));
        assert_eq!(find("decisions=1").1, 602);
    }

    #[tokio::test]
    async fn a_poll_hands_its_bans_to_the_kernel_and_a_reload_takes_them_back() {
        use crate::config::{XdpCfg, XdpMode};
        use crate::modules::xdp::Applied;
        let bans = Arc::new(crate::modules::bans::BanTables::default());
        let mem = corex_xdp::mem::MemSource::new();
        let maps = mem.clone();
        let xdp = XdpMirror::with_source(&bans, move || Box::new(maps.clone()));
        xdp.apply(Applied {
            cfg: XdpCfg { enabled: true, mode: XdpMode::Enforce, mirror_crowdsec: true, ..Default::default() },
            ..Default::default()
        });
        let engine = Arc::new(CrowdsecEngine::new());
        engine.mirror_to(xdp);
        let url = lapi(r#"{"new":[{"id":5,"type":"ban","scope":"Ip","value":"203.0.113.7","duration":"4h"}]}"#.into()).await;
        let reaches = async |n: usize| {
            for _ in 0..400 {
                if mem.dump(corex_xdp::MAP_CIDR_V4).len() == n {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("not {n} entries in time");
        };
        engine.reconfigure(&CrowdsecCfg { enabled: true, lapi_url: url, api_key: "k".into(), ..Default::default() });
        reaches(1).await;
        engine.reconfigure(&CrowdsecCfg::default());
        reaches(0).await;
    }

    #[test]
    fn cti_asks_once_per_address() {
        let cti = CtiCache::new();
        let now = Instant::now();
        let ip = |n: u32| IpAddr::from(n.to_be_bytes());
        assert_eq!(cti.get(ip(1), now), None);
        let slot = cti.claim(ip(1), now);
        assert!(slot.is_some());
        // Under way: no second request, and no score yet.
        assert!(cti.claim(ip(1), now).is_none());
        assert_eq!(cti.get(ip(1), now), Some(None));

        let hour = now + Duration::from_secs(3600);
        cti.learned(ip(1), Some(60), hour);
        assert_eq!(cti.get(ip(1), now), Some(Some(60)));
        // An address the API does not know is not asked about again either.
        let _second = cti.claim(ip(2), now).unwrap();
        cti.learned(ip(2), None, hour);
        assert_eq!(cti.get(ip(2), now), Some(None));
        assert!(cti.claim(ip(2), now).is_none());
        assert_eq!(cti.get(ip(2), hour), None);
        cti.sweep(hour);
        assert!(cti.seen.is_empty());
    }

    #[test]
    fn cti_pauses_after_a_failure_and_limits_parallel_requests() {
        let cti = CtiCache::new();
        let now = Instant::now();
        let ip = |n: u32| IpAddr::from(n.to_be_bytes());
        let slot = cti.claim(ip(1), now).unwrap();
        cti.failed(ip(1), now);
        drop(slot);
        assert!(cti.claim(ip(1), now).is_none());
        assert!(cti.claim(ip(2), now).is_none());

        let later = now + CTI_PAUSE + Duration::from_millis(1);
        let slots: Vec<_> = (0..100).filter_map(|n| cti.claim(ip(n), later)).collect();
        assert_eq!(slots.len(), CTI_PARALLEL);
        drop(slots);
        assert!(cti.claim(ip(99), later).is_some());
    }

    /// A LAPI that answers every request with `body`.
    async fn lapi(body: String) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let mut head = [0; 4096];
                let _ = conn.read(&mut head).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all((head + &body).as_bytes()).await;
            }
        });
        url
    }

    #[tokio::test]
    async fn a_poll_reaches_lookups_and_a_reload_drops_it() {
        let url = lapi(
            r#"{"new":[{"id":5,"origin":"cscli","type":"ban","scope":"Ip","value":"203.0.113.7",
                "duration":"4h","scenario":"manual"}],"deleted":null}"#
                .into(),
        )
        .await;
        let engine = Arc::new(CrowdsecEngine::new());
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(!engine.lookup(ip).matched());

        let cfg = CrowdsecCfg {
            enabled: true,
            lapi_url: url,
            api_key: "k".into(),
            ..Default::default()
        };
        engine.reconfigure(&cfg);
        for _ in 0..200 {
            if engine.lookup(ip).matched() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let hit = engine.lookup(ip);
        assert_eq!(
            (hit.decision(), hit.scenario(), hit.origin(), hit.score, hit.score_source),
            ("ban", "manual", "cscli", 80, "synthetic")
        );
        assert!(!engine.lookup("203.0.113.8".parse().unwrap()).matched());
        let status = engine.status_json(&Search::default());
        assert_eq!(
            status["decision_counts"],
            json!({"total": 1, "by_type": {"ban": 1}, "by_origin": {"cscli": 1}, "found": 1})
        );
        assert_eq!(status["decisions"][0]["value"], "203.0.113.7");
        assert_eq!(status["poller_running"], true);

        // The same settings again keep what is known, others do not.
        engine.reconfigure(&cfg);
        assert!(engine.lookup(ip).matched());
        let old_gen = engine.state.lock().unwrap().generation;
        engine.reconfigure(&CrowdsecCfg { scopes: vec!["range".into()], ..cfg.clone() });
        assert!(!engine.lookup(ip).matched());
        // A poll that began before the reload does not bring them back.
        let mut retired = None;
        engine.poll_once(old_gen, &engine.http, &mut retired).await.unwrap();
        assert!(retired.is_none() && !engine.lookup(ip).matched());

        engine.reconfigure(&CrowdsecCfg::default());
        assert_eq!(engine.status_json(&Search::default())["poller_running"], false);
        assert_eq!(engine.lookup(ip).score_source, "none");
    }
}
