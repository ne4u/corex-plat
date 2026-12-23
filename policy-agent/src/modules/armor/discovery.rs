//! API discovery — path-templated endpoint inventory with posture signals.
//!
//! Every in-scope request (including denied and unauthenticated ones) is
//! folded into a bounded in-memory aggregate keyed by
//! `(host, method, path template, listener, backend)`. A background thread
//! flushes the aggregate as *deltas* to `api-discovery.ndjson` (rotated like
//! the profiling log); the backend ingests and merges them.
//!
//! Per endpoint we keep counters only — status classes, auth outcome, content
//! types, matched policy ids, PII findings (class + location + count, never
//! values) and the query fields that hold a record's identifier, by name, for
//! suggesting business-logic rules. Nothing here blocks or alters a request.
//!
//! The templating rules are mirrored in `backend/app/services/api_armor_paths.py`
//! (`discovery_template`); both are tested against
//! `shared/api-discovery-template-parity.json`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use xngin_rs::Request;

use super::pii::{self, PiiAcc};
use crate::config::ApiDiscoveryCfg;

const MAX_SEGMENTS: usize = 16;
const MAX_TEMPLATE_LEN: usize = 256;
const MAX_HOST_LEN: usize = 253;
const MAX_CONTENT_TYPES: usize = 8;
const MAX_POLICY_IDS: usize = 8;
const MAX_PII_PER_ENDPOINT: usize = 32;
/// Prefix positions tracked for cardinality promotion, across all hosts.
const MAX_TRACKED_PREFIXES: usize = 4096;
/// Query fields with identifiers: per endpoint, over all endpoints, per
/// request, and how many different values are told apart.
const MAX_ID_FIELDS: usize = 256;
const MAX_TRACKED_FIELDS: usize = 4096;
const MAX_REQUEST_FIELDS: usize = 8;
const MAX_VALUES: usize = 20;
const PENDING_CAP: usize = 16_384;
const PENDING_TTL: Duration = Duration::from_secs(120);
const OVERFLOW_TEMPLATE: &str = "*overflow*";

// ---------------------------------------------------------------------------
// Path templating
// ---------------------------------------------------------------------------

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

/// Classify one literal segment: `:id`, `:uuid`, `:date`, `:hash` or `None`.
pub fn classify_segment(seg: &str) -> Option<&'static str> {
    if seg.is_empty() {
        return None;
    }
    if seg.bytes().all(|c| c.is_ascii_digit()) {
        return Some(":id");
    }
    if is_uuid(seg) {
        return Some(":uuid");
    }
    if is_date(seg) {
        return Some(":date");
    }
    if seg.len() >= 16 && seg.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Some(":hash");
    }
    None
}

/// Split a raw request target into normalized segments (query/fragment
/// stripped, empty segments dropped), classifying id-like ones.
/// Literal segments are returned as-is; parameter segments start with `:`.
fn static_segments(raw: &str) -> Vec<String> {
    let path = raw.split(['?', '#']).next().unwrap_or("");
    let mut out = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if out.len() >= MAX_SEGMENTS {
            out.push("*".to_string());
            break;
        }
        out.push(classify_segment(seg).map(str::to_string).unwrap_or_else(|| seg.to_string()));
    }
    out
}

fn join_template(segs: &[String]) -> String {
    let mut t = String::new();
    if segs.is_empty() {
        return "/".into();
    }
    for s in segs {
        t.push('/');
        t.push_str(s);
    }
    if t.len() > MAX_TEMPLATE_LEN {
        let mut end = MAX_TEMPLATE_LEN;
        while !t.is_char_boundary(end) {
            end -= 1;
        }
        t.truncate(end);
    }
    t
}

/// Stateless template (no cardinality promotion): `:id`, `:uuid`, `:hash`,
/// `:date`. Mirrored by `api_armor_paths.discovery_template` in Python.
pub fn template(raw_path: &str) -> String {
    join_template(&static_segments(raw_path))
}

/// Tracks distinct literal values per `(host, prefix)` and promotes a
/// position to `:param` once it exceeds the threshold.
#[derive(Default)]
struct Cardinality {
    distinct: HashMap<(String, String), HashSet<u64>>,
    promoted: HashSet<(String, String)>,
}

fn hash_seg(s: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

impl Cardinality {
    /// Apply promotion to `segs` (mutating) and report newly promoted
    /// `(host, prefix)` keys so already-aggregated endpoints can be re-keyed.
    fn apply(&mut self, host: &str, segs: &mut [String], threshold: usize) -> Vec<(String, String)> {
        let mut newly = Vec::new();
        let mut prefix = String::new();
        for seg in segs.iter_mut() {
            if !seg.starts_with(':') && seg != "*" {
                let key = (host.to_string(), prefix.clone());
                if self.promoted.contains(&key) {
                    *seg = ":param".into();
                } else if threshold > 0 {
                    let tracked = self.distinct.len() < MAX_TRACKED_PREFIXES
                        || self.distinct.contains_key(&key);
                    if tracked {
                        let set = self.distinct.entry(key.clone()).or_default();
                        if set.len() <= threshold {
                            set.insert(hash_seg(seg));
                        }
                        if set.len() > threshold {
                            self.distinct.remove(&key);
                            self.promoted.insert(key.clone());
                            newly.push(key);
                            *seg = ":param".into();
                        }
                    }
                }
            }
            prefix.push('/');
            prefix.push_str(seg);
        }
        newly
    }
}

// ---------------------------------------------------------------------------
// Query fields with identifiers
// ---------------------------------------------------------------------------

/// A query field that seems to hold the identifier of a record.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdField {
    /// Which page this is, where one script serves many: `page=invoice`.
    pub when: String,
    pub name: String,
}

/// Fields by which a script picks the page, if a word is in them.
const ROUTE_FIELDS: [&str; 17] = [
    "page", "action", "act", "do", "mod", "module", "controller", "view", "task", "option", "op", "cmd", "route", "r",
    "section", "area", "func",
];

/// Fields with numbers or codes that are not a record's identifier.
const OTHER_FIELDS: [&str; 62] = [
    "page", "paged", "pg", "p", "start", "offset", "skip", "limit", "per_page", "perpage", "pagesize", "page_size",
    "size", "count", "num", "rows", "top", "from", "to", "since", "until", "year", "month", "week", "day", "date",
    "hour", "time", "timestamp", "t", "ts", "_", "v", "ver", "version", "rev", "cb", "cache", "rand", "random", "w",
    "h", "width", "height", "lat", "lng", "lon", "zoom", "min", "max", "price", "qty", "quantity", "amount", "tab",
    "step", "token", "csrf", "_token", "sid", "phpsessid", "code",
];

/// `1001`, a UUID, a hash, or a number behind a few letters: `INV-1001`.
fn looks_like_id(value: &str) -> bool {
    if matches!(classify_segment(value), Some(":id" | ":uuid" | ":hash")) {
        return value.len() <= 64;
    }
    let digits = value.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let letters = value.len() - digits.len();
    let digits = digits.strip_prefix(['-', '_']).unwrap_or(digits);
    (1..=6).contains(&letters) && (3..=20).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit())
}

fn is_word(value: &str) -> bool {
    value.len() <= 40
        && value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-./".contains(&c))
        && !looks_like_id(value)
}

fn is_field_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-.[]".contains(&c))
}

/// The fields of a query string that seem to hold identifiers, each with a
/// hash of its value.
fn id_fields(query: &str) -> Vec<(IdField, u64)> {
    if query.is_empty() {
        return Vec::new();
    }
    let pairs = crate::modules::params::pairs(query);
    let listed = |list: &[&str], name: &str| list.iter().any(|n| name.eq_ignore_ascii_case(n));
    let route = pairs.iter().filter(|(name, value)| listed(&ROUTE_FIELDS, name) && is_word(value));
    let when = route.take(3).map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("&");
    pairs
        .iter()
        .filter(|(name, value)| is_field_name(name) && !listed(&OTHER_FIELDS, name) && looks_like_id(value))
        .take(MAX_REQUEST_FIELDS)
        .map(|(name, value)| (IdField { when: when.clone(), name: name.clone() }, hash_seg(value)))
        .collect()
}

// ---------------------------------------------------------------------------
// Aggregate
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EndpointKey {
    pub host: String,
    pub method: String,
    pub template: String,
    pub listener_id: i64,
    pub backend_id: i64,
}

impl EndpointKey {
    fn overflow() -> Self {
        Self {
            host: "*".into(),
            method: "*".into(),
            template: OVERFLOW_TEMPLATE.into(),
            listener_id: 0,
            backend_id: 0,
        }
    }
}

#[derive(Default, Clone, Debug)]
pub struct EndpointAgg {
    pub count: u64,
    pub denied: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    /// `2xx`, `4xx`, ... → count.
    pub status: BTreeMap<String, u64>,
    /// `ok` | `fail` | `none` → count (auth outcome of the request).
    pub auth: BTreeMap<String, u64>,
    /// `<auth>:<status class>` → count, e.g. `none:2xx`.
    pub auth_status: BTreeMap<String, u64>,
    pub auth_kinds: BTreeMap<String, u64>,
    pub content_types: BTreeMap<String, u64>,
    pub policy_matched: u64,
    pub policy_ids: BTreeSet<i64>,
    pub on_failure: BTreeSet<String>,
    /// (class, location) → (count, count while not authenticated).
    pub pii: BTreeMap<(String, String), (u64, u64)>,
    /// Answered requests with this field, and how many different values it
    /// had, up to [`MAX_VALUES`].
    pub ids: BTreeMap<IdField, (u64, u64)>,
}

fn bump(map: &mut BTreeMap<String, u64>, key: &str, n: u64, cap: usize) {
    if let Some(v) = map.get_mut(key) {
        *v += n;
    } else if map.len() < cap {
        map.insert(key.to_string(), n);
    }
}

impl EndpointAgg {
    fn touch(&mut self, now: u64) {
        if self.first_seen == 0 {
            self.first_seen = now;
        }
        self.last_seen = now;
    }

    fn add_pii(&mut self, acc: &PiiAcc, authed: bool) {
        for ((class, loc), n) in &acc.map {
            let key = (class.clone(), loc.clone());
            if !self.pii.contains_key(&key) && self.pii.len() >= MAX_PII_PER_ENDPOINT {
                continue;
            }
            let e = self.pii.entry(key).or_insert((0, 0));
            e.0 += u64::from(*n);
            if !authed {
                e.1 += u64::from(*n);
            }
        }
    }

    fn merge(&mut self, o: EndpointAgg) {
        self.count += o.count;
        self.denied += o.denied;
        self.policy_matched += o.policy_matched;
        if o.first_seen != 0 && (self.first_seen == 0 || o.first_seen < self.first_seen) {
            self.first_seen = o.first_seen;
        }
        self.last_seen = self.last_seen.max(o.last_seen);
        for (src, dst) in [
            (o.status, &mut self.status),
            (o.auth, &mut self.auth),
            (o.auth_status, &mut self.auth_status),
            (o.auth_kinds, &mut self.auth_kinds),
        ] {
            for (k, v) in src {
                bump(dst, &k, v, 64);
            }
        }
        for (k, v) in o.content_types {
            bump(&mut self.content_types, &k, v, MAX_CONTENT_TYPES);
        }
        for id in o.policy_ids {
            if self.policy_ids.len() < MAX_POLICY_IDS {
                self.policy_ids.insert(id);
            }
        }
        self.on_failure.extend(o.on_failure);
        for (k, (n, u)) in o.pii {
            if !self.pii.contains_key(&k) && self.pii.len() >= MAX_PII_PER_ENDPOINT {
                continue;
            }
            let e = self.pii.entry(k).or_insert((0, 0));
            e.0 += n;
            e.1 += u;
        }
        for (field, (n, values)) in o.ids {
            self.add_ids(field, n, values);
        }
    }

    fn add_ids(&mut self, field: IdField, n: u64, values: u64) {
        if self.ids.len() < MAX_ID_FIELDS || self.ids.contains_key(&field) {
            let e = self.ids.entry(field).or_insert((0, 0));
            *e = (e.0 + n, e.1.max(values));
        }
    }

    fn to_json(&self, key: &EndpointKey, ts: u64) -> Json {
        let pii: Vec<Json> = self
            .pii
            .iter()
            .map(|((class, loc), (n, unauth))| json!({"class": class, "loc": loc, "n": n, "unauth": unauth}))
            .collect();
        let ids: Vec<Json> = self
            .ids
            .iter()
            .map(|(f, (n, values))| json!({"when": f.when, "name": f.name, "n": n, "values": values}))
            .collect();
        json!({
            "v": 1,
            "ts": ts,
            "host": key.host,
            "method": key.method,
            "path": key.template,
            "listener_id": key.listener_id,
            "backend_id": key.backend_id,
            "count": self.count,
            "denied": self.denied,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "status": self.status,
            "auth": self.auth,
            "auth_status": self.auth_status,
            "auth_kinds": self.auth_kinds,
            "content_types": self.content_types,
            "policy_matched": self.policy_matched,
            "policy_ids": self.policy_ids,
            "on_failure": self.on_failure,
            "pii": pii,
            "ids": ids,
        })
    }
}

#[derive(Default)]
struct Agg {
    endpoints: HashMap<EndpointKey, EndpointAgg>,
    card: Cardinality,
    /// Hashes of the values each field had, kept from one flush to the next.
    values: HashMap<(EndpointKey, IdField), HashSet<u64>>,
}

impl Agg {
    /// Take note of a field's value. Returns how many it has had.
    fn value(&mut self, key: &EndpointKey, field: &IdField, value: u64) -> u64 {
        let of = (key.clone(), field.clone());
        if self.values.len() >= MAX_TRACKED_FIELDS && !self.values.contains_key(&of) {
            // Start over: what was counted has been reported.
            self.values.clear();
        }
        let seen = self.values.entry(of).or_default();
        if seen.len() < MAX_VALUES {
            seen.insert(value);
        }
        seen.len() as u64
    }

    /// Template `path` for `host` (static rules + cardinality promotion),
    /// re-keying existing aggregates when a position gets promoted.
    fn templatize(&mut self, host: &str, raw_path: &str, threshold: usize) -> (String, usize) {
        let mut segs = static_segments(raw_path);
        let newly = self.card.apply(host, &mut segs, threshold);
        let promoted = newly.len();
        for (h, prefix) in newly {
            self.rekey(&h, &prefix);
        }
        (join_template(&segs), promoted)
    }

    /// A position under `prefix` was promoted: fold every aggregate whose
    /// template has a literal there into the `:param` form.
    fn rekey(&mut self, host: &str, prefix: &str) {
        let depth = prefix.split('/').filter(|s| !s.is_empty()).count();
        let want = format!("{prefix}/");
        let affected: Vec<EndpointKey> = self
            .endpoints
            .keys()
            .filter(|k| k.host == host && k.template.starts_with(&want))
            .filter(|k| {
                k.template
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .nth(depth)
                    .is_some_and(|s| !s.starts_with(':') && s != "*")
            })
            .cloned()
            .collect();
        for key in affected {
            let Some(agg) = self.endpoints.remove(&key) else { continue };
            let mut segs: Vec<String> = key
                .template
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            segs[depth] = ":param".into();
            let new_key = EndpointKey {
                template: join_template(&segs),
                ..key
            };
            self.endpoints.entry(new_key).or_default().merge(agg);
        }
    }
}

// ---------------------------------------------------------------------------
// Pending request → response correlation
// ---------------------------------------------------------------------------

struct PendingReq {
    key: EndpointKey,
    auth: &'static str,
    scan_resp: bool,
    ids: Vec<(IdField, u64)>,
}

#[derive(Default)]
struct Pending {
    map: HashMap<String, PendingReq>,
    order: VecDeque<(String, Instant)>,
}

impl Pending {
    fn insert(&mut self, id: String, p: PendingReq) -> u64 {
        let now = Instant::now();
        let mut evicted = 0;
        while let Some((old, at)) = self.order.front() {
            if self.order.len() >= PENDING_CAP || now.duration_since(*at) > PENDING_TTL {
                let old = old.clone();
                self.order.pop_front();
                if self.map.remove(&old).is_some() {
                    evicted += 1;
                }
            } else {
                break;
            }
        }
        self.order.push_back((id.clone(), now));
        self.map.insert(id, p);
        evicted
    }
}

// ---------------------------------------------------------------------------
// Core (agent-owned, survives bundle reloads)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct DiscoveryStats {
    pub recorded: AtomicU64,
    pub responses: AtomicU64,
    pub overflow: AtomicU64,
    pub pending_evicted: AtomicU64,
    pub promotions: AtomicU64,
    pub flushed_lines: AtomicU64,
    pub write_errors: AtomicU64,
}

pub struct DiscoveryCore {
    cfg: RwLock<Arc<ApiDiscoveryCfg>>,
    agg: Mutex<Agg>,
    pending: Mutex<Pending>,
    pub stats: DiscoveryStats,
    rng: AtomicU64,
    flusher: AtomicBool,
}

pub fn new_core() -> Arc<DiscoveryCore> {
    Arc::new(DiscoveryCore {
        cfg: RwLock::new(Arc::new(ApiDiscoveryCfg::default())),
        agg: Mutex::new(Agg::default()),
        pending: Mutex::new(Pending::default()),
        stats: DiscoveryStats::default(),
        rng: AtomicU64::new(0x9E37_79B9_7F4A_7C15),
        flusher: AtomicBool::new(false),
    })
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

impl DiscoveryCore {
    pub fn configure(self: &Arc<Self>, cfg: &ApiDiscoveryCfg) {
        *self.cfg.write().unwrap() = Arc::new(cfg.clone());
        if cfg.enabled && !cfg.log_path.is_empty() && !self.flusher.swap(true, Ordering::SeqCst) {
            self.spawn_flusher();
        }
    }

    fn cfg(&self) -> Arc<ApiDiscoveryCfg> {
        self.cfg.read().unwrap().clone()
    }

    /// xorshift64* in [0,1) — cheap lock-free sampling.
    fn sample(&self, rate: f64) -> bool {
        if rate >= 1.0 {
            return true;
        }
        if rate <= 0.0 {
            return false;
        }
        let mut x = self.rng.load(Ordering::Relaxed);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng.store(x, Ordering::Relaxed);
        let r = x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11;
        (r as f64 / (1u64 << 53) as f64) < rate
    }

    fn spawn_flusher(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let _ = std::thread::Builder::new()
            .name("armor-discovery-flush".into())
            .spawn(move || {
                let mut open = None;
                let mut last = Instant::now();
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    let Some(core) = weak.upgrade() else { break };
                    let cfg = core.cfg();
                    if !cfg.enabled || cfg.log_path.is_empty() {
                        continue;
                    }
                    if last.elapsed() < Duration::from_secs(cfg.flush_secs.max(1)) {
                        continue;
                    }
                    last = Instant::now();
                    let lines = core.drain_lines();
                    if lines.is_empty() {
                        continue;
                    }
                    let max = if cfg.log_max_bytes == 0 {
                        100 * 1024 * 1024
                    } else {
                        cfg.log_max_bytes
                    };
                    match super::write_profiling_batch(&mut open, &cfg.log_path, max, &lines) {
                        Ok(()) => {
                            core.stats
                                .flushed_lines
                                .fetch_add(lines.len() as u64, Ordering::Relaxed);
                        }
                        Err(e) => {
                            core.stats.write_errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("API discovery log write failed ({}): {e}", cfg.log_path);
                        }
                    }
                }
            });
    }

    /// Drain the aggregate into NDJSON lines (delta semantics).
    pub fn drain_lines(&self) -> Vec<String> {
        let drained: Vec<(EndpointKey, EndpointAgg)> = {
            let mut agg = self.agg.lock().unwrap();
            agg.endpoints.drain().collect()
        };
        let ts = now_secs();
        let mut sorted = drained;
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        sorted
            .iter()
            .filter_map(|(k, a)| serde_json::to_string(&a.to_json(k, ts)).ok())
            .collect()
    }

    pub fn stats_json(&self) -> Json {
        let agg = self.agg.lock().unwrap();
        let pending = self.pending.lock().unwrap();
        let cfg = self.cfg();
        json!({
            "enabled": cfg.enabled,
            "scope": cfg.scope,
            "endpoints_pending_flush": agg.endpoints.len(),
            "promoted_positions": agg.card.promoted.len(),
            "tracked_positions": agg.card.distinct.len(),
            "pending_responses": pending.map.len(),
            "recorded": self.stats.recorded.load(Ordering::Relaxed),
            "responses": self.stats.responses.load(Ordering::Relaxed),
            "overflow": self.stats.overflow.load(Ordering::Relaxed),
            "pending_evicted": self.stats.pending_evicted.load(Ordering::Relaxed),
            "promotions": self.stats.promotions.load(Ordering::Relaxed),
            "flushed_lines": self.stats.flushed_lines.load(Ordering::Relaxed),
            "write_errors": self.stats.write_errors.load(Ordering::Relaxed),
        })
    }

    fn entry<'a>(
        &self,
        agg: &'a mut Agg,
        key: EndpointKey,
        max_endpoints: usize,
    ) -> (&'a mut EndpointAgg, EndpointKey) {
        let key = if agg.endpoints.contains_key(&key) || agg.endpoints.len() < max_endpoints.max(1) {
            key
        } else {
            self.stats.overflow.fetch_add(1, Ordering::Relaxed);
            EndpointKey::overflow()
        };
        (agg.endpoints.entry(key.clone()).or_default(), key)
    }
}

// ---------------------------------------------------------------------------
// Per-request handle
// ---------------------------------------------------------------------------

/// Facts about one in-flight request, completed once the verdict is known.
pub struct DiscRecord {
    host: String,
    method: String,
    path: String,
    query: String,
    listener: i64,
    backend: i64,
    content_type: String,
    request_id: String,
    auth: &'static str,
    auth_kind: String,
    policy_matched: bool,
    policy_id: i64,
    on_failure: String,
    body_json: Option<Arc<Json>>,
    scan_req: bool,
    scan_resp: bool,
}

pub enum Outcome {
    /// Request-phase deny/redirect with this status — no response phase follows.
    Replied(u16),
    /// Forwarded upstream; status arrives via the response hook.
    Forwarded,
}

/// Per-bundle view: config snapshot + the shared core.
#[derive(Clone)]
pub struct Discovery {
    core: Arc<DiscoveryCore>,
    cfg: Arc<ApiDiscoveryCfg>,
}

fn header_value(req: &Request, name: &str) -> Option<String> {
    if req.msg == "http-response" {
        if let Some(xngin_rs::Value::Kvl(pairs)) = req.fields.get("req-headers") {
            for (k, v) in pairs {
                if k.eq_ignore_ascii_case(name) {
                    if let xngin_rs::Value::Str(s) = v {
                        return Some(s.clone());
                    }
                }
            }
        }
        None
    } else {
        req.headers.get(name).and_then(|v| v.last()).cloned()
    }
}

fn host_of(req: &Request) -> String {
    let raw = header_value(req, "host").unwrap_or_default();
    let host = raw.trim().to_ascii_lowercase();
    // Strip :port (but not inside an IPv6 literal).
    let host = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        host.split(':').next().unwrap_or("").to_string()
    };
    host.chars().take(MAX_HOST_LEN).collect()
}

fn media_type(ct: &str) -> String {
    ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

impl Discovery {
    pub fn load(cfg: &ApiDiscoveryCfg, core: Arc<DiscoveryCore>) -> Self {
        core.configure(cfg);
        Self {
            core,
            cfg: Arc::new(cfg.clone()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn scope_all(&self) -> bool {
        self.cfg.scope == "all"
    }

    pub fn core(&self) -> &Arc<DiscoveryCore> {
        &self.core
    }

    /// Start a record for an in-scope request-phase NOTIFY.
    pub fn begin(&self, req: &Request, listener: Option<i64>, backend: Option<i64>) -> Option<DiscRecord> {
        if !self.cfg.enabled || req.msg == "http-response" {
            return None;
        }
        let uri = req.get("uri").unwrap_or("/");
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        let sampled = self.core.sample(self.cfg.pii.sample_rate);
        Some(DiscRecord {
            host: host_of(req),
            method: req.get("method").unwrap_or("GET").to_ascii_uppercase(),
            path: path.to_string(),
            query: query.split('#').next().unwrap_or("").to_string(),
            listener: listener.unwrap_or(0),
            backend: backend.unwrap_or(0),
            content_type: media_type(req.header("content-type").unwrap_or("")),
            request_id: req.get("request-id").unwrap_or("").to_string(),
            auth: "none",
            auth_kind: String::new(),
            policy_matched: false,
            policy_id: 0,
            on_failure: String::new(),
            body_json: None,
            scan_req: sampled && self.cfg.pii.request,
            scan_resp: sampled && self.cfg.pii.response,
        })
    }

    /// Record the auth outcome and (when scanning) hand over the parsed body.
    pub fn observe_armor(&self, rec: &mut DiscRecord, data: &super::ArmorData) {
        if data.policy_matched {
            rec.policy_matched = true;
            rec.policy_id = data.policy_id;
            rec.on_failure = data.on_failure.clone();
            rec.auth = if data.auth_valid { "ok" } else { "fail" };
            if data.auth_valid && data.auth_kind != "n" {
                rec.auth_kind = data.auth_kind.clone();
            }
        }
        if rec.scan_req {
            rec.body_json = data.body_json.clone();
        }
    }

    /// Complete the record once the request-phase verdict is known.
    pub fn finish(&self, mut rec: DiscRecord, req: &Request, outcome: Outcome) {
        let cfg = &self.cfg;
        // PII scan (outside the lock).
        let mut acc = PiiAcc::default();
        if rec.scan_req {
            if !rec.query.is_empty() {
                pii::scan_query(&rec.query, "req", &mut acc);
            }
            let body = rec.body_json.take().or_else(|| {
                (self.scope_all()
                    && media_type(req.header("content-type").unwrap_or("")).ends_with("json")
                    && !req.body.is_empty()
                    && req.body.len() <= cfg.pii.max_bytes
                    && !req.body_truncated)
                    .then(|| serde_json::from_slice::<Json>(&req.body).ok().map(Arc::new))
                    .flatten()
            });
            if let Some(json) = body {
                pii::scan_json(&json, "req", &mut acc);
            }
        }
        let ids = id_fields(&rec.query);
        let authed = rec.auth == "ok";
        let now = now_secs();
        let core = &self.core;
        core.stats.recorded.fetch_add(1, Ordering::Relaxed);

        let mut pending_evicted = 0;
        {
            let mut agg = core.agg.lock().unwrap();
            let (template, promoted) = agg.templatize(&rec.host, &rec.path, cfg.cardinality_threshold);
            if promoted > 0 {
                core.stats.promotions.fetch_add(promoted as u64, Ordering::Relaxed);
            }
            let key = EndpointKey {
                host: rec.host.clone(),
                method: rec.method.clone(),
                template,
                listener_id: rec.listener,
                backend_id: rec.backend,
            };
            let (e, key) = core.entry(&mut agg, key, cfg.max_endpoints);
            e.touch(now);
            e.count += 1;
            bump(&mut e.auth, rec.auth, 1, 64);
            if !rec.auth_kind.is_empty() {
                bump(&mut e.auth_kinds, &rec.auth_kind, 1, 16);
            }
            if !rec.content_type.is_empty() {
                bump(&mut e.content_types, &rec.content_type, 1, MAX_CONTENT_TYPES);
            }
            if rec.policy_matched {
                e.policy_matched += 1;
                if e.policy_ids.len() < MAX_POLICY_IDS {
                    e.policy_ids.insert(rec.policy_id);
                }
                if !rec.on_failure.is_empty() {
                    e.on_failure.insert(rec.on_failure.clone());
                }
            }
            e.add_pii(&acc, authed);
            match outcome {
                Outcome::Replied(status) => {
                    e.denied += 1;
                    let class = status_class(status);
                    bump(&mut e.status, class, 1, 16);
                    bump(&mut e.auth_status, &format!("{}:{class}", rec.auth), 1, 64);
                }
                Outcome::Forwarded => {
                    if !rec.request_id.is_empty() {
                        drop(agg);
                        let mut pending = core.pending.lock().unwrap();
                        pending_evicted = pending.insert(
                            rec.request_id.clone(),
                            PendingReq {
                                key,
                                auth: rec.auth,
                                scan_resp: rec.scan_resp,
                                ids,
                            },
                        );
                    }
                }
            }
        }
        if pending_evicted > 0 {
            core.stats
                .pending_evicted
                .fetch_add(pending_evicted, Ordering::Relaxed);
        }
    }

    /// Early check on an async response tap (`xngin_response async`): when
    /// response-body PII scanning does not apply to this stream (not in
    /// discovery scope, not sampled, non-body status, non-JSON `Content-Type`,
    /// or compressed `Content-Encoding`), record the upstream status class at
    /// NOTIFY time and return `true` so `early_verdict` answers `allow` and
    /// stops Angie from copying the response body over XNAP.
    pub fn on_response_early(&self, req: &Request) -> bool {
        if !self.cfg.enabled {
            return true;
        }
        let rid = req.get("request-id").unwrap_or("");
        if rid.is_empty() {
            return true;
        }
        let Some(status) = response_status(req) else {
            return true;
        };
        let ct = media_type(&crate::modules::response_header(req, "content-type").unwrap_or_default());
        let encoded = req
            .header("content-encoding")
            .is_some_and(|e| !e.trim().is_empty() && !e.eq_ignore_ascii_case("identity"));
        let bodyless_status = matches!(status, 100..=199 | 204 | 304);
        let json_eligible = !bodyless_status && ct.ends_with("json") && !encoded;

        let pending_entry = {
            let mut pending = self.core.pending.lock().unwrap();
            match pending.map.get(rid) {
                None => return true,
                Some(p) if p.scan_resp && json_eligible => return false,
                Some(_) => pending.map.remove(rid),
            }
        };
        if let Some(p) = pending_entry {
            self.record_response(p, status, &PiiAcc::default());
        }
        true
    }

    /// Response-phase NOTIFY: attach the upstream status (and optionally
    /// response-body PII) to the request recorded earlier.
    pub fn on_response(&self, req: &Request) {
        if !self.cfg.enabled {
            return;
        }
        let rid = req.get("request-id").unwrap_or("");
        if rid.is_empty() {
            return;
        }
        let Some(p) = self.core.pending.lock().unwrap().map.remove(rid) else {
            return;
        };
        let Some(status) = response_status(req) else {
            return;
        };
        let mut acc = PiiAcc::default();
        if p.scan_resp && !matches!(status, 100..=199 | 204 | 304) {
            let ct = media_type(&crate::modules::response_header(req, "content-type").unwrap_or_default());
            let encoded = req
                .header("content-encoding")
                .is_some_and(|e| !e.trim().is_empty() && !e.eq_ignore_ascii_case("identity"));
            if ct.ends_with("json")
                && !encoded
                && !req.body.is_empty()
                && !req.body_truncated
                && req.body.len() <= self.cfg.pii.max_bytes
            {
                if let Ok(json) = serde_json::from_slice::<Json>(&req.body) {
                    pii::scan_json(&json, "resp", &mut acc);
                }
            }
        }
        self.record_response(p, status, &acc);
    }

    /// Async response tap streamed through a body sink, at its NOTIFY.
    /// `decodable`: the sink can decode the body's Content-Encoding.
    /// `None` when the body need not be scanned (status already
    /// recorded, or no request pending); otherwise the pending record,
    /// ended by [`TapScan::finish`] with the decoded body.
    pub fn tap_start(
        &self,
        rid: &str,
        status: Option<u16>,
        content_type: &str,
        decodable: bool,
    ) -> Option<TapScan> {
        if !self.cfg.enabled || rid.is_empty() {
            return None;
        }
        let status = status?;
        let bodyless_status = matches!(status, 100..=199 | 204 | 304);
        let json_eligible =
            !bodyless_status && decodable && media_type(content_type).ends_with("json");
        let p = self.core.pending.lock().unwrap().map.remove(rid)?;
        if p.scan_resp && json_eligible {
            return Some(TapScan {
                d: self.clone(),
                p: Some(p),
                status,
                max_bytes: self.cfg.pii.max_bytes,
            });
        }
        self.record_response(p, status, &PiiAcc::default());
        None
    }

    fn record_response(&self, p: PendingReq, status: u16, acc: &PiiAcc) {
        let class = status_class(status);
        self.core.stats.responses.fetch_add(1, Ordering::Relaxed);
        let mut agg = self.core.agg.lock().unwrap();
        // Scanners make up fields and values. Few of those are answered.
        let found = if (200..400).contains(&status) { p.ids } else { Vec::new() };
        let found: Vec<_> = found.into_iter().map(|(field, v)| (agg.value(&p.key, &field, v), field)).collect();
        let (e, _) = self.core.entry(&mut agg, p.key, self.cfg.max_endpoints);
        for (values, field) in found {
            e.add_ids(field, 1, values);
        }
        e.touch(now_secs());
        bump(&mut e.status, class, 1, 16);
        bump(&mut e.auth_status, &format!("{}:{class}", p.auth), 1, 64);
        e.add_pii(acc, p.auth == "ok");
    }
}

/// Response `status` — a UINT32 on the wire (SPEC §4.5); older producers
/// and tests send a string.
fn response_status(req: &Request) -> Option<u16> {
    crate::modules::request_u64(req, "status").and_then(|s| u16::try_from(s).ok())
}

/// A tapped response whose decoded JSON body is to be PII-scanned (see
/// [`Discovery::tap_start`]). Dropped without [`finish`](Self::finish)
/// (an aborted tap), it still records the status, without PII.
pub struct TapScan {
    d: Discovery,
    p: Option<PendingReq>,
    status: u16,
    /// Largest body scanned; the sink buffers no more.
    pub max_bytes: usize,
}

impl TapScan {
    /// Record the response; `body`: the whole decoded body, or None when
    /// the sink did not get all of it (truncated, over `max_bytes`, a
    /// decode error).
    pub fn finish(mut self, body: Option<&[u8]>) {
        let Some(p) = self.p.take() else { return };
        let mut acc = PiiAcc::default();
        if let Some(b) = body.filter(|b| !b.is_empty() && b.len() <= self.max_bytes) {
            if let Ok(json) = serde_json::from_slice::<Json>(b) {
                pii::scan_json(&json, "resp", &mut acc);
            }
        }
        self.d.record_response(p, self.status, &acc);
    }
}

impl Drop for TapScan {
    fn drop(&mut self) {
        if let Some(p) = self.p.take() {
            self.d.record_response(p, self.status, &PiiAcc::default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use xngin_rs::Value;

    /// Shared with `backend/tests/services/test_api_armor_paths.py`.
    const PARITY: &str = include_str!("../../../../shared/api-discovery-template-parity.json");

    #[test]
    fn template_parity_fixtures() {
        let cases: Vec<Json> = serde_json::from_str(PARITY).unwrap();
        assert!(cases.len() >= 15);
        for c in cases {
            let path = c["path"].as_str().unwrap();
            let want = c["template"].as_str().unwrap();
            assert_eq!(template(path), want, "path {path}");
        }
    }

    fn cfg() -> ApiDiscoveryCfg {
        ApiDiscoveryCfg {
            enabled: true,
            log_path: String::new(),
            cardinality_threshold: 3,
            max_endpoints: 100,
            pii: crate::config::ApiDiscoveryPiiCfg {
                request: true,
                response: true,
                sample_rate: 1.0,
                max_bytes: 4096,
            },
            ..Default::default()
        }
    }

    fn mk_req(msg: &str, method: &str, uri: &str, rid: &str, extra: &[(&str, &str)]) -> Request {
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        headers.insert("host".into(), vec!["API.Example.com:8443".into()]);
        for (k, v) in extra {
            headers.insert((*k).into(), vec![(*v).into()]);
        }
        let mut fields = HashMap::new();
        fields.insert("method".into(), Value::Str(method.into()));
        fields.insert("uri".into(), Value::Str(uri.into()));
        fields.insert("request-id".into(), Value::Str(rid.into()));
        Request {
            msg: msg.into(),
            async_mode: false,
            fields,
            headers,
            body: Vec::new(),
            full_body: true,
            body_truncated: false,
            headers_truncated: false,
        }
    }

    fn lines(d: &Discovery) -> Vec<Json> {
        d.core()
            .drain_lines()
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn collapses_ids_and_counts_denied_and_status() {
        let d = Discovery::load(&cfg(), new_core());
        for (i, uri) in ["/users/1", "/users/22", "/users/333/orders/2024-01-02"].iter().enumerate() {
            let req = mk_req("http-request", "get", uri, &format!("r{i}"), &[]);
            let rec = d.begin(&req, Some(7), Some(3)).unwrap();
            d.finish(rec, &req, Outcome::Forwarded);
            let resp = mk_req("http-response", "get", uri, &format!("r{i}"), &[]);
            let mut resp = resp;
            resp.fields.insert("status".into(), Value::Str("200".into()));
            d.on_response(&resp);
        }
        let req = mk_req("http-request", "GET", "/users/9", "rx", &[]);
        let rec = d.begin(&req, Some(7), Some(3)).unwrap();
        d.finish(rec, &req, Outcome::Replied(403));

        let mut out = lines(&d);
        out.sort_by_key(|l| l["path"].as_str().unwrap().to_string());
        assert_eq!(out.len(), 2);
        let users = &out[0];
        assert_eq!(users["path"], "/users/:id");
        assert_eq!(users["host"], "api.example.com");
        assert_eq!(users["method"], "GET");
        assert_eq!(users["listener_id"], 7);
        assert_eq!(users["count"], 3);
        assert_eq!(users["denied"], 1);
        assert_eq!(users["status"]["2xx"], 2);
        assert_eq!(users["status"]["4xx"], 1);
        assert_eq!(users["auth_status"]["none:2xx"], 2);
        assert_eq!(out[1]["path"], "/users/:id/orders/:date");
        // Delta semantics: a second drain is empty.
        assert!(lines(&d).is_empty());
    }

    #[test]
    fn finds_the_query_fields_with_identifiers() {
        let found = |query: &str| -> Vec<String> {
            id_fields(query).into_iter().map(|(f, _)| format!("{}|{}", f.when, f.name)).collect()
        };
        for (query, want) in [
            ("id=1001", vec!["|id"]),
            ("page=invoice&id=1001&print=yes", vec!["page=invoice|id"]),
            ("id=INV-1001&option=com_shop&View=order", vec!["option=com_shop&View=order|id"]),
            ("order%5Bid%5D=7&doc=0f8fad5b-d9cb-469f-a165-70867728950e", vec!["|order[id]", "|doc"]),
            ("a=1&b=2&c=3&d=4&e=5&f=6&g=7&i=8&j=9&k=10", vec!["|a", "|b", "|c", "|d", "|e", "|f", "|g", "|i"]),
            // Not a page, not an identifier, not a name.
            ("page=2&limit=50&year=2026&csrf=0123456789abcdef0123", vec![]),
            ("q=shoes&name=alice&day=2026-12-01&file=a1.pdf&x=ab12", vec![]),
            ("%3Cscript%3E=1001&=5&page=%3Cx%3E", vec![]),
            ("", vec![]),
        ] {
            assert_eq!(found(query), want, "{query}");
        }
    }

    #[test]
    fn identifier_fields_are_reported_by_name_and_only_if_answered() {
        let d = Discovery::load(&cfg(), new_core());
        let n = std::cell::Cell::new(0);
        let get = |uri: &str, status: &str| {
            n.set(n.get() + 1);
            let rid = format!("r{}", n.get());
            let req = mk_req("http-request", "GET", uri, &rid, &[]);
            d.finish(d.begin(&req, Some(7), Some(3)).unwrap(), &req, Outcome::Forwarded);
            let mut resp = mk_req("http-response", "GET", uri, &rid, &[]);
            resp.fields.insert("status".into(), Value::Str(status.into()));
            d.on_response(&resp);
        };
        for i in 0..30 {
            get(&format!("/index.php?page=invoice&id=INV-{}", 98_100 + i % 25), "200");
        }
        get("/index.php?page=order&id=INV-98100", "302");
        get("/index.php?page=admin&id=INV-98100", "404");
        let out = d.core().drain_lines().concat();
        assert!(!out.contains("INV"), "{out}");
        let ids = |line: &str| serde_json::from_str::<Json>(line).unwrap()["ids"].clone();
        assert_eq!(
            ids(&out),
            json!([
                {"when": "page=invoice", "name": "id", "n": 30, "values": MAX_VALUES},
                {"when": "page=order", "name": "id", "n": 1, "values": 1},
            ])
        );
        // How many values there are is remembered from flush to flush.
        get("/index.php?page=order&id=INV-98101", "200");
        assert_eq!(ids(&d.core().drain_lines()[0]), json!([{"when": "page=order", "name": "id", "n": 1, "values": 2}]));
    }

    #[test]
    fn cardinality_promotion_collapses_and_rekeys() {
        let d = Discovery::load(&cfg(), new_core());
        let rec = |uri: &str, rid: &str| {
            let req = mk_req("http-request", "GET", uri, rid, &[]);
            let r = d.begin(&req, None, None).unwrap();
            d.finish(r, &req, Outcome::Replied(200));
        };
        for name in ["alice", "bob", "carol"] {
            rec(&format!("/u/{name}/profile"), name);
        }
        // Fourth distinct value crosses threshold=3: collapses to :param and
        // the earlier literal endpoints are folded into the same template.
        rec("/u/dave/profile", "dave");
        rec("/u/erin/profile", "erin");
        let out = lines(&d);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0]["path"], "/u/:param/profile");
        assert_eq!(out[0]["count"], 5);
        // The static prefix itself is never collapsed.
        let req = mk_req("http-request", "GET", "/health", "h", &[]);
        let r = d.begin(&req, None, None).unwrap();
        d.finish(r, &req, Outcome::Replied(200));
        assert_eq!(lines(&d)[0]["path"], "/health");
    }

    #[test]
    fn overflow_bucket_is_bounded() {
        let mut c = cfg();
        c.max_endpoints = 2;
        c.cardinality_threshold = 0;
        let d = Discovery::load(&c, new_core());
        for i in 0..10 {
            let req = mk_req("http-request", "GET", &format!("/a{i}"), &format!("r{i}"), &[]);
            let r = d.begin(&req, None, None).unwrap();
            d.finish(r, &req, Outcome::Replied(200));
        }
        let out = lines(&d);
        assert_eq!(out.len(), 3);
        let of = out.iter().find(|l| l["path"] == OVERFLOW_TEMPLATE).unwrap();
        assert_eq!(of["count"], 8);
    }

    #[test]
    fn pii_in_query_and_unauth_response_without_values() {
        let d = Discovery::load(&cfg(), new_core());
        let req = mk_req(
            "http-request",
            "GET",
            "/lookup?email=jane%40example.com&page=1",
            "r1",
            &[],
        );
        let rec = d.begin(&req, None, None).unwrap();
        d.finish(rec, &req, Outcome::Forwarded);
        let mut resp = mk_req(
            "http-response",
            "GET",
            "/lookup?email=jane%40example.com&page=1",
            "r1",
            &[("content-type", "application/json; charset=utf-8")],
        );
        resp.fields.insert("status".into(), Value::Str("200".into()));
        resp.body = br#"{"user":{"ssn":"123-45-6789"}}"#.to_vec();
        d.on_response(&resp);

        let out = lines(&d);
        assert_eq!(out.len(), 1);
        let text = serde_json::to_string(&out[0]).unwrap();
        for leaked in ["jane", "123-45-6789"] {
            assert!(!text.contains(leaked), "value leaked: {leaked}");
        }
        let pii = out[0]["pii"].as_array().unwrap();
        let find = |class: &str, loc: &str| {
            pii.iter()
                .find(|p| p["class"] == class && p["loc"] == loc)
                .cloned()
        };
        assert_eq!(find("email", "req.query.email").unwrap()["n"], 1);
        let ssn = find("ssn", "resp.$.user.ssn").unwrap();
        assert_eq!(ssn["unauth"], 1);
    }

    #[test]
    fn response_without_pending_is_ignored_and_disabled_is_inert() {
        let d = Discovery::load(&cfg(), new_core());
        let mut resp = mk_req("http-response", "GET", "/x", "unknown", &[]);
        resp.fields.insert("status".into(), Value::Str("200".into()));
        d.on_response(&resp);
        assert!(lines(&d).is_empty());

        let off = Discovery::load(&ApiDiscoveryCfg::default(), new_core());
        assert!(off
            .begin(&mk_req("http-request", "GET", "/x", "r", &[]), None, None)
            .is_none());
    }

    #[test]
    fn early_response_tap_stops_body_copy_unless_sampled_unencoded_json() {
        let d = Discovery::load(&cfg(), new_core());

        // HTML response: status recorded at NOTIFY time and body copy stopped.
        let req1 = mk_req("http-request", "GET", "/page", "r-html", &[]);
        let rec1 = d.begin(&req1, None, None).unwrap();
        d.finish(rec1, &req1, Outcome::Forwarded);
        let mut html = mk_req(
            "http-response",
            "GET",
            "/page",
            "r-html",
            &[("content-type", "text/html")],
        );
        html.fields.insert("status".into(), Value::Str("200".into()));
        assert!(d.on_response_early(&html));

        // 204 JSON response: no body to scan, stopped early with 2xx recorded.
        let req2 = mk_req("http-request", "DELETE", "/item", "r-204", &[]);
        let rec2 = d.begin(&req2, None, None).unwrap();
        d.finish(rec2, &req2, Outcome::Forwarded);
        let mut empty = mk_req(
            "http-response",
            "DELETE",
            "/item",
            "r-204",
            &[("content-type", "application/json")],
        );
        empty.fields.insert("status".into(), Value::Str("204".into()));
        assert!(d.on_response_early(&empty));

        // Sampled unencoded JSON 200: kept open so `on_response` scans the body.
        let req3 = mk_req("http-request", "GET", "/data", "r-json", &[]);
        let rec3 = d.begin(&req3, None, None).unwrap();
        d.finish(rec3, &req3, Outcome::Forwarded);
        let mut json_resp = mk_req(
            "http-response",
            "GET",
            "/data",
            "r-json",
            &[("content-type", "application/json")],
        );
        json_resp.fields.insert("status".into(), Value::Str("200".into()));
        assert!(!d.on_response_early(&json_resp));
        json_resp.body = br#"{"email":"bob@example.com"}"#.to_vec();
        d.on_response(&json_resp);

        let out = lines(&d);
        assert_eq!(out.len(), 3);
        let by_path = |p: &str| out.iter().find(|l| l["path"] == p).unwrap();
        assert_eq!(by_path("/page")["status"]["2xx"], 1);
        assert_eq!(by_path("/item")["status"]["2xx"], 1);
        assert_eq!(by_path("/data")["pii"][0]["class"], "email");
    }

    #[test]
    fn response_pii_scan_reads_wire_content_type_field() {
        // Content-Type is its own NOTIFY field, not in `headers` (SPEC §4.5).
        let d = Discovery::load(&cfg(), new_core());
        let req = mk_req("http-request", "GET", "/data", "r-wire", &[]);
        let rec = d.begin(&req, None, None).unwrap();
        d.finish(rec, &req, Outcome::Forwarded);
        let mut resp = mk_req("http-response", "GET", "/data", "r-wire", &[]);
        resp.fields.insert("status".into(), Value::Uint(200));
        resp.fields.insert(
            "content-type".into(),
            Value::Str("application/json; charset=utf-8".into()),
        );
        assert!(!d.on_response_early(&resp), "JSON must stay open for the scan");
        resp.body = br#"{"email":"bob@example.com"}"#.to_vec();
        d.on_response(&resp);
        assert_eq!(lines(&d)[0]["pii"][0]["class"], "email");
    }

    #[test]
    fn pending_is_bounded() {
        let mut p = Pending::default();
        for i in 0..(PENDING_CAP + 50) {
            p.insert(
                format!("r{i}"),
                PendingReq {
                    key: EndpointKey::overflow(),
                    auth: "none",
                    scan_resp: false,
                    ids: Vec::new(),
                },
            );
        }
        assert!(p.map.len() <= PENDING_CAP);
        assert!(p.map.contains_key(&format!("r{}", PENDING_CAP + 49)));
        assert!(!p.map.contains_key("r0"));
    }

    #[test]
    fn deep_and_long_paths_are_bounded() {
        let deep = format!("/{}", vec!["a"; 40].join("/"));
        let t = template(&deep);
        assert_eq!(t.split('/').count() - 1, MAX_SEGMENTS + 1);
        assert!(t.ends_with("/*"));
        assert!(template(&format!("/{}", "x".repeat(5000))).len() <= MAX_TEMPLATE_LEN);
    }

    #[test]
    fn sampling_extremes() {
        let core = new_core();
        assert!((0..100).all(|_| core.sample(1.0)));
        assert!((0..100).all(|_| !core.sample(0.0)));
        let hits = (0..10_000).filter(|_| core.sample(0.25)).count();
        assert!((1500..3500).contains(&hits), "hits={hits}");
    }
}
