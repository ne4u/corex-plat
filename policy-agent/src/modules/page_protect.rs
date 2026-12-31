//! Page Protect — CSP policies, asset-beacon trust, hasher bypass.
//!
//! Beacon Trust uses IP-bound HMAC-signed cxids (stateless): the agent mints
//! `v1.<payload>` into `vars.cxid` for HTML document GETs; the beacon JS
//! echoes it with a lightweight proof. Validation checks the MAC, TTL, source
//! IP, and proof — no per-request DashMap growth, and multi-replica agents
//! verify independently without a shared cxid table.
//!
//! HAProxy emit parity (bc+pp.beacon_trust / http-request csp_report):
//! - `is_pp_hasher` → silent-allow: internal hasher fetches bypass every
//!   security stage and log with `log_silent` (nginx `access_log if=`).
//! - `is_csp_report` → request body captured into `vars.csp_report`.
//! - `is_beacon_path` → `vars.asset_beacon` = body; when beacon-trust is
//!   on, signed cxid + proof are validated and the source IP joins the
//!   trusted set (sliding TTL with absolute max age).
//! - `is_beacon_script` → allow: Angie answers it with a static file. No
//!   rule may block it, because browsers need it to earn beacon trust.
//! - `x-set-csp*` response headers → `res-hdr-set` on the response verdict.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use xngin_rs::{Request, Verdict};

use super::client_hash::{self, ClientHashStore, StageResult};
use super::logins::WRITE_BUDGET;
use super::rules;
use crate::config::PageProtectCfg;
use crate::modules::state::{SharedState, ValkeyClient};

type HmacSha256 = Hmac<Sha256>;

/// Soft cap on the trusted-IP map. Excess inserts are refused until sweep.
const MAX_TRUSTED: usize = 100_000;
/// Default absolute ceiling on trust age (sliding TTL cannot extend past).
const DEFAULT_TRUST_ABSOLUTE_MAX_SECS: u64 = 86_400;
/// Default signed-cxid validity window.
const DEFAULT_CXID_TTL_SECS: u64 = 120;
/// Cap body vars written into access logs / sampler fields.
/// Most of a report or beacon that goes into the verdict. The verdict must fit
/// into one frame, or the SDK sends a deny 500 in its place; the rest of it
/// takes up about 100 bytes. Not less than the 16,000 characters that the
/// beacon script sends (`BMAX` in `page_protect_beacon_js.py`), which are bytes
/// as well: a browser gives URLs in ASCII. What is cut is no longer JSON, and
/// the backend skips it.
const MAX_CAPTURE_BODY_BYTES: usize = xngin_rs::proto::DEFAULT_MAX_FRAME as usize - 256;

/// Valkey stream with CSP reports and asset beacons for the API, which reads
/// it in `page_protect_sampler.py`.
const EVENTS_KEY: &str = "pp:events";
/// The stream keeps about this many of the latest: 32 MB at 16 KB each.
const EVENTS_MAX: usize = 2_000;
/// It goes away when nobody reports any more.
const EVENTS_TTL_SECS: u64 = 3_600;
/// What one agent adds to it. Anybody can post events, and strict rate limits
/// use the same connection. The API reads every 10 seconds, so more than this
/// would only push out others.
const EVENTS_PER_SEC: u32 = 200;

/// The events this agent has handed to the API.
#[derive(Default)]
struct SharedEvents {
    /// The current second, and the events in it.
    second: Mutex<(u64, u32)>,
    sent: AtomicU64,
    dropped: AtomicU64,
}

impl SharedEvents {
    fn has_room(&self, now: u64) -> bool {
        let mut second = self.second.lock().unwrap_or_else(PoisonError::into_inner);
        if second.0 != now {
            *second = (now, 0);
        }
        second.1 += 1;
        second.1 <= EVENTS_PER_SEC
    }
}

/// Trusted-IP state for one source. `deadline` is the local sliding
/// expiry; `granted_at` is when trust was first earned (absolute max age);
/// `central_est` is a lower-bound estimate of the shared record's expiry.
#[derive(Clone, Copy, Debug)]
pub struct TrustEntry {
    pub deadline: Instant,
    pub granted_at: Instant,
    pub central_est: Instant,
}

/// Agent-owned Page Protect runtime tables so bundle reloads don't wipe
/// validated beacon trust.
#[derive(Default)]
pub struct PageProtectState {
    /// Validated source IPs (`beacon_trust_table` parity — `type ip`).
    trusted: DashMap<IpAddr, TrustEntry>,
    /// Bumped on clear so previously minted signed cxids cannot re-seed
    /// trust without a fresh HTML annotation.
    trust_epoch: AtomicU64,
    events: SharedEvents,
}

impl PageProtectState {
    /// Insert/replace a trusted IP with an explicit remaining TTL. HA
    /// hydration uses the central record's remaining TTL rather than
    /// restarting the full sliding window. Both the local deadline and the
    /// central-expiry estimate are max-merged.
    pub fn insert_trusted_with_ttl(&self, ip: IpAddr, ttl: Duration) {
        self.insert_trusted(ip, ttl, None);
    }

    /// Like [`insert_trusted_with_ttl`] but preserves absolute max age when
    /// ``granted_age`` is known (Valkey re-seed / HA hydration).
    pub fn insert_trusted(&self, ip: IpAddr, ttl: Duration, granted_age: Option<Duration>) {
        if self.trusted.len() >= MAX_TRUSTED && !self.trusted.contains_key(&ip) {
            return;
        }
        let now = Instant::now();
        let deadline = now + ttl;
        let granted_at = granted_age
            .and_then(|age| now.checked_sub(age))
            .unwrap_or(now);
        self.trusted
            .entry(ip)
            .and_modify(|e| {
                if deadline > e.deadline {
                    e.deadline = deadline;
                }
                if deadline > e.central_est {
                    e.central_est = deadline;
                }
                // Never move granted_at forward — absolute max age must not
                // reset on hydration/seed of an already-trusted IP.
                if granted_at < e.granted_at {
                    e.granted_at = granted_at;
                }
            })
            .or_insert(TrustEntry {
                deadline,
                granted_at,
                central_est: deadline,
            });
    }

    /// No room for another address: some that are trusted may be missing.
    pub(crate) fn is_full(&self) -> bool {
        self.trusted.len() >= MAX_TRUSTED
    }

    #[cfg(test)]
    pub(crate) fn trusts(&self, ip: IpAddr) -> bool {
        self.trusted.contains_key(&ip)
    }

    pub fn clear_trusted(&self) {
        self.trusted.clear();
        self.trust_epoch.fetch_add(1, Ordering::Relaxed);
    }

    pub fn trust_epoch(&self) -> u64 {
        self.trust_epoch.load(Ordering::Relaxed)
    }
}

pub struct PageProtect {
    cfg: PageProtectCfg,
    state: Arc<PageProtectState>,
    shared: Option<SharedState>,
    client_store: Option<ClientHashStore>,
    /// Where events for the API go, if it needs them from here.
    events_store: Option<Arc<ValkeyClient>>,
}

impl PageProtect {
    pub fn load(cfg: PageProtectCfg) -> Self {
        Self::load_with_state(cfg, Arc::new(PageProtectState::default()), None)
    }

    pub fn load_with_state(
        cfg: PageProtectCfg,
        state: Arc<PageProtectState>,
        shared: Option<SharedState>,
    ) -> Self {
        Self {
            cfg,
            state,
            shared,
            client_store: None,
            events_store: None,
        }
    }

    /// Client-side hashing needs a Valkey topology; without one its
    /// endpoints fail closed.
    pub fn with_valkey(mut self, valkey: Option<Arc<ValkeyClient>>) -> Self {
        self.events_store = valkey.clone().filter(|_| self.cfg.share_events);
        self.client_store = valkey.map(ClientHashStore::Valkey);
        self
    }

    /// Hand an event to the API. The request does not wait for it.
    fn share_event(&self, kind: &'static str, req: &Request, body: &str) {
        let Some(valkey) = self.events_store.clone() else {
            return;
        };
        // What is cut is no longer JSON.
        if body.is_empty() || req.body_truncated || body.len() > MAX_CAPTURE_BODY_BYTES {
            return;
        }
        if !self.state.events.has_room(client_hash::now_secs()) {
            self.state.events.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut cmds = redis::pipe();
        cmds.cmd("XADD").arg(EVENTS_KEY).arg("MAXLEN").arg("~").arg(EVENTS_MAX).arg("*");
        cmds.arg(kind).arg(body);
        cmds.cmd("EXPIRE").arg(EVENTS_KEY).arg(EVENTS_TTL_SECS).ignore();
        let state = self.state.clone();
        tokio::spawn(async move {
            let sent = valkey.pipeline::<(String,)>(&cmds).await.is_some();
            let count = if sent { &state.events.sent } else { &state.events.dropped };
            count.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// `/debug/page_protect` `shared_events`; None if the API reads the log.
    pub fn shared_events_json(&self) -> Option<serde_json::Value> {
        self.events_store.as_ref()?;
        let events = &self.state.events;
        Some(serde_json::json!({
            "sent": events.sent.load(Ordering::Relaxed),
            "dropped": events.dropped.load(Ordering::Relaxed),
        }))
    }

    fn client_hash_on(&self) -> bool {
        self.trust_enabled()
            && self.cfg.client_hash.enabled
            && !self.cfg.beacon.signing_key.is_empty()
    }

    fn is_client_hash_path(&self, path: &str) -> bool {
        let ch = &self.cfg.client_hash;
        self.client_hash_on()
            && ((!ch.query_path.is_empty() && path == ch.query_path)
                || (!ch.upload_path.is_empty() && path == ch.upload_path))
    }

    /// Hash-report and upload endpoints. Answers with a full verdict:
    /// allow (nginx's sink serves the 204) carrying `x-cx-want`, or a deny
    /// for malformed / unauthenticated uploads.
    pub async fn client_hash_intercept(&self, req: &Request) -> Option<Verdict> {
        if !self.cfg.enabled || !self.client_hash_on() {
            return None;
        }
        let path = rules::uri_path(req).unwrap_or_default();
        let ch = &self.cfg.client_hash;
        if !ch.query_path.is_empty() && path == ch.query_path {
            return Some(Box::pin(self.client_hash_query(req)).await);
        }
        if !ch.upload_path.is_empty() && path == ch.upload_path {
            return Some(Box::pin(self.client_hash_upload(req)).await);
        }
        None
    }

    async fn client_hash_query(&self, req: &Request) -> Verdict {
        let mut v = Verdict::allow();
        if req.body_truncated {
            return Verdict::deny(413, "page_protect: report too large");
        }
        let Some(body) = client_hash::parse_query_body(&req.body) else {
            return Verdict::deny(400, "page_protect: malformed hash report");
        };
        let Some(src) = rules::src_ip(req) else {
            return v;
        };
        let ua = rules::header_last(req, "user-agent").unwrap_or_default();
        // Expired / foreign cxids are answered quietly (no ack, no want
        // list) so a slow page does not surface as a client error.
        if body.items.is_empty() || !self.verify_cxid(&body.cxid, &body.proof, src, ua) {
            return v;
        }
        let Some(store) = &self.client_store else {
            return v;
        };
        let Some(outcome) = store.report(&self.cfg.client_hash, src, &body.items).await else {
            return v;
        };
        // Only acknowledged items are remembered by the browser; anything
        // unanswered (bad cxid, quota, store down, caps) is retried later.
        v.res_set_headers.push((
            client_hash::ACK_HEADER.into(),
            outcome.ack(&body.items, body.submitted),
        ));
        if !outcome.grants.is_empty() {
            let now = client_hash::now_secs();
            let tickets: Vec<String> = outcome
                .grants
                .iter()
                .map(|g| client_hash::mint_ticket(&self.cfg.beacon.signing_key, g, src, now))
                .collect();
            v.res_set_headers
                .push((client_hash::WANT_HEADER.into(), tickets.join(",")));
        }
        v
    }

    async fn client_hash_upload(&self, req: &Request) -> Verdict {
        let ch = &self.cfg.client_hash;
        if ch.upload_max_bytes == 0 {
            return Verdict::deny(403, "page_protect: uploads disabled");
        }
        let Some(store) = &self.client_store else {
            return Verdict::deny(403, "page_protect: upload store unavailable");
        };
        let Some(src) = rules::src_ip(req) else {
            return Verdict::deny(403, "page_protect: no source ip");
        };
        let Some(token) = rules::header_last(req, client_hash::TICKET_HEADER) else {
            return Verdict::deny(403, "page_protect: missing upload ticket");
        };
        let Some(claims) = client_hash::verify_ticket(
            &self.cfg.beacon.signing_key,
            token,
            src,
            client_hash::now_secs(),
        ) else {
            return Verdict::deny(403, "page_protect: invalid upload ticket");
        };
        if req.body_truncated
            || claims.size > ch.upload_max_bytes
            || req.body.len() as u64 != claims.size
        {
            return Verdict::deny(413, "page_protect: upload size mismatch");
        }
        if client_hash::sha256_hex(&req.body) != claims.hash {
            return Verdict::deny(400, "page_protect: upload hash mismatch");
        }
        let meta = serde_json::json!({
            "h": claims.hash,
            "uk": claims.url_key,
            "ip": src.to_string(),
            "ts": client_hash::now_secs(),
            "ct": client_hash::sanitize_content_type(
                rules::header_last(req, client_hash::CONTENT_TYPE_HEADER).map(str::to_string)
            ),
        })
        .to_string();
        match store.stage_upload(&claims.hash, &meta, &req.body).await {
            StageResult::Staged | StageResult::Duplicate => Verdict::allow(),
            StageResult::QueueFull => Verdict::deny(503, "page_protect: upload queue full"),
            StageResult::Unavailable => {
                Verdict::deny(503, "page_protect: upload store unavailable")
            }
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn trust_enabled(&self) -> bool {
        self.cfg.enabled && self.cfg.beacon.trust_enabled
    }

    /// `is_beacon_script` — only the exact path, for which Angie has a
    /// location of its own. So nothing gets to a backend unchecked.
    pub fn is_beacon_script(&self, path: &str) -> bool {
        let beacon = &self.cfg.beacon;
        beacon.enabled && !beacon.beacon_script_path.is_empty() && path == beacon.beacon_script_path
    }

    /// `is_pp_hasher` — the local hash-checker fetches URLs itself and
    /// must not trip security rules or pollute the logs.
    ///
    /// Fail closed: an empty bypass token never authenticates, even when
    /// the User-Agent matches. Comparison is constant-time.
    pub fn is_hasher(&self, req: &Request) -> bool {
        let h = &self.cfg.hasher;
        if h.user_agent.is_empty() || h.token.is_empty() {
            return false;
        }
        if rules::header_last(req, "user-agent") != Some(h.user_agent.as_str()) {
            return false;
        }
        let presented = rules::header_last(req, &h.header.to_lowercase());
        presented.is_some_and(|t| constant_time_eq(t.as_bytes(), h.token.as_bytes()))
    }

    /// Early request intercepts — mirrors the HAProxy http-request order:
    /// hasher → csp_report → beacon script → beacon path.
    pub async fn on_request(&self, req: &Request) -> Option<crate::modules::Vars> {
        if !self.cfg.enabled {
            return None;
        }
        if self.is_hasher(req) {
            return Some(vec![("log_silent".into(), "1".into())]);
        }
        let path = rules::uri_path(req).unwrap_or_default();
        if !self.cfg.report_path.is_empty() && path == self.cfg.report_path {
            let body = String::from_utf8_lossy(&req.body);
            self.share_event("csp_report", req, &body);
            return Some(vec![("csp_report".into(), truncate_capture(&body).into())]);
        }
        if self.is_beacon_script(path) {
            return Some(Vec::new());
        }
        if self.cfg.beacon.enabled
            && !self.cfg.beacon.beacon_path.is_empty()
            && path == self.cfg.beacon.beacon_path
        {
            let body = String::from_utf8_lossy(&req.body).into_owned();
            self.share_event("asset_beacon", req, &body);
            let vars = vec![("asset_beacon".into(), truncate_capture(&body).into())];
            if self.cfg.beacon.trust_enabled {
                if let (Some(cxid), Some(proof)) =
                    (body_field(&body, "cxid"), body_field(&body, "proof"))
                {
                    if let Some(src) = rules::src_ip(req) {
                        let ua = rules::header_last(req, "user-agent").unwrap_or_default();
                        if self.verify_cxid(&cxid, &proof, src, ua) {
                            let ttl = self.trust_ttl();
                            self.state.insert_trusted_with_ttl(src, ttl);
                            if let Some(shared) = self.shared.clone() {
                                // So that other agents know by the time the
                                // browser goes on. Goes through either way.
                                let publish = tokio::spawn(async move {
                                    shared.publish_trust_ip(src, ttl).await
                                });
                                let _ = tokio::time::timeout(WRITE_BUDGET, publish).await;
                            }
                        }
                    }
                }
            }
            return Some(vars);
        }
        None
    }

    /// True if this request matches one of the Page Protect intercepts.
    pub fn matches_intercept(&self, req: &Request) -> bool {
        if !self.cfg.enabled {
            return false;
        }
        if self.is_hasher(req) {
            return true;
        }
        let path = rules::uri_path(req).unwrap_or_default();
        self.is_client_hash_path(path)
            || self.is_beacon_script(path)
            || (!self.cfg.report_path.is_empty() && path == self.cfg.report_path)
            || (self.cfg.beacon.enabled
                && !self.cfg.beacon.beacon_path.is_empty()
                && path == self.cfg.beacon.beacon_path)
    }

    /// Per-request annotation — mints a signed, IP-bound cxid for HTML
    /// document GETs only (stateless; no DashMap growth).
    pub async fn annotate(&self, req: &Request, vars: &mut crate::modules::Vars) {
        if !self.cfg.enabled || !self.cfg.beacon.trust_enabled {
            return;
        }
        if self.cfg.beacon.signing_key.is_empty() {
            return;
        }
        if !should_mint_cxid(req) {
            return;
        }
        let Some(ip) = rules::src_ip(req) else {
            return;
        };
        let ua = rules::header_last(req, "user-agent").unwrap_or_default();
        let cxid = mint_cxid(
            &self.cfg.beacon.signing_key,
            ip,
            ua,
            self.state.trust_epoch(),
            self.cxid_ttl(),
        );
        vars.push(("cxid".into(), cxid.into()));
    }

    fn trust_ttl(&self) -> Duration {
        Duration::from_secs(self.cfg.beacon.trust_ttl_secs.max(1))
    }

    fn cxid_ttl(&self) -> Duration {
        let secs = if self.cfg.beacon.cxid_ttl_secs == 0 {
            DEFAULT_CXID_TTL_SECS
        } else {
            self.cfg.beacon.cxid_ttl_secs
        };
        Duration::from_secs(secs)
    }

    fn absolute_max(&self) -> Duration {
        let secs = if self.cfg.beacon.trust_absolute_max_secs == 0 {
            DEFAULT_TRUST_ABSOLUTE_MAX_SECS
        } else {
            self.cfg.beacon.trust_absolute_max_secs
        };
        Duration::from_secs(secs)
    }

    fn verify_cxid(&self, cxid: &str, proof: &str, ip: IpAddr, ua: &str) -> bool {
        if !proof_valid(cxid, proof) {
            return false;
        }
        verify_signed_cxid(
            &self.cfg.beacon.signing_key,
            cxid,
            ip,
            ua,
            self.state.trust_epoch(),
            self.cxid_ttl(),
        )
    }

    /// `table_http_req_cnt(beacon_trust_table) gt 0` — sliding window with
    /// an absolute max age. Expired entries are removed under a single
    /// shard guard (DashMap is non-re-entrant).
    pub fn is_trusted(&self, req: &Request) -> bool {
        if !self.cfg.enabled || !self.cfg.beacon.trust_enabled {
            return false;
        }
        let Some(src) = rules::src_ip(req) else {
            return false;
        };
        let now = Instant::now();
        let ttl = self.trust_ttl();
        let abs_max = self.absolute_max();
        let coalesce = (ttl / 2).min(Duration::from_secs(60));
        // Most requests are from addresses that are not trusted, or were
        // seen a moment ago. Those only read.
        match self.state.trusted.get(&src).map(|e| *e) {
            None => return false,
            Some(e) => {
                let age = now.saturating_duration_since(e.granted_at);
                let slid = now + ttl.min(abs_max.saturating_sub(age));
                let recent = slid.saturating_duration_since(e.deadline) <= (ttl / 100).min(Duration::from_secs(1));
                let covered = e.central_est + coalesce >= slid;
                if e.deadline > now && age < abs_max && recent && covered {
                    return true;
                }
            }
        }
        let mut refresh_shared = false;
        let trusted = match self.state.trusted.entry(src) {
            dashmap::mapref::entry::Entry::Occupied(mut e) if e.get().deadline > now => {
                let entry = e.get_mut();
                // Absolute max age — sliding refresh cannot extend forever.
                // saturating_duration_since: Instant::duration_since panics if
                // now < granted_at (clock skew / timing anomalies).
                let age = now.saturating_duration_since(entry.granted_at);
                if age >= abs_max {
                    e.remove();
                    false
                } else {
                    let remaining_abs = abs_max.saturating_sub(age);
                    let new_deadline = now + ttl.min(remaining_abs);
                    entry.deadline = new_deadline;
                    let covered = entry
                        .central_est
                        .checked_add(coalesce)
                        .is_some_and(|c| c >= new_deadline);
                    if !covered {
                        refresh_shared = true;
                        entry.central_est = new_deadline;
                    }
                    true
                }
            }
            dashmap::mapref::entry::Entry::Occupied(e) => {
                e.remove();
                false
            }
            dashmap::mapref::entry::Entry::Vacant(_) => false,
        };
        if trusted && refresh_shared {
            if let Some(shared) = self.shared.clone() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        shared.publish_trust_ip(src, ttl).await;
                    });
                }
            }
        }
        trusted
    }

    /// Response phase — `x-set-csp*` parity.
    pub fn on_response(&self, req: &Request, v: &mut Verdict) {
        if !self.cfg.enabled {
            return;
        }
        let backend_id = super::transforms::backend_id(req);
        let beacon_backends = &self.cfg.beacon.backend_ids;
        for p in &self.cfg.policies {
            let matches_backend = match backend_id {
                Some(b) => p.backend_ids.is_empty() || p.backend_ids.contains(&b),
                None => p.backend_ids.is_empty(),
            };
            if !matches_backend {
                continue;
            }
            let roll: u32 = rand::random::<u32>() % 100;
            if roll >= u32::from(p.sample_rate.max(1)) {
                continue;
            }
            let value = match backend_id {
                Some(b)
                    if self.cfg.beacon.enabled
                        && (beacon_backends.is_empty() || beacon_backends.contains(&b)) =>
                {
                    p.value_beacon.as_deref().unwrap_or(&p.value)
                }
                _ => &p.value,
            };
            // HAProxy adds the headers of rules before the agent answers, and what
            // it says replaces them. A policy of a rule has to stay next to this
            // one, as with Angie: browsers follow both.
            let ruled = if p.header.to_ascii_lowercase().ends_with("-report-only") { "csp_report_only" } else { "csp" };
            let ruled = rules::var_of(req, ruled).unwrap_or_default().trim_matches([',', ' ']);
            let value = if ruled.is_empty() { value.to_string() } else { format!("{value}, {ruled}") };
            v.res_set_headers.push((p.header.clone(), value));
        }
    }

    /// Debug-API snapshot — (ip, remaining TTL, granted age secs) + live cxids.
    /// Signed cxids are stateless, so live_cxids is always 0.
    pub fn snapshot(&self) -> (Vec<(IpAddr, u64, u64)>, usize) {
        let now = Instant::now();
        let ips = self
            .state
            .trusted
            .iter()
            .filter_map(|e| {
                let rem = e.value().deadline.checked_duration_since(now)?;
                let age = now
                    .saturating_duration_since(e.value().granted_at)
                    .as_secs();
                Some((*e.key(), rem.as_secs(), age))
            })
            .collect();
        (ips, 0)
    }

    pub fn clear_trusted(&self) {
        self.state.clear_trusted();
    }

    /// Restore trusted IPs after an agent restart — legacy full-TTL seed.
    pub fn seed_trusted(&self, ips: &[IpAddr]) -> usize {
        let ttl = self.trust_ttl();
        let entries: Vec<_> = ips.iter().copied().map(|ip| (ip, ttl, None)).collect();
        self.seed_trusted_entries(&entries)
    }

    /// Restore trusted IPs with per-entry remaining TTLs (no granted age).
    pub fn seed_trusted_with_ttl(&self, entries: &[(IpAddr, Duration)]) -> usize {
        let mapped: Vec<_> = entries.iter().map(|(ip, ttl)| (*ip, *ttl, None)).collect();
        self.seed_trusted_entries(&mapped)
    }

    /// Restore trusted IPs with remaining TTL and optional granted age so
    /// absolute max age survives Valkey re-seed.
    pub fn seed_trusted_entries(&self, entries: &[(IpAddr, Duration, Option<Duration>)]) -> usize {
        let mut n = 0;
        for (ip, ttl, age) in entries {
            if ttl.is_zero() {
                continue;
            }
            self.state.insert_trusted(*ip, *ttl, *age);
            n += 1;
        }
        n
    }

    /// Drop expired trusted IPs (called from periodic maintenance).
    pub fn sweep(&self) {
        let now = Instant::now();
        let abs_max = self.absolute_max();
        self.state.trusted.retain(|_, entry| {
            entry.deadline > now && now.saturating_duration_since(entry.granted_at) < abs_max
        });
    }
}

fn truncate_capture(s: &str) -> String {
    let mut end = s.len().min(MAX_CAPTURE_BODY_BYTES);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn body_field(body: &str, key: &str) -> Option<String> {
    let j: serde_json::Value = serde_json::from_str(body).ok()?;
    j.get(key)?.as_str().map(|s| s.to_string())
}

/// HTML document GETs only — skips static assets, APIs, and non-GET.
fn should_mint_cxid(req: &Request) -> bool {
    let method = req.get("method").unwrap_or("GET");
    let method = if method.is_empty() { "GET" } else { method };
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    if let Some(accept) = rules::header_last(req, "accept") {
        let a = accept.to_ascii_lowercase();
        // Explicit non-HTML clients (JSON APIs) skip minting.
        if a.contains("application/json")
            && !a.contains("text/html")
            && !a.contains("*/*")
            && !a.contains("application/xhtml")
        {
            return false;
        }
    }
    true
}

/// Lightweight JS proof — `p1.` + 32-bit FNV-ish hash of the cxid as hex.
/// Blocks naive curl that only echoes Server-Timing without computing proof.
fn proof_valid(cxid: &str, proof: &str) -> bool {
    let expected = format!("p1.{}", proof_hash(cxid));
    constant_time_eq(proof.as_bytes(), expected.as_bytes())
}

fn proof_hash(cxid: &str) -> String {
    let mut h: i32 = 0;
    for b in cxid.bytes() {
        h = h.wrapping_shl(5).wrapping_sub(h).wrapping_add(b as i32);
    }
    format!("{:x}", h as u32)
}

/// Mint `v1.<b64(ts_be||nonce[8]||mac[16])>` bound to IP + UA hash + epoch.
fn mint_cxid(key: &str, ip: IpAddr, ua: &str, epoch: u64, _ttl: Duration) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let nonce: [u8; 8] = rand::random();
    let ua_hash = ua_hash(ua);
    let mac = cxid_mac(key, ts, &ip.to_string(), &ua_hash, epoch, &nonce);
    let mut raw = Vec::with_capacity(8 + 8 + 16);
    raw.extend_from_slice(&ts.to_be_bytes());
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&mac);
    format!("v1.{}", URL_SAFE_NO_PAD.encode(raw))
}

fn verify_signed_cxid(
    key: &str,
    cxid: &str,
    ip: IpAddr,
    ua: &str,
    epoch: u64,
    ttl: Duration,
) -> bool {
    if key.is_empty() {
        return false;
    }
    let Some(payload) = cxid.strip_prefix("v1.") else {
        return false;
    };
    let Ok(raw) = URL_SAFE_NO_PAD.decode(payload) else {
        return false;
    };
    if raw.len() != 32 {
        return false;
    }
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&raw[0..8]);
    let ts = u64::from_be_bytes(ts_bytes);
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&raw[8..16]);
    let mac = &raw[16..32];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if now < ts || now - ts > ttl.as_secs() {
        return false;
    }
    let ua_hash = ua_hash(ua);
    let expected = cxid_mac(key, ts, &ip.to_string(), &ua_hash, epoch, &nonce);
    constant_time_eq(mac, &expected)
}

fn cxid_mac(key: &str, ts: u64, ip: &str, ua_hash: &str, epoch: u64, nonce: &[u8; 8]) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(key.as_bytes())
        .unwrap_or_else(|_| HmacSha256::new_from_slice(&[0u8; 32]).expect("hmac"));
    mac.update(b"v1|");
    mac.update(ts.to_string().as_bytes());
    mac.update(b"|");
    mac.update(ip.as_bytes());
    mac.update(b"|");
    mac.update(ua_hash.as_bytes());
    mac.update(b"|");
    mac.update(epoch.to_string().as_bytes());
    mac.update(b"|");
    mac.update(nonce);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn ua_hash(ua: &str) -> String {
    let digest = Sha256::digest(ua.as_bytes());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BeaconCfg, CspPolicyCfg, HasherCfg};
    use xngin_rs::Value;

    fn req(path: &str) -> Request {
        let mut r = Request::default();
        r.fields.insert("uri".into(), Value::Str(path.to_string().into()));
        r
    }

    fn pp(policies: Vec<CspPolicyCfg>) -> PageProtect {
        PageProtect::load(PageProtectCfg {
            enabled: true,
            report_path: "/_csp-report".into(),
            beacon: BeaconCfg {
                enabled: true,
                trust_enabled: true,
                beacon_path: "/_cx-assets".into(),
                beacon_script_path: "/_cx-assets.js".into(),
                backend_ids: vec![],
                trust_ttl_secs: 900,
                trust_absolute_max_secs: 86_400,
                signing_key: "test-signing-key-32bytes-minimum!!".into(),
                cxid_ttl_secs: 120,
            },
            hasher: HasherCfg {
                user_agent: "hasher-ua".into(),
                token: "tok".into(),
                header: "x-corex-internal".into(),
            },
            policies,
            client_hash: crate::config::ClientHashCfg {
                enabled: true,
                query_path: "/_cx-assets/q".into(),
                upload_path: "/_cx-assets/c".into(),
                upload_max_bytes: 1024,
                min_reporters: 3,
                tickets_per_ip_per_hour: 5,
                queries_per_ip_per_hour: 100,
            },
            share_events: false,
        })
    }

    fn pp_mem() -> (PageProtect, Arc<client_hash::mem::MemStore>) {
        let mem = Arc::new(client_hash::mem::MemStore::default());
        let mut p = pp(vec![]);
        p.client_store = Some(ClientHashStore::Memory(mem.clone()));
        (p, mem)
    }

    const UA: &str = "Mozilla/5.0";

    async fn cxid_for(p: &PageProtect, ip: [u8; 4]) -> (String, String) {
        let mut vars = vec![];
        let mut html = with_ip(req("/"), ip[0], ip[1], ip[2], ip[3]);
        html.fields
            .insert("method".into(), Value::Str("GET".into()));
        html.headers.insert("user-agent".into(), vec![UA.into()]);
        p.annotate(&html, &mut vars).await;
        let cxid = vars.iter().find(|(k, _)| k == "cxid").unwrap().1.clone();
        let proof = format!("p1.{}", proof_hash(&cxid));
        (cxid.into_string(), proof)
    }

    async fn report(p: &PageProtect, ip: [u8; 4], url: &str, body: &[u8]) -> Verdict {
        let (cxid, proof) = cxid_for(p, ip).await;
        let mut r = with_ip(req("/_cx-assets/q"), ip[0], ip[1], ip[2], ip[3]);
        r.headers.insert("user-agent".into(), vec![UA.into()]);
        r.body = serde_json::json!({
            "cxid": cxid,
            "proof": proof,
            "items": [{"u": url, "h": client_hash::sha256_hex(body), "n": body.len()}],
        })
        .to_string()
        .into_bytes();
        p.client_hash_intercept(&r).await.unwrap()
    }

    fn want(v: &Verdict) -> Option<String> {
        v.res_set_headers
            .iter()
            .find(|(k, _)| k == client_hash::WANT_HEADER)
            .map(|(_, v)| v.clone())
    }

    fn ack(v: &Verdict) -> Option<String> {
        v.res_set_headers
            .iter()
            .find(|(k, _)| k == client_hash::ACK_HEADER)
            .map(|(_, v)| v.clone())
    }

    fn upload_req(ip: [u8; 4], ticket: &str, body: &[u8]) -> Request {
        let mut r = with_ip(req("/_cx-assets/c"), ip[0], ip[1], ip[2], ip[3]);
        r.headers
            .insert(client_hash::TICKET_HEADER.into(), vec![ticket.to_string().into()]);
        r.body = body.to_vec();
        r
    }

    fn with_ip(mut r: Request, a: u8, b: u8, c: u8, d: u8) -> Request {
        r.fields.insert(
            "src-ip".into(),
            Value::Ipv4(std::net::Ipv4Addr::new(a, b, c, d)),
        );
        r
    }

    #[tokio::test]
    async fn csp_report_captured() {
        let p = pp(vec![]);
        let mut r = req("/_csp-report");
        r.body = b"{\"csp-report\":{}}".to_vec();
        let vars = p.on_request(&r).await.unwrap();
        assert_eq!(vars[0].0, "csp_report");
        assert!(vars[0].1.contains("csp-report"));
    }

    /// Where nothing answers. Reports are answered all the same.
    fn valkey_away() -> Option<Arc<ValkeyClient>> {
        ValkeyClient::from_legacy_url("redis://127.0.0.1:1/0")
    }

    fn event(path: &str, body: &[u8]) -> Request {
        let mut r = with_ip(req(path), 192, 0, 2, 7);
        r.body = body.to_vec();
        r
    }

    #[tokio::test]
    async fn events_go_to_the_api_only_if_it_needs_them_from_here() {
        let p = pp(vec![]).with_valkey(valkey_away());
        p.on_request(&event("/_cx-assets", b"{}")).await.unwrap();
        assert_eq!(p.shared_events_json(), None);

        let mut p = pp(vec![]);
        p.cfg.share_events = true;
        let p = p.with_valkey(valkey_away());
        assert_eq!(p.shared_events_json().unwrap(), serde_json::json!({"sent": 0, "dropped": 0}));
        // Nothing to pass on, or not all of it.
        p.on_request(&event("/_cx-assets", b"")).await.unwrap();
        let mut cut = event("/_cx-assets", b"{");
        cut.body_truncated = true;
        p.on_request(&cut).await.unwrap();
        p.on_request(&event("/_cx-assets", &vec![b'x'; MAX_CAPTURE_BODY_BYTES + 1])).await.unwrap();
        assert_eq!(*p.state.events.second.lock().unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn a_flood_of_events_is_cut_off_and_holds_up_nobody() {
        let mut p = pp(vec![]);
        p.cfg.share_events = true;
        let p = p.with_valkey(valkey_away());
        let started = Instant::now();
        for _ in 0..5_000 {
            let vars = p.on_request(&event("/_csp-report", b"{}")).await.unwrap();
            assert_eq!(vars[0].0, "csp_report");
        }
        // Without waiting for a Valkey that is away.
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());

        let events = SharedEvents::default();
        let passed = |now| (0..1_000).filter(|_| events.has_room(now)).count();
        assert_eq!((passed(7), passed(7), passed(8)), (200, 0, 200));
    }

    /// Opt-in: `POLICY_AGENT_TEST_VALKEY=host:port` of a disposable server.
    #[tokio::test]
    async fn events_wait_in_valkey_for_the_api() {
        let Ok(addr) = std::env::var("POLICY_AGENT_TEST_VALKEY") else { return };
        let valkey = ValkeyClient::from_legacy_url(&format!("redis://{addr}/0"));
        let store = valkey.clone().unwrap();
        store.del(EVENTS_KEY).await;
        // Two agents behind the proxies.
        let agent = || {
            let mut p = pp(vec![]);
            p.cfg.share_events = true;
            p.with_valkey(valkey.clone())
        };
        let (a, b) = (agent(), agent());
        a.on_request(&event("/_cx-assets", b"{\"resources\":[]}")).await.unwrap();
        b.on_request(&event("/_csp-report", b"{\"csp-report\":\"\xff\"}")).await.unwrap();
        let mut stored: Vec<(String, Vec<(String, String)>)> = vec![];
        for _ in 0..200 {
            stored = store.command(redis::cmd("XRANGE").arg(EVENTS_KEY).arg("-").arg("+")).await.unwrap();
            if stored.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut fields: Vec<_> = stored.into_iter().flat_map(|(_, fields)| fields).collect();
        fields.sort();
        // Always valid UTF-8, or the API could not read the stream.
        assert_eq!(fields, [
            ("asset_beacon".to_string(), "{\"resources\":[]}".to_string()),
            ("csp_report".to_string(), "{\"csp-report\":\"\u{fffd}\"}".to_string()),
        ]);
        let ttl: i64 = store.command(redis::cmd("TTL").arg(EVENTS_KEY)).await.unwrap();
        assert!((1..=EVENTS_TTL_SECS as i64).contains(&ttl), "{ttl}");
        store.del(EVENTS_KEY).await;
    }

    #[tokio::test]
    async fn only_the_exact_beacon_script_is_let_through() {
        let mut p = pp(vec![]);
        for path in ["/_cx-assets.js", "/_cx-assets.js?v=39c3dd61"] {
            let r = req(path);
            assert!(p.matches_intercept(&r), "{path}");
            assert_eq!(p.on_request(&r).await, Some(vec![]), "{path}");
        }
        for path in ["/_cx-assets.js/x", "/_cx-assets.json", "/a/_cx-assets.js", "/%5fcx-assets.js", "/?/_cx-assets.js"] {
            let r = req(path);
            assert!(!p.matches_intercept(&r), "{path}");
            assert!(p.on_request(&r).await.is_none(), "{path}");
        }
        // Angie does not serve it then.
        p.cfg.beacon.enabled = false;
        assert!(!p.matches_intercept(&req("/_cx-assets.js")));
        assert!(p.on_request(&req("/_cx-assets.js")).await.is_none());
    }

    #[tokio::test]
    async fn beacon_validates_signed_cxid() {
        let p = pp(vec![]);
        let mut vars = vec![];
        let mut html = with_ip(req("/"), 1, 2, 3, 4);
        html.fields
            .insert("method".into(), Value::Str("GET".into()));
        html.headers
            .insert("accept".into(), vec!["text/html".into()]);
        html.headers
            .insert("user-agent".into(), vec!["Mozilla/5.0".into()]);
        p.annotate(&html, &mut vars).await;
        let cxid = vars.iter().find(|(k, _)| k == "cxid").unwrap().1.clone();
        let proof = format!("p1.{}", proof_hash(&cxid));
        let mut r = with_ip(req("/_cx-assets"), 1, 2, 3, 4);
        r.headers
            .insert("user-agent".into(), vec!["Mozilla/5.0".into()]);
        r.body = format!("{{\"cxid\":\"{cxid}\",\"proof\":\"{proof}\"}}").into_bytes();
        assert!(p.on_request(&r).await.is_some());
        assert!(p.is_trusted(&r));
    }

    #[tokio::test]
    async fn beacon_rejects_wrong_ip() {
        let p = pp(vec![]);
        let mut vars = vec![];
        let mut html = with_ip(req("/"), 1, 2, 3, 4);
        html.fields
            .insert("method".into(), Value::Str("GET".into()));
        html.headers
            .insert("accept".into(), vec!["text/html".into()]);
        html.headers
            .insert("user-agent".into(), vec!["Mozilla/5.0".into()]);
        p.annotate(&html, &mut vars).await;
        let cxid = vars.iter().find(|(k, _)| k == "cxid").unwrap().1.clone();
        let proof = format!("p1.{}", proof_hash(&cxid));
        // Redeem from a different IP — must fail.
        let mut r = with_ip(req("/_cx-assets"), 9, 9, 9, 9);
        r.headers
            .insert("user-agent".into(), vec!["Mozilla/5.0".into()]);
        r.body = format!("{{\"cxid\":\"{cxid}\",\"proof\":\"{proof}\"}}").into_bytes();
        assert!(p.on_request(&r).await.is_some());
        assert!(!p.is_trusted(&r));
    }

    #[tokio::test]
    async fn beacon_rejects_missing_proof() {
        let p = pp(vec![]);
        let mut vars = vec![];
        let mut html = with_ip(req("/"), 1, 2, 3, 4);
        html.fields
            .insert("method".into(), Value::Str("GET".into()));
        html.headers
            .insert("accept".into(), vec!["text/html".into()]);
        p.annotate(&html, &mut vars).await;
        let cxid = vars.iter().find(|(k, _)| k == "cxid").unwrap().1.clone();
        let mut r = with_ip(req("/_cx-assets"), 1, 2, 3, 4);
        r.body = format!("{{\"cxid\":\"{cxid}\"}}").into_bytes();
        assert!(p.on_request(&r).await.is_some());
        assert!(!p.is_trusted(&r));
    }

    #[tokio::test]
    async fn beacon_rejects_unknown_cxid() {
        let p = pp(vec![]);
        let mut r = with_ip(req("/_cx-assets"), 1, 2, 3, 4);
        r.body = b"{\"cxid\":\"nope\",\"proof\":\"p1.0\"}".to_vec();
        assert!(p.on_request(&r).await.is_some());
        assert!(!p.is_trusted(&r));
    }

    #[tokio::test]
    async fn hasher_bypass() {
        let p = pp(vec![]);
        let mut r = req("/anything");
        r.headers
            .insert("user-agent".into(), vec!["hasher-ua".into()]);
        r.headers
            .insert("x-corex-internal".into(), vec!["tok".into()]);
        let vars = p.on_request(&r).await.unwrap();
        assert_eq!(vars[0], ("log_silent".into(), "1".into()));
    }

    #[test]
    fn hasher_empty_token_fails_closed() {
        let mut p = pp(vec![]);
        p.cfg.hasher.token.clear();
        let mut r = req("/");
        r.headers
            .insert("user-agent".into(), vec!["hasher-ua".into()]);
        assert!(!p.is_hasher(&r));
    }

    #[test]
    fn expired_trust_entry_removed_inline_without_deadlock() {
        // Regression: expiry removal previously re-locked the shard while
        // the get_mut guard was still live, deadlocking the worker.
        let p = pp(vec![]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.state
            .insert_trusted_with_ttl(ip, Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(10));
        let r = with_ip(req("/"), 1, 2, 3, 4);
        assert!(!p.is_trusted(&r));
        assert!(p.state.trusted.is_empty());
    }

    #[test]
    fn hydration_never_shortens_newer_local_trust() {
        let p = pp(vec![]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.state
            .insert_trusted_with_ttl(ip, Duration::from_secs(900));
        let full = p.state.trusted.get(&ip).unwrap().deadline;
        p.state
            .insert_trusted_with_ttl(ip, Duration::from_secs(100));
        assert_eq!(p.state.trusted.get(&ip).unwrap().deadline, full);
        p.state
            .insert_trusted_with_ttl(ip, Duration::from_secs(1200));
        assert!(p.state.trusted.get(&ip).unwrap().deadline > full);
    }

    #[test]
    fn trusted_hit_renews_central_estimate_in_dense_traffic() {
        let p = pp(vec![]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.state
            .insert_trusted_with_ttl(ip, Duration::from_secs(900));
        let before = p.state.trusted.get(&ip).unwrap().central_est;
        if let Some(mut e) = p.state.trusted.get_mut(&ip) {
            e.central_est = Instant::now() + Duration::from_secs(100);
        }
        let r = with_ip(req("/"), 1, 2, 3, 4);
        assert!(p.is_trusted(&r));
        let after = p.state.trusted.get(&ip).unwrap().central_est;
        assert!(after > before);
        let deadline = p.state.trusted.get(&ip).unwrap().deadline;
        assert_eq!(after, deadline);
    }

    #[test]
    fn trusted_hit_skips_central_renewal_when_covered() {
        let p = pp(vec![]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.state
            .insert_trusted_with_ttl(ip, Duration::from_secs(900));
        let est = p.state.trusted.get(&ip).unwrap().central_est;
        let r = with_ip(req("/"), 1, 2, 3, 4);
        assert!(p.is_trusted(&r));
        assert_eq!(p.state.trusted.get(&ip).unwrap().central_est, est);
    }

    #[test]
    fn absolute_max_age_expires_sliding_trust() {
        let mut p = pp(vec![]);
        p.cfg.beacon.trust_absolute_max_secs = 1;
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.state
            .insert_trusted_with_ttl(ip, Duration::from_secs(900));
        // Backdate granted_at past absolute max.
        if let Some(mut e) = p.state.trusted.get_mut(&ip) {
            e.granted_at = Instant::now() - Duration::from_secs(2);
        }
        let r = with_ip(req("/"), 1, 2, 3, 4);
        assert!(!p.is_trusted(&r));
        assert!(p.state.trusted.is_empty());
    }

    #[tokio::test]
    async fn annotate_skips_json_api_clients() {
        let p = pp(vec![]);
        let mut vars = vec![];
        let mut r = with_ip(req("/api"), 1, 2, 3, 4);
        r.fields.insert("method".into(), Value::Str("GET".into()));
        r.headers
            .insert("accept".into(), vec!["application/json".into()]);
        p.annotate(&r, &mut vars).await;
        assert!(vars.iter().all(|(k, _)| k != "cxid"));
    }

    #[tokio::test]
    async fn clear_invalidates_outstanding_cxids() {
        let p = pp(vec![]);
        let mut vars = vec![];
        let mut html = with_ip(req("/"), 1, 2, 3, 4);
        html.fields
            .insert("method".into(), Value::Str("GET".into()));
        html.headers
            .insert("accept".into(), vec!["text/html".into()]);
        html.headers
            .insert("user-agent".into(), vec!["Mozilla/5.0".into()]);
        p.annotate(&html, &mut vars).await;
        let cxid = vars.iter().find(|(k, _)| k == "cxid").unwrap().1.clone();
        let proof = format!("p1.{}", proof_hash(&cxid));
        p.clear_trusted();
        let mut r = with_ip(req("/_cx-assets"), 1, 2, 3, 4);
        r.headers
            .insert("user-agent".into(), vec!["Mozilla/5.0".into()]);
        r.body = format!("{{\"cxid\":\"{cxid}\",\"proof\":\"{proof}\"}}").into_bytes();
        assert!(p.on_request(&r).await.is_some());
        assert!(
            !p.is_trusted(&r),
            "cleared epoch must reject pre-clear cxids"
        );
    }

    #[test]
    fn seed_preserves_granted_age() {
        let p = pp(vec![]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.seed_trusted_entries(&[(ip, Duration::from_secs(900), Some(Duration::from_secs(500)))]);
        let age = p.state.trusted.get(&ip).unwrap().granted_at;
        // granted_at should be ~500s in the past, not "now".
        assert!(Instant::now().duration_since(age) >= Duration::from_secs(400));
    }

    #[test]
    fn truncate_capture_respects_utf8_boundaries() {
        let s = "a".to_string() + &"€".repeat(MAX_CAPTURE_BODY_BYTES); // euro is 3 bytes
        let out = truncate_capture(&s);
        assert!(out.len() <= MAX_CAPTURE_BODY_BYTES);
        assert!(out.is_char_boundary(out.len()));
    }

    #[tokio::test]
    async fn client_hash_wants_only_after_distinct_networks_corroborate() {
        let (p, mem) = pp_mem();
        let url = "https://cdn.example/lib.js";
        let body = b"console.log(1)";
        assert!(want(&report(&p, [203, 0, 113, 1], url, body).await).is_none());
        // Same /24 does not add a reporter.
        assert!(want(&report(&p, [203, 0, 113, 2], url, body).await).is_none());
        assert!(want(&report(&p, [198, 51, 100, 1], url, body).await).is_none());
        let v = report(&p, [192, 0, 2, 1], url, body).await;
        let ticket = want(&v).expect("third network earns a ticket");
        assert!(ticket.starts_with(&client_hash::sha256_hex(body)));
        // The claim is held: another network gets no second ticket.
        assert!(want(&report(&p, [100, 64, 0, 1], url, body).await).is_none());

        let v = p
            .client_hash_intercept(&upload_req([192, 0, 2, 1], &ticket, body))
            .await
            .unwrap();
        assert_eq!(v.action, "allow");
        assert!(mem
            .staged
            .lock()
            .unwrap()
            .contains_key(&client_hash::sha256_hex(body)));
    }

    #[tokio::test]
    async fn client_hash_acks_recorded_items_and_drops_past_caps() {
        let mem = Arc::new(client_hash::mem::MemStore {
            max_pairs: 1,
            ..Default::default()
        });
        let mut p = pp(vec![]);
        p.client_store = Some(ClientHashStore::Memory(mem.clone()));
        let v = report(&p, [203, 0, 113, 1], "https://a.example/one.js", b"one").await;
        assert_eq!(ack(&v).as_deref(), Some("1"));
        // A known pair keeps being accepted once the cap is reached...
        let v = report(&p, [198, 51, 100, 1], "https://a.example/one.js", b"one").await;
        assert_eq!(ack(&v).as_deref(), Some("1"));
        // ...but a new one is dropped and not acknowledged.
        let v = report(&p, [198, 51, 100, 1], "https://a.example/two.js", b"two").await;
        assert_eq!(ack(&v).as_deref(), Some("0"));
        assert_eq!(mem.reporters.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn client_hash_wants_only_inventoried_urls() {
        let (p, mem) = pp_mem();
        *mem.inventory.lock().unwrap() = Some(Default::default());
        let url = "https://cdn.example/lib.js";
        let body = b"inv";
        for ip in [[203, 0, 113, 1], [198, 51, 100, 1], [192, 0, 2, 1]] {
            assert!(want(&report(&p, ip, url, body).await).is_none());
        }
        mem.inventory
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .insert(client_hash::url_key(url));
        assert!(want(&report(&p, [100, 64, 0, 1], url, body).await).is_some());
    }

    async fn corroborate(p: &PageProtect, url: &str, body: &[u8]) {
        for ip in [[1, 1, 1, 1], [2, 2, 2, 2]] {
            assert!(want(&report(p, ip, url, body).await).is_none());
        }
    }

    #[tokio::test]
    async fn client_hash_ticket_quota_is_per_network() {
        let (mut p, _mem) = pp_mem();
        p.cfg.client_hash.tickets_per_ip_per_hour = 1;
        corroborate(&p, "https://a.example/a.js", b"a").await;
        corroborate(&p, "https://a.example/b.js", b"b").await;
        assert!(
            want(&report(&p, [203, 0, 113, 1], "https://a.example/a.js", b"a").await).is_some()
        );
        // Another address in the same /24 shares the network's quota.
        assert!(
            want(&report(&p, [203, 0, 113, 2], "https://a.example/b.js", b"b").await).is_none()
        );
        assert!(want(&report(&p, [192, 0, 2, 1], "https://a.example/b.js", b"b").await).is_some());
    }

    #[tokio::test]
    async fn client_hash_global_ticket_cap() {
        let mem = Arc::new(client_hash::mem::MemStore {
            max_global_tickets: 1,
            ..Default::default()
        });
        let mut p = pp(vec![]);
        p.client_store = Some(ClientHashStore::Memory(mem.clone()));
        corroborate(&p, "https://a.example/a.js", b"a").await;
        corroborate(&p, "https://a.example/b.js", b"b").await;
        assert!(
            want(&report(&p, [203, 0, 113, 1], "https://a.example/a.js", b"a").await).is_some()
        );
        assert!(want(&report(&p, [192, 0, 2, 1], "https://a.example/b.js", b"b").await).is_none());
    }

    #[tokio::test]
    async fn client_hash_upload_respects_staged_byte_budget() {
        let mem = Arc::new(client_hash::mem::MemStore {
            max_staged_bytes: 8,
            ..Default::default()
        });
        let mut p = pp(vec![]);
        p.client_store = Some(ClientHashStore::Memory(mem.clone()));
        let ip = [10, 0, 0, 1];
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let upload = |body: &'static [u8]| {
            let grant = (
                client_hash::sha256_hex(body),
                client_hash::url_key("https://a/x.js"),
                body.len() as u64,
            );
            let t = client_hash::mint_ticket(
                &p.cfg.beacon.signing_key,
                &grant,
                src,
                client_hash::now_secs(),
            );
            upload_req(ip, &t, body)
        };
        let v = p.client_hash_intercept(&upload(b"12345")).await.unwrap();
        assert_eq!(v.action, "allow");
        let v = p.client_hash_intercept(&upload(b"67890")).await.unwrap();
        assert_eq!(v.status, Some(503), "budget would be exceeded");
        assert_eq!(mem.staged.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn client_hash_known_or_oversized_never_wanted() {
        let (p, mem) = pp_mem();
        let body = b"known";
        mem.known
            .lock()
            .unwrap()
            .insert(client_hash::sha256_hex(body));
        let big = vec![b'x'; 2048];
        for ip in [[1, 1, 1, 1], [2, 2, 2, 2], [3, 3, 3, 3], [4, 4, 4, 4]] {
            assert!(want(&report(&p, ip, "https://a.example/k.js", body).await).is_none());
            assert!(want(&report(&p, ip, "https://a.example/big.js", &big).await).is_none());
        }
    }

    #[tokio::test]
    async fn client_hash_rejects_unverified_reports() {
        let (p, mem) = pp_mem();
        let mut r = with_ip(req("/_cx-assets/q"), 1, 2, 3, 4);
        r.headers.insert("user-agent".into(), vec![UA.into()]);
        r.body = serde_json::json!({
            "cxid": "v1.forged",
            "proof": "p1.0",
            "items": [{"u": "https://a.example/x.js", "h": "a".repeat(64), "n": 3}],
        })
        .to_string()
        .into_bytes();
        let v = p.client_hash_intercept(&r).await.unwrap();
        assert_eq!(v.action, "allow");
        assert!(want(&v).is_none());
        assert!(ack(&v).is_none(), "unrecorded reports are not acknowledged");
        assert!(
            mem.reporters.lock().unwrap().is_empty(),
            "forged cxid must not count"
        );

        r.body = b"not json".to_vec();
        assert_eq!(p.client_hash_intercept(&r).await.unwrap().status, Some(400));
    }

    #[tokio::test]
    async fn client_hash_upload_enforces_ticket_hash_size_and_ip() {
        let (p, mem) = pp_mem();
        let body = b"payload-bytes";
        let grant = (
            client_hash::sha256_hex(body),
            client_hash::url_key("https://a/x.js"),
            body.len() as u64,
        );
        let ip = [10, 0, 0, 1];
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let ticket = client_hash::mint_ticket(
            &p.cfg.beacon.signing_key,
            &grant,
            src,
            client_hash::now_secs(),
        );
        let status = |v: Verdict| v.status;

        let v = p
            .client_hash_intercept(&upload_req([10, 0, 0, 2], &ticket, body))
            .await
            .unwrap();
        assert_eq!(status(v), Some(403), "ticket is IP-bound");
        let v = p
            .client_hash_intercept(&upload_req(ip, &ticket, b"payload-bytez"))
            .await
            .unwrap();
        assert_eq!(status(v), Some(400), "body must match the hash");
        let v = p
            .client_hash_intercept(&upload_req(ip, &ticket, b"short"))
            .await
            .unwrap();
        assert_eq!(status(v), Some(413), "body must match the size");
        let v = p
            .client_hash_intercept(&upload_req(ip, "garbage", body))
            .await
            .unwrap();
        assert_eq!(status(v), Some(403));
        assert!(mem.staged.lock().unwrap().is_empty());

        let v = p
            .client_hash_intercept(&upload_req(ip, &ticket, body))
            .await
            .unwrap();
        assert_eq!(v.action, "allow");
        assert_eq!(mem.staged.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn client_hash_fails_closed_without_store_or_trust() {
        let mut p = pp(vec![]);
        let r = upload_req([1, 1, 1, 1], "t", b"x");
        assert_eq!(p.client_hash_intercept(&r).await.unwrap().status, Some(403));
        p.cfg.beacon.trust_enabled = false;
        assert!(p.client_hash_intercept(&r).await.is_none());
        assert!(!p.matches_intercept(&r));
    }

    #[test]
    fn csp_header_by_backend() {
        let p = pp(vec![CspPolicyCfg {
            name: "t".into(),
            header: "Content-Security-Policy".into(),
            value: "default-src 'none'".into(),
            value_beacon: Some("default-src 'self'".into()),
            backend_ids: vec![],
            sample_rate: 100,
        }]);
        let mut r = req("/");
        r.fields.insert(
            "vars".into(),
            Value::Kvl(vec![("backend_id".into(), Value::Str("7".into()))]),
        );
        let mut v = Verdict::allow();
        p.on_response(&r, &mut v);
        assert_eq!(
            v.res_set_headers[0],
            (
                "Content-Security-Policy".to_string(),
                "default-src 'self'".to_string()
            )
        );
        // Of header rules in HAProxy, whose variable starts with a comma for "add".
        for (name, sent) in [("csp", "default-src 'self', img-src 'none'"), ("csp_report_only", "default-src 'self'")] {
            let vars = [("backend_id", "7"), (name, ", img-src 'none'")];
            r.fields.insert("vars".into(), Value::Kvl(vars.map(|(k, v)| (k.into(), Value::Str(v.into()))).to_vec()));
            let mut v = Verdict::allow();
            p.on_response(&r, &mut v);
            assert_eq!(v.res_set_headers[0].1, sent);
        }
    }
}
