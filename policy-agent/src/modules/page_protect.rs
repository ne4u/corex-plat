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
//! - `x-set-csp*` response headers → `res-hdr-set` on the response verdict.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use xngin_rs::{Request, Verdict};

use super::rules;
use crate::config::PageProtectCfg;
use crate::modules::state::SharedState;

type HmacSha256 = Hmac<Sha256>;

/// Soft cap on the trusted-IP map. Excess inserts are refused until sweep.
const MAX_TRUSTED: usize = 100_000;
/// Default absolute ceiling on trust age (sliding TTL cannot extend past).
const DEFAULT_TRUST_ABSOLUTE_MAX_SECS: u64 = 86_400;
/// Default signed-cxid validity window.
const DEFAULT_CXID_TTL_SECS: u64 = 120;
/// Cap body vars written into access logs / sampler fields.
const MAX_CAPTURE_BODY_BYTES: usize = 16_384;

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
        Self { cfg, state, shared }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn trust_enabled(&self) -> bool {
        self.cfg.enabled && self.cfg.beacon.trust_enabled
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
        if rules::header_last(req, "user-agent").as_deref() != Some(h.user_agent.as_str()) {
            return false;
        }
        let presented = rules::header_last(req, &h.header.to_lowercase());
        presented
            .as_deref()
            .is_some_and(|t| constant_time_eq(t.as_bytes(), h.token.as_bytes()))
    }

    /// Early request intercepts — mirrors the HAProxy http-request order:
    /// hasher → csp_report → beacon path.
    pub async fn on_request(&self, req: &Request) -> Option<Vec<(String, String)>> {
        if !self.cfg.enabled {
            return None;
        }
        if self.is_hasher(req) {
            return Some(vec![("log_silent".into(), "1".into())]);
        }
        let path = rules::uri_path(req).unwrap_or_default();
        if !self.cfg.report_path.is_empty() && path == self.cfg.report_path {
            return Some(vec![(
                "csp_report".into(),
                truncate_capture(&String::from_utf8_lossy(&req.body)),
            )]);
        }
        if self.cfg.beacon.enabled
            && !self.cfg.beacon.beacon_path.is_empty()
            && path == self.cfg.beacon.beacon_path
        {
            let body = String::from_utf8_lossy(&req.body).into_owned();
            let vars = vec![("asset_beacon".into(), truncate_capture(&body))];
            if self.cfg.beacon.trust_enabled {
                if let (Some(cxid), Some(proof)) = (body_field(&body, "cxid"), body_field(&body, "proof"))
                {
                    if let Some(src) = rules::src_ip(req) {
                        let ua = rules::header_last(req, "user-agent").unwrap_or_default();
                        if self.verify_cxid(&cxid, &proof, src, &ua) {
                            let ttl = self.trust_ttl();
                            self.state.insert_trusted_with_ttl(src, ttl);
                            if let Some(shared) = &self.shared {
                                shared.publish_trust_ip(src, ttl).await;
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
        (!self.cfg.report_path.is_empty() && path == self.cfg.report_path)
            || (self.cfg.beacon.enabled
                && !self.cfg.beacon.beacon_path.is_empty()
                && path == self.cfg.beacon.beacon_path)
    }

    /// Per-request annotation — mints a signed, IP-bound cxid for HTML
    /// document GETs only (stateless; no DashMap growth).
    pub async fn annotate(&self, req: &Request, vars: &mut Vec<(String, String)>) {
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
            &ua,
            self.state.trust_epoch(),
            self.cxid_ttl(),
        );
        vars.push(("cxid".into(), cxid));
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
            v.res_set_headers
                .push((p.header.clone(), value.to_string()));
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
                let age = now.saturating_duration_since(e.value().granted_at).as_secs();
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
        let mapped: Vec<_> = entries
            .iter()
            .map(|(ip, ttl)| (*ip, *ttl, None))
            .collect();
        self.seed_trusted_entries(&mapped)
    }

    /// Restore trusted IPs with remaining TTL and optional granted age so
    /// absolute max age survives Valkey re-seed.
    pub fn seed_trusted_entries(
        &self,
        entries: &[(IpAddr, Duration, Option<Duration>)],
    ) -> usize {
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

fn cxid_mac(
    key: &str,
    ts: u64,
    ip: &str,
    ua_hash: &str,
    epoch: u64,
    nonce: &[u8; 8],
) -> [u8; 16] {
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BeaconCfg, CspPolicyCfg, HasherCfg};
    use xngin_rs::Value;

    fn req(path: &str) -> Request {
        let mut r = Request::default();
        r.fields.insert("uri".into(), Value::Str(path.into()));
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
        })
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
        assert_eq!(vars[0], ("log_silent".to_string(), "1".to_string()));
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
        p.state.insert_trusted_with_ttl(ip, Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(10));
        let r = with_ip(req("/"), 1, 2, 3, 4);
        assert!(!p.is_trusted(&r));
        assert!(p.state.trusted.is_empty());
    }

    #[test]
    fn hydration_never_shortens_newer_local_trust() {
        let p = pp(vec![]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.state.insert_trusted_with_ttl(ip, Duration::from_secs(900));
        let full = p.state.trusted.get(&ip).unwrap().deadline;
        p.state.insert_trusted_with_ttl(ip, Duration::from_secs(100));
        assert_eq!(p.state.trusted.get(&ip).unwrap().deadline, full);
        p.state.insert_trusted_with_ttl(ip, Duration::from_secs(1200));
        assert!(p.state.trusted.get(&ip).unwrap().deadline > full);
    }

    #[test]
    fn trusted_hit_renews_central_estimate_in_dense_traffic() {
        let p = pp(vec![]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.state.insert_trusted_with_ttl(ip, Duration::from_secs(900));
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
        p.state.insert_trusted_with_ttl(ip, Duration::from_secs(900));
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
        p.state.insert_trusted_with_ttl(ip, Duration::from_secs(900));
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
        r.fields
            .insert("method".into(), Value::Str("GET".into()));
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
        assert!(!p.is_trusted(&r), "cleared epoch must reject pre-clear cxids");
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
    }
}
