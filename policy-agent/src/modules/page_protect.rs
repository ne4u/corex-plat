//! Page Protect — CSP policies, asset-beacon trust, hasher bypass.
//!
//! HAProxy emit parity (bc+pp.beacon_trust / http-request csp_report):
//! - `is_pp_hasher` → silent-allow: internal hasher fetches bypass every
//!   security stage and log with `log_silent` (nginx `access_log if=`).
//! - `is_csp_report` → request body captured into `vars.csp_report` →
//!   `$xngin_csp_report` in the JSON log (the sampler reads it there);
//!   nginx serves the 204 via `location = <report_path> { return 204; }`.
//! - `is_beacon_path` → `vars.asset_beacon` = body; when beacon-trust is
//!   on, `json_query('$.cxid')` is validated against the generated-cxid
//!   set and the source IP joins the trusted set (sliding TTL).
//! - `uuid`-per-request → `vars.cxid` → `$xngin_cxid` reaches the
//!   Server-Timing metric and the JSON log.
//! - `x-set-csp*` response headers → `res-hdr-set` on the response
//!   verdict, per-backend with `rand(100) lt sample` gating.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use xngin_rs::{Request, Verdict};

use super::rules;
use crate::config::PageProtectCfg;

/// `table cxid_table` expire — a generated cxid must be echoed by a
/// beacon POST within this window. Sliding trust TTL comes from cfg.
const CXID_TTL: Duration = Duration::from_secs(300);

/// Agent-owned Page Protect runtime tables so bundle reloads don't wipe
/// validated beacon trust or in-flight cxids.
#[derive(Default)]
pub struct PageProtectState {
    /// Generated cxids awaiting beacon validation (`cxid_table` parity).
    cxids: DashMap<String, Instant>,
    /// Validated source IPs (`beacon_trust_table` parity — `type ip`,
    /// sliding TTL refreshed on every request).
    trusted: DashMap<IpAddr, Instant>,
}

pub struct PageProtect {
    cfg: PageProtectCfg,
    state: Arc<PageProtectState>,
}

impl PageProtect {
    pub fn load(cfg: PageProtectCfg) -> Self {
        Self::load_with_state(cfg, Arc::new(PageProtectState::default()))
    }

    pub fn load_with_state(cfg: PageProtectCfg, state: Arc<PageProtectState>) -> Self {
        Self { cfg, state }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    /// `is_pp_hasher` — the local hash-checker fetches URLs itself and
    /// must not trip security rules or pollute the logs.
    pub fn is_hasher(&self, req: &Request) -> bool {
        let h = &self.cfg.hasher;
        if h.user_agent.is_empty() {
            return false;
        }
        if rules::header_last(req, "user-agent").as_deref() != Some(h.user_agent.as_str()) {
            return false;
        }
        // token empty → UA alone identifies the hasher (the backend never
        // emits the bypass without a token, but keep parity with the
        // hasher-token ACL which was only attached when set).
        h.token.is_empty()
            || rules::header_last(req, &h.header.to_lowercase()).as_deref()
                == Some(h.token.as_str())
    }

    /// Early request intercepts — mirrors the HAProxy http-request order:
    /// hasher → csp_report → beacon path. Returns the verdict vars to
    /// attach when the request is handled (`None` → continue pipeline).
    /// All three end in an implicit allow: nginx owns the 204/200 for
    /// report/beacon/script paths, and the hasher must pass everything.
    pub fn on_request(&self, req: &Request) -> Option<Vec<(String, String)>> {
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
                String::from_utf8_lossy(&req.body).into_owned(),
            )]);
        }
        if self.cfg.beacon.enabled
            && !self.cfg.beacon.beacon_path.is_empty()
            && path == self.cfg.beacon.beacon_path
        {
            let body = String::from_utf8_lossy(&req.body).into_owned();
            let vars = vec![("asset_beacon".into(), body.clone())];
            if self.cfg.beacon.trust_enabled {
                // `json_query('$.cxid')` + `table_http_req_cnt(cxid_table)`
                if let Some(cxid) = body_cxid(&body) {
                    if let Some(ts) = self.state.cxids.get(&cxid) {
                        if ts.elapsed() < CXID_TTL {
                            drop(ts);
                            self.state.cxids.remove(&cxid);
                            if let Some(src) = rules::src_ip(req) {
                                self.state.trusted.insert(src, Instant::now());
                            }
                        }
                    }
                }
            }
            return Some(vars);
        }
        None
    }

    /// True if this request matches one of the Page Protect intercepts
    /// (hasher bypass, CSP report endpoint, or beacon endpoint).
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

    /// Per-request annotation — `bc+pp.beacon_trust` parity. Generates a
    /// fresh cxid (uuid) into `vars`, and refreshes the sliding trust
    /// TTL for already-trusted sources.
    pub fn annotate(&self, _req: &Request, vars: &mut Vec<(String, String)>) {
        if !self.cfg.enabled || !self.cfg.beacon.trust_enabled {
            return;
        }
        let cxid = new_cxid();
        self.state.cxids.insert(cxid.clone(), Instant::now());
        vars.push(("cxid".into(), cxid));
    }

    /// `table_http_req_cnt(beacon_trust_table) gt 0` — sliding window:
    /// a trusted hit refreshes its expiry on every request.
    pub fn is_trusted(&self, req: &Request) -> bool {
        if !self.cfg.enabled || !self.cfg.beacon.trust_enabled {
            return false;
        }
        let Some(src) = rules::src_ip(req) else {
            return false;
        };
        let ttl = Duration::from_secs(self.cfg.beacon.trust_ttl_secs.max(1));
        match self.state.trusted.get_mut(&src) {
            Some(mut ts) if ts.elapsed() < ttl => {
                *ts = Instant::now(); // refresh — sliding TTL parity
                true
            }
            Some(_) => {
                self.state.trusted.remove(&src);
                false
            }
            None => false,
        }
    }

    /// Response phase — `x-set-csp*` parity. `backend_id` is the
    /// `xngin_var backend_id` the location set (None = unknown backend,
    /// which matches policies scoped to [] but NOT backend-scoped ones —
    /// same as `x-set-csp*` headers only firing inside their backend).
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
            // `rand(100) lt <sample>` per request.
            let roll: u32 = rand::random::<u32>() % 100;
            if roll >= u32::from(p.sample_rate.max(1)) {
                continue;
            }
            let value = match backend_id {
                Some(b) if self.cfg.beacon.enabled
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

    /// Debug-API snapshot — (trusted ips with remaining TTL, live cxids).
    pub fn snapshot(&self) -> (Vec<(IpAddr, u64)>, usize) {
        let ttl = Duration::from_secs(self.cfg.beacon.trust_ttl_secs.max(1));
        let now = Instant::now();
        let ips = self
            .state
            .trusted
            .iter()
            .filter_map(|e| {
                let rem = ttl.checked_sub(now.duration_since(*e.value()))?;
                Some((*e.key(), rem.as_secs()))
            })
            .collect();
        (ips, self.state.cxids.len())
    }

    /// Drop the trusted-IP set (zones-viewer `clear` parity).
    pub fn clear_trusted(&self) {
        self.state.trusted.clear();
    }

    /// Restore trusted IPs after an agent restart — the Valkey snapshot
    /// `beacon_trust_persist` exports periodically. Each entry starts a
    /// fresh sliding TTL, same as a beacon-verified insert.
    pub fn seed_trusted(&self, ips: &[IpAddr]) -> usize {
        for ip in ips {
            self.state.trusted.insert(*ip, Instant::now());
        }
        ips.len()
    }

    /// Drop expired cxids and expired trusted IPs (called from periodic maintenance).
    pub fn sweep(&self) {
        let now = Instant::now();
        self.state
            .cxids
            .retain(|_, ts| now.duration_since(*ts) < CXID_TTL);
        let ttl = Duration::from_secs(self.cfg.beacon.trust_ttl_secs.max(1));
        self.state
            .trusted
            .retain(|_, ts| now.duration_since(*ts) < ttl);
    }
}

/// `json_query('$.cxid')` on the beacon POST body.
fn body_cxid(body: &str) -> Option<String> {
    let j: serde_json::Value = serde_json::from_str(body).ok()?;
    j.get("cxid")?.as_str().map(|s| s.to_string())
}

/// `uuid` sample parity — a v4-format UUID.
fn new_cxid() -> String {
    let mut b = rand::random::<[u8; 16]>();
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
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
            },
            hasher: HasherCfg {
                user_agent: "hasher-ua".into(),
                token: "tok".into(),
                header: "x-corex-internal".into(),
            },
            policies,
        })
    }

    #[test]
    fn csp_report_captured() {
        let p = pp(vec![]);
        let mut r = req("/_csp-report");
        r.body = b"{\"csp-report\":{}}".to_vec();
        let vars = p.on_request(&r).unwrap();
        assert_eq!(vars[0].0, "csp_report");
        assert!(vars[0].1.contains("csp-report"));
    }

    #[test]
    fn beacon_validates_cxid() {
        let p = pp(vec![]);
        let mut vars = vec![];
        // annotate generates a cxid — grab it, then beacon-post it back.
        p.annotate(&req("/"), &mut vars);
        let cxid = vars.iter().find(|(k, _)| k == "cxid").unwrap().1.clone();
        let mut r = req("/_cx-assets");
        r.fields
            .insert("src-ip".into(), Value::Ipv4(std::net::Ipv4Addr::new(1, 2, 3, 4)));
        r.body = format!("{{\"cxid\":\"{cxid}\"}}").into_bytes();
        assert!(p.on_request(&r).is_some());
        assert!(p.is_trusted(&r));
    }

    #[test]
    fn beacon_rejects_unknown_cxid() {
        let p = pp(vec![]);
        let mut r = req("/_cx-assets");
        r.fields
            .insert("src-ip".into(), Value::Ipv4(std::net::Ipv4Addr::new(1, 2, 3, 4)));
        r.body = b"{\"cxid\":\"nope\"}".to_vec();
        assert!(p.on_request(&r).is_some());
        assert!(!p.is_trusted(&r));
    }

    #[test]
    fn hasher_bypass() {
        let p = pp(vec![]);
        let mut r = req("/anything");
        r.headers
            .insert("user-agent".into(), vec!["hasher-ua".into()]);
        r.headers
            .insert("x-corex-internal".into(), vec!["tok".into()]);
        let vars = p.on_request(&r).unwrap();
        assert_eq!(vars[0], ("log_silent".to_string(), "1".to_string()));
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
            ("Content-Security-Policy".to_string(), "default-src 'self'".to_string())
        );
    }
}
