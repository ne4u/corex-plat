//! CrowdSec LAPI decision cache + optional CTI reputation scoring.
//!
//! Decisions are **signals** for risk/security rules (`crowdsec.*` fields).
//! This module never writes BanTables or pushes CONTROL bans.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use serde::Deserialize;
use serde_json::json;
use tracing::{debug, warn};

use crate::config::CrowdsecCfg;

const CTI_SMOKE_BASE: &str = "https://cti.api.crowdsec.net/v2/smoke/";

#[derive(Debug, Clone)]
pub struct CrowdsecHit {
    pub matched: bool,
    pub decision: String,
    pub scenario: String,
    pub origin: String,
    pub score: i64,
    pub score_source: String,
}

impl CrowdsecHit {
    pub fn none() -> Self {
        Self {
            matched: false,
            decision: String::new(),
            scenario: String::new(),
            origin: String::new(),
            score: 0,
            score_source: "none".into(),
        }
    }
}

#[derive(Debug, Clone)]
struct DecisionEntry {
    id: i64,
    scope: String,
    value: String,
    decision_type: String,
    scenario: String,
    origin: String,
    expires_at: Instant,
    /// Parsed CIDR for range scope.
    net: Option<IpNet>,
}

#[derive(Debug, Clone)]
struct CtiCacheEntry {
    score: i64,
    expires_at: Instant,
}

struct CrowdsecState {
    cfg: CrowdsecCfg,
    decisions: HashMap<i64, DecisionEntry>,
    cti_cache: HashMap<IpAddr, CtiCacheEntry>,
    last_success_at: Option<u64>,
    last_error: Option<String>,
    cti_last_error: Option<String>,
    startup_done: bool,
}

pub struct CrowdsecEngine {
    inner: RwLock<CrowdsecState>,
    /// Generation bump aborts the previous poller on reconfigure.
    generation: Mutex<u64>,
    poller_running: AtomicBool,
    http: reqwest::Client,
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
            inner: RwLock::new(CrowdsecState {
                cfg: CrowdsecCfg::default(),
                decisions: HashMap::new(),
                cti_cache: HashMap::new(),
                last_success_at: None,
                last_error: None,
                cti_last_error: None,
                startup_done: false,
            }),
            generation: Mutex::new(0),
            poller_running: AtomicBool::new(false),
            http,
        }
    }

    /// Apply bundle config and (re)start the LAPI poller when enabled.
    pub fn reconfigure(self: &Arc<Self>, cfg: &CrowdsecCfg) {
        {
            let mut st = self.inner.write().unwrap();
            let enabled_changed = st.cfg.enabled != cfg.enabled
                || st.cfg.lapi_url != cfg.lapi_url
                || st.cfg.api_key != cfg.api_key;
            let scopes_changed = st.cfg.scopes != cfg.scopes;
            st.cfg = cfg.clone();
            if !cfg.enabled {
                st.decisions.clear();
                st.startup_done = false;
                st.last_error = None;
            } else if enabled_changed || scopes_changed {
                // Scope changes need a full resync: incremental polls
                // cannot resurrect decisions previously filtered out,
                // and excluded scopes must leave the cache immediately.
                st.decisions.clear();
                st.startup_done = false;
            }
        }
        let mut gen = self.generation.lock().unwrap();
        *gen += 1;
        let my_gen = *gen;
        drop(gen);

        if !cfg.enabled || cfg.lapi_url.is_empty() || cfg.api_key.is_empty() {
            self.poller_running.store(false, Ordering::SeqCst);
            return;
        }

        let engine = Arc::clone(self);
        self.poller_running.store(true, Ordering::SeqCst);
        tokio::spawn(async move {
            engine.poll_loop(my_gen).await;
        });
    }

    async fn poll_loop(self: Arc<Self>, my_gen: u64) {
        loop {
            {
                let g = *self.generation.lock().unwrap();
                if g != my_gen {
                    return;
                }
            }
            if let Err(e) = self.poll_once().await {
                warn!("crowdsec LAPI poll failed: {e}");
                if let Ok(mut st) = self.inner.write() {
                    st.last_error = Some(e);
                }
            }
            let interval = {
                let st = self.inner.read().unwrap();
                Duration::from_secs(st.cfg.poll_interval_secs.max(2))
            };
            tokio::time::sleep(interval).await;
        }
    }

    async fn poll_once(&self) -> Result<(), String> {
        let (url, key, verify, scopes) = {
            let st = self.inner.read().unwrap();
            (
                st.cfg.lapi_url.clone(),
                st.cfg.api_key.clone(),
                st.cfg.tls_verify,
                st.cfg.scopes.clone(),
            )
        };
        let base = url.trim_end_matches('/');
        // Always request a full snapshot. CrowdSec advances one stream
        // cursor per bouncer key; HA replicas sharing a key would each
        // see different deltas and diverge. startup=true is idempotent
        // and keeps every replica's map complete.
        let endpoint = format!("{base}/v1/decisions/stream?startup=true");

        let client = if verify {
            self.http.clone()
        } else {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .danger_accept_invalid_certs(true)
                .build()
                .map_err(|e| e.to_string())?
        };

        let resp = client
            .get(&endpoint)
            .header("X-Api-Key", &key)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("LAPI HTTP {}", resp.status()));
        }
        let body: StreamBody = resp.json().await.map_err(|e| e.to_string())?;
        let mut st = self.inner.write().unwrap();
        // Full snapshot replaces local state so filtered-out scopes and
        // decisions deleted while we were mid-flight cannot linger.
        let mut next = HashMap::new();
        for d in body.new.unwrap_or_default() {
            let scope = d.scope.to_lowercase();
            if !scopes.iter().any(|s| s == &scope) {
                continue;
            }
            let ttl = parse_duration(&d.duration).unwrap_or(Duration::from_secs(3600));
            let net = if scope == "range" {
                d.value.parse::<IpNet>().ok()
            } else {
                None
            };
            next.insert(
                d.id,
                DecisionEntry {
                    id: d.id,
                    scope: scope.clone(),
                    value: d.value,
                    decision_type: d.dtype.to_lowercase(),
                    scenario: d.scenario.unwrap_or_default(),
                    origin: d.origin.unwrap_or_default(),
                    expires_at: Instant::now() + ttl,
                    net,
                },
            );
        }
        st.decisions = next;
        st.startup_done = true;
        st.last_success_at = Some(unix_now());
        st.last_error = None;
        // Opportunistic expiry prune.
        let now = Instant::now();
        st.decisions.retain(|_, e| e.expires_at > now);
        st.cti_cache.retain(|_, e| e.expires_at > now);
        debug!(
            "crowdsec LAPI sync ok; decisions={}",
            st.decisions.len()
        );
        Ok(())
    }

    /// Non-blocking lookup for RuleCtx annotation.
    pub fn lookup(self: &Arc<Self>, ip: IpAddr) -> CrowdsecHit {
        let (cfg, decision) = {
            let st = self.inner.read().unwrap();
            if !st.cfg.enabled {
                return CrowdsecHit::none();
            }
            let now = Instant::now();
            let decision = st
                .decisions
                .values()
                .filter(|e| e.expires_at > now)
                .find(|e| decision_matches(e, ip))
                .cloned();
            (st.cfg.clone(), decision)
        };

        let matched = decision.is_some();
        let (decision_type, scenario, origin) = match &decision {
            Some(d) => (
                d.decision_type.clone(),
                d.scenario.clone(),
                d.origin.clone(),
            ),
            None => (String::new(), String::new(), String::new()),
        };

        let cti_active = cfg.cti_enabled && !cfg.cti_api_key.is_empty();
        if cti_active {
            if let Some(score) = self.cti_cached(ip) {
                return CrowdsecHit {
                    matched,
                    decision: decision_type,
                    scenario,
                    origin,
                    score,
                    score_source: "cti".into(),
                };
            }
            // Cache miss: return synthetic immediately, warm CTI in background.
            let engine = Arc::clone(self);
            tokio::spawn(async move {
                let _ = engine.fetch_cti(ip).await;
            });
        }

        let (score, source) = synthetic_score(matched, &decision_type);
        CrowdsecHit {
            matched,
            decision: decision_type,
            scenario,
            origin,
            score,
            score_source: source.into(),
        }
    }

    fn cti_cached(&self, ip: IpAddr) -> Option<i64> {
        let st = self.inner.read().unwrap();
        st.cti_cache
            .get(&ip)
            .filter(|e| e.expires_at > Instant::now())
            .map(|e| e.score)
    }

    async fn fetch_cti(&self, ip: IpAddr) -> Result<i64, String> {
        let (key, ttl) = {
            let st = self.inner.read().unwrap();
            if !st.cfg.cti_enabled || st.cfg.cti_api_key.is_empty() {
                return Err("cti disabled".into());
            }
            (
                st.cfg.cti_api_key.clone(),
                Duration::from_secs(st.cfg.cti_cache_ttl_secs.max(60)),
            )
        };
        let url = format!("{CTI_SMOKE_BASE}{ip}");
        let resp = self
            .http
            .get(&url)
            .header("x-api-key", &key)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            let err = format!("CTI HTTP {}", resp.status());
            if let Ok(mut st) = self.inner.write() {
                st.cti_last_error = Some(err.clone());
            }
            return Err(err);
        }
        let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        let score = cti_score_from_json(&body);
        let mut st = self.inner.write().unwrap();
        st.cti_cache.insert(
            ip,
            CtiCacheEntry {
                score,
                expires_at: Instant::now() + ttl,
            },
        );
        st.cti_last_error = None;
        Ok(score)
    }

    pub fn status_json(&self) -> serde_json::Value {
        let st = self.inner.read().unwrap();
        let now = Instant::now();
        let live: Vec<_> = st
            .decisions
            .values()
            .filter(|e| e.expires_at > now)
            .collect();
        let mut by_type: HashMap<String, usize> = HashMap::new();
        for e in &live {
            *by_type.entry(e.decision_type.clone()).or_default() += 1;
        }
        let decisions: Vec<_> = live
            .iter()
            .take(500)
            .map(|e| {
                let ttl = e.expires_at.saturating_duration_since(now).as_secs();
                json!({
                    "id": e.id,
                    "scope": e.scope,
                    "value": e.value,
                    "type": e.decision_type,
                    "scenario": e.scenario,
                    "origin": e.origin,
                    "ttl_secs": ttl,
                })
            })
            .collect();
        json!({
            "enabled": st.cfg.enabled,
            "lapi_url": st.cfg.lapi_url,
            "cti_enabled": st.cfg.cti_enabled && !st.cfg.cti_api_key.is_empty(),
            "last_success_at": st.last_success_at,
            "last_error": st.last_error,
            "cti_last_error": st.cti_last_error,
            "decision_counts": {
                "total": live.len(),
                "by_type": by_type,
            },
            "cti_cache_size": st.cti_cache.len(),
            "decisions": decisions,
            "poller_running": self.poller_running.load(Ordering::SeqCst),
        })
    }
}

fn decision_matches(e: &DecisionEntry, ip: IpAddr) -> bool {
    match e.scope.as_str() {
        "ip" => e.value.parse::<IpAddr>().ok() == Some(ip),
        "range" => e.net.map(|n| n.contains(&ip)).unwrap_or_else(|| {
            e.value
                .parse::<IpNet>()
                .map(|n| n.contains(&ip))
                .unwrap_or(false)
        }),
        _ => false,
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

/// Parse CrowdSec duration strings like `4h`, `1h30m`, `3h59m59s`.
fn parse_duration(s: &str) -> Option<Duration> {
    if s.is_empty() {
        return None;
    }
    let mut total = 0u64;
    let mut num = 0u64;
    for c in s.chars() {
        if c.is_ascii_digit() {
            num = num.saturating_mul(10).saturating_add(c as u64 - b'0' as u64);
        } else {
            let mult = match c {
                'h' => 3600,
                'm' => 60,
                's' => 1,
                _ => return None,
            };
            total = total.saturating_add(num.saturating_mul(mult));
            num = 0;
        }
    }
    if num > 0 {
        // Trailing number without unit — treat as seconds.
        total = total.saturating_add(num);
    }
    Some(Duration::from_secs(total.max(1)))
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
}
