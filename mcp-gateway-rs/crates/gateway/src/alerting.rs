//! Alerting — threshold-based security event alerts.
//!
//! Mirrors `mcp-gateway/alerting.py`:
//! - Monitors security events (guardrail_blocked, dlp_blocked, policy_denied,
//!   auth_failed, rate_limited).
//! - Triggers alerts when count exceeds threshold within a sliding window.
//! - Thresholds and webhook come from the config bundle, and from the
//!   environment (`MCP_ALERT_*`) for what is not set there.
//! - Alert delivery: webhook + log (always).
//! - Cooldown prevents alert storms.

use std::collections::HashMap;
use std::sync::Arc;

use corex_core::config::AlertsConfig;
use parking_lot::Mutex;

const ALERT_WINDOW: f64 = 60.0;
const ALERT_COOLDOWN: f64 = 300.0;

#[derive(Clone)]
pub struct Alerter {
    inner: Arc<Mutex<AlertInner>>,
    /// Of the environment.
    defaults: Arc<AlertsConfig>,
    webhook_timeout: u64,
    client: reqwest::Client,
}

struct AlertInner {
    webhook_url: Option<String>,
    thresholds: HashMap<String, usize>,
    counters: HashMap<String, Vec<f64>>,
    last_alert: HashMap<String, f64>,
}

/// Serializable snapshot of one alert type's recent state.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AlertSnapshot {
    pub event_type: String,
    pub recent_count: usize,
    pub threshold: usize,
    pub last_alert_ts: Option<f64>,
}

impl Alerter {
    pub fn new() -> Self {
        let webhook_url = std::env::var("MCP_ALERT_WEBHOOK_URL")
            .ok()
            .filter(|s| !s.is_empty());
        let webhook_timeout = std::env::var("MCP_ALERT_WEBHOOK_TIMEOUT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5);
        let mut thresholds = HashMap::new();
        thresholds.insert(
            "guardrail_blocked".into(),
            std::env::var("MCP_ALERT_GUARDRAIL_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
        );
        thresholds.insert(
            "dlp_blocked".into(),
            std::env::var("MCP_ALERT_DLP_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
        );
        thresholds.insert(
            "policy_denied".into(),
            std::env::var("MCP_ALERT_POLICY_DENY_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(20),
        );
        thresholds.insert(
            "auth_failed".into(),
            std::env::var("MCP_ALERT_AUTH_FAIL_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
        );
        thresholds.insert(
            "rate_limited".into(),
            std::env::var("MCP_ALERT_RATELIMIT_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(50),
        );
        // Any dropped event is data loss — the event never reaches the
        // NDJSON log file — so the default threshold is 1 (first drop).
        thresholds.insert(
            "events_dropped".into(),
            std::env::var("MCP_ALERT_EVENTS_DROPPED_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1),
        );
        Self::with_defaults(
            AlertsConfig {
                webhook_url,
                thresholds,
            },
            webhook_timeout,
        )
    }

    fn with_defaults(defaults: AlertsConfig, webhook_timeout: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AlertInner {
                webhook_url: defaults.webhook_url.clone(),
                thresholds: defaults.thresholds.clone(),
                counters: HashMap::new(),
                last_alert: HashMap::new(),
            })),
            defaults: Arc::new(defaults),
            webhook_timeout,
            // The address was checked when it was saved, and one that it leads to was not.
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
        }
    }

    /// Take over the settings of a config bundle. Counts and cooldowns stay.
    pub fn configure(&self, alerts: &AlertsConfig) {
        let mut thresholds = self.defaults.thresholds.clone();
        for (event_type, threshold) in &alerts.thresholds {
            if let Some(known) = thresholds.get_mut(event_type) {
                *known = *threshold;
            }
        }
        let set = alerts.webhook_url.clone().filter(|url| !url.is_empty());
        let mut inner = self.inner.lock();
        inner.thresholds = thresholds;
        inner.webhook_url = set.or_else(|| self.defaults.webhook_url.clone());
    }

    /// Record a security event and check if alert threshold is exceeded.
    pub fn record_event(&self, event_type: &str) {
        let mut inner = self.inner.lock();
        let threshold = match inner.thresholds.get(event_type) {
            Some(&t) if t > 0 => t,
            _ => return,
        };
        let now = now_secs();
        let cutoff = now - ALERT_WINDOW;
        let timestamps = inner.counters.entry(event_type.to_string()).or_default();
        timestamps.retain(|t| *t > cutoff);
        timestamps.push(now);
        let count = timestamps.len();
        if count >= threshold {
            let last = *inner.last_alert.get(event_type).unwrap_or(&0.0);
            if now - last > ALERT_COOLDOWN {
                inner.last_alert.insert(event_type.to_string(), now);
                let webhook_url = inner.webhook_url.clone();
                drop(inner);
                self.send_alert(webhook_url, event_type, count, threshold);
            }
        }
    }

    /// Snapshot recent alert state: `(event_type, recent_count, threshold, last_alert_ts)`.
    pub fn snapshot(&self) -> Vec<AlertSnapshot> {
        let inner = self.inner.lock();
        let now = now_secs();
        let cutoff = now - ALERT_WINDOW;
        inner
            .thresholds
            .iter()
            .map(|(event_type, &threshold)| {
                let count = inner
                    .counters
                    .get(event_type)
                    .map(|ts| ts.iter().filter(|t| **t > cutoff).count())
                    .unwrap_or(0);
                let last_alert = inner.last_alert.get(event_type).copied().unwrap_or(0.0);
                AlertSnapshot {
                    event_type: event_type.clone(),
                    recent_count: count,
                    threshold,
                    last_alert_ts: if last_alert > 0.0 {
                        Some(last_alert)
                    } else {
                        None
                    },
                }
            })
            .collect()
    }

    fn send_alert(
        &self,
        webhook_url: Option<String>,
        event_type: &str,
        count: usize,
        threshold: usize,
    ) {
        let message = format!(
            "MCP Gateway Alert: {event_type} threshold exceeded — \
             {count} events in {ALERT_WINDOW}s (threshold: {threshold})"
        );
        tracing::warn!("{message}");
        if let Some(url) = webhook_url {
            let payload = serde_json::json!({
                "text": message,
                "event_type": event_type,
                "count": count,
                "threshold": threshold,
                "window_seconds": ALERT_WINDOW,
                "timestamp": now_secs(),
            });
            let client = self.client.clone();
            let timeout = self.webhook_timeout;
            tokio::spawn(async move {
                let sent = client
                    .post(&url)
                    .timeout(std::time::Duration::from_secs(timeout))
                    .json(&payload)
                    .send()
                    .await
                    .and_then(|answer| answer.error_for_status());
                if let Err(e) = sent {
                    tracing::warn!("Alert was not delivered: {}", e.without_url());
                }
            });
        }
    }
}

impl Default for Alerter {
    fn default() -> Self {
        Self::new()
    }
}

fn now_secs() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_checks_threshold() {
        let alerter = Alerter::with_defaults(
            AlertsConfig {
                webhook_url: None,
                thresholds: HashMap::from([("test".into(), 3)]),
            },
            5,
        );
        alerter.record_event("test");
        alerter.record_event("test");
        // Not yet at threshold (3).
        assert_eq!(
            alerter.inner.lock().counters.get("test").map(|v| v.len()),
            Some(2)
        );
        alerter.record_event("test");
        // Threshold reached — last_alert should be set.
        assert!(alerter.inner.lock().last_alert.contains_key("test"));
    }

    #[test]
    fn a_bundle_overrides_the_environment_and_gives_it_back() {
        let env = "https://env.example/hook";
        let alerter = Alerter::with_defaults(
            AlertsConfig {
                webhook_url: Some(env.into()),
                thresholds: HashMap::from([("auth_failed".into(), 10), ("dlp_blocked".into(), 10)]),
            },
            5,
        );
        let now = |alerter: &Alerter| {
            let inner = alerter.inner.lock();
            let of = |kind: &str| inner.thresholds.get(kind).copied();
            (
                inner.webhook_url.clone().unwrap(),
                of("auth_failed"),
                of("dlp_blocked"),
                of("made_up"),
            )
        };
        alerter.record_event("auth_failed");
        alerter.configure(&AlertsConfig {
            webhook_url: Some("https://page.example/hook".into()),
            thresholds: HashMap::from([("dlp_blocked".into(), 0), ("made_up".into(), 1)]),
        });
        let page = "https://page.example/hook".to_string();
        assert_eq!(now(&alerter), (page, Some(10), Some(0), None));
        // 0 is for no alert, and what was counted before still counts.
        alerter.record_event("dlp_blocked");
        assert!(!alerter.inner.lock().counters.contains_key("dlp_blocked"));
        assert_eq!(alerter.inner.lock().counters["auth_failed"].len(), 1);

        alerter.configure(&AlertsConfig::default());
        assert_eq!(now(&alerter), (env.to_string(), Some(10), Some(10), None));
    }

    #[test]
    fn unknown_event_ignored() {
        let alerter = Alerter::new();
        alerter.record_event("unknown_type");
        // No crash, no counter.
        assert!(alerter.inner.lock().counters.is_empty());
    }

    #[test]
    fn events_dropped_threshold_registered() {
        // Any dropped event is data loss — the default threshold is 1, so a
        // single record_event crosses it.
        let alerter = Alerter::new();
        alerter.record_event("events_dropped");
        let snap = alerter.snapshot();
        let entry = snap
            .iter()
            .find(|a| a.event_type == "events_dropped")
            .unwrap();
        assert_eq!(entry.threshold, 1);
        assert_eq!(entry.recent_count, 1);
        assert!(entry.last_alert_ts.is_some());
    }
}
