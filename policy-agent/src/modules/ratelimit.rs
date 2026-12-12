//! Sliding-window rate limiting — parity with the stick-table counters
//! HAProxy enforced (`sc_http_req_rate`, `sc_gpc0_rate`), plus
//! block-duration bans.
//!
//! Three counter namespaces mirror the old sc0/sc1/sc3 split — they're
//! keyed by (namespace, rule, rate-key) so a WAF-deny event never lands
//! in a request-rate window and vice versa:
//!
//!   Req       — basic/advanced rules: incremented per request at
//!               request-time check (sc_http_req_rate parity)
//!   WafEvents — `waf` rules + per-profile WafRule rate limits:
//!               incremented on WAF deny verdicts (gpc0/gpc1 parity)
//!   RespCode  — `response_code` rules: incremented on `http-response`
//!               when the upstream status matches (sc3 parity)
//!
//! Bans (duration_seconds / waf_block_duration) live in `bans.rs`
//! keyed strings — the agent doesn't need sc2's separate table.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Counter namespace — see module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ns {
    Req,
    WafEvents,
    RespCode,
}

#[derive(Default)]
pub struct RateLimiter {
    /// (namespace, rule_name, rate-key) → recent event timestamps.
    windows: DashMap<(Ns, String, String), VecDeque<Instant>>,
}

pub enum RateDecision {
    Pass,
    /// Window tripped — caller maps the rule's action (deny/log/
    /// tarpit/challenge/allow-exempt) and applies `duration_secs` bans.
    Trip {
        retry_after_secs: u64,
    },
}

impl RateLimiter {
    /// Prune `q` to events inside `window`, then tell whether the
    /// window is already over `limit` events.
    fn tripped(
        q: &mut VecDeque<Instant>,
        window: Duration,
        limit: u64,
        now: Instant,
    ) -> Option<u64> {
        while q.front().is_some_and(|t| now.duration_since(*t) > window) {
            q.pop_front();
        }
        if q.len() as u64 > limit {
            let oldest = *q.front().unwrap();
            return Some(
                window
                    .saturating_sub(now.duration_since(oldest))
                    .as_secs()
                    .max(1),
            );
        }
        None
    }

    /// Record an event without evaluating — `waf`/`response_code`
    /// counters are fed this way (the check happens on later requests).
    pub fn hit(&self, ns: Ns, rule: &str, key: &str, window_secs: u64) {
        self.hit_ns(ns, rule, key, window_secs, u64::MAX);
    }

    /// Namespace-explicit form used by the HA shared/local dispatcher.
    pub fn hit_ns(&self, ns: Ns, rule: &str, key: &str, window_secs: u64, limit: u64) {
        let window = Duration::from_secs(window_secs.max(1));
        let now = Instant::now();
        let mut entry = self
            .windows
            .entry((ns, rule.to_string(), key.to_string()))
            .or_default();
        let q = entry.value_mut();
        while q.front().is_some_and(|t| now.duration_since(*t) > window) {
            q.pop_front();
        }
        if (q.len() as u64) > limit {
            // Same bounded-trip representation as request-time counters:
            // the newest `limit + 1` timestamps are enough to preserve the
            // blocking decision without letting a flood grow the window.
            q.pop_front();
        }
        q.push_back(now);
    }

    /// Evaluate only — current event count vs `limit` in the window.
    /// Used for counters fed by `hit` (waf events, response codes)
    /// and by the request-time deny check for already-banned keys.
    pub fn is_tripped(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        limit: u64,
    ) -> Option<u64> {
        self.is_tripped_ns(ns, rule, key, window_secs, limit)
    }

    /// Namespace-explicit form used by the HA shared/local dispatcher.
    pub fn is_tripped_ns(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        limit: u64,
    ) -> Option<u64> {
        let window = Duration::from_secs(window_secs.max(1));
        let now = Instant::now();
        let mut entry = self
            .windows
            .get_mut(&(ns, rule.to_string(), key.to_string()))?;
        Self::tripped(entry.value_mut(), window, limit, now)
    }

    /// Record-and-evaluate — `basic`/`advanced` request counters.
    /// `limit` is events + burst (burst = excess requests allowed
    /// before the first blocking decision).
    pub fn check(&self, rule: &str, key: &str, window_secs: u64, limit: u64) -> RateDecision {
        self.check_ns(Ns::Req, rule, key, window_secs, limit)
    }

    /// Namespace-explicit record-and-evaluate primitive.
    pub fn check_ns(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        limit: u64,
    ) -> RateDecision {
        if limit == u64::MAX {
            return RateDecision::Pass;
        }
        let window = Duration::from_secs(window_secs.max(1));
        let now = Instant::now();
        let mut entry = self
            .windows
            .entry((ns, rule.to_string(), key.to_string()))
            .or_default();
        let q = entry.value_mut();
        while q.front().is_some_and(|t| now.duration_since(*t) > window) {
            q.pop_front();
        }
        if (q.len() as u64) > limit {
            // Already tripped: retain the most recent `limit + 1` timestamps
            // so memory stays bounded while recent requests aren't lost.
            q.pop_front();
        }
        q.push_back(now);
        if q.len() as u64 > limit {
            let oldest = *q.front().unwrap();
            let retry = window
                .saturating_sub(now.duration_since(oldest))
                .as_secs()
                .max(1);
            return RateDecision::Trip {
                retry_after_secs: retry,
            };
        }
        RateDecision::Pass
    }

    /// Sweep dead windows (entries whose newest event has expired).
    pub fn sweep(&self, max_idle: Duration) {
        let now = Instant::now();
        self.windows
            .retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) <= max_idle));
    }

    /// Debug/status snapshot (System → Zones parity).
    pub fn tracked_keys(&self) -> usize {
        self.windows.len()
    }

    /// Per-key window entries for the debug API — (ns, rule, key,
    /// event count, newest-event age secs).
    pub fn entries(&self) -> Vec<(Ns, String, String, usize, u64)> {
        let now = Instant::now();
        self.windows
            .iter()
            .filter(|e| !e.value().is_empty())
            .map(|e| {
                let (ns, rule, key) = e.key();
                (
                    *ns,
                    rule.clone(),
                    key.clone(),
                    e.value().len(),
                    e.value()
                        .back()
                        .map(|t| now.duration_since(*t).as_secs())
                        .unwrap_or(0),
                )
            })
            .collect()
    }

    /// Drop every tracked window (zones-viewer `clear` parity).
    pub fn clear_all(&self) {
        self.windows.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_tripped_does_not_allocate_for_unseen_keys() {
        let rl = RateLimiter::default();
        assert!(rl
            .is_tripped(Ns::RespCode, "r1", "10.0.0.1", 60, 5)
            .is_none());
        assert_eq!(rl.tracked_keys(), 0);
    }

    #[test]
    fn check_caps_queue_growth_under_flood() {
        let rl = RateLimiter::default();
        for _ in 0..1000 {
            let _ = rl.check("r1", "10.0.0.1", 60, 3);
        }
        let entry = rl
            .windows
            .get(&(Ns::Req, "r1".into(), "10.0.0.1".into()))
            .unwrap();
        assert_eq!(entry.len(), 4);
    }

    #[test]
    fn hit_caps_queue_growth_under_flood() {
        let rl = RateLimiter::default();
        for _ in 0..1000 {
            rl.hit_ns(Ns::WafEvents, "r1", "10.0.0.1", 60, 3);
        }
        let entry = rl
            .windows
            .get(&(Ns::WafEvents, "r1".into(), "10.0.0.1".into()))
            .unwrap();
        assert_eq!(entry.len(), 4);
    }
}
