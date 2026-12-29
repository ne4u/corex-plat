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
    /// Requests that the WAF or a security rule stops.
    WafEvents,
    RespCode,
}

#[derive(Default)]
pub struct RateLimiter {
    /// (namespace, rule_name, rate-key) → recent event timestamps.
    windows: DashMap<(Ns, String, String), VecDeque<Instant>>,
    /// (namespace, rule_name, rate-key) → GCRA theoretical-arrival
    /// timestamp. Kept in a separate map because the representations
    /// differ — exactly like the shared Valkey keys, whose state types
    /// are incompatible.
    gcra: DashMap<(Ns, String, String), Instant>,
}

fn duration_div(d: Duration, divisor: u64) -> Duration {
    let nanos = (d.as_nanos() / divisor.max(1) as u128).max(1);
    Duration::new(
        (nanos / 1_000_000_000) as u64,
        (nanos % 1_000_000_000) as u32,
    )
}

fn duration_mul(d: Duration, factor: u64) -> Duration {
    let nanos = d.as_nanos().saturating_mul(factor as u128);
    Duration::new(
        (nanos / 1_000_000_000).min(u64::MAX as u128) as u64,
        (nanos % 1_000_000_000) as u32,
    )
}

pub(crate) fn ceil_secs(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

    /// GCRA record-without-evaluate — mirrors the shared Lua `hit` mode.
    /// Stores the virtual timestamp of the latest event rather than the
    /// next theoretical arrival; the check happens on a later peek.
    pub fn hit_gcra_ns(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
    ) {
        if events == 0 || limit == 0 || limit == u64::MAX {
            return;
        }
        let window = Duration::from_secs(window_secs.max(1));
        let interval = duration_div(window, events);
        let burst = duration_mul(interval, limit.saturating_sub(1));
        let now = Instant::now();
        let k = (ns, rule.to_string(), key.to_string());
        let raw = self.gcra.get(&k).map(|v| *v);
        let mut tat = match raw {
            // The prior event has fully recovered only when raw + interval
            // is in the past.
            Some(r) if r + interval >= now => r + interval,
            _ => now,
        };
        // Bound flood growth exactly like the shared script.
        let max_tat = now + burst + interval;
        if tat > max_tat {
            tat = max_tat;
        }
        self.gcra.insert(k, tat);
    }

    /// GCRA evaluate-only — mirrors the shared Lua `peek` mode. Returns
    /// `Some(retry_after_secs)` when tripped, `None` otherwise.
    pub fn is_tripped_gcra_ns(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
    ) -> Option<u64> {
        if events == 0 || limit == 0 {
            return Some(window_secs.max(1));
        }
        if limit == u64::MAX {
            return None;
        }
        let window = Duration::from_secs(window_secs.max(1));
        let interval = duration_div(window, events);
        let burst = duration_mul(interval, limit.saturating_sub(1));
        let now = Instant::now();
        let raw = *self.gcra.get(&(ns, rule.to_string(), key.to_string()))?;
        let tat = if raw < now { now } else { raw };
        let boundary = now + burst;
        if tat > boundary {
            return Some(ceil_secs(tat.duration_since(boundary)).max(1));
        }
        None
    }

    /// GCRA record-and-evaluate — mirrors the shared Lua `check` mode.
    /// `limit` is events + burst, same as the sliding-window primitives.
    pub fn check_gcra_ns(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
    ) -> RateDecision {
        if limit == u64::MAX {
            return RateDecision::Pass;
        }
        if events == 0 || limit == 0 {
            return RateDecision::Trip {
                retry_after_secs: window_secs.max(1),
            };
        }
        let window = Duration::from_secs(window_secs.max(1));
        let interval = duration_div(window, events);
        let burst = duration_mul(interval, limit.saturating_sub(1));
        let now = Instant::now();
        let mut entry = self
            .gcra
            .entry((ns, rule.to_string(), key.to_string()))
            .or_insert(now);
        let tat = if *entry < now { now } else { *entry };
        let boundary = now + burst;
        if tat > boundary {
            return RateDecision::Trip {
                retry_after_secs: ceil_secs(tat.duration_since(boundary)).max(1),
            };
        }
        // Only successful requests consume capacity.
        *entry = tat + interval;
        RateDecision::Pass
    }

    /// Sweep dead windows (entries whose newest event has expired).
    pub fn sweep(&self, max_idle: Duration) {
        let now = Instant::now();
        self.windows
            .retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) <= max_idle));
        // GCRA timestamps can be in the future (theoretical arrivals);
        // those entries are still active debt and must be retained.
        self.gcra.retain(|_, tat| {
            now.checked_duration_since(*tat)
                .is_none_or(|idle| idle <= max_idle)
        });
    }

    /// Debug/status snapshot (System → Zones parity).
    pub fn tracked_keys(&self) -> usize {
        self.windows.len() + self.gcra.len()
    }

    /// Per-key window entries for the debug API — (ns, rule, key,
    /// event count, newest-event age secs).
    pub fn entries(&self) -> Vec<(Ns, String, String, usize, u64)> {
        let now = Instant::now();
        let mut out: Vec<(Ns, String, String, usize, u64)> = self
            .windows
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
            .collect();
        // GCRA state is a single virtual timestamp, so no exact event
        // count exists to report — same caveat as the shared store.
        out.extend(self.gcra.iter().map(|e| {
            let (ns, rule, key) = e.key();
            (*ns, rule.clone(), key.clone(), 1, 0)
        }));
        out
    }

    /// Drop every tracked window (zones-viewer `clear` parity).
    pub fn clear_all(&self) {
        self.windows.clear();
        self.gcra.clear();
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
    fn gcra_check_recovers_incrementally_unlike_sliding() {
        // The review example: two requests allowed per window. GCRA
        // spreads capacity — after the burst is consumed, another request
        // is allowed after roughly one interval rather than a full window.
        let rl = RateLimiter::default();
        // 1000 events/sec → 1ms interval; capacity 2 → 1ms burst tolerance.
        let pass = |rl: &RateLimiter| {
            matches!(
                rl.check_gcra_ns(Ns::Req, "r1", "10.0.0.1", 1, 1000, 2),
                RateDecision::Pass
            )
        };
        assert!(pass(&rl));
        assert!(pass(&rl));
        assert!(matches!(
            rl.check_gcra_ns(Ns::Req, "r1", "10.0.0.1", 1, 1000, 2),
            RateDecision::Trip { .. }
        ));
        // A sliding window would still count both events; GCRA recovery is
        // incremental — one interval later exactly one slot has regenerated.
        std::thread::sleep(Duration::from_millis(5));
        assert!(pass(&rl));
    }

    #[test]
    fn gcra_check_retry_after_is_positive() {
        let rl = RateLimiter::default();
        assert!(matches!(
            rl.check_gcra_ns(Ns::Req, "r1", "k", 60, 1, 1),
            RateDecision::Pass
        ));
        match rl.check_gcra_ns(Ns::Req, "r1", "k", 60, 1, 1) {
            RateDecision::Trip { retry_after_secs } => assert!(retry_after_secs >= 1),
            RateDecision::Pass => panic!("second immediate request must trip at capacity 1"),
        }
    }

    #[test]
    fn gcra_hit_fed_counter_trips_at_capacity() {
        let rl = RateLimiter::default();
        assert!(rl
            .is_tripped_gcra_ns(Ns::WafEvents, "r1", "k", 60, 1, 1)
            .is_none());
        rl.hit_gcra_ns(Ns::WafEvents, "r1", "k", 60, 1, 1);
        // One event with capacity 1 is not yet over the threshold.
        assert!(rl
            .is_tripped_gcra_ns(Ns::WafEvents, "r1", "k", 60, 1, 1)
            .is_none());
        rl.hit_gcra_ns(Ns::WafEvents, "r1", "k", 60, 1, 1);
        assert!(rl
            .is_tripped_gcra_ns(Ns::WafEvents, "r1", "k", 60, 1, 1)
            .is_some());
    }

    #[test]
    fn gcra_hit_fed_counter_recovers_after_quiet_interval() {
        let rl = RateLimiter::default();
        rl.hit_gcra_ns(Ns::WafEvents, "r1", "k", 1, 1000, 1);
        rl.hit_gcra_ns(Ns::WafEvents, "r1", "k", 1, 1000, 1);
        assert!(rl
            .is_tripped_gcra_ns(Ns::WafEvents, "r1", "k", 1, 1000, 1)
            .is_some());
        std::thread::sleep(Duration::from_millis(5));
        assert!(rl
            .is_tripped_gcra_ns(Ns::WafEvents, "r1", "k", 1, 1000, 1)
            .is_none());
    }

    #[test]
    fn gcra_and_sliding_state_are_independent() {
        let rl = RateLimiter::default();
        rl.hit_gcra_ns(Ns::Req, "r1", "k", 60, 1, 1);
        // The sliding window for the same key must not observe gcra hits.
        assert!(rl.is_tripped_ns(Ns::Req, "r1", "k", 60, 1).is_none());
        rl.hit_ns(Ns::Req, "r1", "k", 60, 1);
        assert!(rl
            .is_tripped_gcra_ns(Ns::Req, "r1", "k", 60, 1, 1)
            .is_none());
    }

    #[test]
    fn gcra_state_cleared_and_swept() {
        let rl = RateLimiter::default();
        rl.hit_gcra_ns(Ns::Req, "r1", "k", 60, 1, 1);
        assert_eq!(rl.tracked_keys(), 1);
        rl.clear_all();
        assert_eq!(rl.tracked_keys(), 0);
        // A second hit pushes the theoretical arrival into the future —
        // active debt that must survive even a zero-idle sweep.
        rl.hit_gcra_ns(Ns::Req, "r1", "k", 60, 1, 1);
        rl.hit_gcra_ns(Ns::Req, "r1", "k", 60, 1, 1);
        rl.sweep(Duration::from_secs(0));
        assert_eq!(rl.tracked_keys(), 1);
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
