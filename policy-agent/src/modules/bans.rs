//! Ban tables — TTL'd IP and JA4 blocks.
//!
//! Replaces HAProxy stick-table bans AND is the local view of the xngin
//! CONTROL ops we push to the engine (`ban-ip` / `ban-ja4`). Entries the
//! agent holds survive Angie reloads; entries pushed via CONTROL are
//! enforced at the edge even if the agent restarts.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Receives every ban-table mutation that has an edge (kernel) counterpart.
/// Implementations must be cheap and non-blocking: callers are request
/// paths and the shared-state apply loop.
pub trait BanObserver: Send + Sync {
    fn ip_banned(&self, ip: IpAddr, ttl: Duration);
    fn ip_unbanned(&self, ip: IpAddr);
    fn ja4t_banned(&self, fingerprint: &str, ttl: Duration);
    fn cleared(&self);
}

/// Active IP and JA4 ban snapshots with remaining TTL in seconds.
pub type ActiveBans = (Vec<(IpAddr, u32)>, Vec<(String, u32)>);

/// Cap on edge-only source bans held for the XDP mirror.
const EDGE_IPS_MAX: usize = 200_000;

#[derive(Default)]
pub struct BanTables {
    ips: DashMap<IpAddr, Instant>,
    ja4s: DashMap<String, Instant>,
    /// TCP-SYN fingerprints (canonical JA4T strings). Not matched by the
    /// agent itself unless the engine reports `ja4t` on the NOTIFY; they
    /// exist so the XDP guard can drop the handshake before TLS.
    ja4ts: DashMap<String, Instant>,
    /// Source addresses banned only at the edge (IP-keyed rate-limit trips).
    /// The agent keeps answering those with its own per-rule verdict, so
    /// they never feed `is_banned_ip`; the XDP mirror reads them.
    edge_ips: DashMap<IpAddr, Instant>,
    observer: OnceLock<Arc<dyn BanObserver>>,
    /// String rate-keys (user_id/header/path/asn/graphql/api_key) —
    /// the sc2 string block table the old emit used for non-src keys.
    keys: DashMap<String, Instant>,
    /// When the last business-logic ban among `keys` ends. Checking one
    /// takes knowing the user on every request, so it is asked first.
    logic_until: Mutex<Option<Instant>>,
    // static configured lists (no expiry) live in `lists`, not here
}

impl BanTables {
    /// Register the edge observer (once; later calls are ignored).
    pub fn set_observer(&self, observer: Arc<dyn BanObserver>) {
        let _ = self.observer.set(observer);
    }

    /// Insert a timed ban; `ttl` of zero means "until evicted by reload".
    pub fn ban_ip(&self, ip: IpAddr, ttl: Duration) {
        self.ips.insert(ip, Instant::now() + ttl);
        if let Some(o) = self.observer.get() {
            o.ip_banned(ip, ttl);
        }
    }

    pub fn ban_ja4(&self, fp: impl Into<String>, ttl: Duration) {
        self.ja4s.insert(fp.into(), Instant::now() + ttl);
    }

    /// Record a JA4T ban. The fingerprint is canonicalised so every spelling
    /// of the same SYN shape lands on one entry; unparsable input is refused.
    pub fn ban_ja4t(&self, fp: impl AsRef<str>, ttl: Duration) -> bool {
        let Ok(canon) = corex_xdp::ja4t::canonical(fp.as_ref().trim()) else {
            return false;
        };
        self.ja4ts.insert(canon.clone(), Instant::now() + ttl);
        if let Some(o) = self.observer.get() {
            o.ja4t_banned(&canon, ttl);
        }
        true
    }

    pub fn is_banned_ja4t(&self, fp: &str) -> bool {
        let Ok(canon) = corex_xdp::ja4t::canonical(fp.trim()) else {
            return false;
        };
        let expired = match self.ja4ts.get(&canon) {
            Some(d) => *d <= Instant::now(),
            None => return false,
        };
        if expired {
            self.ja4ts.remove(&canon);
            return false;
        }
        true
    }

    /// Edge-only source ban (see [`Self::edge_ips`]).
    pub fn ban_edge_ip(&self, ip: IpAddr, ttl: Duration) {
        // Bounded: a spoofed-source flood must not grow memory without limit.
        // Refusals are healed by the next trip of the same rate limit.
        if self.edge_ips.len() >= EDGE_IPS_MAX && !self.edge_ips.contains_key(&ip) {
            return;
        }
        self.edge_ips.insert(ip, Instant::now() + ttl);
        if let Some(o) = self.observer.get() {
            o.ip_banned(ip, ttl);
        }
    }

    pub fn unban_ip(&self, ip: &IpAddr) -> bool {
        let removed_edge = self.edge_ips.remove(ip).is_some();
        let removed = self.ips.remove(ip).is_some();
        if removed || removed_edge {
            if let Some(o) = self.observer.get() {
                o.ip_unbanned(*ip);
            }
        }
        removed
    }

    pub fn is_banned_ip(&self, ip: &IpAddr) -> bool {
        let expired = match self.ips.get(ip) {
            Some(d) => *d <= Instant::now(),
            None => return false,
        };
        if expired {
            self.ips.remove(ip);
            return false;
        }
        true
    }

    pub fn is_banned_ja4(&self, fp: &str) -> bool {
        let expired = match self.ja4s.get(fp) {
            Some(d) => *d <= Instant::now(),
            None => return false,
        };
        if expired {
            self.ja4s.remove(fp);
            return false;
        }
        true
    }

    /// Ban an arbitrary rate-key (non-src keys: user_id/header/path/…).
    /// Key format is the caller's namespace prefix + resolved key, e.g.
    /// `"rl:rate-name:user-42"` — namespaces stay separate like the old
    /// per-listener string tables did.
    pub fn ban_key(&self, key: impl Into<String>, ttl: Duration) {
        let (key, until) = (key.into(), Instant::now() + ttl);
        if key.starts_with(crate::modules::logic::BAN_PREFIX) {
            let mut last = self.logic_until.lock().unwrap_or_else(|p| p.into_inner());
            *last = (*last).max(Some(until));
        }
        self.keys.insert(key, until);
    }

    /// Whether any business-logic ban is active.
    pub fn any_logic(&self) -> bool {
        let last = *self.logic_until.lock().unwrap_or_else(|p| p.into_inner());
        last.is_some_and(|until| until > Instant::now())
    }

    pub fn is_banned_key(&self, key: &str) -> bool {
        let expired = match self.keys.get(key) {
            Some(d) => *d <= Instant::now(),
            None => return false,
        };
        if expired {
            self.keys.remove(key);
            return false;
        }
        true
    }

    /// Remaining TTL for a string-key ban, if still active.
    pub fn remaining_key_secs(&self, key: &str) -> Option<u32> {
        // Copied: the entry it is read from must be let go before the removal.
        let deadline = *self.keys.get(key)?;
        let secs = deadline
            .saturating_duration_since(Instant::now())
            .as_secs();
        if secs == 0 {
            self.keys.remove(key);
            None
        } else {
            Some(secs.min(86400) as u32)
        }
    }

    /// Snapshot for the debug/status endpoint (System → Zones parity).
    /// Live ip/ja4 bans with remaining TTL (secs, capped at the engine's
    /// 86400 max) — replayed over CONTROL when an engine conn opens so
    /// a restarted worker relearns our table.
    pub fn active_entries(&self) -> ActiveBans {
        let now = Instant::now();
        let ttl = |d: &Instant| {
            d.saturating_duration_since(now).as_secs().min(86400) as u32
        };
        let ips = self
            .ips
            .iter()
            .map(|e| (*e.key(), ttl(e.value())))
            .filter(|(_, t)| *t > 0)
            .collect();
        let ja4s = self
            .ja4s
            .iter()
            .map(|e| (e.key().clone(), ttl(e.value())))
            .filter(|(_, t)| *t > 0)
            .collect();
        (ips, ja4s)
    }

    /// Live JA4T bans with remaining TTL (secs, capped like the others).
    pub fn active_ja4ts(&self) -> Vec<(String, u32)> {
        let now = Instant::now();
        self.ja4ts
            .iter()
            .map(|e| {
                (
                    e.key().clone(),
                    e.value().saturating_duration_since(now).as_secs().min(86400) as u32,
                )
            })
            .filter(|(_, t)| *t > 0)
            .collect()
    }

    /// Everything the XDP guard should hold for source addresses: agent IP
    /// bans plus edge-only bans, longest remaining TTL winning per address.
    pub fn active_edge_ips(&self) -> Vec<(IpAddr, Duration)> {
        let now = Instant::now();
        let mut out: std::collections::HashMap<IpAddr, Duration> = std::collections::HashMap::new();
        let mut add = |ip: IpAddr, d: Instant| {
            let left = d.saturating_duration_since(now);
            if left.as_secs() == 0 {
                return;
            }
            let e = out.entry(ip).or_default();
            if left > *e {
                *e = left;
            }
        };
        for e in self.ips.iter() {
            add(*e.key(), *e.value());
        }
        for e in self.edge_ips.iter() {
            add(*e.key(), *e.value());
        }
        out.into_iter().collect()
    }

    /// String-key bans (non-src rate keys) with remaining TTL — debug
    /// API entries for the Zones viewer.
    pub fn key_entries(&self) -> Vec<(String, u32)> {
        let now = Instant::now();
        self.keys
            .iter()
            .map(|e| {
                (
                    e.key().clone(),
                    e.value().saturating_duration_since(now).as_secs().min(86400) as u32,
                )
            })
            .filter(|(_, t)| *t > 0)
            .collect()
    }

    /// Clear every dynamic entry (zones-viewer `clear` parity).
    pub fn clear_all(&self) {
        self.ips.clear();
        self.ja4s.clear();
        self.ja4ts.clear();
        self.edge_ips.clear();
        self.keys.clear();
        if let Some(o) = self.observer.get() {
            o.cleared();
        }
    }

    pub fn snapshot(&self) -> (usize, usize, usize) {
        (self.ips.len(), self.ja4s.len(), self.keys.len())
    }

    /// Periodic sweep — call from a tokio interval so expired entries
    /// don't accumulate between requests.
    pub fn sweep(&self) {
        let now = Instant::now();
        self.ips.retain(|_, d| *d > now);
        self.ja4s.retain(|_, d| *d > now);
        self.ja4ts.retain(|_, d| *d > now);
        self.edge_ips.retain(|_, d| *d > now);
        self.keys.retain(|_, d| *d > now);
    }
}

// Serialize current bans for CONTROL pushes after (re)connect — the
// engine drops its shm ban zone on reload, so the agent re-pushes.
// TODO(phase-2): track TTL remaining and emit ("ban-ip"|"ban-ja4", key,
// ttl_secs) tuples for Server::push_control on agent reconnect.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asking_about_a_ban_that_is_about_to_end_does_not_hang() {
        let (done, finished) = std::sync::mpsc::channel();
        // On its own thread: this used to wait for a lock that it held itself.
        std::thread::spawn(move || {
            let t = BanTables::default();
            t.ban_key("rlb:login:203.0.113.7", Duration::from_millis(900));
            let banned = t.is_banned_key("rlb:login:203.0.113.7");
            done.send((banned, t.remaining_key_secs("rlb:login:203.0.113.7"))).unwrap();
        });
        let answer = finished.recv_timeout(Duration::from_secs(5));
        assert_eq!(answer.expect("hangs in the last second of a ban"), (true, None));
    }
}
