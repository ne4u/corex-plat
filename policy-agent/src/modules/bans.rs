//! Ban tables — TTL'd IP and JA4 blocks.
//!
//! Replaces HAProxy stick-table bans AND is the local view of the xngin
//! CONTROL ops we push to the engine (`ban-ip` / `ban-ja4`). Entries the
//! agent holds survive Angie reloads; entries pushed via CONTROL are
//! enforced at the edge even if the agent restarts.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Active IP and JA4 ban snapshots with remaining TTL in seconds.
pub type ActiveBans = (Vec<(IpAddr, u32)>, Vec<(String, u32)>);

#[derive(Default)]
pub struct BanTables {
    ips: DashMap<IpAddr, Instant>,
    ja4s: DashMap<String, Instant>,
    /// String rate-keys (user_id/header/path/asn/graphql/api_key) —
    /// the sc2 string block table the old emit used for non-src keys.
    keys: DashMap<String, Instant>,
    // static configured lists (no expiry) live in `lists`, not here
}

impl BanTables {
    /// Insert a timed ban; `ttl` of zero means "until evicted by reload".
    pub fn ban_ip(&self, ip: IpAddr, ttl: Duration) {
        self.ips.insert(ip, Instant::now() + ttl);
    }

    pub fn ban_ja4(&self, fp: impl Into<String>, ttl: Duration) {
        self.ja4s.insert(fp.into(), Instant::now() + ttl);
    }

    pub fn unban_ip(&self, ip: &IpAddr) -> bool {
        self.ips.remove(ip).is_some()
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
        self.keys.insert(key.into(), Instant::now() + ttl);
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
        let deadline = self.keys.get(key)?;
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
        self.keys.clear();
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
        self.keys.retain(|_, d| *d > now);
    }
}

// Serialize current bans for CONTROL pushes after (re)connect — the
// engine drops its shm ban zone on reload, so the agent re-pushes.
// TODO(phase-2): track TTL remaining and emit ("ban-ip"|"ban-ja4", key,
// ttl_secs) tuples for Server::push_control on agent reconnect.
