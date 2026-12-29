//! Ban tables — TTL'd IP and JA4 blocks.
//!
//! Replaces HAProxy stick-table bans AND is the local view of the xngin
//! CONTROL ops we push to the engine (`ban-ip` / `ban-ja4`). Entries the
//! agent holds survive Angie reloads; entries pushed via CONTROL are
//! enforced at the edge even if the agent restarts.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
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
    /// The last of `ja4s` to end. Asked first, as mostly there is none.
    ja4s_until: Until,
    /// TCP-SYN fingerprints (canonical JA4T strings). The agent matches them
    /// if the engine reports `ja4t` on the NOTIFY; the XDP guard drops the
    /// handshake before TLS.
    ja4ts: DashMap<String, Instant>,
    /// The last of `ja4ts` to end. Asked first: mostly there is none, and a
    /// fingerprint has to be brought into its canonical form to look it up.
    ja4ts_until: Until,
    /// Source addresses banned only at the edge (IP-keyed rate-limit trips),
    /// as the kernel holds them: an IPv6 host counts once, with its /64. The
    /// agent keeps answering those with its own per-rule verdict, so they
    /// never feed `is_banned_ip`; the XDP mirror reads them.
    edge_ips: DashMap<IpAddr, Instant>,
    /// How many `edge_ips` there are, for the cap. `DashMap::len` locks every
    /// shard, and a ban is made on the request path. Only the sweep counts
    /// what is gone, so until then it may be too high, like the table itself.
    edge_ips_len: AtomicUsize,
    observer: OnceLock<Arc<dyn BanObserver>>,
    /// String rate-keys (user_id/header/path/asn/graphql/api_key) —
    /// the sc2 string block table the old emit used for non-src keys.
    keys: DashMap<String, Instant>,
    /// The last of `keys` to end. Asked first, as mostly there is none.
    keys_until: Until,
    /// The last business-logic ban among `keys` to end. Checking one takes
    /// knowing the user on every request, so it is asked first.
    logic_until: Until,
    // static configured lists (no expiry) live in `lists`, not here
}

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// When the last ban of a kind ends, in ms since [`START`]; 0 if there was
/// none. Asking takes no lock.
#[derive(Default)]
struct Until(AtomicU64);

impl Until {
    fn at_least(&self, end: Instant) {
        // Rounded up: it is ahead for as long as that ban is active.
        let ms = end.saturating_duration_since(*START).as_millis() as u64 + 1;
        self.0.fetch_max(ms, Ordering::Relaxed);
    }

    fn is_ahead(&self) -> bool {
        let ms = self.0.load(Ordering::Relaxed);
        ms > 0 && Duration::from_millis(ms) > START.elapsed()
    }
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
        let until = Instant::now() + ttl;
        self.ja4s_until.at_least(until);
        self.ja4s.insert(fp.into(), until);
    }

    /// Record a JA4T ban. The fingerprint is canonicalised so every spelling
    /// of the same SYN shape lands on one entry; unparsable input is refused.
    pub fn ban_ja4t(&self, fp: impl AsRef<str>, ttl: Duration) -> bool {
        let Ok(canon) = corex_xdp::ja4t::canonical(fp.as_ref().trim()) else {
            return false;
        };
        let until = Instant::now() + ttl;
        self.ja4ts_until.at_least(until);
        self.ja4ts.insert(canon.clone(), until);
        if let Some(o) = self.observer.get() {
            o.ja4t_banned(&canon, ttl);
        }
        true
    }

    pub fn is_banned_ja4t(&self, fp: &str) -> bool {
        if !self.ja4ts_until.is_ahead() {
            return false;
        }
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

    /// Edge-only source ban (see [`Self::edge_ips`]). A ban that ends later
    /// stays as it is: it may be of another rate limit. False if the table is
    /// full.
    pub fn ban_edge_ip(&self, ip: IpAddr, ttl: Duration) -> bool {
        let ip = corex_xdp::ban_addr(ip);
        // Bounded: a spoofed-source flood must not grow memory without limit.
        // Refusals are healed by the next trip of the same rate limit.
        if self.edge_ips_len.load(Ordering::Relaxed) >= EDGE_IPS_MAX
            && !self.edge_ips.contains_key(&ip)
        {
            return false;
        }
        let until = Instant::now() + ttl;
        self.edge_ips
            .entry(ip)
            .and_modify(|end| *end = until.max(*end))
            .or_insert_with(|| {
                self.edge_ips_len.fetch_add(1, Ordering::Relaxed);
                until
            });
        if let Some(o) = self.observer.get() {
            o.ip_banned(ip, ttl);
        }
        true
    }

    pub fn unban_ip(&self, ip: &IpAddr) -> bool {
        let removed_edge = self.edge_ips.remove(&corex_xdp::ban_addr(*ip)).is_some();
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
        if !self.ja4s_until.is_ahead() {
            return false;
        }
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
        self.keys_until.at_least(until);
        if key.starts_with(crate::modules::logic::BAN_PREFIX) {
            self.logic_until.at_least(until);
        }
        self.keys.insert(key, until);
    }

    /// Whether any business-logic ban is active.
    pub fn any_logic(&self) -> bool {
        self.logic_until.is_ahead()
    }

    /// Whether any rate-key ban is active. If not, there is no need to put
    /// together the key to ask [`is_banned_key`](Self::is_banned_key) for.
    pub fn any_key(&self) -> bool {
        self.keys_until.is_ahead()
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
        // Copied, so that no lock on the map is held from here on.
        let deadline = *self.keys.get(key)?;
        let secs = deadline
            .saturating_duration_since(Instant::now())
            .as_secs();
        (secs > 0).then_some(secs.min(86400) as u32)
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
    /// bans plus edge-only bans, longest remaining TTL winning per address
    /// (for IPv6, per /64).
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
            add(corex_xdp::ban_addr(*e.key()), *e.value());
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
        self.edge_ips_len.store(0, Ordering::Relaxed);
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
        self.edge_ips_len
            .store(self.edge_ips.len(), Ordering::Relaxed);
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

    #[test]
    fn edge_bans_are_capped_and_a_sweep_makes_room() {
        let t = BanTables::default();
        let ip = |n: usize| IpAddr::from(std::net::Ipv4Addr::from(0x2000_0000 + n as u32));
        let hour = Duration::from_secs(3600);
        t.ban_edge_ip(ip(0), Duration::ZERO); // over at once
        for n in 1..EDGE_IPS_MAX {
            t.ban_edge_ip(ip(n), hour);
            if n < 10 {
                t.ban_edge_ip(ip(n), hour); // again: still one entry
            }
        }
        assert_eq!(t.edge_ips.len(), EDGE_IPS_MAX);
        assert!(!t.ban_edge_ip(ip(EDGE_IPS_MAX), hour), "full");
        assert!(!t.edge_ips.contains_key(&ip(EDGE_IPS_MAX)), "full");
        assert!(t.ban_edge_ip(ip(0), hour), "known");
        assert!(*t.edge_ips.get(&ip(0)).unwrap() > Instant::now(), "known");
        t.unban_ip(&ip(1));
        t.sweep();
        assert!(t.ban_edge_ip(ip(EDGE_IPS_MAX), hour));
        assert!(t.edge_ips.contains_key(&ip(EDGE_IPS_MAX)));
        t.clear_all();
        t.ban_edge_ip(ip(1), hour);
        assert_eq!((t.edge_ips.len(), t.edge_ips_len.load(Ordering::Relaxed)), (1, 1));
    }

    #[test]
    fn a_shorter_edge_ban_does_not_cut_a_longer_one() {
        let t = BanTables::default();
        let ip = "203.0.113.7".parse().unwrap();
        for (secs, left) in [(60, 60), (3600, 3600), (60, 3600)] {
            t.ban_edge_ip(ip, Duration::from_secs(secs));
            let edge = t.active_edge_ips();
            assert_eq!(edge.len(), 1);
            assert!((left - 5..=left).contains(&edge[0].1.as_secs()), "{secs}: {:?}", edge[0].1);
        }
    }

    #[test]
    fn an_ipv6_host_has_one_edge_ban_however_many_addresses_it_uses() {
        let t = BanTables::default();
        for host in 1..100u16 {
            let ip = IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, host]);
            t.ban_edge_ip(ip, Duration::from_secs(60));
        }
        let edge = t.active_edge_ips();
        assert_eq!(edge.len(), 1);
        assert_eq!(edge[0].0, "2001:db8:0:1::".parse::<IpAddr>().unwrap());
        t.unban_ip(&"2001:db8:0:1::7".parse().unwrap());
        assert!(t.active_edge_ips().is_empty());
    }

    #[test]
    fn a_fingerprint_is_banned_until_its_ban_ends() {
        const JA4T: &str = "64240_2-4-8-1-3_1460_7";
        let t = BanTables::default();
        let banned = |t: &BanTables| (t.is_banned_ja4("a"), t.is_banned_ja4("b"), t.is_banned_ja4t(JA4T));
        assert_eq!(banned(&t), (false, false, false));
        t.ban_ja4("a", Duration::from_secs(60));
        t.ban_ja4("b", Duration::from_millis(30));
        t.ban_ja4t(JA4T, Duration::from_millis(30));
        assert!(t.is_banned_ja4("a"));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(banned(&t), (true, false, false), "a shorter ban ends no other");
        t.clear_all();
        t.ban_ja4("b", Duration::from_secs(60));
        assert_eq!(banned(&t), (false, true, false));
    }

    #[test]
    fn business_logic_bans_are_known_until_the_last_one_ends() {
        let t = BanTables::default();
        assert!(!t.any_key());
        t.ban_key("rlb:login:203.0.113.7", Duration::from_secs(60));
        assert!(t.any_key() && !t.any_logic(), "that one is of a rate limit");
        let logic = |who: &str| format!("{}{who}", crate::modules::logic::BAN_PREFIX);
        t.ban_key(logic("7:alice"), Duration::from_millis(200));
        t.ban_key(logic("7:bob"), Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(30));
        assert!(t.any_logic(), "alice is still banned");
        std::thread::sleep(Duration::from_millis(180));
        assert!(t.any_key() && !t.any_logic());
    }
}
