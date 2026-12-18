//! High-level, backend-agnostic access to the pinned XDP maps.
//!
//! [`XdpMaps`] implements the operations the policy agent needs (ban, unban,
//! expire, reconcile, config) on top of two small traits: [`RawMap`] (one
//! kernel map) and [`MapSource`] (open by name, detect re-creation, clock).
//! The real implementation talks to bpffs through the raw `bpf(2)` syscall
//! (`crate::bpf`, Linux only); [`crate::mem`] provides an in-memory fake so the
//! logic is testable anywhere.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;

use crate::types::*;

/// One kernel map, addressed by raw key/value bytes.
pub trait RawMap: Send {
    fn update(&mut self, key: &[u8], val: &[u8]) -> io::Result<()>;
    /// Returns `false` when the key was already absent.
    fn delete(&mut self, key: &[u8]) -> io::Result<bool>;
    fn lookup(&mut self, key: &[u8]) -> io::Result<Option<Vec<u8>>>;
    /// Per-CPU values for percpu maps (a single entry for other map types).
    fn lookup_all_cpus(&mut self, key: &[u8]) -> io::Result<Option<Vec<Vec<u8>>>> {
        Ok(self.lookup(key)?.map(|v| vec![v]))
    }
    fn keys(&mut self) -> io::Result<Vec<Vec<u8>>>;
    fn max_entries(&self) -> u32;
}

/// Where maps come from.
pub trait MapSource: Send {
    fn open(&mut self, name: &str) -> io::Result<Box<dyn RawMap>>;
    /// Stable identity of the pinned map (inode). A change means the sidecar
    /// re-created it, so cached handles and any mirrored state are stale.
    fn identity(&mut self, name: &str) -> Option<u64>;
    /// Current `CLOCK_BOOTTIME` in nanoseconds (the kernel program's clock).
    fn now_ns(&self) -> u64;
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub errors: usize,
    pub last_error: Option<String>,
}

impl SyncReport {
    fn fail(&mut self, e: &io::Error) {
        self.errors += 1;
        self.last_error = Some(e.to_string());
    }

    pub fn merge(&mut self, o: SyncReport) {
        self.added += o.added;
        self.updated += o.updated;
        self.removed += o.removed;
        self.errors += o.errors;
        if o.last_error.is_some() {
            self.last_error = o.last_error;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetSet {
    Cidr,
    Allow,
}

/// Entry-level expiry drift tolerated before a mirrored entry is rewritten.
const EXPIRY_SLACK_NS: u64 = 2_000_000_000;

pub struct XdpMaps {
    src: Box<dyn MapSource>,
    open: HashMap<String, (Option<u64>, Box<dyn RawMap>)>,
    /// Upper bound applied to every TTL, so a bad value can never pin an IP
    /// for longer than the operator allows.
    max_ttl: Duration,
    reopened: bool,
}

impl XdpMaps {
    pub fn new(src: Box<dyn MapSource>, max_ttl: Duration) -> Self {
        Self {
            src,
            open: HashMap::new(),
            max_ttl,
            reopened: false,
        }
    }

    pub fn set_max_ttl(&mut self, max_ttl: Duration) {
        self.max_ttl = max_ttl;
    }

    pub fn now_ns(&self) -> u64 {
        self.src.now_ns()
    }

    /// True once after any map was (re)opened with a different identity than
    /// before: the caller should run a full reconcile.
    pub fn take_reopened(&mut self) -> bool {
        std::mem::take(&mut self.reopened)
    }

    /// Forget cached handles (after an I/O error) so the next call reopens.
    pub fn invalidate(&mut self) {
        self.open.clear();
    }

    /// Direct access to one map (tests, diagnostics).
    pub fn raw_map(&mut self, name: &str) -> io::Result<&mut Box<dyn RawMap>> {
        self.map(name)
    }

    fn map(&mut self, name: &str) -> io::Result<&mut Box<dyn RawMap>> {
        let ident = self.src.identity(name);
        let stale = match self.open.get(name) {
            Some((cached, _)) => *cached != ident,
            None => true,
        };
        if stale {
            let had = self.open.contains_key(name);
            let m = self.src.open(name)?;
            // A first open is not a restart; only a changed identity is.
            if had {
                self.reopened = true;
            }
            self.open.insert(name.to_string(), (ident, m));
        }
        Ok(&mut self.open.get_mut(name).expect("inserted above").1)
    }

    /// Cheap liveness probe: are the maps there (sidecar loaded)?
    pub fn available(&mut self) -> bool {
        self.map(MAP_BAN_V4).is_ok() && self.map(MAP_CONFIG).is_ok()
    }

    fn clamp(&self, ttl: Duration) -> Duration {
        ttl.min(self.max_ttl)
    }

    fn expiry(&self, ttl: Duration) -> u64 {
        self.src
            .now_ns()
            .saturating_add(self.clamp(ttl).as_nanos().min(u128::from(u64::MAX)) as u64)
    }

    // --- IP bans ----------------------------------------------------------

    fn ban_map(ip: IpAddr) -> &'static str {
        if ip.is_ipv4() {
            MAP_BAN_V4
        } else {
            MAP_BAN_V6
        }
    }

    pub fn ban_ip(&mut self, ip: IpAddr, ttl: Duration, reason: u32) -> io::Result<()> {
        let val = Val {
            expires_ns: self.expiry(ttl),
            flags: FLAG_DYNAMIC,
            reason,
        };
        self.map(Self::ban_map(ip))?
            .update(&ip_key(ip), &val.to_bytes())
    }

    pub fn unban_ip(&mut self, ip: IpAddr) -> io::Result<bool> {
        self.map(Self::ban_map(ip))?.delete(&ip_key(ip))
    }

    pub fn list_ip_bans(&mut self) -> io::Result<Vec<(IpAddr, Val)>> {
        let mut out = Vec::new();
        for name in [MAP_BAN_V4, MAP_BAN_V6] {
            let m = self.map(name)?;
            for k in m.keys()? {
                if let (Some(ip), Ok(Some(v))) = (ip_from_key(&k), m.lookup(&k)) {
                    if let Some(val) = Val::from_bytes(&v) {
                        out.push((ip, val));
                    }
                }
            }
        }
        Ok(out)
    }

    // --- JA4T bans --------------------------------------------------------

    pub fn ban_ja4t(&mut self, key: &Ja4tKey, ttl: Duration, monitor: bool) -> io::Result<()> {
        let flags = FLAG_DYNAMIC | if monitor { FLAG_MONITOR } else { 0 };
        let val = Val {
            expires_ns: self.expiry(ttl),
            flags,
            reason: REASON_JA4T,
        };
        self.map(MAP_JA4T_BAN)?
            .update(&key.to_bytes(), &val.to_bytes())
    }

    pub fn unban_ja4t(&mut self, key: &Ja4tKey) -> io::Result<bool> {
        self.map(MAP_JA4T_BAN)?.delete(&key.to_bytes())
    }

    pub fn list_ja4t_bans(&mut self) -> io::Result<Vec<(Ja4tKey, Val)>> {
        let m = self.map(MAP_JA4T_BAN)?;
        let mut out = Vec::new();
        for k in m.keys()? {
            if let (Some(key), Ok(Some(v))) = (Ja4tKey::from_bytes(&k), m.lookup(&k)) {
                if let Some(val) = Val::from_bytes(&v) {
                    out.push((key, val));
                }
            }
        }
        Ok(out)
    }

    // --- CIDR deny / allow sets -------------------------------------------

    fn net_map(set: NetSet, v4: bool) -> &'static str {
        match (set, v4) {
            (NetSet::Cidr, true) => MAP_CIDR_V4,
            (NetSet::Cidr, false) => MAP_CIDR_V6,
            (NetSet::Allow, true) => MAP_ALLOW_V4,
            (NetSet::Allow, false) => MAP_ALLOW_V6,
        }
    }

    pub fn put_net(
        &mut self,
        set: NetSet,
        net: IpNet,
        ttl: Option<Duration>,
        flags: u32,
        reason: u32,
    ) -> io::Result<()> {
        let expires_ns = ttl.map_or(0, |t| self.expiry(t));
        let val = Val {
            expires_ns,
            flags,
            reason,
        };
        self.map(Self::net_map(set, net.addr().is_ipv4()))?
            .update(&lpm_key(net), &val.to_bytes())
    }

    pub fn del_net(&mut self, set: NetSet, net: IpNet) -> io::Result<bool> {
        self.map(Self::net_map(set, net.addr().is_ipv4()))?
            .delete(&lpm_key(net))
    }

    pub fn list_nets(&mut self, set: NetSet) -> io::Result<Vec<(IpNet, Val)>> {
        let mut out = Vec::new();
        for v4 in [true, false] {
            let m = self.map(Self::net_map(set, v4))?;
            for k in m.keys()? {
                if let (Some(net), Ok(Some(v))) = (net_from_lpm_key(&k), m.lookup(&k)) {
                    if let Some(val) = Val::from_bytes(&v) {
                        out.push((net, val));
                    }
                }
            }
        }
        Ok(out)
    }

    // --- reconcile ---------------------------------------------------------

    /// Make the dynamic IP bans equal `desired` (address, remaining TTL):
    /// add missing, extend/shorten drifted, remove dynamic entries no longer
    /// wanted. Sidecar baseline entries (no `FLAG_DYNAMIC`) are never touched.
    pub fn sync_ip_bans(&mut self, desired: &[(IpAddr, Duration)]) -> io::Result<SyncReport> {
        let mut rep = SyncReport::default();
        let existing: HashMap<IpAddr, Val> = self.list_ip_bans()?.into_iter().collect();
        let want: HashMap<IpAddr, Duration> = desired.iter().copied().collect();
        for (ip, ttl) in &want {
            let new_exp = self.expiry(*ttl);
            match existing.get(ip) {
                Some(cur)
                    if cur.is_dynamic() && cur.expires_ns.abs_diff(new_exp) <= EXPIRY_SLACK_NS => {}
                Some(cur) if !cur.is_dynamic() => {}
                other => {
                    let val = Val {
                        expires_ns: new_exp,
                        flags: FLAG_DYNAMIC,
                        reason: REASON_BAN,
                    };
                    match self
                        .map(Self::ban_map(*ip))
                        .and_then(|m| m.update(&ip_key(*ip), &val.to_bytes()))
                    {
                        Ok(()) if other.is_some() => rep.updated += 1,
                        Ok(()) => rep.added += 1,
                        Err(e) => rep.fail(&e),
                    }
                }
            }
        }
        for (ip, cur) in &existing {
            if cur.is_dynamic() && !want.contains_key(ip) {
                match self.unban_ip(*ip) {
                    Ok(true) => rep.removed += 1,
                    Ok(false) => {}
                    Err(e) => rep.fail(&e),
                }
            }
        }
        Ok(rep)
    }

    pub fn sync_ja4t_bans(
        &mut self,
        desired: &[(Ja4tKey, Duration, bool)],
    ) -> io::Result<SyncReport> {
        let mut rep = SyncReport::default();
        let existing: HashMap<Ja4tKey, Val> = self.list_ja4t_bans()?.into_iter().collect();
        let mut want: HashSet<Ja4tKey> = HashSet::new();
        for (key, ttl, monitor) in desired {
            want.insert(*key);
            let flags = FLAG_DYNAMIC | if *monitor { FLAG_MONITOR } else { 0 };
            let new_exp = self.expiry(*ttl);
            match existing.get(key) {
                Some(cur)
                    if cur.flags == flags
                        && cur.expires_ns.abs_diff(new_exp) <= EXPIRY_SLACK_NS => {}
                other => match self.ban_ja4t(key, *ttl, *monitor) {
                    Ok(()) if other.is_some() => rep.updated += 1,
                    Ok(()) => rep.added += 1,
                    Err(e) => rep.fail(&e),
                },
            }
        }
        for (key, cur) in &existing {
            if cur.is_dynamic() && !want.contains(key) {
                match self.unban_ja4t(key) {
                    Ok(true) => rep.removed += 1,
                    Ok(false) => {}
                    Err(e) => rep.fail(&e),
                }
            }
        }
        Ok(rep)
    }

    /// Make the dynamic entries of a CIDR set equal `desired` (permanent,
    /// refreshed from feeds, so no kernel expiry).
    pub fn sync_nets(
        &mut self,
        set: NetSet,
        desired: &[IpNet],
        flags: u32,
        reason: u32,
    ) -> io::Result<SyncReport> {
        let mut rep = SyncReport::default();
        let existing: HashMap<IpNet, Val> = self.list_nets(set)?.into_iter().collect();
        let want: HashSet<IpNet> = desired.iter().map(|n| n.trunc()).collect();
        let flags = flags | FLAG_DYNAMIC;
        for net in &want {
            match existing.get(net) {
                Some(cur) if cur.flags == flags && cur.reason == reason => {}
                Some(cur) if !cur.is_dynamic() => {}
                other => match self.put_net(set, *net, None, flags, reason) {
                    Ok(()) if other.is_some() => rep.updated += 1,
                    Ok(()) => rep.added += 1,
                    Err(e) => rep.fail(&e),
                },
            }
        }
        for (net, cur) in &existing {
            if cur.is_dynamic() && !want.contains(net) {
                match self.del_net(set, *net) {
                    Ok(true) => rep.removed += 1,
                    Ok(false) => {}
                    Err(e) => rep.fail(&e),
                }
            }
        }
        Ok(rep)
    }

    /// Delete every dynamic entry (ban, ja4t, cidr). Baseline allow/deny
    /// entries written by the sidecar are kept. Returns the number removed.
    pub fn clear_dynamic(&mut self) -> io::Result<usize> {
        let mut n = 0;
        for (ip, v) in self.list_ip_bans()? {
            if v.is_dynamic() && self.unban_ip(ip)? {
                n += 1;
            }
        }
        for (k, v) in self.list_ja4t_bans()? {
            if v.is_dynamic() && self.unban_ja4t(&k)? {
                n += 1;
            }
        }
        for (net, v) in self.list_nets(NetSet::Cidr)? {
            if v.is_dynamic() && self.del_net(NetSet::Cidr, net)? {
                n += 1;
            }
        }
        Ok(n)
    }

    /// Remove entries whose kernel expiry has passed. The program already
    /// ignores them; this only frees map slots.
    pub fn prune_expired(&mut self) -> io::Result<usize> {
        let now = self.now_ns();
        let mut n = 0;
        for (ip, v) in self.list_ip_bans()? {
            if v.is_expired(now) && self.unban_ip(ip)? {
                n += 1;
            }
        }
        for (k, v) in self.list_ja4t_bans()? {
            if v.is_expired(now) && self.unban_ja4t(&k)? {
                n += 1;
            }
        }
        for set in [NetSet::Cidr, NetSet::Allow] {
            for (net, v) in self.list_nets(set)? {
                if v.is_expired(now) && self.del_net(set, net)? {
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    // --- config / ports / stats ------------------------------------------

    pub fn read_config(&mut self) -> io::Result<Option<Config>> {
        let m = self.map(MAP_CONFIG)?;
        Ok(m.lookup(&0u32.to_ne_bytes())?
            .and_then(|b| Config::from_bytes(&b)))
    }

    pub fn write_config(&mut self, cfg: Config) -> io::Result<()> {
        self.map(MAP_CONFIG)?
            .update(&0u32.to_ne_bytes(), &cfg.to_bytes())
    }

    /// Replace the guarded-port set. Ports in [`NEVER_GUARD_PORTS`] and port 0
    /// are dropped here as a second layer behind the kernel-side check.
    pub fn sync_ports(&mut self, ports: &[u16]) -> io::Result<SyncReport> {
        let mut rep = SyncReport::default();
        let want: HashSet<u16> = ports
            .iter()
            .copied()
            .filter(|p| *p != 0 && !NEVER_GUARD_PORTS.contains(p))
            .collect();
        let m = self.map(MAP_GUARD_PORTS)?;
        let have: HashSet<u16> = m
            .keys()?
            .iter()
            .filter_map(|k| k.get(0..2).map(|b| u16::from_ne_bytes([b[0], b[1]])))
            .collect();
        for p in want.difference(&have) {
            match m.update(&port_key(*p), &[1u8]) {
                Ok(()) => rep.added += 1,
                Err(e) => rep.fail(&e),
            }
        }
        for p in have.difference(&want) {
            match m.delete(&port_key(*p)) {
                Ok(_) => rep.removed += 1,
                Err(e) => rep.fail(&e),
            }
        }
        Ok(rep)
    }

    pub fn read_ports(&mut self) -> io::Result<Vec<u16>> {
        let m = self.map(MAP_GUARD_PORTS)?;
        let mut v: Vec<u16> = m
            .keys()?
            .iter()
            .filter_map(|k| k.get(0..2).map(|b| u16::from_ne_bytes([b[0], b[1]])))
            .collect();
        v.sort_unstable();
        Ok(v)
    }

    /// Summed per-CPU counters, indexed by `STAT_*`.
    pub fn read_stats(&mut self) -> io::Result<Vec<Stat>> {
        let m = self.map(MAP_STATS)?;
        let mut out = Vec::with_capacity(STAT_MAX as usize);
        for i in 0..STAT_MAX {
            let mut total = Stat::default();
            if let Some(cpus) = m.lookup_all_cpus(&i.to_ne_bytes())? {
                for v in cpus {
                    if let Some(s) = Stat::from_bytes(&v) {
                        total.packets = total.packets.saturating_add(s.packets);
                        total.bytes = total.bytes.saturating_add(s.bytes);
                    }
                }
            }
            out.push(total);
        }
        Ok(out)
    }

    /// `(entries, capacity)` per data map, for the status card.
    pub fn occupancy(&mut self) -> io::Result<Vec<(&'static str, u32, u32)>> {
        let mut out = Vec::new();
        for name in [
            MAP_BAN_V4,
            MAP_BAN_V6,
            MAP_CIDR_V4,
            MAP_CIDR_V6,
            MAP_ALLOW_V4,
            MAP_ALLOW_V6,
            MAP_JA4T_BAN,
        ] {
            let m = self.map(name)?;
            let used = m.keys()?.len() as u32;
            out.push((name, used, m.max_entries()));
        }
        Ok(out)
    }
}
