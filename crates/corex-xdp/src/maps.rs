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
    /// Every key with its value.
    fn entries(&mut self) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        entries_by_key(self)
    }
    /// How many entries there are.
    fn count(&mut self) -> io::Result<usize> {
        Ok(self.keys()?.len())
    }
    fn max_entries(&self) -> u32;
}

/// [`RawMap::entries`] with a lookup for each key. One that is deleted in the
/// meantime is left out.
pub(crate) fn entries_by_key<M: RawMap + ?Sized>(m: &mut M) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    for k in m.keys()? {
        if let Some(v) = m.lookup(&k)? {
            out.push((k, v));
        }
    }
    Ok(out)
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
    /// Instance recorded in the entries written here (see [`FLAG_OWNER_SHIFT`]).
    owner: u16,
    /// Entries per map: as last read, plus what the sync functions changed.
    counts: HashMap<&'static str, u32>,
}

impl XdpMaps {
    pub fn new(src: Box<dyn MapSource>, max_ttl: Duration) -> Self {
        Self {
            src,
            open: HashMap::new(),
            max_ttl,
            reopened: false,
            owner: 0,
            counts: HashMap::new(),
        }
    }

    /// Write entries as agent instance `owner`, and leave alone what another
    /// instance wrote.
    pub fn with_owner(mut self, owner: u16) -> Self {
        self.owner = owner;
        self
    }

    fn dynamic(&self, flags: u32) -> u32 {
        flags & FLAGS_POLICY | FLAG_DYNAMIC | u32::from(self.owner) << FLAG_OWNER_SHIFT
    }

    /// Another agent instance wrote it, and may still want it.
    fn is_foreign(&self, v: &Val) -> bool {
        v.is_dynamic() && v.owner() != 0 && v.owner() != self.owner
    }

    /// The entry holds what is wanted, up to `new_exp`. Of two instances that
    /// want the same entry for different times the longer one wins; otherwise
    /// they would rewrite it in turn.
    fn is_current(&self, cur: &Val, flags: u32, new_exp: u64) -> bool {
        let longer = cur.expires_ns.saturating_add(EXPIRY_SLACK_NS) >= new_exp;
        cur.flags & FLAGS_POLICY == flags & FLAGS_POLICY
            && if self.is_foreign(cur) {
                longer
            } else {
                cur.expires_ns.abs_diff(new_exp) <= EXPIRY_SLACK_NS
            }
    }

    /// Another agent instance holds the entry for at least as long. Writing it
    /// would take it over, and then end it when only this one is done with it.
    fn is_held(
        &mut self,
        map: &'static str,
        key: &[u8],
        flags: u32,
        new_exp: u64,
    ) -> io::Result<bool> {
        let cur = self.map(map)?.lookup(key)?;
        Ok(cur
            .and_then(|v| Val::from_bytes(&v))
            .is_some_and(|cur| self.is_foreign(&cur) && self.is_current(&cur, flags, new_exp)))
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

    /// Read a whole data map.
    fn entries(&mut self, name: &'static str) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.counts.remove(name);
        let all = self.map(name)?.entries()?;
        self.counts.insert(name, all.len() as u32);
        Ok(all)
    }

    fn count(&mut self, name: &'static str, change: i32) {
        if let Some(n) = self.counts.get_mut(name) {
            *n = n.saturating_add_signed(change);
        }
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

    /// Ban a source address, for IPv6 with its /64 (see [`ban_addr`]). A longer
    /// ban by another agent instance stays as it is.
    pub fn ban_ip(&mut self, ip: IpAddr, ttl: Duration, reason: u32) -> io::Result<()> {
        let ip = ban_addr(ip);
        let val = Val {
            expires_ns: self.expiry(ttl),
            flags: self.dynamic(0),
            reason,
        };
        let (map, key) = (Self::ban_map(ip), ip_key(ip));
        if self.is_held(map, &key, val.flags, val.expires_ns)? {
            return Ok(());
        }
        self.map(map)?.update(&key, &val.to_bytes())
    }

    /// Lift a source ban, unless it is a baseline entry or another agent
    /// instance wrote it.
    pub fn unban_ip(&mut self, ip: IpAddr) -> io::Result<bool> {
        let ip = ban_addr(ip);
        let cur = self.map(Self::ban_map(ip))?.lookup(&ip_key(ip))?;
        match cur.and_then(|v| Val::from_bytes(&v)) {
            Some(v) if v.is_dynamic() && !self.is_foreign(&v) => self.del_ban(ip),
            _ => Ok(false),
        }
    }

    /// Delete the entry stored under exactly `key`. An entry from before bans
    /// covered the /64 is under the full address.
    fn del_ban(&mut self, key: IpAddr) -> io::Result<bool> {
        self.map(Self::ban_map(key))?.delete(&ip_key(key))
    }

    pub fn list_ip_bans(&mut self) -> io::Result<Vec<(IpAddr, Val)>> {
        let mut out = Vec::new();
        for name in [MAP_BAN_V4, MAP_BAN_V6] {
            for (k, v) in self.entries(name)? {
                if let (Some(ip), Some(val)) = (ip_from_key(&k), Val::from_bytes(&v)) {
                    out.push((ip, val));
                }
            }
        }
        Ok(out)
    }

    // --- JA4T bans --------------------------------------------------------

    pub fn ban_ja4t(&mut self, key: &Ja4tKey, ttl: Duration, monitor: bool) -> io::Result<()> {
        let val = Val {
            expires_ns: self.expiry(ttl),
            flags: self.dynamic(if monitor { FLAG_MONITOR } else { 0 }),
            reason: REASON_JA4T,
        };
        let key = key.to_bytes();
        if self.is_held(MAP_JA4T_BAN, &key, val.flags, val.expires_ns)? {
            return Ok(());
        }
        self.map(MAP_JA4T_BAN)?.update(&key, &val.to_bytes())
    }

    pub fn unban_ja4t(&mut self, key: &Ja4tKey) -> io::Result<bool> {
        self.map(MAP_JA4T_BAN)?.delete(&key.to_bytes())
    }

    pub fn list_ja4t_bans(&mut self) -> io::Result<Vec<(Ja4tKey, Val)>> {
        let mut out = Vec::new();
        for (k, v) in self.entries(MAP_JA4T_BAN)? {
            if let (Some(key), Some(val)) = (Ja4tKey::from_bytes(&k), Val::from_bytes(&v)) {
                out.push((key, val));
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
        self.write_net(set, net, expires_ns, flags, reason)
    }

    fn write_net(
        &mut self,
        set: NetSet,
        net: IpNet,
        expires_ns: u64,
        flags: u32,
        reason: u32,
    ) -> io::Result<()> {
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
            for (k, v) in self.entries(Self::net_map(set, v4))? {
                if let (Some(net), Some(val)) = (net_from_lpm_key(&k), Val::from_bytes(&v)) {
                    out.push((net, val));
                }
            }
        }
        Ok(out)
    }

    // --- reconcile ---------------------------------------------------------

    /// Make the dynamic IP bans equal `desired` (address, remaining TTL):
    /// add missing, extend/shorten drifted, remove dynamic entries no longer
    /// wanted. Sidecar baseline entries (no `FLAG_DYNAMIC`) are never touched,
    /// and those of another agent instance are only ever extended.
    pub fn sync_ip_bans(&mut self, desired: &[(IpAddr, Duration)]) -> io::Result<SyncReport> {
        let mut rep = SyncReport::default();
        let existing: HashMap<IpAddr, Val> = self.list_ip_bans()?.into_iter().collect();
        let mut want: HashMap<IpAddr, Duration> = HashMap::new();
        for (ip, ttl) in desired {
            let e = want.entry(ban_addr(*ip)).or_default();
            *e = (*e).max(*ttl);
        }
        let flags = self.dynamic(0);
        for (ip, ttl) in &want {
            let new_exp = self.expiry(*ttl);
            match existing.get(ip) {
                Some(cur) if !cur.is_dynamic() || self.is_current(cur, flags, new_exp) => {}
                other => {
                    let val = Val {
                        expires_ns: new_exp,
                        flags,
                        reason: REASON_BAN,
                    };
                    match self
                        .map(Self::ban_map(*ip))
                        .and_then(|m| m.update(&ip_key(*ip), &val.to_bytes()))
                    {
                        Ok(()) if other.is_some() => rep.updated += 1,
                        Ok(()) => {
                            rep.added += 1;
                            self.count(Self::ban_map(*ip), 1);
                        }
                        Err(e) => rep.fail(&e),
                    }
                }
            }
        }
        for (ip, cur) in &existing {
            if cur.is_dynamic() && !self.is_foreign(cur) && !want.contains_key(ip) {
                match self.del_ban(*ip) {
                    Ok(true) => {
                        rep.removed += 1;
                        self.count(Self::ban_map(*ip), -1);
                    }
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
            let flags = self.dynamic(if *monitor { FLAG_MONITOR } else { 0 });
            let new_exp = self.expiry(*ttl);
            match existing.get(key) {
                Some(cur) if self.is_current(cur, flags, new_exp) => {}
                other => match self.ban_ja4t(key, *ttl, *monitor) {
                    Ok(()) if other.is_some() => rep.updated += 1,
                    Ok(()) => {
                        rep.added += 1;
                        self.count(MAP_JA4T_BAN, 1);
                    }
                    Err(e) => rep.fail(&e),
                },
            }
        }
        for (key, cur) in &existing {
            if cur.is_dynamic() && !self.is_foreign(cur) && !want.contains(key) {
                match self.unban_ja4t(key) {
                    Ok(true) => {
                        rep.removed += 1;
                        self.count(MAP_JA4T_BAN, -1);
                    }
                    Ok(false) => {}
                    Err(e) => rep.fail(&e),
                }
            }
        }
        Ok(rep)
    }

    /// Make the dynamic entries of a CIDR set equal `desired`. Each holds for
    /// `lease` and is renewed once a quarter of it has passed, so the entries
    /// lapse when nobody runs this any more. The TTL ceiling caps the lease of
    /// denies only: an allow entry has to outlast the bans it overrides.
    pub fn sync_nets(
        &mut self,
        set: NetSet,
        desired: &[IpNet],
        flags: u32,
        reason: u32,
        lease: Duration,
    ) -> io::Result<SyncReport> {
        let mut rep = SyncReport::default();
        let existing: HashMap<IpNet, Val> = self.list_nets(set)?.into_iter().collect();
        let want: HashSet<IpNet> = desired.iter().map(|n| n.trunc()).collect();
        let flags = self.dynamic(flags);
        let lease = match set {
            NetSet::Cidr => self.clamp(lease),
            NetSet::Allow => lease,
        };
        let now = self.now_ns();
        let at = |d: Duration| now.saturating_add(d.as_nanos().min(u128::from(u64::MAX)) as u64);
        let (renew_before, expires_ns) = (at(lease / 4 * 3), at(lease));
        let longest = expires_ns.saturating_add(EXPIRY_SLACK_NS);
        for net in &want {
            match existing.get(net) {
                Some(cur) if !cur.is_dynamic() => {}
                Some(cur)
                    if cur.flags & FLAGS_POLICY == flags & FLAGS_POLICY
                        && cur.reason == reason
                        && (renew_before..=longest).contains(&cur.expires_ns) => {}
                other => match self.write_net(set, *net, expires_ns, flags, reason) {
                    Ok(()) if other.is_some() => rep.updated += 1,
                    Ok(()) => {
                        rep.added += 1;
                        self.count(Self::net_map(set, matches!(net, IpNet::V4(_))), 1);
                    }
                    Err(e) => rep.fail(&e),
                },
            }
        }
        for (net, cur) in &existing {
            if cur.is_dynamic() && !self.is_foreign(cur) && !want.contains(net) {
                match self.del_net(set, *net) {
                    Ok(true) => {
                        rep.removed += 1;
                        self.count(Self::net_map(set, matches!(net, IpNet::V4(_))), -1);
                    }
                    Ok(false) => {}
                    Err(e) => rep.fail(&e),
                }
            }
        }
        Ok(rep)
    }

    /// Whether the maps hold an entry this instance wrote, or one from before
    /// instances were recorded.
    pub fn has_own_entries(&mut self) -> io::Result<bool> {
        let vals = self
            .list_ip_bans()?
            .into_iter()
            .map(|(_, v)| v)
            .chain(self.list_ja4t_bans()?.into_iter().map(|(_, v)| v))
            .chain(self.list_nets(NetSet::Cidr)?.into_iter().map(|(_, v)| v))
            .collect::<Vec<_>>();
        if vals.iter().any(|v| v.is_dynamic() && !self.is_foreign(v)) {
            return Ok(true);
        }
        // An allow entry without an owner is one that the sidecar gave up.
        let allow = self.list_nets(NetSet::Allow)?;
        Ok(allow
            .iter()
            .any(|(_, v)| v.is_dynamic() && v.owner() == self.owner))
    }

    /// Delete every dynamic entry (ban, ja4t, cidr, and allow after those it
    /// overrides), whichever instance wrote it. Baseline allow/deny entries
    /// written by the sidecar are kept. Returns the number removed.
    pub fn clear_dynamic(&mut self) -> io::Result<usize> {
        let mut n = 0;
        for (ip, v) in self.list_ip_bans()? {
            if v.is_dynamic() && self.del_ban(ip)? {
                n += 1;
            }
        }
        for (k, v) in self.list_ja4t_bans()? {
            if v.is_dynamic() && self.unban_ja4t(&k)? {
                n += 1;
            }
        }
        for set in [NetSet::Cidr, NetSet::Allow] {
            for (net, v) in self.list_nets(set)? {
                if v.is_dynamic() && self.del_net(set, net)? {
                    n += 1;
                }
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
            if v.is_expired(now) && self.del_ban(ip)? {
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
        self.counts.clear();
        self.occupancy_after_sync()
    }

    /// The same right after a reconcile, which has read the maps already. Only
    /// the allowlist, which the sidecar also writes, is read here.
    pub fn occupancy_after_sync(&mut self) -> io::Result<Vec<(&'static str, u32, u32)>> {
        self.counts.remove(MAP_ALLOW_V4);
        self.counts.remove(MAP_ALLOW_V6);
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
            let used = match self.counts.get(name) {
                Some(n) => *n,
                None => self.map(name)?.count()? as u32,
            };
            out.push((name, used, self.map(name)?.max_entries()));
        }
        Ok(out)
    }
}
