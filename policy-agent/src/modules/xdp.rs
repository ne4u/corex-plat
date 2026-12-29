//! XDP host-defense mirror.
//!
//! The `xdp-guard` sidecar loads and pins the XDP program; this module is the
//! *only* policy-agent code that touches the pinned maps. It mirrors three
//! things into them:
//!
//! * IP bans (agent bans, shared-state bans, IP-keyed rate-limit trips),
//! * JA4T bans (shared-state bans, JA4T-keyed rate limits, JA4T lists),
//! * static CIDR denies from Network lists,
//! * the networks CrowdSec bans, if the operator asks for it,
//! * the networks the operator allows (they win over all of the above).
//!
//! Design rules:
//!
//! * **One writer.** A dedicated thread owns the [`XdpMaps`] handle. Request
//!   paths only `try_send` into a bounded queue; a full queue bumps an
//!   overflow counter and schedules a full reconcile, so a ban flood never
//!   blocks a request and never loses a ban for long.
//! * **State, not events, is the truth.** Every mutation is also applied
//!   incrementally, but a periodic reconcile rebuilds the desired set from
//!   [`BanTables`] and converges the kernel maps to it. That heals dropped
//!   queue items, sidecar restarts (changed map identity) and map recreation.
//! * **Fail open.** Missing sidecar, missing bpffs or any map error only
//!   produces status — requests are unaffected.
//! * **Allow first.** Allowed networks are written before the mode and the
//!   denies, and hold for longer than any ban, so that nobody is locked out in
//!   between or after the agent is gone.
//! * **Dynamic entries only.** Everything written carries `FLAG_DYNAMIC`;
//!   baseline (allowlist) entries owned by the loader are never touched.
//! * **Shared maps.** Two agents on one host (HA compose) write to the same
//!   maps and do not know each other's rate-limit bans. Entries carry the
//!   agent's instance number, and each agent only removes its own. An entry
//!   that both want has one owner, the one that wants it for longer. When that
//!   one drops it, it is missing until the other's next reconcile.
//! * **Off means off.** The maps and the attached program outlive this
//!   process, so what an earlier run left is cleaned up when the feature is off
//!   at start, and turning it off is retried until it is done. If the agent is
//!   gone for good, every entry still lapses: bans have their TTL and list
//!   entries a lease that the reconcile renews.
//! * **Direct peers only.** IP bans are mirrored only when the bundle says
//!   `mirror_ip_bans` (the backend clears it when `restore_client_ip` makes
//!   `src-ip` a header-derived address), and never for loopback, link-local,
//!   multicast or unspecified addresses.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::{ArcSwap, ArcSwapOption};
use corex_xdp::{
    ban_addr, ja4t, Config, Ja4tKey, MapSource, NetSet, XdpMaps, MAP_BAN_V4, MAP_CONFIG,
    REASON_FEED, STAT_NAMES,
};
use dashmap::DashMap;
use ipnet::IpNet;
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::config::{ListKind, PolicyBundle, XdpCfg, XdpMode};
use crate::modules::bans::{BanObserver, BanTables};

/// Bounded work queue between request paths and the writer thread.
pub const QUEUE_CAP: usize = 4096;
/// Idle wake-up of the writer (timers, availability probe).
const TICK: Duration = Duration::from_secs(1);
/// How often to probe for a sidecar that is not there yet / went away.
const PROBE_EVERY: Duration = Duration::from_secs(10);
const PRUNE_EVERY: Duration = Duration::from_secs(60);
/// How long a list entry holds in the kernel without being renewed.
const LIST_LEASE: Duration = Duration::from_secs(3600);
/// Minimum spacing between overflow-triggered full reconciles.
const OVERFLOW_RECONCILE_GAP: Duration = Duration::from_secs(2);

type SourceFactory = Box<dyn Fn() -> Option<Box<dyn MapSource>> + Send + Sync>;

// ---------------------------------------------------------------------------
// Desired static state derived from a bundle
// ---------------------------------------------------------------------------

impl XdpCfg {
    /// Whether the bans of CrowdSec go to the kernel. They name visitors, so
    /// the same holds as for our own bans: only if the kernel sees visitors.
    fn wants_crowdsec(&self) -> bool {
        self.enabled && self.mirror_crowdsec && self.mirror_ip_bans && self.mode != XdpMode::Off
    }
}

/// The static (bundle-derived) half of the desired kernel state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Applied {
    pub cfg: XdpCfg,
    /// Deny CIDRs from `cfg.cidr_lists`.
    pub nets: Vec<IpNet>,
    /// Deny fingerprints from `cfg.ja4t_lists`.
    pub ja4ts: Vec<Ja4tKey>,
    /// Networks from `cfg.allow_cidrs`.
    pub allow: Vec<IpNet>,
    /// List rows refused (unparsable, too broad, or over the entry budget).
    pub skipped: usize,
}

/// A deny prefix this short would black-hole a large part of the internet;
/// feeds that contain one are almost certainly wrong, so the row is skipped.
fn too_broad(net: &IpNet) -> bool {
    match net {
        IpNet::V4(n) => n.prefix_len() < 8,
        IpNet::V6(n) => n.prefix_len() < 16,
    }
}

/// A network, or an address as the network of its own.
fn parse_net(s: &str) -> Option<IpNet> {
    let s = s.trim();
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
        .map(|n| n.trunc())
}

/// Addresses that must never be mirrored as source bans.
pub fn edge_safe_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(a) => !(a.is_link_local() || a.is_broadcast()),
        IpAddr::V6(a) => (a.segments()[0] & 0xffc0) != 0xfe80,
    }
}

impl Applied {
    pub fn from_bundle(bundle: &PolicyBundle) -> Self {
        let cfg = bundle.xdp.clone();
        let mut out = Applied {
            cfg: cfg.clone(),
            ..Default::default()
        };
        if !cfg.enabled {
            return out;
        }
        for e in &cfg.allow_cidrs {
            match parse_net(e) {
                // Allowing everything would switch the feature off unnoticed.
                Some(n) if n.prefix_len() > 0 => out.allow.push(n),
                _ => out.skipped += 1,
            }
        }
        let budget = cfg.max_list_entries;
        let mut seen_nets = std::collections::HashSet::new();
        let mut seen_ja4t = std::collections::HashSet::new();
        for (key, list) in &bundle.lists {
            let name = list.name.as_ref().unwrap_or(key);
            match list.kind {
                ListKind::Network if cfg.cidr_lists.iter().any(|n| n == name) => {
                    for e in &list.entries {
                        match parse_net(e) {
                            Some(n) if !too_broad(&n) && edge_safe_net(&n) => {
                                if seen_nets.len() >= budget && !seen_nets.contains(&n) {
                                    out.skipped += 1;
                                } else {
                                    seen_nets.insert(n);
                                }
                            }
                            _ => out.skipped += 1,
                        }
                    }
                }
                ListKind::Ja4t if cfg.ja4t_lists.iter().any(|n| n == name) => {
                    for e in &list.entries {
                        match ja4t::parse(e.trim()) {
                            Ok(k) => {
                                if seen_ja4t.len() >= budget && !seen_ja4t.contains(&k) {
                                    out.skipped += 1;
                                } else {
                                    seen_ja4t.insert(k);
                                }
                            }
                            Err(_) => out.skipped += 1,
                        }
                    }
                }
                _ => {}
            }
        }
        out.nets = seen_nets.into_iter().collect();
        out.nets.sort();
        out.ja4ts = seen_ja4t.into_iter().collect();
        out.ja4ts.sort();
        out
    }
}

fn edge_safe_net(n: &IpNet) -> bool {
    // A deny prefix that covers loopback/link-local/multicast is a mistake.
    let net_ip = n.network();
    edge_safe_ip(net_ip)
}

// ---------------------------------------------------------------------------
// Shared status / counters
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Counters {
    queued: AtomicU64,
    overflow: AtomicU64,
    applied: AtomicU64,
    errors: AtomicU64,
    reconciles: AtomicU64,
    deduped: AtomicU64,
}

#[derive(Debug, Clone, Default)]
struct Snapshot {
    /// Maps reachable at the last probe.
    available: bool,
    /// Writer has applied a config with `enabled`.
    active: bool,
    last_error: Option<String>,
    last_reconcile_unix: u64,
    last_report: Option<Value>,
    stats: Vec<(String, u64, u64)>,
    occupancy: Vec<(String, u32, u32)>,
    mirrored_ips: usize,
    mirrored_ja4t: usize,
    mirrored_nets: usize,
    skipped_list_rows: usize,
    /// How many of `mirrored_nets` are only there because of CrowdSec.
    mirrored_crowdsec: usize,
    skipped_crowdsec: usize,
}

struct Shared {
    counters: Counters,
    snap: Mutex<Snapshot>,
    /// What CrowdSec bans and until when, the most important first.
    crowdsec: Mutex<Arc<Vec<(IpNet, Instant)>>>,
    /// Set by request paths when the queue overflowed.
    dirty: AtomicBool,
    /// None while the maps are out of reach or the kernel does not have our
    /// modes.
    guard: ArcSwapOption<Guard>,
}

/// What the kernel drops banned addresses for, as read back from its maps.
struct Guard {
    /// The networks that it lets through whatever is banned, also those that
    /// only the sidecar allows.
    passes: Vec<IpNet>,
    /// The only ports that it drops anything on.
    ports: Vec<u16>,
}

enum Op {
    BanIp(IpAddr, Duration),
    UnbanIp(IpAddr),
    BanJa4t(Ja4tKey, Duration),
    /// Rebuild from `BanTables` (clear-all, unban storms).
    Reconcile,
    Configure(Box<Applied>),
}

// ---------------------------------------------------------------------------
// Mirror (request-path facade)
// ---------------------------------------------------------------------------

pub struct XdpMirror {
    cfg: ArcSwap<XdpCfg>,
    shared: Arc<Shared>,
    tx: OnceLock<SyncSender<Op>>,
    factory: SourceFactory,
    /// Recorded in the entries this agent writes.
    instance: u16,
    bans: Weak<BanTables>,
    /// Last fan-out deadline per banned address: hydration re-applies central
    /// records constantly, which must not become a map write per record.
    seen: DashMap<String, Instant>,
    status_file: Option<String>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl XdpMirror {
    /// Production wiring: pinned maps under `POLICY_AGENT_XDP_PIN_DIR`
    /// (default `/sys/fs/bpf/corex-xdp`; `off` disables), sidecar status from
    /// `POLICY_AGENT_XDP_STATUS_FILE`. Agents that share one host's maps each
    /// need their own `POLICY_AGENT_XDP_INSTANCE` (default 1).
    pub fn from_env(bans: &Arc<BanTables>) -> Arc<Self> {
        let dir =
            std::env::var("POLICY_AGENT_XDP_PIN_DIR").unwrap_or_else(|_| corex_xdp::PIN_DIR.into());
        let status_file = std::env::var("POLICY_AGENT_XDP_STATUS_FILE")
            .ok()
            .filter(|s| !s.is_empty());
        let factory: SourceFactory = if dir == "off" {
            Box::new(|| None)
        } else {
            linux_factory(dir)
        };
        let instance = std::env::var("POLICY_AGENT_XDP_INSTANCE").unwrap_or_default();
        let instance = match instance.trim() {
            "" => 1,
            s => s.parse().ok().filter(|n| *n > 0).unwrap_or_else(|| {
                warn!("POLICY_AGENT_XDP_INSTANCE: expected 1..=65535, got {s:?}; using 1");
                1
            }),
        };
        Self::with_factory(bans, factory, status_file, instance)
    }

    /// Tests inject an in-memory source.
    pub fn with_source(
        bans: &Arc<BanTables>,
        make: impl Fn() -> Box<dyn MapSource> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::with_factory(bans, Box::new(move || Some(make())), None, 1)
    }

    fn with_factory(
        bans: &Arc<BanTables>,
        factory: SourceFactory,
        status_file: Option<String>,
        instance: u16,
    ) -> Arc<Self> {
        let me = Arc::new(Self {
            cfg: ArcSwap::from_pointee(XdpCfg::default()),
            shared: Arc::new(Shared {
                counters: Counters::default(),
                snap: Mutex::new(Snapshot::default()),
                crowdsec: Mutex::default(),
                dirty: AtomicBool::new(false),
                guard: ArcSwapOption::empty(),
            }),
            tx: OnceLock::new(),
            factory,
            instance,
            bans: Arc::downgrade(bans),
            seen: DashMap::new(),
            status_file,
        });
        bans.set_observer(me.clone());
        me
    }

    pub fn enabled(&self) -> bool {
        self.cfg.load().enabled
    }

    /// True when an IP-keyed rate-limit trip should be mirrored at the edge.
    pub fn wants_rate_ip_bans(&self) -> bool {
        let c = self.cfg.load();
        c.enabled && c.mirror_ip_bans && c.mirror_rate_bans
    }

    /// Whether the kernel drops what comes from `ip` to `port` once it is
    /// banned there, so that nobody has to answer it: not if it only counts,
    /// cannot be reached, or always lets this address or port through. Takes no
    /// lock.
    pub fn drops_banned_ip(&self, ip: IpAddr, port: u16) -> bool {
        let c = self.cfg.load();
        if !c.enabled || !c.mirror_ip_bans || c.mode != XdpMode::Enforce || !edge_safe_ip(ip) {
            return false;
        }
        let ip = ip.to_canonical();
        let guard = self.shared.guard.load();
        guard.as_ref().is_some_and(|g| g.ports.contains(&port) && !g.passes.iter().any(|net| net.contains(&ip)))
    }

    /// True when a JA4T-keyed trip should be mirrored.
    pub fn wants_ja4t_bans(&self) -> bool {
        let c = self.cfg.load();
        c.enabled && c.ja4t_mode != XdpMode::Off && c.mirror_rate_bans
    }

    /// Install a new bundle-derived desired state (start/SIGHUP).
    pub fn apply(self: &Arc<Self>, applied: Applied) {
        let was = self.cfg.load().enabled;
        self.cfg.store(Arc::new(applied.cfg.clone()));
        if !applied.cfg.enabled && !was && self.tx.get().is_none() {
            // Not started. An earlier run may have been, and its entries stay
            // in the kernel: without maps there is nothing to undo.
            let maps = (self.factory)().and_then(|mut src| src.identity(MAP_CONFIG));
            if maps.is_none() {
                return;
            }
        }
        if let Some(tx) = self.ensure_worker() {
            // Configure must not be dropped: block briefly if the queue is
            // momentarily full (the writer drains it quickly).
            if tx.send(Op::Configure(Box::new(applied))).is_err() {
                warn!("xdp writer is gone; configuration not applied");
            }
        }
    }

    fn ensure_worker(self: &Arc<Self>) -> Option<&SyncSender<Op>> {
        if let Some(tx) = self.tx.get() {
            return Some(tx);
        }
        let (tx, rx) = sync_channel::<Op>(QUEUE_CAP);
        if self.tx.set(tx).is_err() {
            return self.tx.get();
        }
        let shared = self.shared.clone();
        let bans = self.bans.clone();
        let factory_src = (self.factory)();
        let instance = self.instance;
        let spawned = std::thread::Builder::new()
            .name("xdp-mirror".into())
            .spawn(move || {
                let mut w = Worker::new(factory_src, shared, bans, instance);
                w.run(rx);
            });
        if let Err(e) = spawned {
            warn!("cannot start xdp writer thread: {e}");
        }
        self.tx.get()
    }

    fn send(&self, op: Op) {
        let Some(tx) = self.tx.get() else { return };
        match tx.try_send(op) {
            Ok(()) => {
                self.shared.counters.queued.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(_)) => {
                self.shared
                    .counters
                    .overflow
                    .fetch_add(1, Ordering::Relaxed);
                self.shared.dirty.store(true, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Everything CrowdSec bans now. Kept while the feature is off, so that it
    /// is there when it is turned on.
    pub fn set_crowdsec_bans(&self, bans: Vec<(IpNet, Instant)>) {
        let new = Arc::new(bans);
        let old = match self.shared.crowdsec.lock() {
            Ok(mut held) => std::mem::replace(&mut *held, Arc::clone(&new)),
            Err(_) => return,
        };
        // The reconcile looks at the end of each ban by itself.
        let same = old.iter().map(|b| b.0).eq(new.iter().map(|b| b.0));
        if !same && self.cfg.load().wants_crowdsec() {
            self.send(Op::Reconcile);
        }
    }

    /// True when `key` was already fanned out with an equal or later deadline.
    fn recently_sent(&self, key: String, ttl: Duration) -> bool {
        let deadline = Instant::now() + ttl;
        if let Some(old) = self.seen.get(&key) {
            if *old > Instant::now() && deadline <= *old + Duration::from_secs(1) {
                self.shared.counters.deduped.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        self.seen.insert(key, deadline);
        false
    }

    /// Housekeeping (called from the agent's periodic sweep).
    pub fn sweep(&self) {
        let now = Instant::now();
        self.seen.retain(|_, d| *d > now);
    }

    /// Whether the maps can be opened right now, for the status while the
    /// feature is off: the writer does not look at them then, but the operator
    /// has to know before turning it on. Opens them, because a missing
    /// capability only shows there. Changes nothing.
    fn probe_maps(&self) -> (bool, Option<String>) {
        let Some(mut src) = (self.factory)() else {
            return (false, None);
        };
        for name in [MAP_CONFIG, MAP_BAN_V4] {
            if let Err(e) = src.open(name) {
                // No maps is the normal state of a host without the sidecar.
                let error = (e.kind() != std::io::ErrorKind::NotFound)
                    .then(|| format!("cannot open the xdp-guard map {name}: {e}"));
                return (false, error);
            }
        }
        (true, None)
    }

    /// Status document for `/debug/xdp`.
    pub fn status_json(&self) -> Value {
        let cfg = self.cfg.load_full();
        let mut snap = self
            .shared
            .snap
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        if !cfg.enabled {
            let (available, error) = self.probe_maps();
            snap.available = available;
            snap.last_error = error.or(snap.last_error);
        }
        let c = &self.shared.counters;
        let sidecar = self
            .status_file
            .as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Value>(&s).ok());
        // The file stays when the sidecar is gone. Its clock is ours: same host.
        let sidecar_age = sidecar
            .as_ref()
            .and_then(|s| s["published_unix"].as_u64())
            .map(|at| unix_now().saturating_sub(at));
        let stats: Value = snap
            .stats
            .iter()
            .map(|(n, p, b)| (n.clone(), json!({"packets": p, "bytes": b})))
            .collect::<serde_json::Map<_, _>>()
            .into();
        json!({
            "enabled": cfg.enabled,
            "active": snap.active,
            "available": snap.available,
            "platform_supported": cfg!(target_os = "linux"),
            "mode": mode_name(cfg.mode),
            "ja4t_mode": mode_name(cfg.ja4t_mode),
            "ports": cfg.ports,
            "mirror_ip_bans": cfg.mirror_ip_bans,
            "mirror_rate_bans": cfg.mirror_rate_bans,
            "mirror_crowdsec": cfg.mirror_crowdsec,
            "max_ttl_secs": cfg.max_ttl_secs,
            "last_error": snap.last_error,
            "last_reconcile_unix": snap.last_reconcile_unix,
            "last_report": snap.last_report,
            "mirrored": {
                "ips": snap.mirrored_ips,
                "ja4t": snap.mirrored_ja4t,
                "cidrs": snap.mirrored_nets,
                "skipped_list_rows": snap.skipped_list_rows,
                "crowdsec": snap.mirrored_crowdsec,
                "skipped_crowdsec": snap.skipped_crowdsec,
            },
            "queue": {
                "capacity": QUEUE_CAP,
                "queued": c.queued.load(Ordering::Relaxed),
                "overflow": c.overflow.load(Ordering::Relaxed),
                "applied": c.applied.load(Ordering::Relaxed),
                "errors": c.errors.load(Ordering::Relaxed),
                "reconciles": c.reconciles.load(Ordering::Relaxed),
                "deduped": c.deduped.load(Ordering::Relaxed),
            },
            "stats": stats,
            "occupancy": snap.occupancy.iter()
                .map(|(n, u, m)| json!({"map": n, "used": u, "capacity": m}))
                .collect::<Vec<_>>(),
            "sidecar": sidecar,
            "sidecar_age_secs": sidecar_age,
        })
    }

    /// Whether `ip` is currently held in the kernel ban maps (Zones viewer),
    /// for IPv6 with its /64.
    /// Cheap approximation from the mirror's fan-out table; the authoritative
    /// answer is the kernel map, reported by `/debug/xdp`.
    pub fn is_mirrored_ip(&self, ip: &IpAddr) -> bool {
        let c = self.cfg.load();
        c.enabled
            && c.mirror_ip_bans
            && edge_safe_ip(*ip)
            && self
                .seen
                .get(&ip_seen(*ip))
                .is_some_and(|d| *d > Instant::now())
    }
}

/// Key of a source address in [`XdpMirror::seen`]: what the kernel holds.
fn ip_seen(ip: IpAddr) -> String {
    format!("ip:{}", ban_addr(ip))
}

fn mode_name(m: XdpMode) -> &'static str {
    match m {
        XdpMode::Off => "off",
        XdpMode::Monitor => "monitor",
        XdpMode::Enforce => "enforce",
    }
}

#[cfg(target_os = "linux")]
fn linux_factory(dir: String) -> SourceFactory {
    Box::new(move || {
        Some(Box::new(corex_xdp::bpf::PinnedSource::new(dir.clone())) as Box<dyn MapSource>)
    })
}

#[cfg(not(target_os = "linux"))]
fn linux_factory(_dir: String) -> SourceFactory {
    Box::new(|| None)
}

impl BanObserver for XdpMirror {
    fn ip_banned(&self, ip: IpAddr, ttl: Duration) {
        let c = self.cfg.load();
        if !c.enabled || !c.mirror_ip_bans || !edge_safe_ip(ip) {
            return;
        }
        let ttl = ttl.min(Duration::from_secs(c.max_ttl_secs.max(1)));
        if ttl.is_zero() || self.recently_sent(ip_seen(ip), ttl) {
            return;
        }
        self.send(Op::BanIp(ip, ttl));
    }

    fn ip_unbanned(&self, ip: IpAddr) {
        self.seen.remove(&ip_seen(ip));
        if self.cfg.load().enabled {
            self.send(Op::UnbanIp(ip));
            if ban_addr(ip).is_ipv6() {
                // Another address of the same /64 may still be banned.
                self.shared.dirty.store(true, Ordering::Relaxed);
            }
        }
    }

    fn ja4t_banned(&self, fingerprint: &str, ttl: Duration) {
        let c = self.cfg.load();
        if !c.enabled || c.ja4t_mode == XdpMode::Off {
            return;
        }
        let Ok(key) = ja4t::parse(fingerprint) else {
            return;
        };
        let ttl = ttl.min(Duration::from_secs(c.max_ttl_secs.max(1)));
        if ttl.is_zero() || self.recently_sent(format!("ja4t:{fingerprint}"), ttl) {
            return;
        }
        self.send(Op::BanJa4t(key, ttl));
    }

    fn cleared(&self) {
        self.seen.clear();
        if self.cfg.load().enabled {
            self.send(Op::Reconcile);
        }
    }
}

// ---------------------------------------------------------------------------
// Writer thread
// ---------------------------------------------------------------------------

struct Worker {
    maps: Option<XdpMaps>,
    shared: Arc<Shared>,
    bans: Weak<BanTables>,
    applied: Applied,
    active: bool,
    /// Turned off, but the kernel may still hold what this agent (or an
    /// earlier run of it) wrote. Tried again until it is gone.
    standing_down: Option<StandDown>,
    available: bool,
    last_reconcile: Option<Instant>,
    last_probe: Instant,
    last_prune: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum StandDown {
    /// This run was active: there is something to undo.
    Always,
    /// Off since the start: only if an earlier run left entries. A sidecar
    /// that is used on its own keeps its configuration.
    IfLeftOver,
}

impl Worker {
    fn new(
        src: Option<Box<dyn MapSource>>,
        shared: Arc<Shared>,
        bans: Weak<BanTables>,
        instance: u16,
    ) -> Self {
        let maps = src.map(|s| XdpMaps::new(s, Duration::from_secs(86400)).with_owner(instance));
        if maps.is_none() {
            if let Ok(mut s) = shared.snap.lock() {
                s.last_error =
                    Some("XDP map access is not supported on this platform or is disabled".into());
            }
        }
        Self {
            maps,
            shared,
            bans,
            applied: Applied::default(),
            active: false,
            standing_down: None,
            available: false,
            last_reconcile: None,
            last_probe: Instant::now(),
            last_prune: Instant::now(),
        }
    }

    fn run(&mut self, rx: std::sync::mpsc::Receiver<Op>) {
        loop {
            match rx.recv_timeout(TICK) {
                Ok(op) => self.handle(op),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            self.tick();
        }
        info!("xdp mirror writer stopped");
    }

    fn set_error(&self, e: Option<String>) {
        if let Ok(mut s) = self.shared.snap.lock() {
            s.last_error = e;
        }
    }

    fn fail(&mut self, ctx: &str, e: &std::io::Error) {
        self.shared.counters.errors.fetch_add(1, Ordering::Relaxed);
        self.set_error(Some(format!("{ctx}: {e}")));
        if let Some(m) = self.maps.as_mut() {
            m.invalidate();
        }
    }

    fn handle(&mut self, op: Op) {
        match op {
            Op::Configure(applied) => {
                self.configure(*applied);
            }
            Op::Reconcile => {
                if self.active {
                    self.reconcile();
                }
            }
            _ if !self.active => {}
            Op::BanIp(ip, ttl) => {
                let Some(m) = self.maps.as_mut() else { return };
                match m.ban_ip(ip, ttl, corex_xdp::REASON_BAN) {
                    Ok(()) => {
                        self.shared.counters.applied.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => self.fail("ban_ip", &e),
                }
            }
            Op::UnbanIp(ip) => self.unban_ip(ip),
            Op::BanJa4t(key, ttl) => {
                let monitor = self.applied.cfg.ja4t_mode != XdpMode::Enforce;
                let Some(m) = self.maps.as_mut() else { return };
                match m.ban_ja4t(&key, ttl, monitor) {
                    Ok(()) => {
                        self.shared.counters.applied.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => self.fail("ban_ja4t", &e),
                }
            }
        }
    }

    /// Remove one address, but only if this agent wrote it.
    fn unban_ip(&mut self, ip: IpAddr) {
        let Some(m) = self.maps.as_mut() else { return };
        match m.unban_ip(ip) {
            Ok(_) => {
                self.shared.counters.applied.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => self.fail("unban_ip", &e),
        }
    }

    fn configure(&mut self, applied: Applied) {
        let was_active = self.active;
        let enabled = applied.cfg.enabled;
        self.applied = applied;
        if let Some(m) = self.maps.as_mut() {
            m.set_max_ttl(Duration::from_secs(self.applied.cfg.max_ttl_secs.max(1)));
        }
        if !enabled {
            self.active = false;
            if let Ok(mut s) = self.shared.snap.lock() {
                s.active = false;
            }
            if was_active {
                self.standing_down = Some(StandDown::Always);
            } else if self.standing_down.is_none() {
                self.standing_down = Some(StandDown::IfLeftOver);
            }
            self.stand_down();
            return;
        }
        self.active = true;
        self.standing_down = None;
        if let Ok(mut s) = self.shared.snap.lock() {
            s.active = true;
        }
        self.reconcile();
    }

    /// Master switch turned off: stand the program down (it keeps running; it
    /// just passes everything) and remove what we mirrored. The switch comes
    /// first, so that traffic flows even if the rest fails.
    fn stand_down(&mut self) {
        let Some(why) = self.standing_down else { return };
        self.last_probe = Instant::now();
        let Some(m) = self.maps.as_mut() else {
            self.standing_down = None;
            return;
        };
        let res = (|| -> std::io::Result<()> {
            if why == StandDown::IfLeftOver && !m.has_own_entries()? {
                return Ok(());
            }
            // From here on it is to be finished, whatever is left by then.
            self.standing_down = Some(StandDown::Always);
            if let Some(mut cfg) = m.read_config()? {
                cfg.enabled = false;
                m.write_config(cfg)?;
            }
            m.clear_dynamic()?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.standing_down = None;
                self.set_error(None);
            }
            // The sidecar removed its maps, and the entries with them.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.standing_down = None,
            Err(e) => self.fail("turning XDP off (will retry)", &e),
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if !self.active {
            if self.standing_down.is_some() && now.duration_since(self.last_probe) >= PROBE_EVERY {
                self.stand_down();
            }
            return;
        }
        let overflowed = self.shared.dirty.swap(false, Ordering::Relaxed);
        let interval = Duration::from_secs(self.applied.cfg.reconcile_secs.max(5));
        let due = self
            .last_reconcile
            .is_none_or(|t| now.duration_since(t) >= interval);
        let gap_ok = self
            .last_reconcile
            .is_none_or(|t| now.duration_since(t) >= OVERFLOW_RECONCILE_GAP);
        // Cheap liveness probe (two stat calls): notices the sidecar going
        // away, coming back, or re-creating a map (new identity).
        let mut changed = false;
        if now.duration_since(self.last_probe) >= PROBE_EVERY || self.available {
            self.last_probe = now;
            if let Some(m) = self.maps.as_mut() {
                let up = m.available();
                changed = up != self.available || m.take_reopened();
            }
        }
        if due || changed || (overflowed && gap_ok) {
            self.reconcile();
        } else if overflowed {
            self.shared.dirty.store(true, Ordering::Relaxed);
        }
        if now.duration_since(self.last_prune) >= PRUNE_EVERY {
            self.last_prune = now;
            if let Some(m) = self.maps.as_mut() {
                if let Err(e) = m.prune_expired() {
                    self.fail("prune", &e);
                }
            }
        }
    }

    /// Converge the kernel maps to the desired state.
    fn reconcile(&mut self) {
        self.last_reconcile = Some(Instant::now());
        self.last_probe = Instant::now();
        self.shared
            .counters
            .reconciles
            .fetch_add(1, Ordering::Relaxed);
        let cfg = self.applied.cfg.clone();
        let bans = self.bans.upgrade();
        let Some(m) = self.maps.as_mut() else {
            return;
        };
        if !m.available() {
            self.available = false;
            self.shared.guard.store(None);
            if let Ok(mut s) = self.shared.snap.lock() {
                s.available = false;
                s.last_error = Some("xdp-guard maps are not pinned (sidecar not running?)".into());
            }
            return;
        }
        let was_unavailable = !self.available;
        self.available = true;
        let mut report = json!({});
        let mut first_err: Option<String> = None;

        let allow_lease = Duration::from_secs(cfg.max_ttl_secs.max(1).saturating_mul(2));
        note(
            "allow",
            m.sync_nets(
                NetSet::Allow,
                &self.applied.allow,
                0,
                corex_xdp::REASON_ALLOW,
                allow_lease,
            ),
            &mut report,
            &mut first_err,
        );

        // Kernel-side config is owned by the agent once it is enabled.
        let want = Config {
            enabled: true,
            ip_mode: cfg.mode.kernel(),
            cidr_mode: cfg.mode.kernel(),
            ja4t_mode: cfg.ja4t_mode.kernel(),
            sample_rate: cfg.sample_rate,
            initialized: true,
        };
        let configured = match m.read_config() {
            Ok(cur) if cur == Some(want) => true,
            Ok(_) => match m.write_config(want) {
                Ok(()) => true,
                Err(e) => {
                    report["config"] = json!({"error": e.to_string()});
                    first_err.get_or_insert(format!("config: {e}"));
                    false
                }
            },
            Err(e) => {
                first_err.get_or_insert(format!("config: {e}"));
                false
            }
        };
        note(
            "ports",
            m.sync_ports(&cfg.ports),
            &mut report,
            &mut first_err,
        );
        // Read back, as the sidecar allows networks that no bundle names, and
        // not every port has to have got there.
        let guard = match (m.list_nets(NetSet::Allow), m.read_ports()) {
            (Ok(nets), Ok(ports)) => configured.then(|| {
                Arc::new(Guard { passes: nets.into_iter().map(|(net, _)| net).collect(), ports })
            }),
            (Err(e), _) => {
                first_err.get_or_insert(format!("allow: {e}"));
                None
            }
            (_, Err(e)) => {
                first_err.get_or_insert(format!("ports: {e}"));
                None
            }
        };
        self.shared.guard.store(guard);

        // IP bans.
        let ips: Vec<(IpAddr, Duration)> = if cfg.mirror_ip_bans {
            bans.as_ref()
                .map(|b| b.active_edge_ips())
                .unwrap_or_default()
                .into_iter()
                .filter(|(ip, _)| edge_safe_ip(*ip))
                .collect()
        } else {
            Vec::new()
        };
        let mirrored_ips = ips.len();
        note("ip_bans", m.sync_ip_bans(&ips), &mut report, &mut first_err);

        // JA4T: dynamic bans + list entries.
        let monitor = cfg.ja4t_mode != XdpMode::Enforce;
        let mut ja4: HashMap<Ja4tKey, Duration> = HashMap::new();
        if cfg.ja4t_mode != XdpMode::Off {
            if let Some(b) = bans.as_ref() {
                for (fp, secs) in b.active_ja4ts() {
                    if let Ok(k) = ja4t::parse(&fp) {
                        ja4.insert(k, Duration::from_secs(u64::from(secs)));
                    }
                }
            }
            for k in &self.applied.ja4ts {
                let e = ja4.entry(*k).or_default();
                *e = (*e).max(LIST_LEASE);
            }
        }
        let desired: Vec<(Ja4tKey, Duration, bool)> =
            ja4.into_iter().map(|(k, t)| (k, t, monitor)).collect();
        let mirrored_ja4t = desired.len();
        note(
            "ja4t",
            m.sync_ja4t_bans(&desired),
            &mut report,
            &mut first_err,
        );

        // CIDR denies: the lists first, then CrowdSec as far as there is room.
        let mut nets = if cfg.mode == XdpMode::Off {
            Vec::new()
        } else {
            self.applied.nets.clone()
        };
        let listed = nets.len();
        let mut skipped_crowdsec = 0;
        if cfg.wants_crowdsec() {
            let bans = self
                .shared
                .crowdsec
                .lock()
                .map(|held| Arc::clone(&held))
                .unwrap_or_default();
            let now = Instant::now();
            for (net, _) in bans.iter().filter(|(_, until)| *until > now) {
                if self.applied.nets.binary_search(net).is_ok() {
                    continue;
                }
                if nets.len() < cfg.max_list_entries && !too_broad(net) && edge_safe_net(net) {
                    nets.push(*net);
                } else {
                    skipped_crowdsec += 1;
                }
            }
        }
        let mirrored_nets = nets.len();
        note(
            "cidr",
            m.sync_nets(NetSet::Cidr, &nets, 0, REASON_FEED, LIST_LEASE),
            &mut report,
            &mut first_err,
        );

        let stats = m.read_stats().ok().map(|s| {
            s.iter()
                .enumerate()
                .map(|(i, v)| (STAT_NAMES[i].to_string(), v.packets, v.bytes))
                .collect::<Vec<_>>()
        });
        let occupancy = m.occupancy_after_sync().ok().map(|o| {
            o.into_iter()
                .map(|(n, u, c)| (n.to_string(), u, c))
                .collect::<Vec<_>>()
        });

        if let Ok(mut s) = self.shared.snap.lock() {
            s.available = true;
            s.active = true;
            s.last_reconcile_unix = unix_now();
            s.last_report = Some(report);
            s.mirrored_ips = mirrored_ips;
            s.mirrored_ja4t = mirrored_ja4t;
            s.mirrored_nets = mirrored_nets;
            s.skipped_list_rows = self.applied.skipped;
            s.mirrored_crowdsec = mirrored_nets - listed;
            s.skipped_crowdsec = skipped_crowdsec;
            if let Some(st) = stats {
                s.stats = st;
            }
            if let Some(o) = occupancy {
                s.occupancy = o;
            }
            s.last_error = first_err.clone();
        }
        if first_err.is_some() {
            self.shared.counters.errors.fetch_add(1, Ordering::Relaxed);
        }
        if was_unavailable {
            info!("xdp-guard maps reachable; mirrored {mirrored_ips} ip / {mirrored_ja4t} ja4t / {mirrored_nets} cidr entries");
        }
    }
}

fn note(
    what: &str,
    r: std::io::Result<corex_xdp::SyncReport>,
    report: &mut Value,
    first_err: &mut Option<String>,
) {
    match r {
        Ok(r) => {
            report[what] = json!({"added": r.added, "updated": r.updated, "removed": r.removed, "errors": r.errors});
            if r.errors > 0 && first_err.is_none() {
                *first_err = Some(format!("{what}: {}", r.last_error.unwrap_or_default()));
            }
        }
        Err(e) => {
            report[what] = json!({"error": e.to_string()});
            if first_err.is_none() {
                *first_err = Some(format!("{what}: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corex_xdp::mem::MemSource;
    use corex_xdp::{Val, MAP_BAN_V4, MAP_BAN_V6, MODE_ENFORCE, MODE_MONITOR};
    use std::net::Ipv4Addr;

    const GOLDEN: &str = "64240_2-4-8-1-3_1460_7";

    fn cfg_on() -> XdpCfg {
        XdpCfg {
            enabled: true,
            mode: XdpMode::Enforce,
            ja4t_mode: XdpMode::Monitor,
            ports: vec![80, 443, 22],
            reconcile_secs: 5,
            ..XdpCfg::default()
        }
    }

    fn setup(cfg: XdpCfg) -> (Arc<BanTables>, Arc<XdpMirror>, MemSource) {
        let mem = MemSource::new();
        let (bans, mirror) = agent(&mem, 1);
        mirror.apply(Applied {
            cfg,
            ..Default::default()
        });
        (bans, mirror, mem)
    }

    /// An agent on the maps in `mem`, not yet configured.
    fn agent(mem: &MemSource, instance: u16) -> (Arc<BanTables>, Arc<XdpMirror>) {
        let bans = Arc::new(BanTables::default());
        let mem = mem.clone();
        let make: SourceFactory = Box::new(move || Some(Box::new(mem.clone())));
        let mirror = XdpMirror::with_factory(&bans, make, None, instance);
        (bans, mirror)
    }

    fn off() -> Applied {
        Applied {
            cfg: XdpCfg {
                enabled: false,
                ..cfg_on()
            },
            ..Default::default()
        }
    }

    fn with_feed() -> Applied {
        Applied {
            cfg: cfg_on(),
            nets: vec!["203.0.113.0/24".parse().unwrap()],
            ..Default::default()
        }
    }

    fn kernel_enabled(mem: &MemSource) -> bool {
        let b = mem.dump(MAP_CONFIG);
        Config::from_bytes(&b[0].1).unwrap().enabled
    }

    /// Poll until `f` is true (the writer is a thread).
    fn wait_for(mut f: impl FnMut() -> bool) {
        for _ in 0..400 {
            if f() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("condition not reached in time");
    }

    fn count(mem: &MemSource, name: &str) -> usize {
        mem.dump(name).len()
    }

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn edge_safe_ip_rejects_special_addresses() {
        assert!(!edge_safe_ip(ip(127, 0, 0, 1)));
        assert!(!edge_safe_ip(ip(0, 0, 0, 0)));
        assert!(!edge_safe_ip(ip(169, 254, 1, 1)));
        assert!(!edge_safe_ip(ip(224, 0, 0, 1)));
        assert!(!edge_safe_ip("::1".parse().unwrap()));
        assert!(!edge_safe_ip("fe80::1".parse().unwrap()));
        assert!(!edge_safe_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(edge_safe_ip(ip(203, 0, 113, 9)));
        assert!(edge_safe_ip("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn config_and_ports_are_written_on_configure() {
        let (_bans, mirror, mem) = setup(cfg_on());
        wait_for(|| count(&mem, corex_xdp::MAP_GUARD_PORTS) == 2);
        let cfgb = mem.dump(corex_xdp::MAP_CONFIG);
        let c = Config::from_bytes(&cfgb[0].1).unwrap();
        assert!(c.enabled && c.initialized);
        assert_eq!(c.ip_mode, MODE_ENFORCE);
        assert_eq!(c.ja4t_mode, MODE_MONITOR);
        // port 22 is never guarded
        let ports = mem.dump(corex_xdp::MAP_GUARD_PORTS);
        assert!(ports
            .iter()
            .all(|(k, _)| u16::from_ne_bytes([k[0], k[1]]) != 22));
        assert!(mirror.status_json()["enabled"].as_bool().unwrap());
    }

    #[test]
    fn ip_ban_is_mirrored_and_unban_removes_it() {
        let (bans, _mirror, mem) = setup(cfg_on());
        bans.ban_ip(ip(198, 51, 100, 7), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        bans.unban_ip(&ip(198, 51, 100, 7));
        wait_for(|| count(&mem, MAP_BAN_V4) == 0);
    }

    #[test]
    fn special_addresses_are_never_mirrored() {
        let (bans, _mirror, mem) = setup(cfg_on());
        bans.ban_ip(ip(127, 0, 0, 1), Duration::from_secs(600));
        bans.ban_ip("fe80::1".parse().unwrap(), Duration::from_secs(600));
        bans.ban_ip(ip(198, 51, 100, 8), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(&mem, MAP_BAN_V4), 1);
        assert_eq!(count(&mem, MAP_BAN_V6), 0);
    }

    #[test]
    fn realip_deployments_do_not_mirror_ip_bans() {
        let (bans, mirror, mem) = setup(XdpCfg {
            mirror_ip_bans: false,
            ..cfg_on()
        });
        bans.ban_ip(ip(198, 51, 100, 9), Duration::from_secs(600));
        bans.ban_edge_ip(ip(198, 51, 100, 10), Duration::from_secs(600));
        assert!(!mirror.wants_rate_ip_bans());
        wait_for(|| count(&mem, corex_xdp::MAP_GUARD_PORTS) > 0);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(&mem, MAP_BAN_V4), 0);
    }

    #[test]
    fn edge_only_bans_mirror_without_agent_level_enforcement() {
        let (bans, mirror, mem) = setup(cfg_on());
        assert!(mirror.wants_rate_ip_bans());
        bans.ban_edge_ip(ip(198, 51, 100, 11), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        assert!(
            !bans.is_banned_ip(&ip(198, 51, 100, 11)),
            "edge bans must not become 403s"
        );
    }

    #[test]
    fn ttl_is_clamped_to_max() {
        let (bans, _mirror, mem) = setup(XdpCfg {
            max_ttl_secs: 60,
            ..cfg_on()
        });
        bans.ban_ip(ip(198, 51, 100, 12), Duration::from_secs(86400));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        let (_, v) = &mem.dump(MAP_BAN_V4)[0];
        let val = Val::from_bytes(v).unwrap();
        // expiry is now_ns + at most 60s (+ slack for the test clock)
        assert!(
            val.expires_ns <= 1_000_000_000 + 61_000_000_000,
            "{}",
            val.expires_ns
        );
        assert!(val.is_dynamic());
    }

    #[test]
    fn ja4t_ban_is_mirrored_with_monitor_flag_until_enforced() {
        let (bans, _m, mem) = setup(cfg_on());
        assert!(bans.ban_ja4t(GOLDEN, Duration::from_secs(300)));
        wait_for(|| count(&mem, corex_xdp::MAP_JA4T_BAN) == 1);
        let (_, v) = &mem.dump(corex_xdp::MAP_JA4T_BAN)[0];
        let val = Val::from_bytes(v).unwrap();
        assert!(val.flags & corex_xdp::FLAG_MONITOR != 0);
        assert!(bans.is_banned_ja4t(GOLDEN));
        assert!(!bans.ban_ja4t("not-a-fingerprint", Duration::from_secs(5)));
    }

    #[test]
    fn ja4t_enforce_mode_clears_monitor_flag() {
        let (bans, _m, mem) = setup(XdpCfg {
            ja4t_mode: XdpMode::Enforce,
            ..cfg_on()
        });
        bans.ban_ja4t(GOLDEN, Duration::from_secs(300));
        wait_for(|| count(&mem, corex_xdp::MAP_JA4T_BAN) == 1);
        let (_, v) = &mem.dump(corex_xdp::MAP_JA4T_BAN)[0];
        assert_eq!(
            Val::from_bytes(v).unwrap().flags & corex_xdp::FLAG_MONITOR,
            0
        );
    }

    #[test]
    fn clear_all_empties_kernel_bans_but_keeps_list_entries() {
        let bans = Arc::new(BanTables::default());
        let mem = MemSource::new();
        let m2 = mem.clone();
        let mirror = XdpMirror::with_source(&bans, move || Box::new(m2.clone()));
        let key = ja4t::parse(GOLDEN).unwrap();
        mirror.apply(Applied {
            cfg: cfg_on(),
            ja4ts: vec![key],
            ..Default::default()
        });
        bans.ban_ip(ip(198, 51, 100, 13), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1 && count(&mem, corex_xdp::MAP_JA4T_BAN) == 1);
        bans.clear_all();
        wait_for(|| count(&mem, MAP_BAN_V4) == 0);
        assert_eq!(
            count(&mem, corex_xdp::MAP_JA4T_BAN),
            1,
            "list-derived entry survives a ban clear"
        );
    }

    #[test]
    fn reconcile_heals_sidecar_restart_and_baseline_entries_survive() {
        let (bans, _m, mem) = setup(cfg_on());
        // A baseline (non-dynamic) allow entry owned by the loader.
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        mem.put_raw(
            corex_xdp::MAP_ALLOW_V4,
            &corex_xdp::lpm_key(net),
            &Val {
                expires_ns: 0,
                flags: 0,
                reason: corex_xdp::REASON_BASELINE,
            }
            .to_bytes(),
        );
        bans.ban_ip(ip(198, 51, 100, 14), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        // Sidecar restarts: maps are recreated empty (new identity).
        mem.recreate(MAP_BAN_V4);
        assert_eq!(count(&mem, MAP_BAN_V4), 0);
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        assert_eq!(count(&mem, corex_xdp::MAP_ALLOW_V4), 1);
    }

    #[test]
    fn cidr_list_is_pushed_and_overbroad_rows_are_skipped() {
        let mut lists = HashMap::new();
        lists.insert(
            "network:feed".to_string(),
            crate::config::ListCfg {
                kind: ListKind::Network,
                name: Some("feed".into()),
                entries: vec![
                    "203.0.113.0/24".into(),
                    "0.0.0.0/0".into(),
                    "198.51.100.5".into(),
                    "garbage".into(),
                    "127.0.0.0/8".into(),
                ],
            },
        );
        let bundle = PolicyBundle {
            lists,
            xdp: XdpCfg {
                cidr_lists: vec!["feed".into()],
                ..cfg_on()
            },
            ..Default::default()
        };
        let applied = Applied::from_bundle(&bundle);
        assert_eq!(applied.nets.len(), 2);
        assert_eq!(applied.skipped, 3);

        let bans = Arc::new(BanTables::default());
        let mem = MemSource::new();
        let m2 = mem.clone();
        let mirror = XdpMirror::with_source(&bans, move || Box::new(m2.clone()));
        mirror.apply(applied);
        wait_for(|| count(&mem, corex_xdp::MAP_CIDR_V4) == 2);
        // Dropping the list from the bundle removes the entries again.
        mirror.apply(Applied {
            cfg: cfg_on(),
            ..Default::default()
        });
        wait_for(|| count(&mem, corex_xdp::MAP_CIDR_V4) == 0);
    }

    #[test]
    fn crowdsec_bans_are_dropped_only_if_asked_for() {
        let on = XdpCfg {
            mirror_crowdsec: true,
            max_list_entries: 3,
            ..cfg_on()
        };
        let bans = Arc::new(BanTables::default());
        let mem = MemSource::new();
        let m2 = mem.clone();
        let mirror = XdpMirror::with_source(&bans, move || Box::new(m2.clone()));
        let apply = |cfg: XdpCfg| {
            mirror.apply(Applied {
                cfg,
                nets: vec!["203.0.113.0/24".parse().unwrap()],
                ..Default::default()
            })
        };
        let nets = || count(&mem, corex_xdp::MAP_CIDR_V4) + count(&mem, corex_xdp::MAP_CIDR_V6);
        let later = Instant::now() + Duration::from_secs(600);
        let ban = |net: &str| (net.parse::<IpNet>().unwrap(), later);
        mirror.set_crowdsec_bans(vec![
            ban("203.0.113.0/24"),
            ban("0.0.0.0/2"),
            ban("127.0.0.1/32"),
            ban("198.51.100.7/32"),
            ban("2001:db8::7/128"),
            ban("198.51.100.8/32"),
        ]);

        // Not without the switch, nor if the kernel sees a CDN instead of visitors.
        for cfg in [
            cfg_on(),
            XdpCfg { mirror_ip_bans: false, ..on.clone() },
        ] {
            let before = mirror.status_json()["queue"]["reconciles"].as_u64();
            apply(cfg);
            wait_for(|| mirror.status_json()["queue"]["reconciles"].as_u64() > before);
            wait_for(|| nets() == 1);
            assert_eq!(mirror.status_json()["mirrored"]["crowdsec"], 0);
        }

        // The list keeps its place; of the rest, two fit.
        apply(on.clone());
        wait_for(|| nets() == 3);
        wait_for(|| mirror.status_json()["mirrored"]["crowdsec"] == 2);
        let mirrored = mirror.status_json()["mirrored"].clone();
        assert_eq!((&mirrored["cidrs"], &mirrored["skipped_crowdsec"]), (&json!(3), &json!(3)));

        // A lifted ban leaves without waiting for the next full reconcile.
        mirror.set_crowdsec_bans(vec![ban("198.51.100.8/32")]);
        wait_for(|| nets() == 2);
        // One that has run out is not written, even if CrowdSec is not reached any more.
        mirror.set_crowdsec_bans(vec![("198.51.100.9/32".parse().unwrap(), Instant::now())]);
        wait_for(|| nets() == 1);

        mirror.set_crowdsec_bans(vec![ban("198.51.100.8/32")]);
        wait_for(|| nets() == 2);
        apply(XdpCfg { mode: XdpMode::Off, ..on });
        wait_for(|| nets() == 0);
    }

    #[test]
    fn disabling_removes_mirrored_state_and_stands_the_program_down() {
        let (bans, mirror, mem) = setup(cfg_on());
        bans.ban_ip(ip(198, 51, 100, 15), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        mirror.apply(Applied {
            cfg: XdpCfg {
                enabled: false,
                ..cfg_on()
            },
            ..Default::default()
        });
        wait_for(|| count(&mem, MAP_BAN_V4) == 0);
        wait_for(|| {
            let b = mem.dump(corex_xdp::MAP_CONFIG);
            b.first()
                .is_some_and(|(_, v)| !Config::from_bytes(v).unwrap().enabled)
        });
        // Further bans are ignored while disabled.
        bans.ban_ip(ip(198, 51, 100, 16), Duration::from_secs(600));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(&mem, MAP_BAN_V4), 0);
    }

    #[test]
    fn disabled_from_the_start_never_touches_maps() {
        let bans = Arc::new(BanTables::default());
        let mem = MemSource::new();
        let m2 = mem.clone();
        let mirror = XdpMirror::with_source(&bans, move || Box::new(m2.clone()));
        mirror.apply(Applied {
            cfg: XdpCfg::default(),
            ..Default::default()
        });
        bans.ban_ip(ip(198, 51, 100, 17), Duration::from_secs(600));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(&mem, MAP_BAN_V4), 0);
        assert_eq!(count(&mem, corex_xdp::MAP_CONFIG), 0);
        // Nor a sidecar that is used without the agent.
        let own = Config {
            ip_mode: MODE_ENFORCE,
            ..Default::default()
        };
        mem.put_raw(MAP_CONFIG, &0u32.to_ne_bytes(), &own.to_bytes());
        mirror.apply(off());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(mem.dump(MAP_CONFIG)[0].1, own.to_bytes());

    }

    #[test]
    fn no_writer_thread_without_a_sidecar() {
        let mem = MemSource::new();
        mem.set_missing(true);
        let (_bans, mirror) = agent(&mem, 1);
        mirror.apply(off());
        assert!(mirror.tx.get().is_none());
    }

    #[test]
    fn what_an_earlier_run_left_is_removed_when_started_disabled() {
        let mem = MemSource::new();
        let (bans, mirror) = agent(&mem, 1);
        mirror.apply(with_feed());
        bans.ban_ip(ip(198, 51, 100, 21), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1 && count(&mem, corex_xdp::MAP_CIDR_V4) == 1);
        drop((bans, mirror));
        assert!(kernel_enabled(&mem));

        let (_bans, mirror) = agent(&mem, 1);
        mirror.apply(off());
        wait_for(|| count(&mem, MAP_BAN_V4) == 0 && count(&mem, corex_xdp::MAP_CIDR_V4) == 0);
        assert!(!kernel_enabled(&mem));
    }

    #[test]
    fn turning_it_off_is_retried_until_it_is_done() {
        let mem = MemSource::new();
        let shared = Arc::new(Shared {
            counters: Counters::default(),
            snap: Mutex::new(Snapshot::default()),
            crowdsec: Mutex::default(),
            dirty: AtomicBool::new(false),
            guard: ArcSwapOption::empty(),
        });
        let src: Box<dyn MapSource> = Box::new(mem.clone());
        let bans = Arc::new(BanTables::default());
        let mut w = Worker::new(Some(src), shared.clone(), Arc::downgrade(&bans), 1);
        w.configure(with_feed());
        assert!(kernel_enabled(&mem));

        mem.set_fail_writes(true);
        w.configure(off());
        assert!(kernel_enabled(&mem));
        assert!(shared.snap.lock().unwrap().last_error.is_some());
        mem.set_fail_writes(false);
        w.tick();
        assert!(kernel_enabled(&mem), "not at once");
        w.last_probe = Instant::now().checked_sub(PROBE_EVERY).unwrap();
        w.tick();
        assert!(!kernel_enabled(&mem));
        assert_eq!(count(&mem, corex_xdp::MAP_CIDR_V4), 0);
        assert_eq!(shared.snap.lock().unwrap().last_error, None);
        assert_eq!(w.standing_down, None);
    }

    #[test]
    fn agents_on_one_host_keep_each_others_rate_limit_bans() {
        let mem = MemSource::new();
        let (bans, a) = agent(&mem, 1);
        let (_bans, b) = agent(&mem, 2);
        a.apply(with_feed());
        b.apply(with_feed());
        bans.ban_edge_ip(ip(198, 51, 100, 22), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        let reconciles = |m: &XdpMirror| m.shared.counters.reconciles.load(Ordering::Relaxed);
        let before = reconciles(&b);
        b.send(Op::Reconcile);
        wait_for(|| reconciles(&b) > before);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(&mem, MAP_BAN_V4), 1);
        assert_eq!(count(&mem, corex_xdp::MAP_CIDR_V4), 1);
    }

    #[test]
    fn an_unban_on_one_agent_keeps_the_ban_of_the_other() {
        let mem = MemSource::new();
        let (bans_a, a) = agent(&mem, 1);
        let (bans_b, b) = agent(&mem, 2);
        a.apply(with_feed());
        b.apply(with_feed());
        // Two hosts of one /64: one kernel entry.
        let (x, y): (IpAddr, IpAddr) = (
            "2001:db8:0:1::5".parse().unwrap(),
            "2001:db8:0:1::9".parse().unwrap(),
        );
        let applied = || a.shared.counters.applied.load(Ordering::Relaxed);
        bans_b.ban_edge_ip(x, Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V6) == 1);
        let before = applied();
        bans_a.ban_edge_ip(y, Duration::from_secs(60));
        wait_for(|| applied() > before);
        let before = applied();
        bans_a.unban_ip(&y);
        wait_for(|| applied() > before);
        let left = mem.dump(MAP_BAN_V6);
        assert_eq!(left.len(), 1);
        assert_eq!(Val::from_bytes(&left[0].1).unwrap().owner(), 2);
        bans_b.unban_ip(&x);
        wait_for(|| count(&mem, MAP_BAN_V6) == 0);
    }

    #[test]
    fn list_entries_lapse_when_the_agent_is_gone() {
        let mem = MemSource::new();
        let (_bans, mirror) = agent(&mem, 1);
        mirror.apply(Applied {
            ja4ts: vec![ja4t::parse(GOLDEN).unwrap()],
            ..with_feed()
        });
        wait_for(|| count(&mem, corex_xdp::MAP_CIDR_V4) == 1);
        for map in [corex_xdp::MAP_CIDR_V4, corex_xdp::MAP_JA4T_BAN] {
            let v = Val::from_bytes(&mem.dump(map)[0].1).unwrap();
            assert_eq!(v.expires_ns, 1_000_000_000 + LIST_LEASE.as_nanos() as u64, "{map}");
        }
    }

    #[test]
    fn allowed_networks_outlast_bans_and_leave_the_baseline_alone() {
        let mem = MemSource::new();
        let office: IpNet = "203.0.113.0/24".parse().unwrap();
        let lan: IpNet = "10.0.0.0/8".parse().unwrap();
        let mut sidecar = XdpMaps::new(Box::new(mem.clone()), Duration::from_secs(60));
        sidecar
            .put_net(NetSet::Allow, lan, None, 0, corex_xdp::REASON_BASELINE)
            .unwrap();
        let applied = |allow: &[&str]| {
            Applied::from_bundle(&PolicyBundle {
                xdp: XdpCfg {
                    allow_cidrs: allow.iter().map(|s| s.to_string()).collect(),
                    max_ttl_secs: 600,
                    ..cfg_on()
                },
                ..PolicyBundle::default()
            })
        };
        let want = applied(&["203.0.113.7/24", "10.0.0.0/8", "0.0.0.0/0", "junk"]);
        assert_eq!((want.allow.clone(), want.skipped), (vec![office, lan], 2));

        let (_bans, mirror) = agent(&mem, 1);
        mirror.apply(want);
        wait_for(|| sidecar.list_nets(NetSet::Allow).unwrap().len() == 2);
        let get = |s: &mut XdpMaps, n: IpNet| {
            let all = s.list_nets(NetSet::Allow).unwrap();
            all.into_iter().find(|(x, _)| *x == n).map(|(_, v)| v)
        };
        let v = get(&mut sidecar, office).unwrap();
        // Bans hold for 600 s at most; this one twice as long.
        assert_eq!((v.reason, v.is_dynamic()), (corex_xdp::REASON_ALLOW, true));
        assert_eq!(v.expires_ns, 1_000_000_000 + 1200 * 1_000_000_000);
        assert!(!get(&mut sidecar, lan).unwrap().is_dynamic());

        // The sidecar gives its entry up. Wanted here too, so it is taken over
        // while it still holds.
        let handover = Some(Duration::from_secs(60));
        sidecar
            .put_net(
                NetSet::Allow,
                lan,
                handover,
                corex_xdp::FLAG_DYNAMIC,
                corex_xdp::REASON_BASELINE,
            )
            .unwrap();
        mirror.send(Op::Reconcile);
        wait_for(|| get(&mut sidecar, lan).unwrap().owner() == 1);
        assert_eq!(get(&mut sidecar, lan).unwrap().expires_ns, v.expires_ns);
        sidecar
            .put_net(NetSet::Allow, lan, None, 0, corex_xdp::REASON_BASELINE)
            .unwrap();

        // Taken off the list, and turned off: only the sidecar's entry stays.
        mirror.apply(applied(&[]));
        wait_for(|| get(&mut sidecar, office).is_none());
        mirror.apply(applied(&["203.0.113.0/24"]));
        wait_for(|| get(&mut sidecar, office).is_some());
        mirror.apply(off());
        wait_for(|| get(&mut sidecar, office).is_none());
        assert!(get(&mut sidecar, lan).is_some());
    }

    #[test]
    fn unbanning_one_address_keeps_the_ban_of_its_64() {
        let (bans, mirror, mem) = setup(cfg_on());
        let (x, y): (IpAddr, IpAddr) =
            ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap());
        bans.ban_ip(x, Duration::from_secs(600));
        bans.ban_ip(y, Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V6) == 1);
        assert!(mirror.is_mirrored_ip(&x) && mirror.is_mirrored_ip(&y));
        bans.unban_ip(&x);
        let applied = || mirror.shared.counters.applied.load(Ordering::Relaxed);
        wait_for(|| applied() >= 2);
        wait_for(|| count(&mem, MAP_BAN_V6) == 1);
        bans.unban_ip(&y);
        wait_for(|| count(&mem, MAP_BAN_V6) == 0);
    }

    #[test]
    fn status_tells_how_old_the_sidecar_file_is() {
        let path = std::env::temp_dir().join(format!("xdp-age-{}.json", std::process::id()));
        let bans = Arc::new(BanTables::default());
        let file = Some(path.display().to_string());
        let mirror = XdpMirror::with_factory(&bans, Box::new(|| None), file, 1);
        assert!(mirror.status_json()["sidecar_age_secs"].is_null());
        std::fs::write(&path, json!({"published_unix": unix_now() - 90}).to_string()).unwrap();
        let age = mirror.status_json()["sidecar_age_secs"].as_u64().unwrap();
        assert!((90..95).contains(&age), "{age}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn maps_are_probed_while_the_feature_is_off() {
        let mem = MemSource::new();
        mem.set_missing(true);
        let (_bans, mirror) = agent(&mem, 1);
        mirror.apply(Applied::default());
        // A host without the sidecar: not available, and not an error either.
        let st = mirror.status_json();
        assert_eq!(st["available"], false);
        assert!(st["last_error"].is_null(), "{st}");
        // The sidecar came up later. Seen without a reload, and left alone.
        mem.set_missing(false);
        let before = mem.dump(MAP_CONFIG);
        let st = mirror.status_json();
        assert_eq!(
            (&st["available"], &st["active"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(mem.dump(MAP_CONFIG), before);
        // Turned on and off again, the answer still follows the maps.
        mirror.apply(Applied {
            cfg: cfg_on(),
            ..Applied::default()
        });
        wait_for(|| mirror.status_json()["active"] == true);
        mirror.apply(Applied::default());
        wait_for(|| mirror.status_json()["active"] == false);
        assert_eq!(mirror.status_json()["available"], true);
        mem.set_missing(true);
        assert_eq!(mirror.status_json()["available"], false);
    }

    #[test]
    fn a_missing_capability_shows_while_the_feature_is_off() {
        /// Pins that exist but may not be opened.
        struct Denied;
        impl MapSource for Denied {
            fn open(&mut self, _: &str) -> std::io::Result<Box<dyn corex_xdp::RawMap>> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
            fn identity(&mut self, _: &str) -> Option<u64> {
                Some(1)
            }
            fn now_ns(&self) -> u64 {
                0
            }
        }
        let bans = Arc::new(BanTables::default());
        let mirror = XdpMirror::with_source(&bans, || Box::new(Denied));
        let st = mirror.status_json();
        assert_eq!(st["available"], false);
        assert!(
            st["last_error"].as_str().unwrap().contains("cannot open"),
            "{st}"
        );
    }

    #[test]
    fn unavailable_sidecar_reports_and_recovers() {
        let (bans, mirror, mem) = setup(cfg_on());
        wait_for(|| mirror.status_json()["available"].as_bool().unwrap());
        mem.set_missing(true);
        bans.ban_ip(ip(198, 51, 100, 18), Duration::from_secs(600));
        mirror.send(Op::Reconcile);
        wait_for(|| {
            let st = mirror.status_json();
            !st["available"].as_bool().unwrap() && st["last_error"].is_string()
        });
        mem.set_missing(false);
        mirror.send(Op::Reconcile);
        wait_for(|| count(&mem, MAP_BAN_V4) == 1 && mirror.status_json()["available"].as_bool().unwrap());
    }

    #[test]
    fn the_kernel_drops_a_banned_address_only_if_it_enforces_and_does_not_let_it_through() {
        let visitor = ip(198, 51, 100, 30);
        let mem = MemSource::new();
        // Only the sidecar knows about this one.
        XdpMaps::new(Box::new(mem.clone()), Duration::from_secs(60))
            .put_net(NetSet::Allow, "10.0.0.0/8".parse().unwrap(), None, 0, corex_xdp::REASON_ALLOW)
            .unwrap();
        let (_bans, mirror) = agent(&mem, 1);
        assert!(!mirror.drops_banned_ip(visitor, 443), "not configured");
        let apply = |change: fn(&mut XdpCfg)| {
            let mut cfg = cfg_on();
            change(&mut cfg);
            let before = mirror.shared.counters.reconciles.load(Ordering::Relaxed);
            mirror.apply(Applied { cfg, allow: vec!["203.0.113.0/24".parse().unwrap()], ..Default::default() });
            if mirror.enabled() {
                // The writer has started on it, and the next one comes after that.
                wait_for(|| mirror.shared.counters.reconciles.load(Ordering::Relaxed) > before);
                mirror.send(Op::Reconcile);
                wait_for(|| mirror.shared.counters.reconciles.load(Ordering::Relaxed) > before + 1);
            }
        };

        apply(|_| {});
        wait_for(|| mirror.drops_banned_ip(visitor, 443));
        assert!(mirror.drops_banned_ip("::ffff:198.51.100.30".parse().unwrap(), 443));
        assert!(mirror.drops_banned_ip("2001:db8::1".parse().unwrap(), 443));
        for passed in ["203.0.113.7", "::ffff:203.0.113.7", "10.1.2.3", "127.0.0.1"] {
            assert!(!mirror.drops_banned_ip(passed.parse().unwrap(), 443), "{passed}");
        }
        for (port, guarded) in [(80, true), (8443, false), (22, false)] {
            assert_eq!(mirror.drops_banned_ip(visitor, port), guarded, "{port}");
        }
        apply(|cfg| cfg.ports = vec![22, 8443]);
        for (port, guarded) in [(443, false), (8443, true), (22, false)] {
            assert_eq!(mirror.drops_banned_ip(visitor, port), guarded, "{port}");
        }

        apply(|cfg| cfg.mode = XdpMode::Monitor);
        assert!(!mirror.drops_banned_ip(visitor, 443), "only counts");
        apply(|cfg| cfg.mirror_ip_bans = false);
        assert!(!mirror.drops_banned_ip(visitor, 443), "sees a load balancer");
        apply(|cfg| cfg.enabled = false);
        assert!(!mirror.drops_banned_ip(visitor, 443), "off");

        apply(|_| {});
        wait_for(|| mirror.drops_banned_ip(visitor, 443));
        mem.set_missing(true);
        wait_for(|| !mirror.drops_banned_ip(visitor, 443));
        mem.set_missing(false);
        mirror.send(Op::Reconcile);
        wait_for(|| mirror.drops_banned_ip(visitor, 443));
    }

    #[test]
    fn queue_overflow_is_counted_and_heals_by_reconcile() {
        let (bans, mirror, mem) = setup(cfg_on());
        wait_for(|| mirror.status_json()["available"].as_bool().unwrap());
        // Simulate overflow by marking dirty and putting the ban only in state.
        bans.ban_ip(ip(198, 51, 100, 19), Duration::from_secs(600));
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        mem.recreate(MAP_BAN_V4);
        mirror
            .shared
            .counters
            .overflow
            .fetch_add(1, Ordering::Relaxed);
        mirror.shared.dirty.store(true, Ordering::Relaxed);
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        assert!(mirror.status_json()["queue"]["overflow"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn repeated_hydration_of_the_same_ban_is_deduplicated() {
        let (bans, mirror, mem) = setup(cfg_on());
        for _ in 0..50 {
            bans.ban_ip(ip(198, 51, 100, 20), Duration::from_secs(600));
        }
        wait_for(|| count(&mem, MAP_BAN_V4) == 1);
        let c = &mirror.shared.counters;
        assert!(c.deduped.load(Ordering::Relaxed) >= 49);
    }
}
