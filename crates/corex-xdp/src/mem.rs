//! In-memory [`MapSource`] used by unit tests (here and in `policy-agent`) and
//! available on every platform, so the writer logic is testable without a
//! kernel.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex};

use crate::maps::{MapSource, RawMap};
use crate::types::*;

struct MemMapData {
    id: u64,
    max: u32,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

struct Inner {
    maps: HashMap<String, MemMapData>,
    now_ns: u64,
    missing: bool,
    fail_writes: bool,
    next_id: u64,
}

/// Shared handle: clone it to keep inspecting the maps after giving one clone
/// to `XdpMaps`.
#[derive(Clone)]
pub struct MemSource {
    inner: Arc<Mutex<Inner>>,
}

const DATA_MAPS: [&str; 7] = [
    MAP_BAN_V4,
    MAP_BAN_V6,
    MAP_CIDR_V4,
    MAP_CIDR_V6,
    MAP_ALLOW_V4,
    MAP_ALLOW_V6,
    MAP_JA4T_BAN,
];

impl Default for MemSource {
    fn default() -> Self {
        Self::new()
    }
}

impl MemSource {
    pub fn new() -> Self {
        let mut inner = Inner {
            maps: HashMap::new(),
            now_ns: 1_000_000_000,
            missing: false,
            fail_writes: false,
            next_id: 1,
        };
        for name in DATA_MAPS {
            let id = inner.next_id;
            inner.next_id += 1;
            inner.maps.insert(
                name.into(),
                MemMapData {
                    id,
                    max: 1024,
                    entries: BTreeMap::new(),
                },
            );
        }
        for (name, max) in [
            (MAP_GUARD_PORTS, 64u32),
            (MAP_CONFIG, 1),
            (MAP_STATS, STAT_MAX),
            (MAP_DROPS, 0),
        ] {
            let id = inner.next_id;
            inner.next_id += 1;
            inner.maps.insert(
                name.into(),
                MemMapData {
                    id,
                    max,
                    entries: BTreeMap::new(),
                },
            );
        }
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_now_ns(&self, ns: u64) {
        self.lock().now_ns = ns;
    }

    pub fn advance_secs(&self, secs: u64) {
        self.lock().now_ns += secs * 1_000_000_000;
    }

    /// Simulate the sidecar being down (maps not pinned).
    pub fn set_missing(&self, missing: bool) {
        self.lock().missing = missing;
    }

    pub fn set_fail_writes(&self, fail: bool) {
        self.lock().fail_writes = fail;
    }

    pub fn set_capacity(&self, name: &str, max: u32) {
        if let Some(m) = self.lock().maps.get_mut(name) {
            m.max = max;
        }
    }

    /// Simulate the sidecar re-creating a map (new identity, empty).
    pub fn recreate(&self, name: &str) {
        let mut g = self.lock();
        let id = g.next_id;
        g.next_id += 1;
        if let Some(m) = g.maps.get_mut(name) {
            m.id = id;
            m.entries.clear();
        }
    }

    pub fn dump(&self, name: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.lock()
            .maps
            .get(name)
            .map(|m| {
                m.entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Plant a raw entry, bypassing every check (stale/foreign entries).
    pub fn put_raw(&self, name: &str, key: &[u8], val: &[u8]) {
        if let Some(m) = self.lock().maps.get_mut(name) {
            m.entries.insert(key.to_vec(), val.to_vec());
        }
    }

    pub fn put_stat(&self, idx: u32, s: Stat) {
        let mut v = Vec::new();
        v.extend_from_slice(&s.packets.to_ne_bytes());
        v.extend_from_slice(&s.bytes.to_ne_bytes());
        self.put_raw(MAP_STATS, &idx.to_ne_bytes(), &v);
    }
}

struct MemMap {
    inner: Arc<Mutex<Inner>>,
    name: String,
}

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

const E2BIG: i32 = 7;
const EPERM: i32 = 1;

impl MemMap {
    fn with<R>(&self, f: impl FnOnce(&mut Inner, &str) -> io::Result<R>) -> io::Result<R> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.missing {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        f(&mut g, &self.name)
    }
}

impl RawMap for MemMap {
    fn update(&mut self, key: &[u8], val: &[u8]) -> io::Result<()> {
        self.with(|g, name| {
            if g.fail_writes {
                return Err(errno(EPERM));
            }
            let m = g
                .maps
                .get_mut(name)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            if !m.entries.contains_key(key) && m.entries.len() as u32 >= m.max {
                return Err(errno(E2BIG));
            }
            m.entries.insert(key.to_vec(), val.to_vec());
            Ok(())
        })
    }

    fn delete(&mut self, key: &[u8]) -> io::Result<bool> {
        self.with(|g, name| {
            if g.fail_writes {
                return Err(errno(EPERM));
            }
            Ok(g.maps
                .get_mut(name)
                .is_some_and(|m| m.entries.remove(key).is_some()))
        })
    }

    fn lookup(&mut self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        self.with(|g, name| Ok(g.maps.get(name).and_then(|m| m.entries.get(key).cloned())))
    }

    fn keys(&mut self) -> io::Result<Vec<Vec<u8>>> {
        self.with(|g, name| {
            Ok(g.maps
                .get(name)
                .map(|m| m.entries.keys().cloned().collect())
                .unwrap_or_default())
        })
    }

    fn max_entries(&self) -> u32 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.maps.get(&self.name).map_or(0, |m| m.max)
    }
}

impl MapSource for MemSource {
    fn open(&mut self, name: &str) -> io::Result<Box<dyn RawMap>> {
        let g = self.lock();
        if g.missing || !g.maps.contains_key(name) {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        Ok(Box::new(MemMap {
            inner: self.inner.clone(),
            name: name.to_string(),
        }))
    }

    fn identity(&mut self, name: &str) -> Option<u64> {
        let g = self.lock();
        if g.missing {
            return None;
        }
        g.maps.get(name).map(|m| m.id)
    }

    fn now_ns(&self) -> u64 {
        self.lock().now_ns
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ja4t;
    use crate::maps::{NetSet, XdpMaps};
    use std::net::IpAddr;
    use std::time::Duration;

    fn maps() -> (MemSource, XdpMaps) {
        let src = MemSource::new();
        let m = XdpMaps::new(Box::new(src.clone()), Duration::from_secs(86_400));
        (src, m)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ban_writes_absolute_expiry_and_clamps_ttl() {
        let (src, mut m) = maps();
        m.ban_ip(ip("203.0.113.9"), Duration::from_secs(60), REASON_BAN)
            .unwrap();
        m.ban_ip(
            ip("2001:db8::1"),
            Duration::from_secs(30 * 86_400),
            REASON_BAN,
        )
        .unwrap();
        let v4 = Val::from_bytes(&src.dump(MAP_BAN_V4)[0].1).unwrap();
        assert_eq!(v4.expires_ns, 1_000_000_000 + 60_000_000_000);
        assert!(v4.is_dynamic());
        let v6 = Val::from_bytes(&src.dump(MAP_BAN_V6)[0].1).unwrap();
        assert_eq!(
            v6.expires_ns,
            1_000_000_000 + 86_400 * 1_000_000_000,
            "clamped to max_ttl"
        );
        assert!(m.unban_ip(ip("203.0.113.9")).unwrap());
        assert!(!m.unban_ip(ip("203.0.113.9")).unwrap());
    }

    #[test]
    fn prune_removes_only_expired() {
        let (src, mut m) = maps();
        m.ban_ip(ip("198.51.100.1"), Duration::from_secs(10), REASON_BAN)
            .unwrap();
        m.ban_ip(ip("198.51.100.2"), Duration::from_secs(1000), REASON_BAN)
            .unwrap();
        src.advance_secs(11);
        assert_eq!(m.prune_expired().unwrap(), 1);
        let left: Vec<_> = m
            .list_ip_bans()
            .unwrap()
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        assert_eq!(left, vec![ip("198.51.100.2")]);
    }

    #[test]
    fn sync_adds_updates_and_prunes_but_keeps_baseline() {
        let (src, mut m) = maps();
        // Baseline (non-dynamic) entry written by the sidecar.
        src.put_raw(
            MAP_BAN_V4,
            &[10, 0, 0, 1],
            &Val {
                expires_ns: 0,
                flags: 0,
                reason: REASON_BASELINE,
            }
            .to_bytes(),
        );
        m.ban_ip(ip("192.0.2.1"), Duration::from_secs(100), REASON_BAN)
            .unwrap();
        m.ban_ip(ip("192.0.2.2"), Duration::from_secs(100), REASON_BAN)
            .unwrap();

        let rep = m
            .sync_ip_bans(&[
                (ip("192.0.2.1"), Duration::from_secs(100)), // unchanged
                (ip("192.0.2.3"), Duration::from_secs(50)),  // new
                (ip("10.0.0.1"), Duration::from_secs(50)),   // collides with baseline: left alone
            ])
            .unwrap();
        assert_eq!(
            (rep.added, rep.updated, rep.removed, rep.errors),
            (1, 0, 1, 0)
        );
        let keys: Vec<_> = m
            .list_ip_bans()
            .unwrap()
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        assert!(
            keys.contains(&ip("192.0.2.1"))
                && keys.contains(&ip("192.0.2.3"))
                && keys.contains(&ip("10.0.0.1"))
        );
        assert!(!keys.contains(&ip("192.0.2.2")));
        let base = m
            .list_ip_bans()
            .unwrap()
            .into_iter()
            .find(|(i, _)| *i == ip("10.0.0.1"))
            .unwrap()
            .1;
        assert!(!base.is_dynamic(), "baseline entry untouched");

        // A materially different TTL is rewritten; sub-slack drift is not.
        let rep = m
            .sync_ip_bans(&[
                (ip("192.0.2.1"), Duration::from_secs(500)),
                (ip("192.0.2.3"), Duration::from_secs(51)),
            ])
            .unwrap();
        assert_eq!((rep.added, rep.updated, rep.removed), (0, 1, 0));
    }

    #[test]
    fn full_map_counts_errors_and_continues() {
        let (src, mut m) = maps();
        src.set_capacity(MAP_BAN_V4, 1);
        let rep = m
            .sync_ip_bans(&[
                (ip("192.0.2.1"), Duration::from_secs(10)),
                (ip("192.0.2.2"), Duration::from_secs(10)),
            ])
            .unwrap();
        assert_eq!(rep.added, 1);
        assert_eq!(rep.errors, 1);
        assert!(rep.last_error.is_some());
    }

    #[test]
    fn ja4t_bans_roundtrip_with_monitor_flag() {
        let (_src, mut m) = maps();
        let key = ja4t::parse("64240_2-4-8-1-3_1460_7").unwrap();
        m.ban_ja4t(&key, Duration::from_secs(300), true).unwrap();
        let (k, v) = m.list_ja4t_bans().unwrap().remove(0);
        assert_eq!(ja4t::to_string(&k), "64240_2-4-8-1-3_1460_7");
        assert!(v.flags & FLAG_MONITOR != 0 && v.is_dynamic());
        // Flag change is an update, not a duplicate.
        let rep = m
            .sync_ja4t_bans(&[(key, Duration::from_secs(300), false)])
            .unwrap();
        assert_eq!((rep.added, rep.updated, rep.removed), (0, 1, 0));
        let rep = m.sync_ja4t_bans(&[]).unwrap();
        assert_eq!(rep.removed, 1);
    }

    #[test]
    fn net_sets_sync_and_clear_dynamic() {
        let (_src, mut m) = maps();
        m.put_net(
            NetSet::Allow,
            "10.0.0.0/8".parse().unwrap(),
            None,
            0,
            REASON_BASELINE,
        )
        .unwrap();
        let rep = m
            .sync_nets(
                NetSet::Cidr,
                &[
                    "198.51.100.0/24".parse().unwrap(),
                    "2001:db8::/32".parse().unwrap(),
                ],
                0,
                REASON_FEED,
                Duration::from_secs(3600),
            )
            .unwrap();
        assert_eq!(rep.added, 2);
        let rep = m
            .sync_nets(
                NetSet::Cidr,
                &["198.51.100.77/24".parse().unwrap()],
                0,
                REASON_FEED,
                Duration::from_secs(3600),
            )
            .unwrap();
        assert_eq!(
            (rep.added, rep.updated, rep.removed),
            (0, 0, 1),
            "host bits are truncated, v6 dropped"
        );
        m.ban_ip(ip("192.0.2.1"), Duration::from_secs(10), REASON_BAN)
            .unwrap();
        assert_eq!(m.clear_dynamic().unwrap(), 2);
        assert_eq!(
            m.list_nets(NetSet::Allow).unwrap().len(),
            1,
            "baseline allow survives"
        );
    }

    #[test]
    fn cidr_entries_are_leased_and_renewed() {
        let (src, mut m) = maps();
        let nets = ["198.51.100.0/24".parse().unwrap()];
        let lease = Duration::from_secs(3600);
        // As written before there were leases: no expiry, no owner.
        m.put_net(NetSet::Cidr, nets[0], None, FLAG_DYNAMIC, REASON_FEED)
            .unwrap();
        let sync = |m: &mut XdpMaps| {
            m.sync_nets(NetSet::Cidr, &nets, 0, REASON_FEED, lease)
                .unwrap()
                .updated
        };
        let left = |m: &mut XdpMaps| {
            let now = m.now_ns();
            (m.list_nets(NetSet::Cidr).unwrap()[0].1.expires_ns - now) / 1_000_000_000
        };
        assert_eq!((sync(&mut m), left(&mut m)), (1, 3600));
        src.advance_secs(600);
        assert_eq!((sync(&mut m), left(&mut m)), (0, 3000), "not yet");
        src.advance_secs(600);
        assert_eq!((sync(&mut m), left(&mut m)), (1, 3600));
        // Nobody renews it any more.
        src.advance_secs(3600);
        assert_eq!(m.prune_expired().unwrap(), 1);
    }

    #[test]
    fn agents_sharing_the_maps_keep_each_others_entries() {
        let (src, a) = maps();
        let mut a = a.with_owner(1);
        let mut b = XdpMaps::new(Box::new(src.clone()), Duration::from_secs(86_400)).with_owner(2);
        let (x, both) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let secs = Duration::from_secs;
        let key = ja4t::parse("64240_2-4-8-1-3_1460_7").unwrap();
        a.ban_ip(x, secs(600), REASON_BAN).unwrap();
        a.ban_ip(both, secs(600), REASON_BAN).unwrap();
        a.ban_ja4t(&key, secs(600), false).unwrap();

        let rep = b.sync_ip_bans(&[(both, secs(60))]).unwrap();
        assert_eq!((rep.added, rep.updated, rep.removed), (0, 0, 0));
        assert_eq!(b.sync_ja4t_bans(&[]).unwrap().removed, 0);
        assert!(!b.has_own_entries().unwrap() && a.has_own_entries().unwrap());

        // The longer time wins, and neither rewrites it after that.
        let rep = b.sync_ip_bans(&[(both, secs(900))]).unwrap();
        assert_eq!(rep.updated, 1);
        let rep = a
            .sync_ip_bans(&[(x, secs(600)), (both, secs(600))])
            .unwrap();
        assert_eq!((rep.updated, rep.removed), (0, 0));

        // Each one drops what is its own.
        assert_eq!(a.sync_ip_bans(&[]).unwrap().removed, 1);
        assert_eq!(b.sync_ip_bans(&[]).unwrap().removed, 1);
        assert_eq!(b.clear_dynamic().unwrap(), 1, "turning it off clears all");
    }

    #[test]
    fn a_ban_or_unban_leaves_the_longer_one_of_another_agent() {
        let (src, a) = maps();
        let mut a = a.with_owner(1);
        let mut b = XdpMaps::new(Box::new(src.clone()), Duration::from_secs(86_400)).with_owner(2);
        let secs = Duration::from_secs;
        let key = ja4t::parse("64240_2-4-8-1-3_1460_7").unwrap();
        let held = |map| {
            let v = Val::from_bytes(&src.dump(map)[0].1).unwrap();
            (v.owner(), (v.expires_ns - 1_000_000_000) / 1_000_000_000)
        };
        // The second address is another host of the same /64.
        for (map, theirs, ours) in [
            (MAP_BAN_V4, ip("192.0.2.1"), ip("192.0.2.1")),
            (MAP_BAN_V6, ip("2001:db8:0:1::5"), ip("2001:db8:0:1::9")),
        ] {
            b.ban_ip(theirs, secs(600), REASON_BAN).unwrap();
            assert!(!a.unban_ip(ours).unwrap());
            a.ban_ip(ours, secs(60), REASON_BAN).unwrap();
            assert_eq!(held(map), (2, 600));
            assert!(!a.unban_ip(ours).unwrap());
            assert_eq!(held(map), (2, 600));
            // A longer one takes the entry over.
            a.ban_ip(ours, secs(900), REASON_BAN).unwrap();
            assert_eq!(held(map), (1, 900));
            assert!(!b.unban_ip(theirs).unwrap());
            assert!(a.unban_ip(ours).unwrap());
        }
        b.ban_ja4t(&key, secs(600), false).unwrap();
        a.ban_ja4t(&key, secs(60), false).unwrap();
        assert_eq!(held(MAP_JA4T_BAN), (2, 600));
        // Its own ban can get shorter.
        b.ban_ja4t(&key, secs(60), false).unwrap();
        assert_eq!(held(MAP_JA4T_BAN), (2, 60));
    }

    #[test]
    fn ipv6_bans_of_one_64_are_one_entry() {
        let (src, mut m) = maps();
        let secs = Duration::from_secs;
        // As written before bans covered the /64.
        let old = Val {
            expires_ns: u64::MAX,
            flags: FLAG_DYNAMIC,
            reason: REASON_BAN,
        };
        src.put_raw(MAP_BAN_V6, &ip_key(ip("2001:db8::99")), &old.to_bytes());
        let rep = m
            .sync_ip_bans(&[
                (ip("2001:db8::1"), secs(60)),
                (ip("2001:db8::2"), secs(600)),
                (ip("::ffff:192.0.2.1"), secs(60)),
            ])
            .unwrap();
        assert_eq!((rep.added, rep.removed), (2, 1));
        let v6 = src.dump(MAP_BAN_V6);
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].0, ip_key(ip("2001:db8::")));
        let until = Val::from_bytes(&v6[0].1).unwrap().expires_ns;
        assert_eq!(until, m.now_ns() + 600_000_000_000, "the longest wins");
        assert_eq!(src.dump(MAP_BAN_V4).len(), 1, "a mapped address is IPv4");
        assert!(m.unban_ip(ip("2001:db8::7")).unwrap());
    }

    #[test]
    fn occupancy_after_a_sync_equals_a_fresh_count() {
        let (_src, mut m) = maps();
        let secs = Duration::from_secs;
        let nets = |l: &[&str]| l.iter().map(|n| n.parse().unwrap()).collect::<Vec<_>>();
        let key = ja4t::parse("64240_2-4-8-1-3_1460_7").unwrap();
        let bans = [
            (ip("192.0.2.1"), secs(60)),
            (ip("192.0.2.2"), secs(60)),
            (ip("2001:db8::1"), secs(60)),
        ];
        m.put_net(
            NetSet::Allow,
            nets(&["10.0.0.0/8"])[0],
            None,
            0,
            REASON_ALLOW,
        )
        .unwrap();
        let rounds = [
            (
                &bans[..],
                nets(&["198.51.100.0/24", "2001:db8:1::/48"]),
                true,
            ),
            (
                &bans[1..2],
                nets(&["198.51.100.0/24", "203.0.113.0/24"]),
                false,
            ),
            (&bans[..0], nets(&[]), false),
        ];
        for (bans, nets, ja4t) in rounds {
            m.sync_ip_bans(bans).unwrap();
            m.sync_ja4t_bans(&if ja4t {
                vec![(key, secs(60), false)]
            } else {
                vec![]
            })
            .unwrap();
            m.sync_nets(NetSet::Cidr, &nets, 0, REASON_FEED, secs(60))
                .unwrap();
            let after = m.occupancy_after_sync().unwrap();
            assert_eq!(after, m.occupancy().unwrap());
            let used: u32 = after.iter().map(|(_, used, _)| used).sum();
            assert_eq!(
                used as usize,
                bans.len() + nets.len() + usize::from(ja4t) + 1
            );
        }
    }

    #[test]
    fn ports_never_include_ssh_and_sync_prunes() {
        let (_src, mut m) = maps();
        let rep = m.sync_ports(&[22, 80, 443, 0, 8443]).unwrap();
        assert_eq!(rep.added, 3);
        assert_eq!(m.read_ports().unwrap(), vec![80, 443, 8443]);
        let rep = m.sync_ports(&[443]).unwrap();
        assert_eq!(rep.removed, 2);
        assert_eq!(m.read_ports().unwrap(), vec![443]);
    }

    #[test]
    fn config_and_stats_and_occupancy() {
        let (src, mut m) = maps();
        assert_eq!(m.read_config().unwrap(), None);
        let cfg = Config {
            enabled: true,
            ip_mode: MODE_ENFORCE,
            ..Config::default()
        };
        m.write_config(cfg).unwrap();
        assert_eq!(m.read_config().unwrap(), Some(cfg));
        src.put_stat(
            STAT_DROP_BAN,
            Stat {
                packets: 5,
                bytes: 500,
            },
        );
        let stats = m.read_stats().unwrap();
        assert_eq!(
            stats[STAT_DROP_BAN as usize],
            Stat {
                packets: 5,
                bytes: 500
            }
        );
        assert_eq!(stats[STAT_PASS as usize], Stat::default());
        m.ban_ip(ip("192.0.2.1"), Duration::from_secs(10), REASON_BAN)
            .unwrap();
        let occ = m.occupancy().unwrap();
        assert!(occ.contains(&(MAP_BAN_V4, 1, 1024)));
    }

    #[test]
    fn sidecar_restart_is_detected_and_downtime_errors_are_recoverable() {
        let (src, mut m) = maps();
        assert!(m.available());
        assert!(!m.take_reopened(), "first open is not a restart");
        m.ban_ip(ip("192.0.2.1"), Duration::from_secs(10), REASON_BAN)
            .unwrap();

        src.set_missing(true);
        assert!(!m.available());
        assert!(m
            .ban_ip(ip("192.0.2.2"), Duration::from_secs(10), REASON_BAN)
            .is_err());

        src.set_missing(false);
        src.recreate(MAP_BAN_V4);
        assert!(m.available());
        m.ban_ip(ip("192.0.2.3"), Duration::from_secs(10), REASON_BAN)
            .unwrap();
        assert!(m.take_reopened(), "re-created map flags a reconcile");
        assert!(!m.take_reopened());
        assert_eq!(
            m.list_ip_bans().unwrap().len(),
            1,
            "state was lost with the map"
        );
    }
}
