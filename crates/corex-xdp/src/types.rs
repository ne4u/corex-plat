//! Map names and on-wire layouts shared with `xdp-guard/bpf/xdp_guard.h`.
//!
//! Everything here is mirrored by hand in the C header; the `LAYOUT_*`
//! constants are asserted by unit tests here and by `_Static_assert`s in the
//! header, so a drift fails in CI instead of corrupting a map at runtime.
//! Multi-byte integers are host-endian (that is what the kernel stores for
//! map values); IP address bytes are in network order, exactly as they sit in
//! the packet.

use std::net::IpAddr;

/// Directory in bpffs where the sidecar pins every map.
pub const PIN_DIR: &str = "/sys/fs/bpf/corex-xdp";

pub const MAP_BAN_V4: &str = "ban_v4";
pub const MAP_BAN_V6: &str = "ban_v6";
pub const MAP_CIDR_V4: &str = "cidr_v4";
pub const MAP_CIDR_V6: &str = "cidr_v6";
pub const MAP_ALLOW_V4: &str = "allow_v4";
pub const MAP_ALLOW_V6: &str = "allow_v6";
pub const MAP_JA4T_BAN: &str = "ja4t_ban";
pub const MAP_GUARD_PORTS: &str = "guard_ports";
pub const MAP_CONFIG: &str = "config";
pub const MAP_STATS: &str = "stats";
pub const MAP_DROPS: &str = "drops";

/// Maps the policy agent writes. (`stats` and `drops` are read-only for it.)
pub const WRITABLE_MAPS: [&str; 9] = [
    MAP_BAN_V4,
    MAP_BAN_V6,
    MAP_CIDR_V4,
    MAP_CIDR_V6,
    MAP_ALLOW_V4,
    MAP_ALLOW_V6,
    MAP_JA4T_BAN,
    MAP_GUARD_PORTS,
    MAP_CONFIG,
];

/// Ports the program never touches, whatever the operator configures
/// (SSH). VRRP is IP protocol 112 and never reaches the TCP/UDP path.
pub const NEVER_GUARD_PORTS: [u16; 1] = [22];

/// Max TCP option kinds recorded in a JA4T key. Mirrors `JA4T_MAX_OPTS`.
pub const JA4T_MAX_OPTS: usize = 16;

// --- value flags ---------------------------------------------------------

/// Entry is observed (counted as would-drop) rather than enforced.
pub const FLAG_MONITOR: u32 = 1 << 0;
/// Entry was written by the policy agent and may be pruned by it. Entries
/// without this bit belong to the sidecar's static baseline.
pub const FLAG_DYNAMIC: u32 = 1 << 1;
/// Bits 16-31 name the agent instance that wrote the entry, so that agents
/// sharing one host's maps (HA compose) do not remove each other's bans. 0 is
/// an entry from before instances were recorded. The kernel ignores them.
pub const FLAG_OWNER_SHIFT: u32 = 16;
/// The flags that decide what happens to a packet.
pub const FLAGS_POLICY: u32 = (1 << FLAG_OWNER_SHIFT) - 1;

// --- ban reasons (informational, stored in the value) ----------------------

pub const REASON_BAN: u32 = 1;
pub const REASON_FEED: u32 = 2;
pub const REASON_JA4T: u32 = 3;
pub const REASON_BASELINE: u32 = 4;
pub const REASON_ALLOW: u32 = 5;

// --- modes ---------------------------------------------------------------

pub const MODE_OFF: u32 = 0;
pub const MODE_MONITOR: u32 = 1;
pub const MODE_ENFORCE: u32 = 2;

// --- stats indices (mirror `enum stat_idx`) --------------------------------

pub const STAT_PASS: u32 = 0;
pub const STAT_ALLOW: u32 = 1;
pub const STAT_DROP_BAN: u32 = 2;
pub const STAT_MON_BAN: u32 = 3;
pub const STAT_DROP_CIDR: u32 = 4;
pub const STAT_MON_CIDR: u32 = 5;
pub const STAT_DROP_JA4T: u32 = 6;
pub const STAT_MON_JA4T: u32 = 7;
pub const STAT_EXPIRED: u32 = 8;
pub const STAT_UNGUARDED: u32 = 9;
pub const STAT_PARSE_ERR: u32 = 10;
pub const STAT_V4: u32 = 11;
pub const STAT_V6: u32 = 12;
pub const STAT_MAX: u32 = 13;

pub const STAT_NAMES: [&str; STAT_MAX as usize] = [
    "pass",
    "allow",
    "drop_ban",
    "monitor_ban",
    "drop_cidr",
    "monitor_cidr",
    "drop_ja4t",
    "monitor_ja4t",
    "expired",
    "unguarded",
    "parse_error",
    "ipv4",
    "ipv6",
];

// --- layout sizes (asserted against the C header) --------------------------

pub const LAYOUT_VAL: usize = 16;
pub const LAYOUT_LPM_V4: usize = 8;
pub const LAYOUT_LPM_V6: usize = 20;
pub const LAYOUT_JA4T_KEY: usize = 24;
pub const LAYOUT_CONFIG: usize = 32;
pub const LAYOUT_STAT: usize = 16;
pub const LAYOUT_DROP_EVENT: usize = 24;

/// Value of every ban/cidr/allow/ja4t entry (`struct xg_val`).
///
/// `expires_ns` is an absolute `CLOCK_BOOTTIME` timestamp compared in
/// kernel, so a crashed agent can never leave a permanent ban behind;
/// `0` means "no expiry" and is only used for static baseline entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Val {
    pub expires_ns: u64,
    pub flags: u32,
    pub reason: u32,
}

impl Val {
    pub fn to_bytes(self) -> [u8; LAYOUT_VAL] {
        let mut b = [0u8; LAYOUT_VAL];
        b[0..8].copy_from_slice(&self.expires_ns.to_ne_bytes());
        b[8..12].copy_from_slice(&self.flags.to_ne_bytes());
        b[12..16].copy_from_slice(&self.reason.to_ne_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < LAYOUT_VAL {
            return None;
        }
        Some(Self {
            expires_ns: u64::from_ne_bytes(b[0..8].try_into().ok()?),
            flags: u32::from_ne_bytes(b[8..12].try_into().ok()?),
            reason: u32::from_ne_bytes(b[12..16].try_into().ok()?),
        })
    }

    pub fn is_dynamic(&self) -> bool {
        self.flags & FLAG_DYNAMIC != 0
    }

    /// Agent instance that wrote the entry (0 = not recorded).
    pub fn owner(&self) -> u16 {
        (self.flags >> FLAG_OWNER_SHIFT) as u16
    }

    pub fn is_expired(&self, now_ns: u64) -> bool {
        self.expires_ns != 0 && now_ns >= self.expires_ns
    }
}

/// The address a source ban is stored under. An IPv4-mapped address is the
/// IPv4 one the packet carries. One IPv6 host owns a whole /64 and could
/// otherwise leave a ban, or fill the map, by changing its address: the ban
/// covers the /64, stored with the host bits zero. Not so for NAT64 addresses,
/// where one /64 stands for all of IPv4. Only the well-known prefixes are
/// recognized; the README says what to do about a network's own one.
pub fn ban_addr(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let s = a.segments();
            if s[0] == 0x64 && s[1] == 0xff9b {
                return IpAddr::V6(a);
            }
            IpAddr::V6([s[0], s[1], s[2], s[3], 0, 0, 0, 0].into())
        }
        v4 => v4,
    }
}

/// Key of the `ban_v4`/`ban_v6` hash maps: the raw address bytes.
pub fn ip_key(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

pub fn ip_from_key(key: &[u8]) -> Option<IpAddr> {
    match key.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(key).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(key).ok()?)),
        _ => None,
    }
}

/// Key of the LPM tries: `{ u32 prefixlen; addr bytes }` (prefixlen is
/// host-endian, as the kernel expects).
pub fn lpm_key(net: ipnet::IpNet) -> Vec<u8> {
    let mut k = Vec::with_capacity(20);
    k.extend_from_slice(&u32::from(net.prefix_len()).to_ne_bytes());
    match net.network() {
        IpAddr::V4(a) => k.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => k.extend_from_slice(&a.octets()),
    }
    k
}

pub fn net_from_lpm_key(key: &[u8]) -> Option<ipnet::IpNet> {
    let prefix = u32::from_ne_bytes(key.get(0..4)?.try_into().ok()?) as u8;
    let ip = ip_from_key(key.get(4..)?)?;
    ipnet::IpNet::new(ip, prefix).ok()
}

/// Key of `guard_ports`: the destination port, host-endian u16.
pub fn port_key(port: u16) -> [u8; 2] {
    port.to_ne_bytes()
}

/// Contents of the single-entry `config` array (`struct xg_config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    pub ip_mode: u32,
    pub cidr_mode: u32,
    pub ja4t_mode: u32,
    /// Sample one in N drops into the ring buffer (0 = off).
    pub sample_rate: u32,
    /// Set once an owner (loader or agent) has written the config.
    pub initialized: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            ip_mode: MODE_MONITOR,
            cidr_mode: MODE_MONITOR,
            ja4t_mode: MODE_MONITOR,
            sample_rate: 0,
            initialized: true,
        }
    }
}

impl Config {
    pub fn to_bytes(self) -> [u8; LAYOUT_CONFIG] {
        let mut b = [0u8; LAYOUT_CONFIG];
        let fields = [
            u32::from(self.enabled),
            self.ip_mode,
            self.cidr_mode,
            self.ja4t_mode,
            self.sample_rate,
            u32::from(self.initialized),
        ];
        for (i, f) in fields.iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&f.to_ne_bytes());
        }
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < LAYOUT_CONFIG {
            return None;
        }
        let f = |i: usize| u32::from_ne_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        Some(Self {
            enabled: f(0) != 0,
            ip_mode: f(1),
            cidr_mode: f(2),
            ja4t_mode: f(3),
            sample_rate: f(4),
            initialized: f(5) != 0,
        })
    }
}

/// Key of `ja4t_ban` (`struct xg_ja4t_key`). All bytes participate in the
/// hash, so unused option slots and the trailing pad are always zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ja4tKey {
    pub window: u16,
    pub mss: u16,
    pub wscale: u8,
    pub nopts: u8,
    pub opts: [u8; JA4T_MAX_OPTS],
}

impl Ja4tKey {
    pub fn to_bytes(&self) -> [u8; LAYOUT_JA4T_KEY] {
        let mut b = [0u8; LAYOUT_JA4T_KEY];
        b[0..2].copy_from_slice(&self.window.to_ne_bytes());
        b[2..4].copy_from_slice(&self.mss.to_ne_bytes());
        b[4] = self.wscale;
        b[5] = self.nopts;
        b[6..6 + JA4T_MAX_OPTS].copy_from_slice(&self.opts);
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != LAYOUT_JA4T_KEY {
            return None;
        }
        let mut opts = [0u8; JA4T_MAX_OPTS];
        opts.copy_from_slice(&b[6..6 + JA4T_MAX_OPTS]);
        Some(Self {
            window: u16::from_ne_bytes(b[0..2].try_into().ok()?),
            mss: u16::from_ne_bytes(b[2..4].try_into().ok()?),
            wscale: b[4],
            nopts: b[5],
            opts,
        })
    }
}

/// One `stats` slot (`struct xg_stat`), summed over CPUs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stat {
    pub packets: u64,
    pub bytes: u64,
}

impl Stat {
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < LAYOUT_STAT {
            return None;
        }
        Some(Self {
            packets: u64::from_ne_bytes(b[0..8].try_into().ok()?),
            bytes: u64::from_ne_bytes(b[8..16].try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn value_roundtrip_and_expiry() {
        let v = Val {
            expires_ns: 100,
            flags: FLAG_DYNAMIC | FLAG_MONITOR,
            reason: REASON_BAN,
        };
        assert_eq!(Val::from_bytes(&v.to_bytes()), Some(v));
        assert!(v.is_dynamic());
        assert!(!v.is_expired(99));
        assert!(v.is_expired(100));
        assert!(!Val::default().is_expired(u64::MAX), "0 means no expiry");
        assert_eq!(v.to_bytes().len(), LAYOUT_VAL);
        assert_eq!(Val::from_bytes(&[0; 3]), None);
    }

    #[test]
    fn ip_and_lpm_keys() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(ip_key(v4), vec![10, 1, 2, 3]);
        assert_eq!(ip_from_key(&ip_key(v4)), Some(v4));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(ip_from_key(&ip_key(v6)), Some(v6));
        assert_eq!(ip_from_key(&[1, 2, 3]), None);

        let net: ipnet::IpNet = "192.0.2.77/24".parse().unwrap();
        let k = lpm_key(net);
        assert_eq!(k.len(), LAYOUT_LPM_V4);
        assert_eq!(
            &k[4..],
            &[192, 0, 2, 0],
            "network address, host bits cleared"
        );
        assert_eq!(net_from_lpm_key(&k), Some("192.0.2.0/24".parse().unwrap()));
        let net6: ipnet::IpNet = "2001:db8::/32".parse().unwrap();
        assert_eq!(lpm_key(net6).len(), LAYOUT_LPM_V6);
        assert_eq!(net_from_lpm_key(&lpm_key(net6)), Some(net6));
    }

    #[test]
    fn bans_cover_the_ipv6_64_but_not_nat64() {
        let ban = |s: &str| ban_addr(s.parse().unwrap()).to_string();
        assert_eq!(ban("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(ban("2001:db8:1:2::"), "2001:db8:1:2::");
        assert_eq!(ban("203.0.113.9"), "203.0.113.9");
        assert_eq!(ban("::ffff:203.0.113.9"), "203.0.113.9");
        assert_eq!(ban("64:ff9b::cb00:7109"), "64:ff9b::cb00:7109");
    }

    #[test]
    fn owner_is_kept_apart_from_the_policy_flags() {
        let v = Val {
            flags: FLAG_DYNAMIC | (7 << FLAG_OWNER_SHIFT),
            ..Default::default()
        };
        assert_eq!((v.owner(), v.flags & FLAGS_POLICY), (7, FLAG_DYNAMIC));
        assert!(v.is_dynamic());
        assert_eq!(Val::default().owner(), 0);
    }

    #[test]
    fn config_roundtrip() {
        let c = Config {
            enabled: true,
            ip_mode: MODE_ENFORCE,
            cidr_mode: MODE_OFF,
            ja4t_mode: MODE_MONITOR,
            sample_rate: 100,
            initialized: true,
        };
        assert_eq!(Config::from_bytes(&c.to_bytes()), Some(c));
        assert_eq!(c.to_bytes().len(), LAYOUT_CONFIG);
    }

    #[test]
    fn ja4t_key_layout() {
        let mut opts = [0u8; JA4T_MAX_OPTS];
        opts[..3].copy_from_slice(&[2, 4, 8]);
        let k = Ja4tKey {
            window: 64240,
            mss: 1460,
            wscale: 7,
            nopts: 3,
            opts,
        };
        let b = k.to_bytes();
        assert_eq!(b.len(), LAYOUT_JA4T_KEY);
        assert_eq!(Ja4tKey::from_bytes(&b), Some(k));
        assert_eq!(&b[22..], &[0, 0], "pad stays zero");
    }

    #[test]
    fn stat_names_cover_every_index() {
        assert_eq!(STAT_NAMES.len(), STAT_MAX as usize);
        assert_eq!(STAT_NAMES[STAT_V6 as usize], "ipv6");
    }
}
