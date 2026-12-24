#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

//! Environment configuration for the sidecar.
//!
//! The sidecar only needs enough configuration to be safe on its own (a
//! monitor-mode baseline). The policy agent takes over the `config` map,
//! guarded ports and dynamic entries once it connects.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use corex_xdp::types::{MODE_ENFORCE, MODE_MONITOR, MODE_OFF, NEVER_GUARD_PORTS};
use ipnet::IpNet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attach {
    /// Try native (driver) mode, fall back to generic.
    Auto,
    Native,
    Generic,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Empty = auto-detect the default-route interface.
    pub ifaces: Vec<String>,
    pub ip_mode: u32,
    pub cidr_mode: u32,
    pub ja4t_mode: u32,
    pub ports: Vec<u16>,
    pub allow_private: bool,
    pub allow_cidrs: Vec<IpNet>,
    pub pin_dir: PathBuf,
    pub listen: SocketAddr,
    pub sample_rate: u32,
    pub max_bans: u32,
    pub max_cidrs: u32,
    pub max_ja4t: u32,
    pub attach: Attach,
    /// Where the sidecar publishes its status for the (network-isolated)
    /// policy agent; empty disables the file.
    pub status_file: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

fn mode(name: &str, v: Option<&String>, default: u32) -> Result<u32, ConfigError> {
    match v.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => Ok(default),
        Some("off" | "disabled") => Ok(MODE_OFF),
        Some("monitor" | "dry-run" | "dry_run") => Ok(MODE_MONITOR),
        Some("enforce" | "block") => Ok(MODE_ENFORCE),
        Some(o) => err(format!("{name}: expected off|monitor|enforce, got {o:?}")),
    }
}

fn number(
    name: &str,
    v: Option<&String>,
    default: u32,
    lo: u32,
    hi: u32,
) -> Result<u32, ConfigError> {
    let Some(s) = v.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    match s.parse::<u32>() {
        Ok(n) if (lo..=hi).contains(&n) => Ok(n),
        _ => err(format!(
            "{name}: expected an integer in {lo}..={hi}, got {s:?}"
        )),
    }
}

fn truthy(v: Option<&String>, default: bool) -> bool {
    match v.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_map(&std::env::vars().collect())
    }

    pub fn from_map(env: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let get = |k: &str| env.get(k);

        let ifaces: Vec<String> = get("XDP_GUARD_IFACES")
            .map(|s| {
                s.split(',')
                    .map(|i| i.trim().to_string())
                    .filter(|i| !i.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        for i in &ifaces {
            // IFNAMSIZ is 16 including the NUL; names are also used in file names.
            if i.len() > 15
                || !i
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            {
                return err(format!("XDP_GUARD_IFACES: invalid interface name {i:?}"));
            }
        }

        let ip_mode = mode("XDP_GUARD_MODE", get("XDP_GUARD_MODE"), MODE_MONITOR)?;
        let cidr_mode = mode("XDP_GUARD_CIDR_MODE", get("XDP_GUARD_CIDR_MODE"), ip_mode)?;
        let ja4t_mode = mode(
            "XDP_GUARD_JA4T_MODE",
            get("XDP_GUARD_JA4T_MODE"),
            MODE_MONITOR,
        )?;

        let mut ports = Vec::new();
        for p in get("XDP_GUARD_PORTS")
            .map_or("80,443", String::as_str)
            .split(',')
        {
            let p = p.trim();
            if p.is_empty() {
                continue;
            }
            let n: u16 = p
                .parse()
                .map_err(|_| ConfigError(format!("XDP_GUARD_PORTS: bad port {p:?}")))?;
            if n == 0 {
                return err("XDP_GUARD_PORTS: port 0 is invalid");
            }
            if NEVER_GUARD_PORTS.contains(&n) {
                return err(format!(
                    "XDP_GUARD_PORTS: port {n} is never guarded (management access)"
                ));
            }
            if !ports.contains(&n) {
                ports.push(n);
            }
        }
        if ports.len() > 64 {
            return err("XDP_GUARD_PORTS: at most 64 ports");
        }

        let mut allow_cidrs = Vec::new();
        for c in get("XDP_GUARD_ALLOW_CIDRS")
            .map_or("", String::as_str)
            .split(',')
        {
            let c = c.trim();
            if c.is_empty() {
                continue;
            }
            // Bare addresses are accepted as /32 or /128.
            let net: IpNet = match c.parse() {
                Ok(n) => n,
                Err(_) => c
                    .parse::<std::net::IpAddr>()
                    .map(IpNet::from)
                    .map_err(|_| ConfigError(format!("XDP_GUARD_ALLOW_CIDRS: bad CIDR {c:?}")))?,
            };
            allow_cidrs.push(net.trunc());
        }

        let listen = get("XDP_GUARD_LISTEN")
            .map_or("127.0.0.1:9120", String::as_str)
            .parse()
            .map_err(|_| ConfigError("XDP_GUARD_LISTEN: expected host:port".into()))?;

        let attach = match get("XDP_GUARD_ATTACH")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("" | "auto") => Attach::Auto,
            Some("native" | "driver") => Attach::Native,
            Some("generic" | "skb") => Attach::Generic,
            Some(o) => {
                return err(format!(
                    "XDP_GUARD_ATTACH: expected auto|native|generic, got {o:?}"
                ))
            }
        };

        Ok(Self {
            ifaces,
            ip_mode,
            cidr_mode,
            ja4t_mode,
            ports,
            allow_private: truthy(get("XDP_GUARD_ALLOW_PRIVATE"), true),
            allow_cidrs,
            pin_dir: get("XDP_GUARD_PIN_DIR")
                .map_or_else(|| PathBuf::from(corex_xdp::types::PIN_DIR), PathBuf::from),
            listen,
            sample_rate: number(
                "XDP_GUARD_SAMPLE_RATE",
                get("XDP_GUARD_SAMPLE_RATE"),
                0,
                0,
                1_000_000,
            )?,
            max_bans: number(
                "XDP_GUARD_MAX_BANS",
                get("XDP_GUARD_MAX_BANS"),
                131_072,
                1_024,
                4_194_304,
            )?,
            max_cidrs: number(
                "XDP_GUARD_MAX_CIDRS",
                get("XDP_GUARD_MAX_CIDRS"),
                65_536,
                1_024,
                1_048_576,
            )?,
            max_ja4t: number(
                "XDP_GUARD_MAX_JA4T",
                get("XDP_GUARD_MAX_JA4T"),
                8_192,
                64,
                262_144,
            )?,
            attach,
            status_file: match get("XDP_GUARD_STATUS_FILE").map(|s| s.trim()) {
                Some("") => None,
                Some(p) => Some(PathBuf::from(p)),
                None => Some(PathBuf::from("/run/xdp-guard/status.json")),
            },
        })
    }
}

/// File name of an interface's pinned link. bpffs takes no `.` in a name, which
/// VLAN interfaces (`eth0.100`) have; no interface name contains a `:`.
pub fn link_pin_name(iface: &str) -> String {
    iface.replace('.', ":")
}

/// Pick the default-route interface from `/proc/net/route` contents: the
/// default entry (destination 0, gateway flag) with the lowest metric.
pub fn default_iface(route_table: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in route_table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        if flags & 0x2 == 0 {
            continue; // not a gateway route
        }
        let metric: u32 = f[6].parse().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, f[0].to_string()));
        }
    }
    best.map(|(_, i)| i)
}

/// Loopback, RFC 1918, link-local and ULA ranges the program never touches.
pub fn private_ranges() -> Vec<IpNet> {
    [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ]
    .iter()
    .map(|s| s.parse().expect("static CIDR"))
    .collect()
}

impl Config {
    /// The baseline allowlist: private ranges (unless disabled) plus the
    /// operator's management CIDRs.
    pub fn baseline_allow(&self) -> Vec<IpNet> {
        let mut v = if self.allow_private {
            private_ranges()
        } else {
            Vec::new()
        };
        v.extend(self.allow_cidrs.iter().copied());
        v.sort();
        v.dedup();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn defaults_are_safe() {
        let c = Config::from_map(&env(&[])).unwrap();
        assert_eq!(
            (c.ip_mode, c.cidr_mode, c.ja4t_mode),
            (MODE_MONITOR, MODE_MONITOR, MODE_MONITOR)
        );
        assert_eq!(c.ports, vec![80, 443]);
        assert!(c.ifaces.is_empty());
        assert_eq!(c.listen.to_string(), "127.0.0.1:9120");
        assert!(c.allow_private);
        assert!(c.baseline_allow().contains(&"10.0.0.0/8".parse().unwrap()));
        assert_eq!(c.attach, Attach::Auto);
        assert_eq!(c.pin_dir, PathBuf::from(corex_xdp::types::PIN_DIR));
        assert_eq!(c.sample_rate, 0);
        assert_eq!(c.max_bans, 131_072);
        assert_eq!(c.max_cidrs, 65_536);
        assert_eq!(c.max_ja4t, 8_192);
        assert_eq!(
            c.status_file.as_deref(),
            Some(std::path::Path::new("/run/xdp-guard/status.json"))
        );
    }

    #[test]
    fn enforce_and_overrides() {
        let c = Config::from_map(&env(&[
            ("XDP_GUARD_MODE", "enforce"),
            ("XDP_GUARD_JA4T_MODE", "off"),
            ("XDP_GUARD_PORTS", "443, 8443,443"),
            ("XDP_GUARD_IFACES", "eth0, ens5"),
            ("XDP_GUARD_ALLOW_CIDRS", "203.0.113.7, 198.51.100.9/24"),
            ("XDP_GUARD_ALLOW_PRIVATE", "false"),
            ("XDP_GUARD_ATTACH", "generic"),
        ]))
        .unwrap();
        assert_eq!(
            (c.ip_mode, c.cidr_mode, c.ja4t_mode),
            (MODE_ENFORCE, MODE_ENFORCE, MODE_OFF)
        );
        assert_eq!(c.ports, vec![443, 8443]);
        assert_eq!(c.ifaces, vec!["eth0", "ens5"]);
        assert_eq!(
            c.baseline_allow(),
            vec![
                "198.51.100.0/24".parse::<IpNet>().unwrap(),
                "203.0.113.7/32".parse().unwrap()
            ]
        );
        assert_eq!(c.attach, Attach::Generic);
    }

    #[test]
    fn rejects_dangerous_or_malformed_values() {
        for (k, v) in [
            ("XDP_GUARD_PORTS", "22"),
            ("XDP_GUARD_PORTS", "80,0"),
            ("XDP_GUARD_PORTS", "http"),
            ("XDP_GUARD_MODE", "block-everything"),
            ("XDP_GUARD_IFACES", "eth0;rm"),
            ("XDP_GUARD_IFACES", "averyveryverylongifname"),
            ("XDP_GUARD_ALLOW_CIDRS", "not-a-cidr"),
            ("XDP_GUARD_LISTEN", "9120"),
            ("XDP_GUARD_ATTACH", "hardware"),
            ("XDP_GUARD_MAX_BANS", "3"),
            ("XDP_GUARD_SAMPLE_RATE", "x"),
        ] {
            assert!(Config::from_map(&env(&[(k, v)])).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn link_pins_have_no_dot() {
        assert_eq!(link_pin_name("eth0"), "eth0");
        assert_eq!(link_pin_name("eth0.100"), "eth0:100");
        // The two never meet: a name with a `:` is refused.
        assert!(Config::from_map(&env(&[("XDP_GUARD_IFACES", "eth0:100")])).is_err());
    }

    #[test]
    fn default_iface_prefers_lowest_metric_gateway_route() {
        let table =
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth1\t00000000\t0102A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n\
eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(default_iface(table).as_deref(), Some("eth0"));
        assert_eq!(default_iface("Iface\tDestination\n"), None);
    }
}
