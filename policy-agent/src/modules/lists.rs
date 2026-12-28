//! Security lists — IP/CIDR (merged sorted ranges + binary search), ASN,
//! Geo country, JA4, regex patterns. The backend flattens list contents into
//! the bundle (and refreshes dynamic feeds there); the agent keeps lookup
//! tables and emits membership verdicts + edge ban pushes for hard-blocked
//! lists.

use std::collections::HashMap;
use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use regex::RegexSet;

use crate::config::{ListKind, PolicyBundle};

/// Inclusive IPv4 range stored as u32 host-order endpoints.
#[derive(Clone, Copy, Debug)]
struct V4Range {
    start: u32,
    end: u32,
}

/// Inclusive IPv6 range stored as u128 host-order endpoints.
#[derive(Clone, Copy, Debug)]
struct V6Range {
    start: u128,
    end: u128,
}

/// Compiled IP list — O(log n) membership via binary search on merged ranges.
#[derive(Default, Clone, Debug)]
struct IpSet {
    v4: Vec<V4Range>,
    v6: Vec<V6Range>,
}

impl IpSet {
    fn from_nets(nets: impl IntoIterator<Item = IpNet>) -> Self {
        let mut v4_raw: Vec<V4Range> = Vec::new();
        let mut v6_raw: Vec<V6Range> = Vec::new();
        for net in nets {
            match net {
                IpNet::V4(n) => {
                    let start = u32::from(n.network());
                    let end = u32::from(n.broadcast());
                    v4_raw.push(V4Range { start, end });
                }
                IpNet::V6(n) => {
                    let start = u128::from(n.network());
                    // ipnet::Ipv6Net::broadcast is the last address in the prefix.
                    let end = u128::from(n.broadcast());
                    v6_raw.push(V6Range { start, end });
                }
            }
        }
        Self {
            v4: merge_v4(v4_raw),
            v6: merge_v6(v6_raw),
        }
    }

    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    fn contains(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => {
                let x = u32::from(*a);
                self.v4
                    .binary_search_by(|r| {
                        if x < r.start {
                            std::cmp::Ordering::Greater
                        } else if x > r.end {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .is_ok()
            }
            IpAddr::V6(a) => {
                let x = u128::from(*a);
                self.v6
                    .binary_search_by(|r| {
                        if x < r.start {
                            std::cmp::Ordering::Greater
                        } else if x > r.end {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .is_ok()
            }
        }
    }
}

fn merge_v4(mut ranges: Vec<V4Range>) -> Vec<V4Range> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| r.start);
    let mut out = Vec::with_capacity(ranges.len());
    let mut cur = ranges[0];
    for r in ranges.into_iter().skip(1) {
        if r.start <= cur.end.saturating_add(1) {
            cur.end = cur.end.max(r.end);
        } else {
            out.push(cur);
            cur = r;
        }
    }
    out.push(cur);
    out
}

fn merge_v6(mut ranges: Vec<V6Range>) -> Vec<V6Range> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| r.start);
    let mut out = Vec::with_capacity(ranges.len());
    let mut cur = ranges[0];
    for r in ranges.into_iter().skip(1) {
        if r.start <= cur.end.saturating_add(1) {
            cur.end = cur.end.max(r.end);
        } else {
            out.push(cur);
            cur = r;
        }
    }
    out.push(cur);
    out
}

pub struct Lists {
    nets: HashMap<String, IpSet>,
    asns: HashMap<String, HashSet<u32>>,
    geos: HashMap<String, HashSet<String>>,
    ja4s: HashMap<String, HashSet<String>>,
    ja4ts: HashMap<String, HashSet<String>>,
    patterns: HashMap<String, RegexSet>,
    /// Those of them that only a path as the client wrote it can match.
    raw_path_patterns: HashMap<String, RegexSet>,
}

impl Lists {
    pub fn load(bundle: &PolicyBundle) -> Self {
        let mut out = Self {
            nets: HashMap::new(),
            asns: HashMap::new(),
            geos: HashMap::new(),
            ja4s: HashMap::new(),
            ja4ts: HashMap::new(),
            patterns: HashMap::new(),
            raw_path_patterns: HashMap::new(),
        };
        for (key, cfg) in &bundle.lists {
            let name = cfg.name.as_ref().unwrap_or(key);
            match cfg.kind {
                ListKind::Network => {
                    let nets = cfg.entries.iter().filter_map(|e| {
                        IpNet::from_str(e)
                            .ok()
                            .or_else(|| IpAddr::from_str(e).ok().map(IpNet::from))
                    });
                    out.nets.insert(name.clone(), IpSet::from_nets(nets));
                }
                ListKind::Asn => {
                    let set: HashSet<u32> = cfg
                        .entries
                        .iter()
                        .filter_map(|e| e.trim_start_matches("AS").parse().ok())
                        .collect();
                    out.asns.insert(name.clone(), set);
                }
                ListKind::Geo => {
                    out.geos.insert(
                        name.clone(),
                        cfg.entries.iter().map(|e| e.to_uppercase()).collect(),
                    );
                }
                ListKind::Ja4 => {
                    out.ja4s
                        .insert(name.clone(), cfg.entries.iter().cloned().collect());
                }
                ListKind::Ja4t => {
                    // Canonicalise so `64240_2-4-8-1-3_1460_7` compares equal
                    // however the feed spelled it; unparsable rows are dropped.
                    out.ja4ts.insert(
                        name.clone(),
                        cfg.entries
                            .iter()
                            .filter_map(|e| corex_xdp::ja4t::canonical(e.trim()).ok())
                            .collect(),
                    );
                }
                ListKind::Pattern => {
                    // Entries are saved for PCRE; one Rust `regex` can't
                    // compile only drops itself, not the whole list.
                    let valid = cfg.entries.iter().filter(|e| match regex::Regex::new(e) {
                        Ok(_) => true,
                        Err(err) => {
                            tracing::warn!(list = %name, "pattern list entry skipped: {err}");
                            false
                        }
                    });
                    let valid: Vec<&String> = valid.collect();
                    let raw = valid.iter().filter(|e| crate::modules::rules::wants_raw_path(true, e));
                    if let Some(set) = RegexSet::new(raw).ok().filter(|set| !set.is_empty()) {
                        out.raw_path_patterns.insert(name.clone(), set);
                    }
                    match RegexSet::new(valid) {
                        Ok(set) => {
                            out.patterns.insert(name.clone(), set);
                        }
                        Err(err) => tracing::warn!(list = %name, "pattern list disabled: {err}"),
                    }
                }
            }
        }
        out
    }

    pub fn ip_in(&self, list: &str, ip: &IpAddr) -> bool {
        self.nets.get(list).is_some_and(|set| set.contains(ip))
    }

    /// Whether the list has any address. One that never loaded has none.
    pub fn has_ips(&self, list: &str) -> bool {
        self.nets.get(list).is_some_and(|set| !set.is_empty())
    }

    pub fn asn_in(&self, list: &str, asn: u32) -> bool {
        self.asns.get(list).is_some_and(|s| s.contains(&asn))
    }

    pub fn geo_in(&self, list: &str, country: &str) -> bool {
        self.geos
            .get(list)
            .is_some_and(|s| s.contains(&country.to_uppercase()))
    }

    pub fn ja4_in(&self, list: &str, fp: &str) -> bool {
        self.ja4s.get(list).is_some_and(|s| s.contains(fp))
    }

    pub fn ja4t_in(&self, list: &str, fp: &str) -> bool {
        let Some(set) = self.ja4ts.get(list) else {
            return false;
        };
        corex_xdp::ja4t::canonical(fp.trim()).is_ok_and(|c| set.contains(&c))
    }

    pub fn pattern_in(&self, list: &str, value: &str) -> bool {
        self.patterns.get(list).is_some_and(|set| set.is_match(value))
    }

    /// Whether a pattern of the list that is about escapes or dot segments
    /// (`\.\./`, `%2e`) matches the path as the client wrote it.
    pub fn raw_path_pattern_in(&self, list: &str, path: &str) -> bool {
        self.raw_path_patterns.get(list).is_some_and(|set| set.is_match(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipset_merges_and_looks_up() {
        let set = IpSet::from_nets([
            "10.0.0.0/8".parse().unwrap(),
            "10.1.0.0/16".parse().unwrap(),
            "192.168.1.1".parse::<IpAddr>().unwrap().into(),
        ]);
        assert!(set.contains(&"10.5.5.5".parse().unwrap()));
        assert!(set.contains(&"192.168.1.1".parse().unwrap()));
        assert!(!set.contains(&"192.168.1.2".parse().unwrap()));
        assert!(!set.contains(&"11.0.0.1".parse().unwrap()));
    }

    fn bundle(lists: serde_json::Value) -> PolicyBundle {
        serde_json::from_value(serde_json::json!({ "lists": lists })).unwrap()
    }

    #[test]
    fn same_name_different_kinds_do_not_collide() {
        let lists = Lists::load(&bundle(serde_json::json!({
            "network:corex": {"kind": "network", "name": "corex", "entries": ["10.0.0.0/8"]},
            "asn:corex": {"kind": "asn", "name": "corex", "entries": ["AS16509"]},
            "ja4:corex": {"kind": "ja4", "name": "corex",
                "entries": ["t13d190900_9dc949149365_97f8aa674fd9"]},
            "geo:corex": {"kind": "geo", "name": "corex", "entries": ["de"]},
        })));
        assert!(lists.ip_in("corex", &"10.1.2.3".parse().unwrap()));
        assert!(lists.asn_in("corex", 16509));
        assert!(!lists.asn_in("corex", 15169));
        assert!(lists.ja4_in("corex", "t13d190900_9dc949149365_97f8aa674fd9"));
        assert!(!lists.ja4_in("corex", "t13d1516h2_8daaf6152771_02713d6af862"));
        assert!(lists.geo_in("corex", "DE"));
        assert!(!lists.ip_in("network:corex", &"10.1.2.3".parse().unwrap()));
    }

    #[test]
    fn legacy_bundles_use_map_key_as_name() {
        let lists = Lists::load(&bundle(serde_json::json!({
            "dc": {"kind": "asn", "entries": ["AS14061", "15169"]},
        })));
        assert!(lists.asn_in("dc", 14061));
        assert!(lists.asn_in("dc", 15169));
    }
}
