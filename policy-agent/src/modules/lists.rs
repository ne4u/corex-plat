//! Security lists — IP/CIDR (radix via ipnet), ASN, Geo country, JA4.
//! The backend flattens list contents into the bundle (and refreshes
//! dynamic feeds there); the agent keeps lookup tables and emits
//! membership verdicts + edge ban pushes for hard-blocked lists.

use std::collections::HashMap;
use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;

use crate::config::{ListKind, PolicyBundle};

pub struct Lists {
    nets: HashMap<String, Vec<IpNet>>,
    asns: HashMap<String, HashSet<u32>>,
    geos: HashMap<String, HashSet<String>>,
    ja4s: HashMap<String, HashSet<String>>,
}

impl Lists {
    pub fn load(bundle: &PolicyBundle) -> Self {
        let mut out = Self {
            nets: HashMap::new(),
            asns: HashMap::new(),
            geos: HashMap::new(),
            ja4s: HashMap::new(),
        };
        for (name, cfg) in &bundle.lists {
            match cfg.kind {
                ListKind::Network => {
                    let nets: Vec<IpNet> = cfg
                        .entries
                        .iter()
                        .filter_map(|e| {
                            IpNet::from_str(e)
                                .ok()
                                .or_else(|| IpAddr::from_str(e).ok().map(IpNet::from))
                        })
                        .collect();
                    out.nets.insert(name.clone(), nets);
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
            }
        }
        out
    }

    pub fn ip_in(&self, list: &str, ip: &IpAddr) -> bool {
        self.nets
            .get(list)
            .is_some_and(|nets| nets.iter().any(|n| n.contains(ip)))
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
}
