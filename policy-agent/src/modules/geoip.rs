//! GeoIP — agent-side MaxMind MMDB lookups.
//!
//! Parity note: today's 3-tier lookup (Rust lua module → native
//! converter → map_ip) collapses to two cooperating paths in corex_plat:
//!   1. `ngx_http_geoip2_module` fills `$geoip2_*` vars → `xngin_var` →
//!      NOTIFY `vars` (cheap per-request, engine-side).
//!   2. This module answers anything the rules need beyond that, with
//!      in-place MMDB reload (replaces GEOIP_LUA_RELOAD_INTERVAL).

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use maxminddb::Reader;
use tracing::warn;

use crate::config::GeoIpDbs;

pub struct GeoIp {
    city: Option<ArcSwap<Reader<Vec<u8>>>>,
    asn: Option<ArcSwap<Reader<Vec<u8>>>>,
    country: Option<ArcSwap<Reader<Vec<u8>>>>,
}

impl GeoIp {
    pub fn load(dbs: &GeoIpDbs) -> Self {
        Self {
            city: cell(dbs.city.as_deref()),
            asn: cell(dbs.asn.as_deref()),
            country: cell(dbs.country.as_deref()),
        }
    }

    /// In-place reload — MaxMind downloader updates files underneath us;
    /// swap the reader without restarting (geoip hot-reload parity).
    pub fn reload(&self, dbs: &GeoIpDbs) {
        swap(&self.city, dbs.city.as_deref());
        swap(&self.asn, dbs.asn.as_deref());
        swap(&self.country, dbs.country.as_deref());
    }

    /// Country code for an IP (country DB, city DB fallback).
    pub fn country_code(&self, ip: &IpAddr) -> Option<String> {
        for cell in [&self.country, &self.city].into_iter().flatten() {
            let r = cell.load();
            if let Ok(Some(rec)) = r.lookup::<maxminddb::geoip2::Country>(*ip) {
                if let Some(code) = rec.country.and_then(|c| c.iso_code) {
                    return Some(code.to_string());
                }
            }
        }
        None
    }

    pub fn asn_number(&self, ip: &IpAddr) -> Option<u32> {
        let cell = self.asn.as_ref()?;
        let r = cell.load();
        let rec = r.lookup::<maxminddb::geoip2::Asn>(*ip).ok()??;
        rec.autonomous_system_number
    }

    /// One City-DB walk shared by the city-level accessors below (the
    /// same "one lookup per request" trick the txn.geo_* capture used).
    fn city_rec<R>(&self, ip: &IpAddr, f: impl FnOnce(&maxminddb::geoip2::City) -> Option<R>) -> Option<R> {
        let cell = self.city.as_ref()?;
        let r = cell.load();
        let rec = r.lookup::<maxminddb::geoip2::City>(*ip).ok()??;
        f(&rec)
    }

    pub fn continent_code(&self, ip: &IpAddr) -> Option<String> {
        // Both DB types carry the continent object.
        for cell in [&self.city, &self.country].into_iter().flatten() {
            let r = cell.load();
            if let Ok(Some(rec)) = r.lookup::<maxminddb::geoip2::Country>(*ip) {
                if let Some(code) = rec.continent.and_then(|c| c.code) {
                    return Some(code.to_string());
                }
            }
        }
        None
    }

    pub fn city_name(&self, ip: &IpAddr) -> Option<String> {
        self.city_rec(ip, |c| {
            c.city
                .as_ref()
                .and_then(|x| x.names.as_ref())
                .and_then(|n| n.get("en").map(|s| s.to_string()))
        })
    }

    pub fn region_code(&self, ip: &IpAddr) -> Option<String> {
        self.city_rec(ip, |c| {
            c.subdivisions
                .as_ref()
                .and_then(|s| s.first().and_then(|d| d.iso_code.map(str::to_string)))
        })
    }

    pub fn postal_code(&self, ip: &IpAddr) -> Option<String> {
        self.city_rec(ip, |c| c.postal.as_ref().and_then(|p| p.code.map(str::to_string)))
    }

    pub fn time_zone(&self, ip: &IpAddr) -> Option<String> {
        self.city_rec(ip, |c| {
            c.location.as_ref().and_then(|l| l.time_zone.map(str::to_string))
        })
    }

    pub fn latitude(&self, ip: &IpAddr) -> Option<String> {
        self.city_rec(ip, |c| {
            c.location.as_ref().and_then(|l| l.latitude.map(|v| v.to_string()))
        })
    }

    pub fn longitude(&self, ip: &IpAddr) -> Option<String> {
        self.city_rec(ip, |c| {
            c.location.as_ref().and_then(|l| l.longitude.map(|v| v.to_string()))
        })
    }
}

fn cell(path: Option<&str>) -> Option<ArcSwap<Reader<Vec<u8>>>> {
    open(path?).map(|r| ArcSwap::new(Arc::new(r)))
}

fn swap(cell: &Option<ArcSwap<Reader<Vec<u8>>>>, path: Option<&str>) {
    if let (Some(cell), Some(p)) = (cell, path) {
        if let Some(r) = open(p) {
            cell.store(Arc::new(r));
        }
    }
}

fn open(path: &str) -> Option<Reader<Vec<u8>>> {
    match Reader::open_readfile(Path::new(path)) {
        Ok(r) => Some(r),
        Err(e) => {
            warn!("geoip: cannot open {path}: {e} — lookups fail closed");
            None
        }
    }
}
