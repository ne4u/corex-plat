//! GeoIP — agent-side MaxMind MMDB lookups.
//!
//! Parity note: today's 3-tier lookup (Rust lua module → native
//! converter → map_ip) collapses to two cooperating paths in corex_plat:
//!   1. `ngx_http_geoip2_module` fills `$geoip2_*` vars → `xngin_var` →
//!      NOTIFY `vars` (cheap per-request, engine-side).
//!   2. This module answers anything the rules need beyond that, with
//!      in-place MMDB reload (replaces GEOIP_LUA_RELOAD_INTERVAL).

use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use arc_swap::ArcSwapOption;
use maxminddb::{path, MaxMindDbError, PathElement, Reader};
use serde::Deserialize;
use tracing::{info, warn};

use crate::config::GeoIpDbs;

/// Modification time, inode and size: a changed file differs in one of them.
type Stamp = (SystemTime, u64, u64);

/// A database in memory. The file is closed once it is read, so a file that
/// was replaced does not keep its disk space.
struct Db {
    path: String,
    /// The file that was read last.
    seen: Mutex<Option<Stamp>>,
    /// Swapped as a whole when the file changes. Empty until there is a
    /// readable file.
    reader: ArcSwapOption<Reader<Vec<u8>>>,
}

impl Db {
    fn load(path: Option<&str>) -> Option<Self> {
        let db = Self {
            path: path?.to_string(),
            seen: Mutex::new(None),
            reader: ArcSwapOption::empty(),
        };
        if !db.refresh() {
            warn!("geoip: {} is not loaded — lookups fail closed until it is", db.path);
        }
        Some(db)
    }

    /// Reads the file if it is not the one read last. A file that is missing
    /// or broken leaves the loaded database in use. Returns whether a new one
    /// was loaded.
    fn refresh(&self) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        // From before the read: a file replaced meanwhile is read next time.
        let now = stamp(&self.path);
        if now.is_none() || now == *seen {
            return false;
        }
        match Reader::open_readfile(&self.path) {
            Ok(reader) => {
                self.reader.store(Some(Arc::new(reader)));
                *seen = now;
                true
            }
            Err(e) => {
                warn!("geoip: cannot load {}: {e}", self.path);
                // Reading may work next time. A broken file stays broken.
                if !matches!(e, MaxMindDbError::Io(_)) {
                    *seen = now;
                }
                false
            }
        }
    }
}

pub struct GeoIp {
    city: Option<Db>,
    asn: Option<Db>,
    country: Option<Db>,
}

impl GeoIp {
    pub fn load(dbs: &GeoIpDbs) -> Self {
        Self {
            city: Db::load(dbs.city.as_deref()),
            asn: Db::load(dbs.asn.as_deref()),
            country: Db::load(dbs.country.as_deref()),
        }
    }

    /// Loads the databases whose file changed: the MaxMind downloader and a
    /// restore replace them, and the bundle stays the same. Reads whole files,
    /// so not on a thread that requests need. Lookups go on meanwhile.
    pub fn refresh(&self) {
        for db in [&self.city, &self.asn, &self.country].into_iter().flatten() {
            if db.refresh() {
                info!("geoip: loaded the new {}", db.path);
            }
        }
    }

    /// Country code for an IP (country DB, city DB fallback).
    pub fn country_code(&self, ip: &IpAddr) -> Option<String> {
        let code = |db| field(db, ip, &path!["country", "iso_code"]);
        code(&self.country).or_else(|| code(&self.city))
    }

    pub fn asn_number(&self, ip: &IpAddr) -> Option<u32> {
        field(&self.asn, ip, &path!["autonomous_system_number"])
    }

    pub fn continent_code(&self, ip: &IpAddr) -> Option<String> {
        // Both DB types carry the continent object.
        let code = |db| field(db, ip, &path!["continent", "code"]);
        code(&self.city).or_else(|| code(&self.country))
    }

    pub fn city_name(&self, ip: &IpAddr) -> Option<String> {
        field(&self.city, ip, &path!["city", "names", "en"])
    }

    pub fn region_code(&self, ip: &IpAddr) -> Option<String> {
        field(&self.city, ip, &path!["subdivisions", 0, "iso_code"])
    }

    pub fn postal_code(&self, ip: &IpAddr) -> Option<String> {
        field(&self.city, ip, &path!["postal", "code"])
    }

    pub fn time_zone(&self, ip: &IpAddr) -> Option<String> {
        field(&self.city, ip, &path!["location", "time_zone"])
    }

    pub fn latitude(&self, ip: &IpAddr) -> Option<String> {
        field(&self.city, ip, &path!["location", "latitude"]).map(|v: f64| v.to_string())
    }

    pub fn longitude(&self, ip: &IpAddr) -> Option<String> {
        field(&self.city, ip, &path!["location", "longitude"]).map(|v: f64| v.to_string())
    }
}

/// One field of the address's record, without reading the rest: most of a
/// record is the names of its places in every language. Errors and missing
/// records fail closed (None).
fn field<T>(db: &Option<Db>, ip: &IpAddr, path: &[PathElement<'_>]) -> Option<T>
where
    T: for<'de> Deserialize<'de>,
{
    db.as_ref()?.reader.load().as_ref()?.lookup(*ip).ok()?.decode_path(path).ok()?
}

/// `None` when there is no such file.
fn stamp(path: &str) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.ino(), meta.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value as Json};

    fn head(out: &mut Vec<u8>, kind: u8, len: usize) {
        let short = len.min(29) as u8;
        match kind {
            0..8 => out.push(kind << 5 | short),
            _ => out.extend([short, kind - 7]),
        }
        out.extend(len.checked_sub(29).map(|more| more as u8));
    }

    fn put(out: &mut Vec<u8>, v: &Json) {
        match v {
            Json::Object(fields) => {
                head(out, 7, fields.len());
                for (name, v) in fields {
                    put(out, &json!(name));
                    put(out, v);
                }
            }
            Json::Array(all) => {
                head(out, 11, all.len());
                all.iter().for_each(|v| put(out, v));
            }
            Json::String(s) => {
                head(out, 2, s.len());
                out.extend(s.as_bytes());
            }
            Json::Number(n) if n.is_u64() => {
                head(out, 6, 4);
                out.extend((n.as_u64().unwrap() as u32).to_be_bytes());
            }
            other => {
                head(out, 3, 8);
                out.extend(other.as_f64().unwrap().to_be_bytes());
            }
        }
    }

    /// An IPv4 database in which `net`/24 has `record` and no other
    /// address has any.
    fn database(net: [u8; 3], record: &Json) -> Vec<u8> {
        const NODES: u32 = 24;
        let mut out = Vec::new();
        for node in 0..NODES {
            let next = if node + 1 < NODES { node + 1 } else { NODES + 16 };
            let right = net[node as usize / 8] >> (7 - node % 8) & 1 == 1;
            for side in if right { [NODES, next] } else { [next, NODES] } {
                out.extend(&side.to_be_bytes()[1..]);
            }
        }
        out.extend([0; 16]);
        put(&mut out, record);
        out.extend(b"\xab\xcd\xefMaxMind.com");
        head(&mut out, 7, 8);
        for (name, kind, n) in [
            ("binary_format_major_version", 5, 2),
            ("binary_format_minor_version", 5, 0),
            ("build_epoch", 9, 1),
            ("ip_version", 5, 4),
            ("node_count", 6, NODES),
            ("record_size", 5, 24),
        ] {
            put(&mut out, &json!(name));
            head(&mut out, kind, 4 - n.leading_zeros() as usize / 8);
            out.extend(&n.to_be_bytes()[n.leading_zeros() as usize / 8..]);
        }
        put(&mut out, &json!("database_type"));
        put(&mut out, &json!("Test"));
        put(&mut out, &json!("description"));
        put(&mut out, &json!({}));
        out
    }

    fn db(record: Json) -> Option<Db> {
        let reader = Reader::from_source(database([1, 2, 3], &record)).unwrap();
        Some(Db {
            path: String::new(),
            seen: Mutex::new(None),
            reader: ArcSwapOption::from_pointee(reader),
        })
    }

    #[test]
    fn a_replaced_file_is_loaded() {
        let path = std::env::temp_dir().join(format!("pa-geoip-{}.mmdb", rand::random::<u64>()));
        let tmp = path.with_extension("tmp");
        let replace = |bytes: &[u8]| {
            std::fs::write(&tmp, bytes).unwrap();
            std::fs::rename(&tmp, &path).unwrap();
        };
        let country = |code: &str| database([1, 2, 3], &json!({"country": {"iso_code": code}}));
        let geo = GeoIp::load(&GeoIpDbs {
            country: Some(path.to_str().unwrap().into()),
            ..Default::default()
        });
        let ip = "1.2.3.4".parse().unwrap();
        let loaded = || geo.country.as_ref().unwrap().refresh();

        assert!(!loaded());
        assert_eq!(geo.country_code(&ip), None, "no file yet");
        replace(&country("DE"));
        geo.refresh();
        assert_eq!(geo.country_code(&ip).as_deref(), Some("DE"), "the first download");
        assert!(!loaded(), "the same file is not read again");
        replace(&country("AT"));
        geo.refresh();
        assert_eq!(geo.country_code(&ip).as_deref(), Some("AT"), "an update");
        replace(b"broken");
        geo.refresh();
        assert_eq!(geo.country_code(&ip).as_deref(), Some("AT"), "a broken file");
        std::fs::remove_file(&path).unwrap();
        geo.refresh();
        assert_eq!(geo.country_code(&ip).as_deref(), Some("AT"), "no file any more");
        replace(&country("CH"));
        geo.refresh();
        assert_eq!(geo.country_code(&ip).as_deref(), Some("CH"), "a good file again");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn every_field_of_a_record() {
        let geo = GeoIp {
            country: db(json!({"country": {"iso_code": "DE", "names": {"en": "Germany"}}})),
            asn: db(json!({"autonomous_system_number": 3320, "autonomous_system_organization": "x"})),
            city: db(json!({
                "city": {"names": {"de": "München", "en": "Munich"}},
                "continent": {"code": "EU"},
                "country": {"iso_code": "AT"},
                "location": {"latitude": 48.1374, "longitude": -11.5, "time_zone": "Europe/Berlin"},
                "postal": {"code": "80331"},
                "subdivisions": [{"iso_code": "BY"}, {"iso_code": "no"}],
            })),
        };
        let ip = "1.2.3.4".parse().unwrap();
        let some = |s: &str| Some(s.to_string());
        assert_eq!(geo.country_code(&ip), some("DE"), "the country database comes first");
        assert_eq!(geo.asn_number(&ip), Some(3320));
        assert_eq!(geo.continent_code(&ip), some("EU"));
        assert_eq!(geo.city_name(&ip), some("Munich"));
        assert_eq!(geo.region_code(&ip), some("BY"));
        assert_eq!(geo.postal_code(&ip), some("80331"));
        assert_eq!(geo.time_zone(&ip), some("Europe/Berlin"));
        assert_eq!(geo.latitude(&ip), some("48.1374"));
        assert_eq!(geo.longitude(&ip), some("-11.5"));

        for other in ["1.2.4.4", "::1"] {
            let other = other.parse().unwrap();
            assert_eq!(geo.country_code(&other), None, "{other}");
            assert_eq!(geo.asn_number(&other), None, "{other}");
        }
        // What one database does not have, the other may.
        let geo = GeoIp { country: db(json!({"continent": {"code": "NA"}})), ..geo };
        assert_eq!(geo.country_code(&ip), some("AT"));
        let geo = GeoIp { city: db(json!({"subdivisions": []})), ..geo };
        assert_eq!(geo.country_code(&ip), None);
        assert_eq!(geo.continent_code(&ip), some("NA"));
        assert_eq!(geo.region_code(&ip), None);
        assert_eq!(geo.city_name(&ip), None);
    }

    /// The response has no `Accept-Language`: every visitor was a mismatch.
    #[test]
    fn a_response_rule_compares_the_language_of_the_request() {
        use crate::modules::{lists::Lists, rules::{PreparedAst, RuleCtx}};
        let geo = GeoIp { country: db(json!({"country": {"iso_code": "DE"}})), ..GeoIp::load(&Default::default()) };
        let lists = Lists::load(&Default::default());
        let ctx = RuleCtx {
            lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None,
            gov: None, logic: Default::default(),
        };
        let rule = PreparedAst::compile(&json!({"type": "bool_field", "field": "http.request.geo_lang_mismatch"})).unwrap();
        for (language, mismatch) in [("de-DE", false), ("fr-FR", true)] {
            let mut response = xngin_rs::Request::default();
            response.fields.insert("src-ip".into(), xngin_rs::Value::Str("1.2.3.4".into()));
            let sent = vec![("Accept-Language".into(), xngin_rs::Value::Str(language.into()))];
            response.fields.insert("req-headers".into(), xngin_rs::Value::Kvl(sent));
            assert_eq!(rule.eval(&response, &ctx, true), mismatch, "{language}");
        }
    }
}
