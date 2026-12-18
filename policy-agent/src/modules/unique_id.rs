//! HAProxy-format `unique_id` — `{client_ip}:{client_port}_{ts}_{counter}:{pid}`,
//! every field hex. nginx's `$request_id` is opaque 32-hex — the decoded
//! fields the Vector remap splits (`unique_id_client_ip`/`_port`/
//! `_timestamp`/`_request_counter`/`_pid`) can't be recovered from it,
//! so the agent mints the HAProxy-shaped id itself.
//!
//! Minted once per request and memoized on the xngin request-id: the
//! `$xngin_unique_id` access-log var (echoed on every verdict) and the
//! event-log `unique_id` stay identical across the request/response
//! NOTIFY pair — that shared value is what joins request logs to WAF
//! events.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use xngin_rs::{Request, Value};

#[derive(Default)]
pub struct UniqueIds {
    /// request-id → (uid, last touch). Sliding TTL — the response
    /// NOTIFY refreshes the entry, so a long request isn't re-minted.
    map: DashMap<String, (String, Instant)>,
    /// `%rt` stand-in — monotonically increasing mint counter.
    counter: AtomicU64,
}

impl UniqueIds {
    /// The uid for this request — stable for the whole request/response
    /// NOTIFY pair and every event record under the same request-id.
    pub fn for_request(&self, req: &Request) -> String {
        let port = match req.fields.get("src-port") {
            Some(Value::Uint(p)) => *p,
            Some(Value::Int(p)) => (*p).max(0) as u64,
            _ => 0,
        };
        self.for_ids(
            req.get("request-id").unwrap_or(""),
            req.get_ip("src-ip"),
            port,
        )
    }

    /// [`for_request`](Self::for_request) from the NOTIFY's
    /// `request-id`, `src-ip` and `src-port` (a body sink has no
    /// `Request`).
    pub fn for_ids(&self, rid: &str, ip: Option<IpAddr>, port: u64) -> String {
        if !rid.is_empty() {
            if let Some(mut e) = self.map.get_mut(rid) {
                e.1 = Instant::now();
                return e.0.clone();
            }
        }
        let uid = self.mint(ip, port);
        if !rid.is_empty() {
            self.map
                .insert(rid.to_string(), (uid.clone(), Instant::now()));
        }
        uid
    }

    fn mint(&self, ip: Option<IpAddr>, port: u64) -> String {
        let ip = match ip {
            Some(IpAddr::V4(a)) => a.octets().map(|o| format!("{o:02X}")).concat(),
            Some(IpAddr::V6(a)) => a.octets().map(|o| format!("{o:02X}")).concat(),
            None => "00000000".into(),
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let ctr = self.counter.fetch_add(1, Ordering::Relaxed);
        format!("{ip}:{port:04X}_{ts:X}_{ctr:X}:{:04X}", std::process::id())
    }

    /// Drop entries whose request is surely past — the maintenance
    /// tick calls this alongside the other table sweeps.
    pub fn sweep(&self, max_age: Duration) {
        let now = Instant::now();
        self.map
            .retain(|_, (_, touched)| now.duration_since(*touched) < max_age);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    fn req(rid: &str) -> Request {
        let mut fields = HashMap::new();
        fields.insert("request-id".into(), Value::Str(rid.into()));
        fields.insert("src-ip".into(), Value::Ipv4(Ipv4Addr::new(74, 7, 242, 14)));
        fields.insert("src-port".into(), Value::Uint(35844));
        Request {
            msg: "http-request".into(),
            fields,
            ..Default::default()
        }
    }

    #[test]
    fn minted_shape_matches_haproxy_format() {
        let uids = UniqueIds::default();
        let uid = uids.for_request(&req("abc"));
        // {ip}:{port}_{ts}_{ctr}:{pid} — what the frontend decoder +
        // Vector remap expect (example: 4A07F20E:8C04_6A9889FC_14FD:0012).
        let re = regex::Regex::new(
            r"^([0-9A-F]+):([0-9A-F]+)_([0-9A-F]+)_([0-9A-F]+):([0-9A-F]+)$",
        )
        .unwrap();
        let c = re.captures(&uid).unwrap_or_else(|| panic!("bad shape: {uid}"));
        assert_eq!(&c[1], "4A07F20E");
        assert_eq!(u64::from_str_radix(&c[2], 16).unwrap(), 35844);
        assert!(u64::from_str_radix(&c[3], 16).unwrap() > 1_000_000_000);
        assert!(u64::from_str_radix(&c[5], 16).unwrap() > 0);
    }

    #[test]
    fn stable_across_request_and_response_phases() {
        let uids = UniqueIds::default();
        let a = uids.for_request(&req("rid-1"));
        let mut resp = req("rid-1");
        resp.msg = "http-response".into();
        assert_eq!(uids.for_request(&resp), a);
        assert_ne!(uids.for_request(&req("rid-2")), a);
    }

    #[test]
    fn missing_request_id_mints_fresh_each_call() {
        let uids = UniqueIds::default();
        let mut r = req("x");
        r.fields.remove("request-id");
        assert_ne!(uids.for_request(&r), uids.for_request(&r));
    }

    #[test]
    fn sweep_drops_only_stale_entries() {
        let uids = UniqueIds::default();
        let old = uids.for_request(&req("gone"));
        let fresh = uids.for_request(&req("kept"));
        // Age the "gone" entry by hand — a >600s-old request id re-mints.
        *uids.map.get_mut("gone").unwrap().value_mut() =
            (old.clone(), Instant::now() - Duration::from_secs(700));
        uids.sweep(Duration::from_secs(600));
        assert_ne!(uids.for_request(&req("gone")), old);
        assert_eq!(uids.for_request(&req("kept")), fresh);
    }
}
