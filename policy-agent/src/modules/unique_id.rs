//! HAProxy-format `unique_id` — `{client_ip}:{client_port}_{ts}_{counter}:{pid}`,
//! every field hex. nginx's `$request_id` is opaque 32-hex — the decoded
//! fields the Vector remap splits (`unique_id_client_ip`/`_port`/
//! `_timestamp`/`_request_counter`/`_pid`) can't be recovered from it,
//! so the agent mints the HAProxy-shaped id itself.
//!
//! Minted once per request: the `$xngin_unique_id` access-log var (echoed
//! on every verdict) and the event-log `unique_id` stay identical across
//! the request/response NOTIFY pair — that shared value is what joins
//! request logs to WAF events. The config sends the var `unique_id`,
//! `$xngin_unique_id` again: empty in the request NOTIFY, and in the
//! response NOTIFY what the verdict said. Until the verdict, and for
//! configs without the var until the response, the uid is memoized on the
//! xngin request-id.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xngin_rs::{NotifyView, Request, Value};

use super::request_var;
use super::rid::{Recent, Rid};

/// Requests whose uid is remembered at least, so that their response gets
/// the same. That takes up to 120 MB, and lasts for 5 seconds at 100,000
/// requests a second, if none is taken out before ([`UniqueIds::forget`]):
/// the engine does not say whether a response will come here. If the config
/// sends the var `unique_id`, only requests without a verdict are in there.
const REMEMBERED: usize = 512 * 1024;
/// The same for those that are [kept](UniqueIds::keep).
const KEPT: usize = 64 * 1024;

pub struct UniqueIds {
    recent: Recent<Rid, Mint>,
    /// Apart, so that no other traffic can push them out.
    kept: Recent<Rid, Mint>,
    /// `%rt` stand-in — monotonically increasing mint counter.
    counter: AtomicU64,
    pid: u64,
}

/// What a uid says.
#[derive(Clone, Copy)]
struct Mint {
    ip: Option<IpAddr>,
    port: u16,
    /// Unix time in seconds.
    at: u32,
    count: u64,
}

impl Default for UniqueIds {
    fn default() -> Self {
        Self {
            recent: Recent::new(REMEMBERED),
            kept: Recent::new(KEPT),
            counter: AtomicU64::new(0),
            pid: std::process::id().into(),
        }
    }
}

impl UniqueIds {
    /// The uid for this request — stable for the whole request/response
    /// NOTIFY pair and every event record under the same request-id.
    pub fn for_request(&self, req: &Request) -> String {
        if req.msg == "http-response" {
            if let Some(uid) = request_var(req, "unique_id").filter(|uid| is_uid(uid)) {
                return uid.to_string();
            }
        }
        let port = match req.fields.get("src-port") {
            Some(Value::Uint(p)) => *p,
            Some(Value::Int(p)) => (*p).max(0) as u64,
            _ => 0,
        };
        self.minted(Rid::of(req), req.get_ip("src-ip"), port)
    }

    /// [`for_request`](Self::for_request) for a response that a body sink
    /// takes, which has no `Request`.
    pub fn for_response_view(&self, view: &NotifyView, ip: Option<IpAddr>, port: u64) -> String {
        let sent = view.kvl_bytes("vars", "unique_id").and_then(|uid| std::str::from_utf8(uid).ok());
        match sent.filter(|uid| is_uid(uid)) {
            Some(uid) => uid.to_string(),
            None => self.minted(Rid::of_view(view), ip, port),
        }
    }

    fn minted(&self, rid: Option<Rid>, ip: Option<IpAddr>, port: u64) -> String {
        // Also when it has one already, rather than reading the clock while
        // others wait for the table.
        let mint = Mint {
            ip,
            port: port as u16,
            at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32,
            count: self.counter.fetch_add(1, Ordering::Relaxed),
        };
        let mint = match rid {
            Some(rid) => self.recent.get_or_insert(rid, || self.kept.get(rid).unwrap_or(mint)),
            None => mint,
        };
        mint.text(self.pid)
    }

    /// Something waits for this request's response, which may take minutes:
    /// keep its uid until then, however many other requests come.
    pub fn keep(&self, req: &Request) {
        if let Some((rid, mint)) = Rid::of(req).and_then(|rid| Some((rid, self.recent.get(rid)?))) {
            self.kept.insert(rid, mint);
        }
    }

    /// The verdict on this request is on its way with its uid. If the
    /// response will bring that back, it need not be remembered. What is
    /// [kept](Self::keep) stays, as the proxy may not have waited.
    pub fn sent(&self, req: &Request) {
        if request_var(req, "unique_id").is_some() {
            if let Some(rid) = Rid::of(req) {
                self.recent.remove(rid);
            }
        }
    }

    /// The request is over: nothing will ask for its uid any more.
    pub fn forget(&self, req: &Request) {
        self.forget_id(Rid::of(req));
    }

    pub(crate) fn forget_id(&self, rid: Option<Rid>) {
        if let Some(rid) = rid {
            self.recent.remove(rid);
            self.kept.remove(rid);
        }
    }

    /// Drop entries whose request is surely past — the maintenance
    /// tick calls this alongside the other table sweeps.
    pub fn sweep(&self, max_age: Duration) {
        self.recent.sweep(max_age);
        self.kept.sweep(max_age);
    }

    /// As many other requests as it takes to push out all that is not kept.
    #[cfg(test)]
    pub(crate) fn flood(&self) {
        let mint = Mint { ip: None, port: 0, at: 0, count: 0 };
        for n in 0..5 * REMEMBERED / 2 {
            self.recent.insert(Rid::numbered(u64::MAX, n as u64), mint);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.recent.len() + self.kept.len()
    }
}

/// Whether this is a uid as [`Mint::text`] writes it.
fn is_uid(s: &str) -> bool {
    // The longest: an IPv6 address, and the most of every other field.
    const LONGEST: usize = 32 + 1 + 4 + 1 + 8 + 1 + 16 + 1 + 16;
    // What follows each field.
    let mut ends = b":__:".iter();
    let mut digits = 0;
    let valid = s.len() <= LONGEST
        && s.bytes().all(|b| match b {
            b'0'..=b'9' | b'A'..=b'F' => {
                digits += 1;
                true
            }
            _ => std::mem::take(&mut digits) > 0 && ends.next() == Some(&b),
        });
    valid && digits > 0 && ends.next().is_none()
}

impl Mint {
    fn text(&self, pid: u64) -> String {
        let mut out = String::with_capacity(72);
        match self.ip {
            Some(IpAddr::V4(a)) => hex(&mut out, u32::from(a).into(), 8),
            Some(IpAddr::V6(a)) => {
                hex(&mut out, (u128::from(a) >> 64) as u64, 16);
                hex(&mut out, u128::from(a) as u64, 16);
            }
            None => hex(&mut out, 0, 8),
        }
        out.push(':');
        hex(&mut out, self.port.into(), 4);
        out.push('_');
        hex(&mut out, self.at.into(), 1);
        out.push('_');
        hex(&mut out, self.count, 1);
        out.push(':');
        hex(&mut out, pid, 4);
        out
    }
}

/// `n` in upper-case hex, with at least `width` digits. Every request has a
/// uid, and `format!` takes several times as long.
fn hex(out: &mut String, n: u64, width: usize) {
    let digits = (64 - n.leading_zeros() as usize).div_ceil(4).max(width);
    for i in (0..digits).rev() {
        out.push(b"0123456789ABCDEF"[(n >> (4 * i)) as usize & 15] as char);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn req(rid: &str) -> Request {
        let mut fields = xngin_rs::Map::new();
        fields.insert("request-id".into(), Value::Str(rid.to_string().into()));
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
        let kept = uids.for_request(&req("kept"));
        uids.sweep(Duration::from_secs(600));
        assert_eq!(uids.for_request(&req("gone")), old);
        // Two sweeps with nothing newer than their age, but one still asks.
        for _ in 0..2 {
            uids.sweep(Duration::ZERO);
            assert_eq!(uids.for_request(&req("kept")), kept);
        }
        assert_ne!(uids.for_request(&req("gone")), old);
    }

    #[test]
    fn a_finished_request_is_forgotten() {
        let uids = UniqueIds::default();
        let first = uids.for_request(&req("12-345"));
        assert_eq!(uids.minted(Rid::new("", "12-345"), None, 0), first);
        uids.forget(&req("12-345"));
        assert_eq!(uids.recent.len(), 0);
        assert_ne!(uids.for_request(&req("12-345")), first);
    }

    #[test]
    fn a_kept_uid_outlives_all_other_traffic() {
        let uids = UniqueIds::default();
        let (slow, other) = (req("7-1"), req("7-2"));
        let (uid, lost) = (uids.for_request(&slow), uids.for_request(&other));
        uids.keep(&slow);
        uids.flood();
        assert_eq!(uids.for_request(&slow), uid);
        assert_ne!(uids.for_request(&other), lost);
        uids.forget(&slow);
        assert_ne!(uids.for_request(&slow), uid);
    }

    #[test]
    fn text_is_padded_hex() {
        for (ip, port, at, count, pid) in [
            (Some("74.7.242.14".parse().unwrap()), 35844, 0x6A98_89FC, 0x14FD, 0x12),
            (Some("2001:db8::1".parse().unwrap()), 0, 1, 0, 0),
            (Some("::".parse().unwrap()), 65535, u32::MAX, u64::MAX, 0x12_3456),
            (None, 80, 16, 15, 0xFFFF),
        ] {
            let bytes: Vec<u8> = match ip {
                Some(IpAddr::V4(a)) => a.octets().into(),
                Some(IpAddr::V6(a)) => a.octets().into(),
                None => vec![0; 4],
            };
            let ip_hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
            let want = format!("{ip_hex}:{port:04X}_{at:X}_{count:X}:{pid:04X}");
            assert_eq!(Mint { ip, port, at, count }.text(pid), want);
            assert!(is_uid(&want), "{want}");
        }
        let longest = Mint { ip: Some("::1".parse().unwrap()), port: 1, at: u32::MAX, count: u64::MAX }.text(u64::MAX);
        assert!(is_uid(&longest));
        assert!(!is_uid(&format!("0{longest}")));
    }

    #[test]
    fn anything_else_is_not_a_uid() {
        assert!(is_uid("4A07F20E:8C04_6A9889FC_14FD:0012"));
        for s in [
            "", "-", ":__:", "4A07F20E", "4A07F20E:8C04_6A9889FC_14FD", "4A07F20E:8C04_6A9889FC_14FD:",
            "4A07F20E:8C04_6A9889FC_14FD:0012:", "4A07F20E:8C04_6A9889FC_14FD:0012:1", ":8C04_6A9889FC_14FD:0012",
            "4A07F20E_8C04_6A9889FC_14FD:0012", "4A07F20E:8C04__14FD:0012", "4a07f20e:8C04_6A9889FC_14FD:0012",
            "4A07F20E:8C04_6A9889FC_14FD:0012\n", "4A07F20G:8C04_6A9889FC_14FD:0012", "4A07F20E:8C04_6A9889FC_14FD:0012é",
        ] {
            assert!(!is_uid(s), "{s:?}");
        }
    }
}
