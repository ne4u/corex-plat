//! Agent modules — one per decision concern, driven by the policy bundle.
//! Phase 2 fills these in dependency order; see docs/parity.md.
//!
//! Pipeline order per request (early_verdict handles fast denies):
//!   bans → api-armor(parse+deny) → governance → business logic → risk → security rules → rate limits → waf → allow
//! (armor ran before rules in the old emit so rules read its fields)

pub mod armor;
pub mod bans;
pub mod captcha;
pub mod client_hash;
pub mod crowdsec;
pub mod debug;
pub mod endpoint;
pub mod error_pages;
pub mod events;
pub mod geoip;
pub mod governance;
pub mod heavy;
pub mod leak_watch;
pub mod lists;
pub mod logic;
pub mod logins;
pub mod masking;
pub(crate) mod page;
pub mod page_protect;
pub(crate) mod params;
pub mod prober;
pub mod ratelimit;
pub(crate) mod rid;
pub mod risk;
pub mod rules;
pub mod shown;
pub mod state;
pub mod tally;
pub mod tap;
pub mod transforms;
pub mod unique_id;
pub mod verified_bots;
pub mod waf;
pub mod xdp;

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

/// The status with which Angie closes the connection, or resets the stream of
/// HTTP/2 and HTTP/3, without an answer.
pub(crate) const NO_ANSWER: i32 = 444;

/// What a verdict tells the log format and the response phase, as
/// `$xngin_<name>`.
pub(crate) type Vars = Vec<(xngin_rs::Text, xngin_rs::Text)>;

/// `Box::pin`, except that it has the memory first. The compiler can then
/// build the future right there, instead of copying a few KB per request.
#[inline]
pub(crate) fn boxed<F: Future>(make: impl FnOnce() -> F) -> Pin<Box<F>> {
    Box::into_pin(Box::write(Box::new_uninit(), make()))
}

/// `n` as text. Most are small, and those are constants.
pub(crate) fn number(n: i64) -> xngin_rs::Text {
    static TWO: &str = "0001020304050607080910111213141516171819\
                        2021222324252627282930313233343536373839\
                        4041424344454647484950515253545556575859\
                        6061626364656667686970717273747576777879\
                        8081828384858687888990919293949596979899";
    match n {
        0..=9 => TWO[2 * n as usize + 1..][..1].into(),
        10..=99 => TWO[2 * n as usize..][..2].into(),
        _ => n.to_string().into(),
    }
}

/// `s` for as long as the process runs, and once however often it is asked
/// for: for names that the configuration makes up and every verdict has.
pub(crate) fn interned(s: String) -> &'static str {
    static ALL: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());
    let mut all = ALL.lock().unwrap_or_else(|e| e.into_inner());
    match all.get(s.as_str()) {
        Some(known) => known,
        None => {
            let s: &'static str = s.leak();
            all.insert(s);
            s
        }
    }
}

/// Numeric request field as u64. XNAP numeric KVs arrive as Int/Uint,
/// while some older producers encode them as strings.
pub(crate) fn request_u64(req: &xngin_rs::Request, name: &str) -> Option<u64> {
    match req.fields.get(name) {
        Some(xngin_rs::Value::Uint(n)) => Some(*n),
        Some(xngin_rs::Value::Int(n)) if *n >= 0 => Some(*n as u64),
        Some(xngin_rs::Value::Str(s)) => s.parse().ok(),
        _ => None,
    }
}

/// The var `name` that the config sends along (`xngin_var`).
pub(crate) fn request_var<'a>(req: &'a xngin_rs::Request, name: &str) -> Option<&'a str> {
    let Some(xngin_rs::Value::Kvl(vars)) = req.fields.get("vars") else { return None };
    vars.iter().find_map(|(k, v)| match v {
        xngin_rs::Value::Str(s) if k.as_str() == name => Some(s.as_str()),
        _ => None,
    })
}

/// Last value of response header `name` (lowercase) on an
/// `http-response` stream. nginx keeps Content-Type and Content-Length
/// out of its header list, so the engine sends them as their own NOTIFY
/// fields, never in `headers` (SPEC §4.5): those two fall back to them.
pub(crate) fn response_header<'a>(
    req: &'a xngin_rs::Request,
    name: &str,
) -> Option<std::borrow::Cow<'a, str>> {
    if let Some(v) = req.headers.get(name).and_then(|v| v.last()) {
        return Some(v.as_str().into());
    }
    match name {
        "content-type" => req.get(name).map(Into::into),
        "content-length" => request_u64(req, name).map(|n| n.to_string().into()),
        _ => None,
    }
}

/// Total request-body length reported by the engine, falling back to the
/// captured prefix length when the metadata is absent.
pub(crate) fn request_body_len(req: &xngin_rs::Request) -> u64 {
    request_u64(req, "body-len").unwrap_or(req.body.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::{interned, number, request_body_len, request_u64, response_header};
    use xngin_rs::{Request, Value};

    #[test]
    fn numbers_and_names() {
        for n in (-3..1003).chain([i64::MIN, i64::MAX]) {
            assert_eq!(number(n), n.to_string());
        }
        let (a, b) = (interned("a name".into()), interned("a name".into()));
        assert!(a == "a name" && std::ptr::eq(a, b));
    }

    #[test]
    fn request_u64_accepts_numeric_and_string_fields() {
        let mut req = Request::default();
        req.fields.insert("n".into(), Value::Uint(42));
        assert_eq!(request_u64(&req, "n"), Some(42));
        req.fields.insert("n".into(), Value::Int(43));
        assert_eq!(request_u64(&req, "n"), Some(43));
        req.fields.insert("n".into(), Value::Str("44".into()));
        assert_eq!(request_u64(&req, "n"), Some(44));
        req.fields.insert("n".into(), Value::Int(-1));
        assert_eq!(request_u64(&req, "n"), None);
    }

    #[test]
    fn response_header_falls_back_to_content_fields_only() {
        let mut req = Request::default();
        assert_eq!(response_header(&req, "content-type"), None);
        req.fields
            .insert("content-type".into(), Value::Str("text/html".into()));
        req.fields.insert("content-length".into(), Value::Uint(7));
        req.fields.insert("uri".into(), Value::Str("/".into()));
        assert_eq!(response_header(&req, "content-type").as_deref(), Some("text/html"));
        assert_eq!(response_header(&req, "content-length").as_deref(), Some("7"));
        // Other NOTIFY fields are not response headers.
        assert_eq!(response_header(&req, "uri"), None);
        // A real `headers` entry wins, last value first.
        req.headers.insert(
            "content-type".into(),
            vec!["text/plain".into(), "text/css".into()],
        );
        assert_eq!(response_header(&req, "content-type").as_deref(), Some("text/css"));
    }

    #[test]
    fn request_body_len_prefers_metadata_over_captured_prefix() {
        let mut req = Request {
            body: b"abc".to_vec(),
            ..Default::default()
        };
        assert_eq!(request_body_len(&req), 3);
        req.fields.insert("body-len".into(), Value::Uint(100));
        assert_eq!(request_body_len(&req), 100);
    }
}
