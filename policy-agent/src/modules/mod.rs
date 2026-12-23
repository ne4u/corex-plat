//! Agent modules — one per decision concern, driven by the policy bundle.
//! Phase 2 fills these in dependency order; see docs/parity.md.
//!
//! Pipeline order per request (early_verdict handles fast denies):
//!   bans → api-armor(parse+deny) → business logic → security rules → rate limits → waf → risk → allow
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
pub mod leak_watch;
pub mod lists;
pub mod logic;
pub mod logins;
pub(crate) mod page;
pub mod page_protect;
pub(crate) mod params;
pub mod prober;
pub mod ratelimit;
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

/// Last value of response header `name` (lowercase) on an
/// `http-response` stream. nginx keeps Content-Type and Content-Length
/// out of its header list, so the engine sends them as their own NOTIFY
/// fields, never in `headers` (SPEC §4.5): those two fall back to them.
pub(crate) fn response_header<'a>(
    req: &'a xngin_rs::Request,
    name: &str,
) -> Option<std::borrow::Cow<'a, str>> {
    if let Some(v) = req.headers.get(name).and_then(|v| v.last()) {
        return Some(v.into());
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
    use super::{request_body_len, request_u64, response_header};
    use xngin_rs::{Request, Value};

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
