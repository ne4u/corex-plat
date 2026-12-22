//! Agent modules — one per decision concern, driven by the policy bundle.
//! Phase 2 fills these in dependency order; see docs/parity.md.
//!
//! Pipeline order per request (early_verdict handles fast denies):
//!   bans → api-armor(parse+deny) → security rules → rate limits → waf → risk → allow
//! (armor ran before rules in the old emit so rules read its fields)

pub mod armor;
pub mod bans;
pub mod captcha;
pub mod client_hash;
pub mod crowdsec;
pub mod debug;
pub mod error_pages;
pub mod events;
pub mod geoip;
pub mod governance;
pub mod leak_watch;
pub mod lists;
pub mod page_protect;
pub mod prober;
pub mod ratelimit;
pub mod risk;
pub mod rules;
pub mod state;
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

/// Total request-body length reported by the engine, falling back to the
/// captured prefix length when the metadata is absent.
pub(crate) fn request_body_len(req: &xngin_rs::Request) -> u64 {
    request_u64(req, "body-len").unwrap_or(req.body.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::{request_body_len, request_u64};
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
