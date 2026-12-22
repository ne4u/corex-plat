//! Signed principal assertions sent upstream.
//!
//! Both planes forward the caller's identity to protected services as a
//! short-lived HS256 JWT (`X-Corex-Principal` on HTTP, the same header on
//! MCP upstream requests with `identity_propagation = signed_assertion`).
//! Upstreams verify it with the governance `assertion_secret`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;

use crate::principal::Principal;
use crate::util::{new_id, now_secs};

pub const HEADER: &str = "x-corex-principal";
pub const DEFAULT_TTL_SECS: i64 = 60;

/// Nested RFC 8693 `act` claim for a root-first chain (the outermost `act`
/// is the current actor).
pub fn act_claim(p: &Principal) -> Option<Value> {
    if p.chain.len() < 2 {
        return None;
    }
    let mut act: Option<Value> = None;
    for a in p.chain.iter().skip(1) {
        let mut m = Map::new();
        m.insert("sub".into(), Value::String(a.sub.clone()));
        if let Some(iid) = a.iid {
            m.insert("cx_iid".into(), json!(iid));
        }
        if let Some(prev) = act.take() {
            m.insert("act".into(), prev);
        }
        act = Some(Value::Object(m));
    }
    act
}

pub fn claims(p: &Principal, issuer: &str, audience: &str, ttl_secs: i64) -> Value {
    let now = now_secs();
    let mut c = json!({
        "iss": issuer,
        "aud": audience,
        "sub": p.root(),
        "iat": now,
        "exp": now + ttl_secs.max(1),
        "jti": new_id("pa_"),
        "cx_iid": p.identity_id,
        "cx_team": p.team_slug,
        "cx_kind": p.kind,
        "cx_actor": p.subject,
        "scope": p.scopes_joined(),
        "cx_chain_depth": p.chain_depth(),
    });
    if let Some(act) = act_claim(p) {
        c["act"] = act;
    }
    c
}

fn sign(secret: &[u8], signing_input: &str) -> String {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(signing_input.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// Compact HS256 JWS over `claims`.
pub fn encode(secret: &str, claims: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT","kid":"cx-gov"}"#);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let input = format!("{header}.{payload}");
    let sig = sign(secret.as_bytes(), &input);
    format!("{input}.{sig}")
}

pub fn mint(p: &Principal, secret: &str, issuer: &str, audience: &str) -> String {
    encode(secret, &claims(p, issuer, audience, DEFAULT_TTL_SECS))
}

/// Verify an assertion (used by tests and by upstream helpers).
pub fn verify(secret: &str, token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (h, pl, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let expected = sign(secret.as_bytes(), &format!("{h}.{pl}"));
    if !constant_eq(expected.as_bytes(), s.as_bytes()) {
        return None;
    }
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(pl).ok()?).ok()?;
    let exp = claims.get("exp")?.as_i64()?;
    (exp >= now_secs()).then_some(claims)
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principal::Actor;

    #[test]
    fn round_trip_with_chain() {
        let p = Principal {
            identity_id: 3,
            team_slug: "eng".into(),
            subject: "agent-b".into(),
            kind: "delegated".into(),
            scopes: vec!["billing:read".into()],
            chain: vec![
                Actor {
                    sub: "alice".into(),
                    iid: None,
                },
                Actor {
                    sub: "agent-a".into(),
                    iid: Some(2),
                },
                Actor {
                    sub: "agent-b".into(),
                    iid: Some(3),
                },
            ],
            ..Default::default()
        };
        let tok = mint(&p, "secret", "corex-gateway", "jira");
        let c = verify("secret", &tok).unwrap();
        assert_eq!(c["sub"], "alice");
        assert_eq!(c["act"]["sub"], "agent-b");
        assert_eq!(c["act"]["act"]["sub"], "agent-a");
        assert_eq!(c["cx_chain_depth"], 2);
        assert!(verify("other", &tok).is_none());
    }

    #[test]
    fn direct_principal_has_no_act() {
        let p = Principal {
            identity_id: 1,
            subject: "ci".into(),
            ..Default::default()
        };
        let c = claims(&p, "i", "a", 60);
        assert!(c.get("act").is_none());
        assert_eq!(c["sub"], "ci");
    }
}
