//! Identity and token revocation markers.
//!
//! The backend writes `cx:gov:rev:identity:{id}` (JSON `{ts, pat_prefix}`)
//! and `cx:gov:rev:jti:{jti}`. The legacy MCP-only `mcp:gw:rev:*` keys are
//! still written and read during migration.

use crate::GOV_PREFIX;

pub const LEGACY_PREFIX: &str = "mcp:gw:";

pub fn identity_key(identity_id: i64) -> String {
    format!("{GOV_PREFIX}rev:identity:{identity_id}")
}

pub fn jti_key(jti: &str) -> String {
    format!("{GOV_PREFIX}rev:jti:{jti}")
}

pub fn legacy_identity_key(identity_id: i64) -> String {
    format!("{LEGACY_PREFIX}rev:identity:{identity_id}")
}

pub fn legacy_jti_key(jti: &str) -> String {
    format!("{LEGACY_PREFIX}rev:jti:{jti}")
}

/// Evaluate an identity revocation marker for one credential.
///
/// Current markers are JSON:
/// `{"ts": <epoch>, "pat_prefix": "mcp_...", "pat_prefixes": ["mcp_...", ...]}`.
/// The timestamp is the revocation cutoff for JWTs (compared with `iat`).
/// PATs do not carry an issuance time, so their unguessable prefix acts as the
/// token generation: only prefixes active at a revocation are rejected, so the
/// PAT that replaces them works. `pat_prefixes` lists all of them, because this
/// plane may still hold a PAT that was replaced more than once. Legacy numeric
/// markers are retained for migration and conservatively reject credentials
/// that cannot prove they were issued after the cutoff.
pub fn marker_revokes(marker: &str, token_iat: Option<i64>, pat_prefix: Option<&str>) -> bool {
    if let Ok(ts) = marker.parse::<f64>() {
        return token_iat.map(|iat| (iat as f64) <= ts).unwrap_or(true);
    }

    if let Ok(value) = serde_json::from_str::<serde_json::Value>(marker) {
        if let Some(prefix) = pat_prefix {
            let listed = value.get("pat_prefixes").and_then(|v| v.as_array());
            return value.get("pat_prefix").and_then(|v| v.as_str()) == Some(prefix)
                || listed.is_some_and(|all| all.iter().any(|v| v.as_str() == Some(prefix)));
        }
        let ts = value
            .get("ts")
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse::<f64>().ok()));
        return ts
            .map(|ts| token_iat.map(|iat| (iat as f64) <= ts).unwrap_or(true))
            // A structured marker without a usable cutoff is still a marker.
            .unwrap_or(true);
    }

    // A present but malformed cutoff is still a revocation marker.
    true
}

/// Inputs for a revocation check of one credential.
#[derive(Clone, Copy, Debug, Default)]
pub struct RevocationInput<'a> {
    pub identity_id: i64,
    pub jti: Option<&'a str>,
    pub token_iat: Option<i64>,
    pub pat_prefix: Option<&'a str>,
}

impl<'a> RevocationInput<'a> {
    pub fn for_principal(p: &'a crate::Principal) -> Self {
        let jti = p.claims.get("jti").and_then(|v| v.as_str());
        let token_iat = p.claims.get("iat").and_then(|v| v.as_i64());
        let pat_prefix = (p.kind == crate::record::KIND_PAT)
            .then_some(p.key_id.as_deref())
            .flatten();
        Self {
            identity_id: p.identity_id,
            jti,
            token_iat,
            pat_prefix,
        }
    }
}

/// Every identity in a delegation chain is checked, not just the actor.
pub fn chain_identity_ids(p: &crate::Principal) -> Vec<i64> {
    let mut ids = vec![p.identity_id];
    for a in &p.chain {
        if let Some(id) = a.iid {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    ids
}

/// One round trip: `MGET` both identity markers for every identity in the
/// chain plus both jti keys. Returns `Ok(true)` when revoked.
pub async fn is_revoked<C>(conn: &mut C, p: &crate::Principal) -> redis::RedisResult<bool>
where
    C: redis::aio::ConnectionLike + Send,
{
    let input = RevocationInput::for_principal(p);
    let ids = chain_identity_ids(p);
    let mut keys: Vec<String> = Vec::new();
    for id in &ids {
        keys.push(identity_key(*id));
        keys.push(legacy_identity_key(*id));
    }
    if let Some(j) = input.jti {
        keys.push(jti_key(j));
        keys.push(legacy_jti_key(j));
    }
    let values: Vec<Option<String>> = redis::cmd("MGET").arg(&keys).query_async(conn).await?;
    let id_markers = ids.len() * 2;
    for (i, v) in values.iter().enumerate() {
        let Some(marker) = v else { continue };
        if i >= id_markers {
            return Ok(true);
        }
        // Only the acting identity's own credential carries a PAT prefix;
        // chain members are judged by the token's `iat`.
        let prefix = if i < 2 { input.pat_prefix } else { None };
        if marker_revokes(marker, input.token_iat, prefix) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers() {
        assert!(marker_revokes("100", Some(50), None));
        assert!(!marker_revokes("100", Some(150), None));
        assert!(marker_revokes("100", None, None));
        assert!(marker_revokes(
            r#"{"ts":100,"pat_prefix":"mcp_a"}"#,
            None,
            Some("mcp_a")
        ));
        assert!(!marker_revokes(
            r#"{"ts":100,"pat_prefix":"mcp_a"}"#,
            None,
            Some("mcp_b")
        ));
        // Every PAT replaced since the last Apply stays revoked, the current one works.
        let rotated = r#"{"ts":100,"pat_prefix":"mcp_b","pat_prefixes":["mcp_a","mcp_b"]}"#;
        assert!(marker_revokes(rotated, None, Some("mcp_a")));
        assert!(marker_revokes(rotated, None, Some("mcp_b")));
        assert!(!marker_revokes(rotated, None, Some("mcp_c")));
        assert!(!marker_revokes(r#"{"ts":100}"#, Some(200), None));
        assert!(marker_revokes("garbage", Some(200), None));
    }

    #[test]
    fn chain_ids_deduplicated() {
        let p = crate::Principal {
            identity_id: 3,
            chain: vec![
                crate::Actor {
                    sub: "a".into(),
                    iid: Some(1),
                },
                crate::Actor {
                    sub: "b".into(),
                    iid: Some(3),
                },
            ],
            ..Default::default()
        };
        assert_eq!(chain_identity_ids(&p), vec![3, 1]);
    }
}
