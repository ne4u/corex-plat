//! Delegation chains carried by CoreX-issued tokens (RFC 8693 `act`).
//!
//! Token shape (minted by `backend/app/services/agent_tokens.py`):
//!
//! ```json
//! {"iss": "...", "aud": "corex-agents", "sub": "alice", "cx_iid": 1,
//!  "scope": "billing:read", "cx_chain_depth": 2,
//!  "act": {"sub": "agent-b", "cx_iid": 3, "act": {"sub": "agent-a", "cx_iid": 2}}}
//! ```
//!
//! `sub` is the root subject, the outermost `act` is the current actor and
//! nested `act` members are earlier actors. The chain is returned root first.

use serde_json::Value;

use crate::principal::{intersect_scopes, Actor};
use crate::record::IdentityRecord;

/// Upper bound on `act` nesting accepted from any token.
pub const MAX_CHAIN_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationError(pub String);

impl std::fmt::Display for DelegationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Space- or array-encoded scope claim (`scope` or `scp`).
pub fn token_scopes(claims: &Value) -> Vec<String> {
    let raw = claims.get("scope").or_else(|| claims.get("scp"));
    match raw {
        Some(Value::String(s)) => s.split_whitespace().map(String::from).collect(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

fn actor_of(v: &Value) -> Result<Actor, DelegationError> {
    let sub = v
        .get("sub")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DelegationError("delegation actor without sub".into()))?;
    Ok(Actor {
        sub: sub.to_string(),
        iid: v.get("cx_iid").and_then(|i| i.as_i64()),
    })
}

/// Root-first chain from a token's claims. A token without `act` yields a
/// single-element chain (the root only).
pub fn parse_chain(claims: &Value) -> Result<Vec<Actor>, DelegationError> {
    let root = actor_of(claims)?;
    let mut actors: Vec<Actor> = Vec::new();
    let mut cur = claims.get("act");
    while let Some(act) = cur {
        if actors.len() + 1 >= MAX_CHAIN_LEN {
            return Err(DelegationError("delegation chain too long".into()));
        }
        if !act.is_object() {
            return Err(DelegationError("malformed act claim".into()));
        }
        actors.push(actor_of(act)?);
        cur = act.get("act");
    }
    let mut chain = vec![root];
    chain.extend(actors.into_iter().rev());
    Ok(chain)
}

/// The chain validated against the bundle's identities.
#[derive(Debug, Clone)]
pub struct Resolved<'a> {
    /// The current actor's identity (or the root's when there is no `act`).
    pub acting: &'a IdentityRecord,
    pub chain: Vec<Actor>,
    pub scopes: Vec<String>,
}

/// Validate a delegation chain:
///
/// * every member naming an identity (`cx_iid`) must exist, be active and
///   belong to the acting identity's team;
/// * the acting identity (last member) must be a known identity;
/// * each delegator allows at least the hops that follow it
///   (`max_delegation_depth`);
/// * effective scopes are the token's scopes narrowed by every known member's
///   grants, so delegation can only ever reduce access.
pub fn resolve<'a>(
    claims: &Value,
    identities: &'a [IdentityRecord],
) -> Result<Resolved<'a>, DelegationError> {
    let chain = parse_chain(claims)?;
    let declared = claims.get("cx_chain_depth").and_then(|v| v.as_u64());
    if let Some(d) = declared {
        if d as usize != chain.len() - 1 {
            return Err(DelegationError(
                "cx_chain_depth does not match act chain".into(),
            ));
        }
    }

    let lookup = |iid: i64| identities.iter().find(|i| i.id == iid);
    let last = chain.last().expect("chain has a root");
    let acting = last
        .iid
        .and_then(lookup)
        .ok_or_else(|| DelegationError("acting identity unknown".into()))?;
    if !acting.is_active() {
        return Err(DelegationError(
            "acting identity disabled or expired".into(),
        ));
    }

    let mut grants: Vec<&[String]> = Vec::new();
    let hops = chain.len() - 1;
    for (i, member) in chain.iter().enumerate() {
        let Some(iid) = member.iid else {
            // A root without an identity is a CoreX user vouched for by the
            // issuer; it constrains nothing beyond the token's own scopes.
            if i == 0 {
                continue;
            }
            return Err(DelegationError("delegated actor without identity".into()));
        };
        let ident =
            lookup(iid).ok_or_else(|| DelegationError(format!("unknown identity {iid}")))?;
        if !ident.is_active() {
            return Err(DelegationError(format!(
                "identity {iid} disabled or expired"
            )));
        }
        if ident.team_id != acting.team_id {
            return Err(DelegationError("delegation chain crosses teams".into()));
        }
        let after = hops - i;
        if after > 0 && (ident.max_delegation_depth as usize) < after {
            return Err(DelegationError(format!(
                "identity {iid} allows {} delegation hops, chain needs {after}",
                ident.max_delegation_depth
            )));
        }
        grants.push(&ident.scopes);
    }

    let scopes = intersect_scopes(&token_scopes(claims), &grants);
    Ok(Resolved {
        acting,
        chain,
        scopes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ident(id: i64, team: i64, depth: u32, scopes: &[&str]) -> IdentityRecord {
        IdentityRecord {
            id,
            team_id: team,
            name: format!("i{id}"),
            subject: format!("s{id}"),
            kind: "pat".into(),
            enabled: true,
            max_delegation_depth: depth,
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn chain_is_root_first() {
        let claims = json!({"sub": "alice", "cx_iid": 1,
            "act": {"sub": "b", "cx_iid": 3, "act": {"sub": "a", "cx_iid": 2}}});
        let chain = parse_chain(&claims).unwrap();
        let subs: Vec<&str> = chain.iter().map(|a| a.sub.as_str()).collect();
        assert_eq!(subs, vec!["alice", "a", "b"]);
    }

    #[test]
    fn resolve_narrows_and_checks_depth() {
        let ids = vec![
            ident(1, 1, 2, &["billing:*", "users:read"]),
            ident(2, 1, 1, &["billing:read", "users:read"]),
            ident(3, 1, 0, &["billing:read"]),
        ];
        let claims = json!({"sub": "alice", "cx_iid": 1, "scope": "billing:read users:read admin",
            "cx_chain_depth": 2,
            "act": {"sub": "b", "cx_iid": 3, "act": {"sub": "a", "cx_iid": 2}}});
        let r = resolve(&claims, &ids).unwrap();
        assert_eq!(r.acting.id, 3);
        assert_eq!(r.scopes, vec!["billing:read".to_string()]);

        // Root only allows one hop.
        let mut shallow = ids.clone();
        shallow[0].max_delegation_depth = 1;
        assert!(resolve(&claims, &shallow).is_err());
    }

    #[test]
    fn cross_team_and_unknown_rejected() {
        let ids = vec![ident(1, 1, 1, &["*"]), ident(2, 2, 0, &["*"])];
        let claims =
            json!({"sub": "alice", "cx_iid": 1, "scope": "x", "act": {"sub": "a", "cx_iid": 2}});
        assert!(resolve(&claims, &ids).is_err());
        let claims =
            json!({"sub": "alice", "cx_iid": 1, "scope": "x", "act": {"sub": "a", "cx_iid": 9}});
        assert!(resolve(&claims, &ids).is_err());
    }

    #[test]
    fn user_root_without_identity() {
        let ids = vec![ident(2, 1, 0, &["billing:read"])];
        let claims = json!({"sub": "alice", "scope": "billing:read billing:write",
            "act": {"sub": "a", "cx_iid": 2}});
        let r = resolve(&claims, &ids).unwrap();
        assert_eq!(r.scopes, vec!["billing:read".to_string()]);
        assert_eq!(r.chain[0].iid, None);
    }

    #[test]
    fn declared_depth_must_match() {
        let ids = vec![ident(1, 1, 1, &["*"]), ident(2, 1, 0, &["*"])];
        let claims = json!({"sub": "s1", "cx_iid": 1, "cx_chain_depth": 3,
            "act": {"sub": "s2", "cx_iid": 2}});
        assert!(resolve(&claims, &ids).is_err());
    }
}
