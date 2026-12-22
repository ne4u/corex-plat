//! The authenticated caller, identical across the HTTP and MCP planes.

use serde::{Deserialize, Serialize};

/// One hop in a delegation chain, ordered root first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iid: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Principal {
    /// The identity that is acting: the authenticated identity, or the
    /// current (outermost) actor of a delegation token.
    pub identity_id: i64,
    pub team_id: i64,
    pub team_slug: String,
    pub name: String,
    pub subject: String,
    /// "pat" | "jwt" | "wba" | "delegated"
    pub kind: String,
    /// PAT prefix, JWT `kid`, or WBA JWK thumbprint.
    pub key_id: Option<String>,
    /// Effective scopes after delegation narrowing.
    pub scopes: Vec<String>,
    /// Delegation chain, root first. Empty for direct authentication.
    pub chain: Vec<Actor>,
    pub claims: serde_json::Value,
}

impl Principal {
    /// The original subject the request is on behalf of.
    pub fn root(&self) -> &str {
        self.chain
            .first()
            .map(|a| a.sub.as_str())
            .unwrap_or(self.subject.as_str())
    }

    /// Number of delegation hops (0 for direct authentication).
    pub fn chain_depth(&self) -> usize {
        self.chain.len().saturating_sub(1)
    }

    /// Space-separated actor subjects, root first (expression field
    /// `principal.actors`).
    pub fn actors_joined(&self) -> String {
        self.chain
            .iter()
            .map(|a| a.sub.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn scopes_joined(&self) -> String {
        self.scopes.join(" ")
    }

    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes.iter().any(|s| scope_covers(s, required))
    }

    /// Key used to look up per-principal state (`principal` rate key, budget
    /// subjects, approval binding).
    pub fn rate_key(&self) -> String {
        format!("p:{}", self.identity_id)
    }

    /// `(name, value)` pairs for the expression context `principal.*`.
    pub fn expression_fields(&self) -> Vec<(&'static str, String)> {
        vec![
            ("principal.id", self.identity_id.to_string()),
            ("principal.team", self.team_slug.clone()),
            ("principal.team_id", self.team_id.to_string()),
            ("principal.kind", self.kind.clone()),
            ("principal.subject", self.subject.clone()),
            ("principal.name", self.name.clone()),
            ("principal.scopes", self.scopes_joined()),
            ("principal.key_id", self.key_id.clone().unwrap_or_default()),
            ("principal.root", self.root().to_string()),
            ("principal.chain_depth", self.chain_depth().to_string()),
            ("principal.actors", self.actors_joined()),
        ]
    }
}

/// Expression fields holding space-joined token lists: `contains` and `in`
/// match whole tokens (`principal.scopes contains "a:b"` is not a substring
/// test). Keep in sync with `LIST_FIELDS` in `shared/expression_core.py`.
pub const LIST_FIELDS: &[&str] = &["principal.scopes", "principal.actors"];

pub fn is_list_field(field: &str) -> bool {
    LIST_FIELDS.contains(&field)
}

/// `mcp.tool.destructive` / `mcp.tool.read_only` from MCP tool annotations,
/// with the MCP spec defaults so an upstream cannot dodge a rule by omitting
/// hints: `readOnlyHint` defaults to false and `destructiveHint` to true, and
/// `destructiveHint` only applies to tools that are not read-only. Hints are
/// declared by the upstream; enforcement that must not trust it belongs in
/// scope bindings.
pub fn tool_hints(annotations: Option<&serde_json::Value>) -> (bool, bool) {
    let flag = |k: &str, default: bool| {
        annotations
            .and_then(|a| a.get(k))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(default)
    };
    let read_only = flag("readOnlyHint", false);
    (!read_only && flag("destructiveHint", true), read_only)
}

/// Whether a granted scope covers a required one. `*` covers everything,
/// `billing:*` covers `billing:read` and `billing:write:all`.
pub fn scope_covers(granted: &str, required: &str) -> bool {
    if granted == "*" || granted == required {
        return true;
    }
    if let Some(prefix) = granted.strip_suffix('*') {
        return required.starts_with(prefix);
    }
    false
}

/// Narrow `requested` to what every grant in `grants` covers. A requested
/// wildcard is kept only when each grant covers it in full.
pub fn intersect_scopes(requested: &[String], grants: &[&[String]]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in requested {
        let ok = grants.iter().all(|g| g.iter().any(|s| scope_covers(s, r)));
        if ok && !out.contains(r) {
            out.push(r.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn scope_wildcards() {
        assert!(scope_covers("*", "anything"));
        assert!(scope_covers("billing:*", "billing:write"));
        assert!(!scope_covers("billing:*", "users:read"));
        assert!(scope_covers("billing:read", "billing:read"));
        assert!(!scope_covers("billing:read", "billing:write"));
    }

    #[test]
    fn intersection_narrows() {
        let root = s(&["billing:*", "users:read"]);
        let actor = s(&["billing:read", "users:read", "admin"]);
        let got = intersect_scopes(
            &s(&["billing:read", "admin", "users:read"]),
            &[&root, &actor],
        );
        assert_eq!(got, s(&["billing:read", "users:read"]));
        // A requested wildcard survives only if every grant covers it.
        let got = intersect_scopes(&s(&["billing:*"]), &[&root, &actor]);
        assert!(got.is_empty());
    }

    #[test]
    fn root_and_depth() {
        let p = Principal {
            subject: "agent-b".into(),
            chain: vec![
                Actor {
                    sub: "alice".into(),
                    iid: Some(1),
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
        assert_eq!(p.root(), "alice");
        assert_eq!(p.chain_depth(), 2);
        assert_eq!(p.actors_joined(), "alice agent-a agent-b");
        let direct = Principal {
            subject: "ci".into(),
            ..Default::default()
        };
        assert_eq!(direct.root(), "ci");
        assert_eq!(direct.chain_depth(), 0);
    }
}
