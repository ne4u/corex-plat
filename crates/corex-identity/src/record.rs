//! Agent identity records as emitted by the backend (`agent_identities`).
//!
//! The same shape is used in the MCP gateway bundle (`identities`) and in the
//! `governance.identities` section of the policy-agent bundle.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::is_expired;

pub const KIND_PAT: &str = "pat";
pub const KIND_JWT: &str = "jwt";
pub const KIND_WBA: &str = "wba";

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub id: i64,
    pub team_id: i64,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub subject: String,
    /// "pat" | "jwt" | "wba"
    pub kind: String,
    #[serde(default)]
    pub pat_hash: Option<String>,
    #[serde(default)]
    pub pat_prefix: Option<String>,
    #[serde(default)]
    pub jwt_issuer: Option<String>,
    #[serde(default)]
    pub jwt_audience: Option<String>,
    #[serde(default)]
    pub jwt_jwks_url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub idp_source: Option<String>,
    #[serde(default)]
    pub idp_external_id: Option<String>,
    #[serde(default)]
    pub idp_user_info: Option<Value>,
    /// Web Bot Auth: `https://host[:port]` whose key directory publishes the
    /// agent's signing keys.
    #[serde(default)]
    pub wba_signature_agent: Option<String>,
    /// Web Bot Auth: allowed JWK thumbprints (RFC 7638, base64url). The
    /// signature's `keyid` must be one of these.
    #[serde(default)]
    pub wba_key_thumbprints: Vec<String>,
    /// Web Bot Auth: inline public JWK Set (`{"keys": [...]}`). When present
    /// the data plane never fetches the directory.
    #[serde(default)]
    pub wba_jwks: Option<Value>,
    /// Scopes granted to this identity. Empty means "no scoped access":
    /// governed targets deny, ungoverned targets are unaffected.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Maximum delegation hops through this identity (0 = cannot delegate).
    #[serde(default)]
    pub max_delegation_depth: u32,
}

fn default_true() -> bool {
    true
}

impl IdentityRecord {
    pub fn is_active(&self) -> bool {
        self.enabled && !self.expires_at.as_deref().map(is_expired).unwrap_or(false)
    }

    /// Subject used in logs and policies (falls back to the identity name).
    pub fn effective_subject(&self) -> String {
        if self.subject.is_empty() {
            self.name.clone()
        } else {
            self.subject.clone()
        }
    }
}

impl std::fmt::Debug for IdentityRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityRecord")
            .field("id", &self.id)
            .field("team_id", &self.team_id)
            .field("name", &self.name)
            .field("subject", &self.subject)
            .field("kind", &self.kind)
            .field("pat_hash", &self.pat_hash.as_ref().map(|_| "<redacted>"))
            .field("enabled", &self.enabled)
            .field("scopes", &self.scopes)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_mcp_identity_shape_parses() {
        let raw = r#"{"id":1,"team_id":1,"name":"ci","subject":"ci","kind":"pat","pat_hash":"$2b$xx","enabled":true}"#;
        let r: IdentityRecord = serde_json::from_str(raw).unwrap();
        assert_eq!(r.kind, KIND_PAT);
        assert!(r.scopes.is_empty());
        assert_eq!(r.max_delegation_depth, 0);
        assert!(r.is_active());
    }

    #[test]
    fn null_subject_is_refused() {
        // Reading it as "" would turn a JWT identity into a match for every
        // login of its issuer. The backend sends the identity name instead.
        let raw = r#"{"id":1,"team_id":1,"name":"ci","subject":null,"kind":"jwt"}"#;
        assert!(serde_json::from_str::<IdentityRecord>(raw).is_err());
    }

    #[test]
    fn expired_identity_is_inactive() {
        let r = IdentityRecord {
            enabled: true,
            expires_at: Some("2000-01-01T00:00:00Z".into()),
            ..Default::default()
        };
        assert!(!r.is_active());
    }

    #[test]
    fn debug_redacts_hash() {
        let r = IdentityRecord {
            pat_hash: Some("secret-hash".into()),
            ..Default::default()
        };
        assert!(!format!("{r:?}").contains("secret-hash"));
    }
}
