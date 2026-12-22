//! The `governance` bundle section, emitted by the backend
//! (`services/agent_governance.py::build_governance_section`) into both the
//! policy-agent bundle and the MCP gateway bundle.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::budget::BudgetConfig;
use crate::record::IdentityRecord;
use crate::scope::ScopeBinding;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct GovernanceConfig {
    /// Content hash of the section; both engines report it so operators can
    /// confirm the planes run the same governance.
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub enabled: bool,
    /// Agent identities. The MCP gateway keeps reading its top-level
    /// `identities` (same records); the policy agent reads these.
    #[serde(default)]
    pub identities: Vec<IdentityRecord>,
    #[serde(default)]
    pub teams: Vec<TeamRef>,
    /// Global OIDC defaults (same semantics as the MCP bundle fields).
    #[serde(default)]
    pub jwt_issuer: Option<String>,
    #[serde(default)]
    pub jwt_audience: Option<String>,
    #[serde(default)]
    pub jwt_jwks_url: Option<String>,
    /// CoreX delegation-token issuer (token exchange).
    #[serde(default)]
    pub issuer: Option<IssuerConfig>,
    #[serde(default)]
    pub scopes: Vec<ScopeDef>,
    #[serde(default)]
    pub bindings: Vec<ScopeBinding>,
    #[serde(default)]
    pub policies: Vec<AgentPolicy>,
    #[serde(default)]
    pub budgets: Vec<BudgetConfig>,
    /// HMAC key for signed principal assertions sent upstream.
    #[serde(default)]
    pub assertion_secret: Option<String>,
    #[serde(default)]
    pub http: HttpGovernance,
    #[serde(default)]
    pub approval: ApprovalSettings,
    /// True when any policy expression references `budget.*`, so engines
    /// pre-read budget counters before evaluating policies.
    #[serde(default)]
    pub policies_use_budget: bool,
}

impl std::fmt::Debug for GovernanceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GovernanceConfig")
            .field("version", &self.version)
            .field("enabled", &self.enabled)
            .field("identities", &self.identities.len())
            .field("bindings", &self.bindings.len())
            .field("policies", &self.policies.len())
            .field("budgets", &self.budgets.len())
            .field(
                "assertion_secret",
                &self.assertion_secret.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl GovernanceConfig {
    pub fn team_slug(&self, team_id: i64) -> String {
        self.teams
            .iter()
            .find(|t| t.id == team_id)
            .map(|t| t.slug.clone())
            .unwrap_or_else(|| team_id.to_string())
    }

    /// Policies for one plane, sorted by priority (lowest first).
    pub fn policies_for(&self, plane: &str) -> Vec<&AgentPolicy> {
        let mut out: Vec<&AgentPolicy> = self
            .policies
            .iter()
            .filter(|p| p.enabled && (p.applies_to == "both" || p.applies_to == plane))
            .collect();
        out.sort_by_key(|p| (p.priority, p.id));
        out
    }

    pub fn http_governed(&self, listener_id: Option<i64>, backend_id: Option<i64>) -> bool {
        if !self.enabled {
            return false;
        }
        listener_id.is_some_and(|l| self.http.governed_listener_ids.contains(&l))
            || backend_id.is_some_and(|b| self.http.governed_backend_ids.contains(&b))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TeamRef {
    pub id: i64,
    pub slug: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IssuerConfig {
    pub iss: String,
    #[serde(default = "default_audience")]
    pub audience: String,
    /// Public JWK Set `{"keys": [...]}` (ES256).
    #[serde(default)]
    pub jwks: Value,
}

fn default_audience() -> String {
    "corex-agents".into()
}

impl IssuerConfig {
    pub fn keys(&self) -> Vec<corex_jwks::Jwk> {
        self.jwks
            .get("keys")
            .and_then(|k| k.as_array())
            .map(|keys| {
                keys.iter()
                    .filter_map(|k| corex_jwks::Jwk::from_json(&k.to_string()).ok())
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeDef {
    pub id: i64,
    #[serde(default)]
    pub team_id: Option<i64>,
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentPolicy {
    pub id: i64,
    #[serde(default)]
    pub team_id: Option<i64>,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub expression: String,
    #[serde(default)]
    pub expression_ast: Option<Value>,
    /// "allow" | "deny" | "require_approval" | "skip_dlp" | "skip_ratelimit"
    pub action: String,
    /// "http" | "mcp" | "both"
    #[serde(default = "default_both")]
    pub applies_to: String,
    #[serde(default = "default_true")]
    pub log: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpGovernance {
    #[serde(default)]
    pub governed_backend_ids: Vec<i64>,
    #[serde(default)]
    pub governed_listener_ids: Vec<i64>,
    /// A WBA signature whose key directory is still being fetched denies
    /// (503) on governed targets instead of passing as anonymous.
    #[serde(default = "default_true")]
    pub wba_pending_fail_closed: bool,
    /// When the revocation lookup in Valkey fails, deny (503) instead of
    /// trusting the credential until the next bundle apply.
    #[serde(default = "default_true")]
    pub revocation_fail_closed: bool,
    /// Inject a signed `X-Corex-Principal` header upstream.
    #[serde(default = "default_true")]
    pub propagate_principal: bool,
    /// Requests without credentials on a governed target: "deny" (401) or
    /// "allow" (anonymous, scope bindings still deny).
    #[serde(default = "default_deny")]
    pub anonymous: String,
}

impl Default for HttpGovernance {
    fn default() -> Self {
        Self {
            governed_backend_ids: Vec::new(),
            governed_listener_ids: Vec::new(),
            wba_pending_fail_closed: true,
            revocation_fail_closed: true,
            propagate_principal: true,
            anonymous: default_deny(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalSettings {
    #[serde(default = "default_approval_ttl")]
    pub ttl_secs: u64,
    #[serde(default = "default_one")]
    pub uses: u32,
}

impl Default for ApprovalSettings {
    fn default() -> Self {
        Self {
            ttl_secs: default_approval_ttl(),
            uses: 1,
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_both() -> String {
    "both".into()
}
fn default_deny() -> String {
    "deny".into()
}
fn default_approval_ttl() -> u64 {
    900
}
fn default_one() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_section_parses_with_defaults() {
        let g: GovernanceConfig = serde_json::from_str("{}").unwrap();
        assert!(!g.enabled);
        assert!(g.http.wba_pending_fail_closed);
        assert_eq!(g.http.anonymous, "deny");
        assert_eq!(g.approval.ttl_secs, 900);
        assert!(!g.http_governed(Some(1), Some(1)));
    }

    #[test]
    fn plane_policy_filter_and_order() {
        let g: GovernanceConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "policies": [
                {"id": 1, "priority": 20, "action": "deny", "applies_to": "mcp"},
                {"id": 2, "priority": 10, "action": "allow", "applies_to": "both"},
                {"id": 3, "priority": 5, "action": "deny", "applies_to": "http"},
                {"id": 4, "priority": 1, "action": "deny", "enabled": false}
            ],
            "http": {"governed_backend_ids": [7]}
        }))
        .unwrap();
        let mcp: Vec<i64> = g.policies_for("mcp").iter().map(|p| p.id).collect();
        assert_eq!(mcp, vec![2, 1]);
        let http: Vec<i64> = g.policies_for("http").iter().map(|p| p.id).collect();
        assert_eq!(http, vec![3, 2]);
        assert!(g.http_governed(None, Some(7)));
        assert!(!g.http_governed(None, Some(8)));
    }
}
