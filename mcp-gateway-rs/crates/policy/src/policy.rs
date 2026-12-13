//! Policy engine — first-match-wins Security Rules evaluation.
//!
//! Mirrors `mcp-gateway/policy.py`, with tenant isolation and fail-closed
//! configuration semantics:
//! - policies are compiled per team and only same-team rules are evaluated;
//! - no policies for the caller's team → allow;
//! - same-team policies configured but no match → deny;
//! - unknown actions and invalid expressions reject the whole config bundle.
//!
//! JSON-RPC error for deny: -32010 "policy denied".

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;

use corex_core::config::{PolicyConfig, SecurityListsConfig};
use corex_core::mcp_types::canonical_namespaced;
use corex_scan::expression::{build_mcp_context, evaluate, parse_expression, EvalContext, Expr};

pub const MCP_POLICY_DENIED: i32 = -32010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    Allow,
    Deny,
    SkipDlp,
    SkipRateLimit,
}

impl PolicyAction {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "allow" => Ok(PolicyAction::Allow),
            "deny" => Ok(PolicyAction::Deny),
            "skip_dlp" => Ok(PolicyAction::SkipDlp),
            "skip_ratelimit" => Ok(PolicyAction::SkipRateLimit),
            other => Err(format!("unknown policy action {other:?}")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyResult {
    pub action: PolicyAction,
    pub rule_name: String,
    pub skip_dlp: bool,
    pub skip_ratelimit: bool,
}

impl PolicyResult {
    pub fn denied(&self) -> bool {
        self.action == PolicyAction::Deny
    }
    pub fn allowed(&self) -> bool {
        self.action == PolicyAction::Allow
    }
}

#[derive(Debug, Clone)]
struct CompiledPolicy {
    team_id: i64,
    name: String,
    ast: Expr,
    action: PolicyAction,
    log: bool,
    no_log: bool,
}

/// Precompiled security-list entries for O(1)/O(log n) membership checks.
#[derive(Clone, Default)]
struct CompiledSecurityLists {
    network: HashMap<String, Vec<IpNet>>,
    asn: HashMap<String, HashSet<String>>,
    geo: HashMap<String, HashSet<String>>,
    ja4: HashMap<String, HashSet<String>>,
    pattern: HashMap<String, Vec<regex::Regex>>,
}

impl CompiledSecurityLists {
    fn from_config(lists: &SecurityListsConfig) -> Self {
        let mut out = Self::default();
        for (name, entries) in &lists.network {
            out.network.insert(
                name.clone(),
                entries
                    .iter()
                    .filter_map(|e| {
                        e.parse::<IpNet>()
                            .ok()
                            .or_else(|| e.parse::<IpAddr>().ok().map(IpNet::from))
                    })
                    .collect(),
            );
        }
        for (name, entries) in &lists.asn {
            out.asn.insert(
                name.clone(),
                entries.iter().map(|e| normalize_asn(e)).collect(),
            );
        }
        for (name, entries) in &lists.geo {
            out.geo.insert(
                name.clone(),
                entries.iter().map(|e| e.to_ascii_uppercase()).collect(),
            );
        }
        for (name, entries) in &lists.ja4 {
            out.ja4.insert(
                name.clone(),
                entries.iter().map(|e| e.to_ascii_lowercase()).collect(),
            );
        }
        for (name, entries) in &lists.pattern {
            out.pattern.insert(
                name.clone(),
                entries
                    .iter()
                    .filter_map(|e| regex::Regex::new(e).ok())
                    .collect(),
            );
        }
        out
    }
}

/// The policy engine holds compiled policies. Cloneable so each request can
/// use a snapshot; reload replaces the inner value atomically.
#[derive(Clone, Default)]
pub struct PolicyEngine {
    policies: Arc<Vec<CompiledPolicy>>,
    teams_with_policies: Arc<HashSet<i64>>,
    security_lists: Arc<CompiledSecurityLists>,
}

impl PolicyEngine {
    /// Load and compile policies without security-list contents.
    pub fn load(raw: &[PolicyConfig]) -> Result<Self, String> {
        Self::load_sorted(raw, &SecurityListsConfig::default())
    }

    /// Load and compile policies with explicit priority ordering. Invalid
    /// enabled rules are configuration errors rather than silently dropped.
    pub fn load_sorted(
        raw: &[PolicyConfig],
        security_lists: &SecurityListsConfig,
    ) -> Result<Self, String> {
        let mut sorted: Vec<&PolicyConfig> = raw.iter().filter(|p| p.enabled).collect();
        sorted.sort_by_key(|p| p.priority);

        let mut compiled = Vec::new();
        let mut teams_with_policies = HashSet::new();
        for p in sorted {
            teams_with_policies.insert(p.team_id);
            let ast = parse_expression(&p.expression)
                .map_err(|e| format!("policy {}: invalid expression: {e}", p.name))?;
            let action =
                PolicyAction::parse(&p.action).map_err(|e| format!("policy {}: {e}", p.name))?;
            compiled.push(CompiledPolicy {
                team_id: p.team_id,
                name: p.name.clone(),
                ast,
                action,
                log: p.log,
                no_log: p.no_log,
            });
        }
        Ok(Self {
            policies: Arc::new(compiled),
            teams_with_policies: Arc::new(teams_with_policies),
            security_lists: Arc::new(CompiledSecurityLists::from_config(security_lists)),
        })
    }

    /// Evaluate same-team policies against the MCP context. First match wins.
    pub fn evaluate(&self, ctx: &EvalContext, team_id: i64) -> PolicyResult {
        if !self.teams_with_policies.contains(&team_id) {
            return PolicyResult {
                action: PolicyAction::Allow,
                rule_name: "<default: no policies>".into(),
                skip_dlp: false,
                skip_ratelimit: false,
            };
        }

        // Attach a resolver snapshot at evaluation time. Missing lists return
        // None, which the expression evaluator treats as fail-closed.
        let mut ctx = EvalContext {
            fields: ctx.fields.clone(),
            list_resolver: None,
        };
        let lists = self.security_lists.clone();
        ctx.list_resolver = Some(Box::new(move |list_type, list_name, value| {
            resolve_security_list(&lists, list_type, list_name, value)
        }));

        for p in self.policies.iter().filter(|p| p.team_id == team_id) {
            if evaluate(&p.ast, &ctx) {
                let action = p.action;
                if p.log && !p.no_log {
                    tracing::info!(
                        "Policy {} {:?} on tool={} server={} identity={}",
                        p.name,
                        action,
                        ctx.fields
                            .get("mcp.tool")
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                        ctx.fields
                            .get("mcp.server")
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                        ctx.fields
                            .get("mcp.identity")
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                    );
                }
                return PolicyResult {
                    action,
                    rule_name: p.name.clone(),
                    skip_dlp: action == PolicyAction::SkipDlp,
                    skip_ratelimit: action == PolicyAction::SkipRateLimit,
                };
            }
        }
        PolicyResult {
            action: PolicyAction::Deny,
            rule_name: "<default: no match>".into(),
            skip_dlp: false,
            skip_ratelimit: false,
        }
    }
}

fn resolve_security_list(
    lists: &CompiledSecurityLists,
    list_type: &str,
    list_name: &str,
    value: &str,
) -> Option<bool> {
    Some(match list_type {
        "network" => {
            let ip = value.parse::<IpAddr>().ok()?;
            lists
                .network
                .get(list_name)?
                .iter()
                .any(|n| n.contains(&ip))
        }
        "asn" => lists
            .asn
            .get(list_name)?
            .contains(&normalize_asn(value)),
        "geo" => lists
            .geo
            .get(list_name)?
            .contains(&value.to_ascii_uppercase()),
        "ja4" => lists
            .ja4
            .get(list_name)?
            .contains(&value.to_ascii_lowercase()),
        "pattern" => lists
            .pattern
            .get(list_name)?
            .iter()
            .any(|re| re.is_match(value)),
        _ => return None,
    })
}

fn normalize_asn(value: &str) -> String {
    let trimmed = value
        .trim()
        .trim_start_matches(['A', 'a'])
        .trim_start_matches(['S', 's']);
    trimmed.to_string()
}

#[allow(clippy::too_many_arguments)]
fn build_context(
    method: &str,
    server_namespace: &str,
    tool: &str,
    resource: &str,
    prompt: &str,
    auth: &crate::auth::AuthContext,
    args: Option<&serde_json::Value>,
    ip_src: &str,
) -> EvalContext {
    build_mcp_context(
        method,
        server_namespace,
        tool,
        resource,
        prompt,
        &auth.name,
        &auth.kind,
        &auth.team_slug,
        args,
        Some(&auth.claims),
        ip_src,
    )
}

/// Build a context for a tools/call and evaluate.
#[allow(clippy::too_many_arguments)]
pub fn check_tool_access(
    method: &str,
    tool_name: &str,
    server_namespace: &str,
    auth: &crate::auth::AuthContext,
    args: Option<&serde_json::Value>,
    ip_src: &str,
    engine: &PolicyEngine,
) -> PolicyResult {
    // Policies keep the `__` spelling. `ns--tool` and `ns__tool` both match.
    let tool_name = canonical_namespaced(tool_name);
    let ctx = build_context(
        method,
        server_namespace,
        &tool_name,
        "",
        "",
        auth,
        args,
        ip_src,
    );
    engine.evaluate(&ctx, auth.team_id)
}

/// Build a context for resources/read and evaluate.
pub fn check_resource_access(
    method: &str,
    resource_uri: &str,
    server_namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
) -> PolicyResult {
    let ctx = build_context(
        method,
        server_namespace,
        "",
        resource_uri,
        "",
        auth,
        None,
        ip_src,
    );
    engine.evaluate(&ctx, auth.team_id)
}

/// Build a context for prompts/get and evaluate.
pub fn check_prompt_access(
    method: &str,
    prompt_name: &str,
    server_namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
) -> PolicyResult {
    let prompt_name = canonical_namespaced(prompt_name);
    let ctx = build_context(
        method,
        server_namespace,
        "",
        "",
        &prompt_name,
        auth,
        None,
        ip_src,
    );
    engine.evaluate(&ctx, auth.team_id)
}

/// Filter a tool list using policy evaluation at list time.
/// Clients must not see tools they cannot invoke.
pub fn filter_tool_list(
    tools: &[serde_json::Value],
    namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
) -> Vec<serde_json::Value> {
    tools
        .iter()
        .filter(|tool| {
            let name = tool.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let pr = check_tool_access("tools/call", name, namespace, auth, None, ip_src, engine);
            pr.allowed()
                || pr.action == PolicyAction::SkipDlp
                || pr.action == PolicyAction::SkipRateLimit
        })
        .cloned()
        .collect()
}

/// Filter a resource list using policy evaluation at list time.
pub fn filter_resource_list(
    resources: &[serde_json::Value],
    namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
) -> Vec<serde_json::Value> {
    resources
        .iter()
        .filter(|res| {
            // Policy authors write expressions against the upstream resource
            // URI, not the gateway's externally wrapped mcp:// URI.
            let original = res
                .get("_meta")
                .and_then(|m| m.get("mcp_original_uri"))
                .and_then(|v| v.as_str());
            let uri = original
                .or_else(|| res.get("uri").and_then(|v| v.as_str()))
                .unwrap_or("");
            let pr = check_resource_access("resources/read", uri, namespace, auth, ip_src, engine);
            pr.allowed()
                || pr.action == PolicyAction::SkipDlp
                || pr.action == PolicyAction::SkipRateLimit
        })
        .cloned()
        .collect()
}

/// Filter a prompt list using policy evaluation at list time.
pub fn filter_prompt_list(
    prompts: &[serde_json::Value],
    namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
) -> Vec<serde_json::Value> {
    prompts
        .iter()
        .filter(|prompt| {
            let name = prompt.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let pr = check_prompt_access("prompts/get", name, namespace, auth, ip_src, engine);
            pr.allowed()
                || pr.action == PolicyAction::SkipDlp
                || pr.action == PolicyAction::SkipRateLimit
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthContext;
    use corex_core::config::PolicyConfig;

    fn policy(name: &str, expr: &str, action: &str, priority: i32) -> PolicyConfig {
        PolicyConfig {
            id: 1,
            team_id: 1,
            name: name.into(),
            enabled: true,
            priority,
            expression: expr.into(),
            expression_ast: None,
            action: action.into(),
            log: true,
            no_log: false,
        }
    }

    fn auth() -> AuthContext {
        AuthContext {
            identity_id: 1,
            team_id: 1,
            team_slug: "engineering".into(),
            name: "ci".into(),
            subject: "ci".into(),
            kind: "pat".into(),
            claims: serde_json::Value::Null,
        }
    }

    #[test]
    fn no_policies_allows() {
        let engine = PolicyEngine::load(&[]).unwrap();
        let pr = check_tool_access("tools/call", "t", "jira", &auth(), None, "", &engine);
        assert!(pr.allowed());
    }

    #[test]
    fn deny_when_no_match() {
        let engine = PolicyEngine::load_sorted(
            &[policy("p1", r#"mcp.server = "github""#, "allow", 0)],
            &SecurityListsConfig::default(),
        )
        .unwrap();
        let pr = check_tool_access("tools/call", "t", "jira", &auth(), None, "", &engine);
        assert!(pr.denied());
    }

    #[test]
    fn other_team_policies_do_not_apply() {
        let mut p = policy("other", "true", "deny", 0);
        p.team_id = 2;
        let engine = PolicyEngine::load_sorted(&[p], &SecurityListsConfig::default()).unwrap();
        let pr = check_tool_access("tools/call", "t", "jira", &auth(), None, "", &engine);
        assert!(pr.allowed(), "team 1 has no policies and must remain open");
    }

    #[test]
    fn invalid_expression_rejected() {
        let p = policy("bad", "mcp.server =", "allow", 0);
        assert!(PolicyEngine::load_sorted(&[p], &SecurityListsConfig::default()).is_err());
    }

    #[test]
    fn unknown_action_rejected() {
        let p = policy("bad", "true", "audit", 0);
        assert!(PolicyEngine::load_sorted(&[p], &SecurityListsConfig::default()).is_err());
    }

    #[test]
    fn first_match_wins_by_priority() {
        let raw = vec![
            policy("deny_all", r#"mcp.server = "jira""#, "deny", 0),
            policy("allow_tool", r#"mcp.tool = "jira__ok""#, "allow", 1),
        ];
        let engine = PolicyEngine::load_sorted(&raw, &SecurityListsConfig::default()).unwrap();
        let pr = check_tool_access("tools/call", "jira__ok", "jira", &auth(), None, "", &engine);
        assert!(pr.denied());
        assert_eq!(pr.rule_name, "deny_all");
    }

    #[test]
    fn skip_dlp_action() {
        let engine = PolicyEngine::load_sorted(
            &[policy("p", r#"mcp.server = "jira""#, "skip_dlp", 0)],
            &SecurityListsConfig::default(),
        )
        .unwrap();
        let pr = check_tool_access("tools/call", "t", "jira", &auth(), None, "", &engine);
        assert!(pr.skip_dlp);
        assert!(!pr.skip_ratelimit);
    }

    #[test]
    fn filter_tool_list_hides_denied() {
        let raw = vec![
            policy("deny_create", r#"mcp.tool ~ "create""#, "deny", 0),
            policy("allow_rest", r#"mcp.server = "jira""#, "allow", 1),
        ];
        let engine = PolicyEngine::load_sorted(&raw, &SecurityListsConfig::default()).unwrap();
        let tools = vec![
            serde_json::json!({"name": "jira__create"}),
            serde_json::json!({"name": "jira__read"}),
        ];
        let filtered = filter_tool_list(&tools, "jira", &auth(), "", &engine);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0]["name"], "jira__read");
    }

    #[test]
    fn network_list_cidr_matching() {
        let mut lists = SecurityListsConfig::default();
        lists
            .network
            .insert("trusted".into(), vec!["10.0.0.0/8".into()]);
        let engine = PolicyEngine::load_sorted(
            &[policy("net", r#"ip.src in $network:trusted"#, "allow", 0)],
            &lists,
        )
        .unwrap();
        let allowed = check_tool_access(
            "tools/call",
            "t",
            "jira",
            &auth(),
            None,
            "10.1.2.3",
            &engine,
        );
        assert!(allowed.allowed());
        let denied = check_tool_access(
            "tools/call",
            "t",
            "jira",
            &auth(),
            None,
            "192.0.2.1",
            &engine,
        );
        assert!(denied.denied());
    }

    #[test]
    fn missing_network_list_fails_closed_even_when_negated() {
        let engine = PolicyEngine::load_sorted(
            &[policy(
                "net",
                r#"ip.src not in $network:missing"#,
                "allow",
                0,
            )],
            &SecurityListsConfig::default(),
        )
        .unwrap();
        let pr = check_tool_access(
            "tools/call",
            "t",
            "jira",
            &auth(),
            None,
            "10.1.2.3",
            &engine,
        );
        assert!(pr.denied());
    }

    #[test]
    fn public_separator_matches_legacy_policy() {
        let engine = PolicyEngine::load_sorted(
            &[
                policy("deny_create", r#"mcp.tool = "jira__create""#, "deny", 0),
                policy("allow_rest", r#"mcp.server = "jira""#, "allow", 1),
            ],
            &SecurityListsConfig::default(),
        )
        .unwrap();
        let denied = check_tool_access(
            "tools/call",
            "jira--create",
            "jira",
            &auth(),
            None,
            "",
            &engine,
        );
        assert!(denied.denied());
        assert_eq!(denied.rule_name, "deny_create");

        let engine = PolicyEngine::load_sorted(
            &[policy(
                "allow_tool",
                r#"mcp.tool = "corex-manager__get_api""#,
                "allow",
                0,
            )],
            &SecurityListsConfig::default(),
        )
        .unwrap();
        let pr = check_tool_access(
            "tools/call",
            "corex-manager--get_api",
            "corex-manager",
            &auth(),
            None,
            "",
            &engine,
        );
        assert!(pr.allowed());
    }
}
