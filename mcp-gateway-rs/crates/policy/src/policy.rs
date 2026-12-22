//! Policy engine — first-match-wins Security Rules evaluation.
//!
//! Mirrors `mcp-gateway/policy.py`, with tenant isolation and fail-closed
//! configuration semantics:
//! - global agent policies (governance section, no team) run first, then the
//!   caller's same-team policies, each by priority;
//! - a team with no MCP-only policies → allow on no match (policies shared
//!   with the HTTP plane, `applies_to = "both"`, never close a team);
//! - same-team MCP policies configured but no match → deny;
//! - unknown actions and invalid expressions reject the whole config bundle.
//!
//! Scope bindings from the governance section are decided alongside the
//! policy (`check_*_call`) and feed `target.scope` into the expression context.
//!
//! JSON-RPC error for deny: -32010 "policy denied".

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;

use corex_core::config::{PolicyConfig, SecurityListsConfig};
use corex_core::mcp_types::canonical_namespaced;
use corex_identity::gate::PolicyVerdict;
use corex_identity::governance::GovernanceConfig;
use corex_identity::scope::{decide_scope, ScopeBinding, ScopeDecision, Target};
use corex_scan::expression::{
    build_mcp_context, evaluate, parse_expression_with_bool_fields, EvalContext, Expr,
};
use serde_json::Value;

pub const MCP_POLICY_DENIED: i32 = -32010;

/// Bare boolean fields in MCP policy expressions (from tool annotations).
pub const MCP_BOOL_FIELDS: &[&str] = &["mcp.tool.destructive", "mcp.tool.read_only"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    Allow,
    Deny,
    RequireApproval,
    SkipDlp,
    SkipRateLimit,
}

impl PolicyAction {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "allow" => Ok(PolicyAction::Allow),
            "deny" => Ok(PolicyAction::Deny),
            "require_approval" => Ok(PolicyAction::RequireApproval),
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
    /// A policy matched (false for the no-policies / no-match defaults).
    pub matched: bool,
}

impl PolicyResult {
    pub fn denied(&self) -> bool {
        self.action == PolicyAction::Deny
    }
    pub fn allowed(&self) -> bool {
        self.action == PolicyAction::Allow
    }
    /// Whether the caller may see the target in a list (approval does not hide).
    pub fn listable(&self) -> bool {
        !self.denied()
    }
    /// The verdict handed to the shared governance gate.
    pub fn verdict(&self) -> PolicyVerdict {
        match (self.matched, self.action) {
            (false, _) => PolicyVerdict::NoMatch,
            (true, PolicyAction::Deny) => PolicyVerdict::Deny(self.rule_name.clone()),
            (true, PolicyAction::RequireApproval) => {
                PolicyVerdict::RequireApproval(self.rule_name.clone())
            }
            (true, _) => PolicyVerdict::Allow(self.rule_name.clone()),
        }
    }
}

/// Policy result plus the scope-binding decision for the same target.
#[derive(Debug, Clone)]
pub struct CallCheck {
    pub policy: PolicyResult,
    pub scope: ScopeDecision,
}

#[derive(Debug, Clone)]
struct CompiledPolicy {
    /// `None` = global agent policy (every team).
    team_id: Option<i64>,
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
    /// Enabled MCP scope bindings (empty while governance is off).
    bindings: Arc<Vec<ScopeBinding>>,
    uses_budget: bool,
}

fn compile(name: &str, expression: &str, action: &str) -> Result<(Expr, PolicyAction), String> {
    let ast = parse_expression_with_bool_fields(expression, MCP_BOOL_FIELDS)
        .map_err(|e| format!("policy {name}: invalid expression: {e}"))?;
    let action = PolicyAction::parse(action).map_err(|e| format!("policy {name}: {e}"))?;
    Ok((ast, action))
}

impl PolicyEngine {
    /// Load and compile policies without security-list contents.
    pub fn load(raw: &[PolicyConfig]) -> Result<Self, String> {
        Self::load_sorted(raw, &SecurityListsConfig::default())
    }

    /// Load and compile team policies with explicit priority ordering.
    /// Invalid enabled rules are configuration errors rather than silently
    /// dropped.
    pub fn load_sorted(
        raw: &[PolicyConfig],
        security_lists: &SecurityListsConfig,
    ) -> Result<Self, String> {
        Self::load_with_governance(raw, security_lists, &GovernanceConfig::default())
    }

    /// Team policies plus the governance section's global MCP policies and
    /// scope bindings (only while governance is enabled).
    pub fn load_with_governance(
        raw: &[PolicyConfig],
        security_lists: &SecurityListsConfig,
        gov: &GovernanceConfig,
    ) -> Result<Self, String> {
        let mut compiled = Vec::new();
        let mut uses_budget = false;
        if gov.enabled {
            for p in gov
                .policies_for("mcp")
                .into_iter()
                .filter(|p| p.team_id.is_none())
            {
                let (ast, action) = compile(&p.name, &p.expression, &p.action)?;
                uses_budget |= p.expression.contains("budget.");
                compiled.push(CompiledPolicy {
                    team_id: None,
                    name: p.name.clone(),
                    ast,
                    action,
                    log: p.log,
                    no_log: false,
                });
            }
        }

        let mut sorted: Vec<&PolicyConfig> = raw
            .iter()
            .filter(|p| p.enabled && p.applies_to != "http")
            .collect();
        sorted.sort_by_key(|p| (p.priority, p.id));
        let mut teams_with_policies = HashSet::new();
        for p in sorted {
            if p.applies_to == "mcp" {
                teams_with_policies.insert(p.team_id);
            }
            let (ast, action) = compile(&p.name, &p.expression, &p.action)?;
            uses_budget |= p.expression.contains("budget.");
            compiled.push(CompiledPolicy {
                team_id: Some(p.team_id),
                name: p.name.clone(),
                ast,
                action,
                log: p.log,
                no_log: p.no_log,
            });
        }
        let bindings = if gov.enabled {
            gov.bindings
                .iter()
                .filter(|b| b.target_kind == corex_identity::scope::TARGET_MCP)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        Ok(Self {
            policies: Arc::new(compiled),
            teams_with_policies: Arc::new(teams_with_policies),
            security_lists: Arc::new(CompiledSecurityLists::from_config(security_lists)),
            bindings: Arc::new(bindings),
            uses_budget,
        })
    }

    /// Some enabled policy reads `budget.*` (callers peek usage first).
    pub fn uses_budget(&self) -> bool {
        self.uses_budget
    }

    /// Scope-binding decision for a target (no bindings → `NoBinding`).
    pub fn scope_for(&self, auth: &crate::auth::AuthContext, target: &Target<'_>) -> ScopeDecision {
        if self.bindings.is_empty() {
            return ScopeDecision::NoBinding;
        }
        decide_scope(Some(auth), target, &self.bindings)
    }

    /// Evaluate global then same-team policies against the MCP context.
    /// First match wins.
    pub fn evaluate(&self, ctx: &EvalContext, team_id: i64) -> PolicyResult {
        let applicable = |p: &&CompiledPolicy| p.team_id.is_none_or(|t| t == team_id);
        if !self.policies.iter().any(|p| applicable(&p)) {
            return PolicyResult {
                action: PolicyAction::Allow,
                rule_name: "<default: no policies>".into(),
                skip_dlp: false,
                skip_ratelimit: false,
                matched: false,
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

        for p in self.policies.iter().filter(applicable) {
            if evaluate(&p.ast, &ctx) {
                let action = p.action;
                if p.log && !p.no_log {
                    let field = |k: &str| {
                        ctx.fields
                            .get(k)
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string()
                    };
                    tracing::info!(
                        "Policy {} {:?} on tool={} server={} identity={}",
                        p.name,
                        action,
                        field("mcp.tool"),
                        field("mcp.server"),
                        field("mcp.identity"),
                    );
                }
                return PolicyResult {
                    action,
                    rule_name: p.name.clone(),
                    skip_dlp: action == PolicyAction::SkipDlp,
                    skip_ratelimit: action == PolicyAction::SkipRateLimit,
                    matched: true,
                };
            }
        }
        if self.teams_with_policies.contains(&team_id) {
            return PolicyResult {
                action: PolicyAction::Deny,
                rule_name: "<default: no match>".into(),
                skip_dlp: false,
                skip_ratelimit: false,
                matched: false,
            };
        }
        PolicyResult {
            action: PolicyAction::Allow,
            rule_name: "<default: no match>".into(),
            skip_dlp: false,
            skip_ratelimit: false,
            matched: false,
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
        "asn" => lists.asn.get(list_name)?.contains(&normalize_asn(value)),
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

/// What is being called, for scope bindings and `target.*` / `mcp.tool.*`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CallExtras<'a> {
    /// Tool annotations from the catalog (`readOnlyHint`, `destructiveHint`).
    pub annotations: Option<&'a Value>,
    /// Extra expression fields (`budget.*`).
    pub fields: &'a [(String, String)],
}

#[allow(clippy::too_many_arguments)]
fn build_context(
    method: &str,
    server_namespace: &str,
    tool: &str,
    resource: &str,
    prompt: &str,
    auth: &crate::auth::AuthContext,
    args: Option<&Value>,
    ip_src: &str,
    scope: &ScopeDecision,
    extras: CallExtras<'_>,
) -> EvalContext {
    let mut ctx = build_mcp_context(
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
    );
    let f = &mut ctx.fields;
    for (k, v) in auth.expression_fields() {
        f.insert(k.into(), Value::String(v));
    }
    f.insert("target.kind".into(), Value::String("mcp".into()));
    if let Some(m) = scope.matched() {
        f.insert("target.scope".into(), Value::String(m.scope.clone()));
    }
    if !tool.is_empty() {
        let (destructive, read_only) = corex_identity::principal::tool_hints(extras.annotations);
        f.insert("mcp.tool.destructive".into(), Value::Bool(destructive));
        f.insert("mcp.tool.read_only".into(), Value::Bool(read_only));
    }
    for (k, v) in extras.fields {
        f.insert(k.clone(), Value::String(v.clone()));
    }
    ctx
}

/// The upstream (un-namespaced) name scope bindings match against.
fn original_name<'a>(canonical: &'a str, namespace: &str) -> &'a str {
    canonical
        .strip_prefix(namespace)
        .and_then(|rest| rest.strip_prefix("__"))
        .unwrap_or(canonical)
}

/// Scope + policy decision for a tools/call.
#[allow(clippy::too_many_arguments)]
pub fn check_tool_call(
    method: &str,
    tool_name: &str,
    server_namespace: &str,
    auth: &crate::auth::AuthContext,
    args: Option<&Value>,
    ip_src: &str,
    engine: &PolicyEngine,
    extras: CallExtras<'_>,
) -> CallCheck {
    // Policies keep the `__` spelling. `ns--tool` and `ns__tool` both match.
    let tool_name = canonical_namespaced(tool_name);
    let target = Target::McpTool {
        server: server_namespace,
        tool: original_name(&tool_name, server_namespace),
    };
    let scope = engine.scope_for(auth, &target);
    let ctx = build_context(
        method,
        server_namespace,
        &tool_name,
        "",
        "",
        auth,
        args,
        ip_src,
        &scope,
        extras,
    );
    CallCheck {
        policy: engine.evaluate(&ctx, auth.team_id),
        scope,
    }
}

/// Scope + policy decision for resources/read (`resource_uri` is the
/// upstream URI).
pub fn check_resource_call(
    method: &str,
    resource_uri: &str,
    server_namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
    extras: CallExtras<'_>,
) -> CallCheck {
    let target = Target::McpResource {
        server: server_namespace,
        uri: resource_uri,
    };
    let scope = engine.scope_for(auth, &target);
    let ctx = build_context(
        method,
        server_namespace,
        "",
        resource_uri,
        "",
        auth,
        None,
        ip_src,
        &scope,
        extras,
    );
    CallCheck {
        policy: engine.evaluate(&ctx, auth.team_id),
        scope,
    }
}

/// Scope + policy decision for prompts/get.
pub fn check_prompt_call(
    method: &str,
    prompt_name: &str,
    server_namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
    extras: CallExtras<'_>,
) -> CallCheck {
    let prompt_name = canonical_namespaced(prompt_name);
    let target = Target::McpPrompt {
        server: server_namespace,
        name: original_name(&prompt_name, server_namespace),
    };
    let scope = engine.scope_for(auth, &target);
    let ctx = build_context(
        method,
        server_namespace,
        "",
        "",
        &prompt_name,
        auth,
        None,
        ip_src,
        &scope,
        extras,
    );
    CallCheck {
        policy: engine.evaluate(&ctx, auth.team_id),
        scope,
    }
}

/// Build a context for a tools/call and evaluate.
#[allow(clippy::too_many_arguments)]
pub fn check_tool_access(
    method: &str,
    tool_name: &str,
    server_namespace: &str,
    auth: &crate::auth::AuthContext,
    args: Option<&Value>,
    ip_src: &str,
    engine: &PolicyEngine,
) -> PolicyResult {
    check_tool_call(
        method,
        tool_name,
        server_namespace,
        auth,
        args,
        ip_src,
        engine,
        CallExtras::default(),
    )
    .policy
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
    check_resource_call(
        method,
        resource_uri,
        server_namespace,
        auth,
        ip_src,
        engine,
        CallExtras::default(),
    )
    .policy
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
    check_prompt_call(
        method,
        prompt_name,
        server_namespace,
        auth,
        ip_src,
        engine,
        CallExtras::default(),
    )
    .policy
}

fn listable(c: &CallCheck) -> bool {
    c.policy.listable() && !matches!(c.scope, ScopeDecision::Missing(_))
}

/// Filter a tool list using policy evaluation at list time. Clients must not
/// see tools they cannot invoke: policy-denied or lacking a bound scope.
/// Tools needing approval stay visible.
pub fn filter_tool_list(
    tools: &[Value],
    namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
) -> Vec<Value> {
    tools
        .iter()
        .filter(|tool| {
            let name = tool.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let extras = CallExtras {
                annotations: tool.get("annotations"),
                fields: &[],
            };
            listable(&check_tool_call(
                "tools/call",
                name,
                namespace,
                auth,
                None,
                ip_src,
                engine,
                extras,
            ))
        })
        .cloned()
        .collect()
}

/// Filter a resource list using policy evaluation at list time.
pub fn filter_resource_list(
    resources: &[Value],
    namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
) -> Vec<Value> {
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
            listable(&check_resource_call(
                "resources/read",
                uri,
                namespace,
                auth,
                ip_src,
                engine,
                CallExtras::default(),
            ))
        })
        .cloned()
        .collect()
}

/// Filter a prompt list using policy evaluation at list time.
pub fn filter_prompt_list(
    prompts: &[Value],
    namespace: &str,
    auth: &crate::auth::AuthContext,
    ip_src: &str,
    engine: &PolicyEngine,
) -> Vec<Value> {
    prompts
        .iter()
        .filter(|prompt| {
            let name = prompt.get("name").and_then(|v| v.as_str()).unwrap_or("");
            listable(&check_prompt_call(
                "prompts/get",
                name,
                namespace,
                auth,
                ip_src,
                engine,
                CallExtras::default(),
            ))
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
            applies_to: "mcp".into(),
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
            ..Default::default()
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

    fn gov(policies: serde_json::Value, bindings: serde_json::Value) -> GovernanceConfig {
        serde_json::from_value(serde_json::json!({
            "enabled": true,
            "policies": policies,
            "bindings": bindings,
        }))
        .unwrap()
    }

    fn scoped_auth(scopes: &[&str]) -> AuthContext {
        AuthContext {
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            ..auth()
        }
    }

    #[test]
    fn global_policies_run_first_and_do_not_close_teams() {
        let g = gov(
            serde_json::json!([{"id": 9, "name": "no-wba", "expression": "principal.kind = \"wba\"",
                                "action": "deny", "applies_to": "both"}]),
            serde_json::json!([]),
        );
        let raw = vec![policy("allow_all", "true", "allow", 0)];
        let engine =
            PolicyEngine::load_with_governance(&raw, &SecurityListsConfig::default(), &g).unwrap();
        let wba = AuthContext {
            kind: "wba".into(),
            ..auth()
        };
        let pr = check_tool_access("tools/call", "jira__x", "jira", &wba, None, "", &engine);
        assert!(pr.denied() && pr.rule_name == "no-wba");
        assert!(
            check_tool_access("tools/call", "jira__x", "jira", &auth(), None, "", &engine)
                .allowed()
        );

        // A team with no MCP-only policy stays open when nothing matches.
        let engine =
            PolicyEngine::load_with_governance(&[], &SecurityListsConfig::default(), &g).unwrap();
        let pr = check_tool_access("tools/call", "jira__x", "jira", &auth(), None, "", &engine);
        assert!(pr.allowed() && !pr.matched);
        let mut both = policy("both", "principal.id = 99", "deny", 0);
        both.applies_to = "both".into();
        let engine = PolicyEngine::load_sorted(&[both], &SecurityListsConfig::default()).unwrap();
        assert!(
            check_tool_access("tools/call", "jira__x", "jira", &auth(), None, "", &engine)
                .allowed()
        );
    }

    #[test]
    fn disabled_governance_ignores_global_policies_and_bindings() {
        let mut g = gov(
            serde_json::json!([{"id": 1, "name": "deny", "expression": "true", "action": "deny", "applies_to": "mcp"}]),
            serde_json::json!([{"id": 1, "scope": "jira:write", "target_kind": "mcp", "tool_glob": "*"}]),
        );
        g.enabled = false;
        let engine =
            PolicyEngine::load_with_governance(&[], &SecurityListsConfig::default(), &g).unwrap();
        let c = check_tool_call(
            "tools/call",
            "jira__x",
            "jira",
            &auth(),
            None,
            "",
            &engine,
            CallExtras::default(),
        );
        assert!(c.policy.allowed());
        assert_eq!(c.scope, ScopeDecision::NoBinding);
    }

    #[test]
    fn require_approval_and_tool_hints() {
        let raw = vec![
            policy(
                "approve",
                "mcp.tool.destructive and principal.chain_depth = 0",
                "require_approval",
                0,
            ),
            policy("rest", "true", "allow", 1),
        ];
        let engine = PolicyEngine::load_sorted(&raw, &SecurityListsConfig::default()).unwrap();
        let ann = serde_json::json!({"destructiveHint": true});
        let extras = CallExtras {
            annotations: Some(&ann),
            fields: &[],
        };
        let c = check_tool_call(
            "tools/call",
            "fs__rm",
            "fs",
            &auth(),
            None,
            "",
            &engine,
            extras,
        );
        assert_eq!(
            c.policy.verdict(),
            PolicyVerdict::RequireApproval("approve".into())
        );
        assert!(c.policy.listable());
        let ro = serde_json::json!({"readOnlyHint": true});
        let extras = CallExtras {
            annotations: Some(&ro),
            fields: &[],
        };
        let c = check_tool_call(
            "tools/call",
            "fs__ls",
            "fs",
            &auth(),
            None,
            "",
            &engine,
            extras,
        );
        assert_eq!(c.policy.verdict(), PolicyVerdict::Allow("rest".into()));
        // Omitting hints cannot dodge the rule: MCP defaults destructiveHint to true.
        let c = check_tool_call(
            "tools/call",
            "fs__mv",
            "fs",
            &auth(),
            None,
            "",
            &engine,
            CallExtras::default(),
        );
        assert_eq!(
            c.policy.verdict(),
            PolicyVerdict::RequireApproval("approve".into())
        );

        let tools =
            vec![serde_json::json!({"name": "fs__rm", "annotations": {"destructiveHint": true}})];
        assert_eq!(
            filter_tool_list(&tools, "fs", &auth(), "", &engine).len(),
            1
        );
    }

    #[test]
    fn scope_bindings_gate_calls_and_lists() {
        let g = gov(
            serde_json::json!([]),
            serde_json::json!([
                {"id": 1, "scope": "fs:write", "target_kind": "mcp", "mcp_server": "fs", "tool_glob": "write_*"},
                {"id": 2, "scope": "fs:admin", "target_kind": "mcp", "mcp_server": "fs", "tool_glob": "rm",
                 "requires_approval": true},
                {"id": 3, "scope": "http:x", "target_kind": "http", "path_pattern": "/"}
            ]),
        );
        let raw = vec![
            policy("scoped", "target.scope = \"fs:write\"", "deny", 0),
            policy("rest", "true", "allow", 1),
        ];
        let engine =
            PolicyEngine::load_with_governance(&raw, &SecurityListsConfig::default(), &g).unwrap();

        let none = scoped_auth(&[]);
        let c = check_tool_call(
            "tools/call",
            "fs__write_file",
            "fs",
            &none,
            None,
            "",
            &engine,
            CallExtras::default(),
        );
        assert_eq!(c.scope, ScopeDecision::Missing("fs:write".into()));
        let c = check_tool_call(
            "tools/call",
            "fs--read",
            "fs",
            &none,
            None,
            "",
            &engine,
            CallExtras::default(),
        );
        assert_eq!(c.scope, ScopeDecision::NoBinding);

        let admin = scoped_auth(&["fs:*"]);
        let c = check_tool_call(
            "tools/call",
            "fs__rm",
            "fs",
            &admin,
            None,
            "",
            &engine,
            CallExtras::default(),
        );
        assert!(matches!(c.scope, ScopeDecision::ApprovalRequired(ref m) if m.scope == "fs:admin"));
        // target.scope reaches the expression context.
        let c = check_tool_call(
            "tools/call",
            "fs__write_file",
            "fs",
            &admin,
            None,
            "",
            &engine,
            CallExtras::default(),
        );
        assert!(c.policy.denied() && c.policy.rule_name == "scoped");

        let tools = vec![
            serde_json::json!({"name": "fs__write_file"}),
            serde_json::json!({"name": "fs__rm"}),
            serde_json::json!({"name": "fs__read"}),
        ];
        let names = |a: &AuthContext| -> Vec<String> {
            filter_tool_list(&tools, "fs", a, "", &engine)
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(names(&none), vec!["fs__read"]);
        assert_eq!(
            names(&scoped_auth(&["fs:admin"])),
            vec!["fs__rm", "fs__read"]
        );
    }

    #[test]
    fn principal_and_budget_fields_in_context() {
        let raw = vec![
            policy("low", "budget.llm.remaining_pct < 10", "deny", 0),
            policy(
                "scoped",
                "principal.scopes contains \"a:b\" and principal.team = \"engineering\"",
                "allow",
                1,
            ),
        ];
        let engine = PolicyEngine::load_sorted(&raw, &SecurityListsConfig::default()).unwrap();
        assert!(engine.uses_budget());
        let a = scoped_auth(&["a:b", "c:d"]);
        assert!(check_tool_access("tools/call", "x__y", "x", &a, None, "", &engine).allowed());
        let fields = vec![("budget.llm.remaining_pct".to_string(), "4".to_string())];
        let c = check_tool_call(
            "tools/call",
            "x__y",
            "x",
            &a,
            None,
            "",
            &engine,
            CallExtras {
                annotations: None,
                fields: &fields,
            },
        );
        assert!(c.policy.denied() && c.policy.rule_name == "low");
        // Token semantics: "a:b:c" does not satisfy contains "a:b".
        assert!(check_tool_access(
            "tools/call",
            "x__y",
            "x",
            &scoped_auth(&["a:b:c"]),
            None,
            "",
            &engine
        )
        .denied());
    }
}
