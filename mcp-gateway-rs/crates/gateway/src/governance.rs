//! Agent governance on the MCP plane: credential selection (Bearer or Web
//! Bot Auth) and the shared `corex-identity` decisions.

use std::collections::HashMap;
use std::time::Duration;

use axum::http::{HeaderMap, Method, Uri};

use serde_json::Value;

use corex_core::config::ConfigBundle;
use corex_identity::gate::{self, Denial, GateInput, GateOutcome, PolicyVerdict, Proceed};
use corex_identity::scope::{ScopeDecision, Target};
use corex_identity::wba::{HttpMessage, WbaOutcome};
use corex_identity::{approval, budget};
use corex_policy::auth::AuthContext;
use corex_policy::policy::{CallCheck, PolicyEngine};

use crate::protocol::GatewayState;
use crate::trusted_proxy::Client;

/// How long a request may wait for a WBA key directory fetch.
const WBA_FETCH_BUDGET: Duration = Duration::from_millis(1500);

#[derive(Debug)]
pub enum AuthFailure {
    Missing,
    Invalid(String),
    /// Key directory still loading; retry shortly.
    Pending,
    Replay,
}

impl AuthFailure {
    pub fn detail(&self) -> String {
        match self {
            Self::Missing => "Missing or invalid Authorization header".into(),
            Self::Invalid(m) => m.clone(),
            Self::Pending => "Web Bot Auth key directory not yet available".into(),
            Self::Replay => "Web Bot Auth nonce replayed".into(),
        }
    }
}

/// `X-Forwarded-Proto` / `X-Forwarded-Host` are honored only as far as the
/// proxy that sent them is trusted; otherwise a client could rebind a signature
/// captured for another authority.
pub fn http_message(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    client: &Client,
) -> HttpMessage {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (name, value) in headers {
        if let Ok(v) = value.to_str() {
            map.entry(name.as_str().to_ascii_lowercase())
                .or_default()
                .push(v.to_string());
        }
    }
    let header = |n: &str| {
        headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let scheme = header("x-forwarded-proto")
        .filter(|_| client.proto_trusted)
        .and_then(|p| p.split(',').next().map(|s| s.trim().to_ascii_lowercase()))
        .filter(|p| p == "http" || p == "https")
        .unwrap_or_else(|| "https".into());
    let authority = header("x-forwarded-host")
        .filter(|_| client.host_trusted)
        .and_then(|h| h.split(',').next().map(|s| s.trim().to_string()))
        .or_else(|| header("host"))
        .or_else(|| uri.authority().map(|a| a.to_string()))
        .unwrap_or_default();
    HttpMessage {
        method: method.as_str().to_string(),
        scheme,
        authority,
        path: uri.path().to_string(),
        query: uri.query().map(str::to_string),
        headers: map,
    }
}

/// Bearer (PAT / OIDC JWT / CoreX delegation token) or a Web Bot Auth
/// signature. A request carrying both is judged by the Bearer token.
pub async fn authenticate(
    state: &GatewayState,
    config: &ConfigBundle,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    client: &Client,
) -> Result<AuthContext, AuthFailure> {
    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(token) = auth_header.strip_prefix("Bearer ") {
        return corex_policy::auth::authenticate(
            token,
            config,
            &client.ip,
            &state.brute,
            &state.jwks,
            &state.auth_cache,
        )
        .await
        .map_err(|e| AuthFailure::Invalid(e.to_string()));
    }

    let msg = http_message(method, uri, headers, client);
    match state
        .wba
        .authenticate(&msg, &config.identities, WBA_FETCH_BUDGET)
        .await
    {
        WbaOutcome::Absent => Err(AuthFailure::Missing),
        WbaOutcome::Pending => Err(AuthFailure::Pending),
        WbaOutcome::Failed(m) => Err(AuthFailure::Invalid(m)),
        WbaOutcome::Verified {
            identity_id,
            thumbprint,
            nonce,
            nonce_ttl,
        } => {
            if !state
                .sessions
                .wba_nonce_fresh(&thumbprint, &nonce, nonce_ttl)
                .await
            {
                return Err(AuthFailure::Replay);
            }
            corex_policy::auth::principal_for_identity(config, identity_id, &thumbprint)
                .ok_or_else(|| AuthFailure::Invalid("identity vanished".into()))
        }
    }
}

/// Where agents and approvers poll an approval request.
pub const APPROVAL_STATUS_PATH: &str = "/api/v1/agents/approvals/";
const PREVIEW_MAX: usize = 1024;

/// Approval id presented on a retry (`params._meta.corex_approval_id`).
pub fn presented_approval(params: &Value) -> Option<String> {
    approval::take_mcp_approval_id(params.get("_meta")).filter(|id| approval::valid_id(id))
}

/// Drop the gateway's approval id from `_meta` before forwarding upstream.
pub fn strip_approval_meta(params: &mut Value) {
    if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut) {
        meta.remove(approval::MCP_META_KEY);
        if meta.is_empty() {
            params.as_object_mut().map(|o| o.remove("_meta"));
        }
    }
}

/// `budget.<slug>.*` expression fields for the call (only when a policy
/// reads them; one Valkey round trip).
pub async fn budget_fields(
    state: &GatewayState,
    config: &ConfigBundle,
    engine: &PolicyEngine,
    auth: &AuthContext,
    scope: &ScopeDecision,
) -> Vec<(String, String)> {
    if !config.governance.enabled || !engine.uses_budget() {
        return Vec::new();
    }
    let m = scope.matched();
    let lines = budget::plan_now(
        &config.governance.budgets,
        auth,
        "mcp",
        m.map(|m| m.scope.as_str()),
        m.map(|m| m.cost_units).unwrap_or(0),
    );
    let Some(mut conn) = state.valkey.as_ref().map(|v| v.connection()) else {
        return Vec::new();
    };
    match budget::peek(&mut conn, &lines).await {
        Ok(used) => budget::expression_fields(&lines, &used),
        Err(e) => {
            tracing::warn!("budget peek failed: {e}");
            Vec::new()
        }
    }
}

fn target_parts<'a>(t: &Target<'a>) -> (&'static str, &'a str, &'a str) {
    match *t {
        Target::McpTool { server, tool } => ("tool", server, tool),
        Target::McpResource { server, uri } => ("resource", server, uri),
        Target::McpPrompt { server, name } => ("prompt", server, name),
        Target::Http { path, .. } => ("http", "", path),
    }
}

/// Scope → policy verdict → approval → budget for one MCP call. Unbound
/// MCP targets are not governed here: team policies keep deciding them.
pub async fn gate_call(
    state: &GatewayState,
    config: Option<&ConfigBundle>,
    auth: &AuthContext,
    target: Target<'_>,
    check: &CallCheck,
    args: Option<&Value>,
    presented: Option<String>,
) -> GateOutcome {
    let Some(config) = config.filter(|c| c.governance.enabled) else {
        if let corex_identity::scope::ScopeDecision::Missing(s) = &check.scope {
            return GateOutcome::Denied(Denial::InsufficientScope(s.clone()));
        }
        if matches!(
            check.scope,
            corex_identity::scope::ScopeDecision::ApprovalRequired(_)
        ) {
            return GateOutcome::Denied(Denial::Unavailable(
                "scope binding requires approval, which needs agent governance enabled".into(),
            ));
        }
        return match check.policy.verdict() {
            PolicyVerdict::RequireApproval(name) => GateOutcome::Denied(Denial::Unavailable(
                format!("policy {name} requires approval, which needs agent governance enabled"),
            )),
            _ => GateOutcome::Proceed(Proceed::default()),
        };
    };
    let gov = &config.governance;
    let (kind, server, name) = target_parts(&target);
    let args = args.cloned().unwrap_or(Value::Null);
    let input = GateInput {
        plane: "mcp",
        target,
        governed: false,
        scope: check.scope.clone(),
        policy: check.policy.verdict(),
        args_hash: Some(approval::mcp_args_hash(kind, server, name, &args)),
        preview: approval::preview(&approval::redact(&args), PREVIEW_MAX),
        presented_approval: presented,
    };
    let mut conn = state.valkey.as_ref().map(|v| v.connection());
    gate::gate(conn.as_mut(), gov, auth, input).await
}

/// Settle reserved budget lines with the usage reported in the tool result.
pub async fn settle(state: &GatewayState, lines: &[budget::Line], body: &Value) {
    if lines.is_empty() {
        return;
    }
    let Some(mut conn) = state.valkey.as_ref().map(|v| v.connection()) else {
        return;
    };
    let usage = body.get("result").unwrap_or(body);
    if let Err(e) = gate::settle(&mut conn, lines, Some(usage), &|_| None).await {
        tracing::warn!("budget settle failed: {e}");
    }
}

/// Give back a reservation for a call that was not forwarded.
pub async fn refund(state: &GatewayState, lines: &[budget::Line]) {
    if lines.is_empty() {
        return;
    }
    if let Some(mut conn) = state.valkey.as_ref().map(|v| v.connection()) {
        if let Err(e) = budget::refund(&mut conn, lines).await {
            tracing::warn!("budget refund failed: {e}");
        }
    }
}

/// Budget audit summary for events.
pub fn budget_summary(p: &Proceed) -> Option<Value> {
    if p.lines.is_empty() {
        return None;
    }
    Some(Value::Array(
        p.lines
            .iter()
            .zip(p.used.iter().chain(std::iter::repeat(&0)))
            .map(|(l, used)| serde_json::json!({"slug": l.slug, "used": used, "limit": l.limit, "reserved": l.amount}))
            .collect(),
    ))
}

/// JSON-RPC error for a gate outcome other than `Proceed`.
pub fn outcome_error(outcome: &GateOutcome) -> (i32, String, Value) {
    match outcome {
        GateOutcome::Pending {
            id: aid,
            expires_at,
            reason,
        } => (
            approval::MCP_APPROVAL_REQUIRED,
            format!("Approval required: {reason}"),
            serde_json::json!({
                "error": "approval_required",
                "approval_id": aid,
                "expires_at": expires_at,
                "reason": reason,
                "status_url": format!("{APPROVAL_STATUS_PATH}{aid}"),
                "retry": format!("_meta.{}", approval::MCP_META_KEY),
            }),
        ),
        GateOutcome::Denied(d) => {
            let code = match d {
                Denial::BudgetExceeded { .. } => budget::MCP_BUDGET_EXCEEDED,
                Denial::ApprovalDenied(_) | Denial::ApprovalUnverifiable(_) => {
                    approval::MCP_APPROVAL_REQUIRED
                }
                Denial::Unavailable(_) => crate::protocol::MCP_GATEWAY_ERROR,
                _ => crate::protocol::MCP_POLICY_DENIED,
            };
            let mut data = serde_json::json!({"error": d.code()});
            match d {
                Denial::InsufficientScope(s) => data["scope"] = Value::String(s.clone()),
                Denial::ApprovalDenied(aid) => data["approval_id"] = Value::String(aid.clone()),
                Denial::BudgetExceeded { slug, used, limit } => {
                    data["budget"] = Value::String(slug.clone());
                    data["used"] = (*used).into();
                    data["limit"] = (*limit).into();
                }
                _ => {}
            }
            (code, d.message(), data)
        }
        GateOutcome::Proceed(_) => (0, String::new(), Value::Null),
    }
}

const ASSERTION_ISSUER: &str = "urn:corex:mcp-gateway";

/// Per-call upstream headers for `identity_propagation = signed_assertion`.
/// Empty when propagation is off or governance has no assertion secret.
pub fn upstream_headers(
    config: &ConfigBundle,
    server: &corex_core::config::ServerConfig,
    auth: &AuthContext,
) -> axum::http::HeaderMap {
    let mut out = axum::http::HeaderMap::new();
    if server.identity_propagation.as_deref() != Some("signed_assertion")
        || !config.governance.enabled
    {
        return out;
    }
    let Some(secret) = config
        .governance
        .assertion_secret
        .as_deref()
        .filter(|s| !s.is_empty())
    else {
        return out;
    };
    let aud = format!("corex-mcp:{}", server.namespace);
    let token = corex_identity::assertion::mint(auth, secret, ASSERTION_ISSUER, &aud);
    if let Ok(v) = axum::http::HeaderValue::from_str(&token) {
        out.insert(corex_identity::assertion::HEADER, v);
    }
    out
}

/// Revocation inputs for every identity in the principal's chain.
pub fn chain_ids(p: &AuthContext) -> Vec<i64> {
    corex_identity::revocation::chain_identity_ids(p)
        .into_iter()
        .filter(|id| *id != p.identity_id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use corex_core::config::SecurityListsConfig;
    use corex_policy::policy::{check_tool_call, CallExtras};

    fn governed_config(enabled: bool) -> ConfigBundle {
        ConfigBundle {
            governance: serde_json::from_value(serde_json::json!({
                "enabled": enabled,
                "bindings": [
                    {"id": 1, "scope": "fs:write", "target_kind": "mcp", "mcp_server": "fs", "tool_glob": "write_*"},
                    {"id": 2, "scope": "fs:admin", "target_kind": "mcp", "mcp_server": "fs", "tool_glob": "rm",
                     "requires_approval": true}
                ]
            }))
            .unwrap(),
            ..Default::default()
        }
    }

    fn auth(scopes: &[&str]) -> AuthContext {
        AuthContext {
            identity_id: 3,
            team_id: 1,
            subject: "bot".into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    async fn run(config: &ConfigBundle, a: &AuthContext, tool: &str) -> GateOutcome {
        let state = crate::protocol::test_gateway_state();
        let engine = PolicyEngine::load_with_governance(
            &[],
            &SecurityListsConfig::default(),
            &config.governance,
        )
        .unwrap();
        let canonical = format!("fs__{tool}");
        let args = serde_json::json!({"path": "/tmp/x"});
        let check = check_tool_call(
            "tools/call",
            &canonical,
            "fs",
            a,
            Some(&args),
            "",
            &engine,
            CallExtras::default(),
        );
        gate_call(
            &state,
            Some(config),
            a,
            Target::McpTool { server: "fs", tool },
            &check,
            Some(&args),
            None,
        )
        .await
    }

    #[tokio::test]
    async fn gate_call_enforces_scopes_and_fails_closed_on_approval() {
        let cfg = governed_config(true);

        let out = run(&cfg, &auth(&[]), "write_file").await;
        let (code, _, data) = outcome_error(&out);
        assert_eq!(code, crate::protocol::MCP_POLICY_DENIED);
        assert_eq!(data["error"], "insufficient_scope");
        assert_eq!(data["scope"], "fs:write");

        let out = run(&cfg, &auth(&["fs:write"]), "write_file").await;
        assert!(
            matches!(&out, GateOutcome::Proceed(p) if p.scope.as_ref().unwrap().scope == "fs:write")
        );
        assert_eq!(out.label(), "allow");

        // Unbound tools stay with team policies.
        assert!(matches!(
            run(&cfg, &auth(&[]), "read").await,
            GateOutcome::Proceed(_)
        ));

        // No approval store: never forwarded.
        let out = run(&cfg, &auth(&["fs:*"]), "rm").await;
        let (code, _, data) = outcome_error(&out);
        assert_eq!(code, crate::protocol::MCP_GATEWAY_ERROR);
        assert_eq!(data["error"], "governance_unavailable");

        // Disabled governance ignores bindings.
        let out = run(&governed_config(false), &auth(&[]), "write_file").await;
        assert!(matches!(out, GateOutcome::Proceed(_)));
    }

    #[test]
    fn signed_assertion_only_when_configured() {
        let mut cfg = governed_config(true);
        let mut server = corex_core::config::ServerConfig {
            namespace: "fs".into(),
            ..Default::default()
        };
        let a = auth(&["fs:write"]);
        assert!(upstream_headers(&cfg, &server, &a).is_empty());
        server.identity_propagation = Some("signed_assertion".into());
        assert!(
            upstream_headers(&cfg, &server, &a).is_empty(),
            "no secret, no header"
        );
        cfg.governance.assertion_secret = Some("k".into());
        let h = upstream_headers(&cfg, &server, &a);
        let claims =
            corex_identity::assertion::verify("k", h["x-corex-principal"].to_str().unwrap())
                .unwrap();
        assert_eq!(claims["aud"], "corex-mcp:fs");
        assert_eq!(claims["cx_iid"], 3);
        assert_eq!(claims["scope"], "fs:write");
        cfg.governance.enabled = false;
        assert!(upstream_headers(&cfg, &server, &a).is_empty());
    }

    #[test]
    fn approval_meta_round_trip() {
        let mut params = serde_json::json!({"name": "fs__rm", "_meta": {"corex_approval_id": "apr_0123456789abcdef"}});
        assert_eq!(
            presented_approval(&params).as_deref(),
            Some("apr_0123456789abcdef")
        );
        strip_approval_meta(&mut params);
        assert!(params.get("_meta").is_none());

        let mut params =
            serde_json::json!({"_meta": {"corex_approval_id": "x", "progressToken": 1}});
        assert_eq!(presented_approval(&params), None);
        strip_approval_meta(&mut params);
        assert_eq!(params["_meta"], serde_json::json!({"progressToken": 1}));

        let pending = GateOutcome::Pending {
            id: "apr_1".into(),
            expires_at: 5,
            reason: "r".into(),
        };
        let (code, _, data) = outcome_error(&pending);
        assert_eq!(code, approval::MCP_APPROVAL_REQUIRED);
        assert_eq!(data["status_url"], "/api/v1/agents/approvals/apr_1");
        assert_eq!(data["retry"], "_meta.corex_approval_id");
    }

    fn peer(proto_trusted: bool, host_trusted: bool) -> Client {
        Client {
            ip: "10.0.0.2".into(),
            proto_trusted,
            host_trusted,
        }
    }

    #[test]
    fn http_message_uses_forwarded_scheme_and_host() {
        let mut h = HeaderMap::new();
        h.insert("host", "gw.internal".parse().unwrap());
        h.insert("x-forwarded-host", "api.example.com".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        h.insert(
            "signature-agent",
            "\"https://bot.example\"".parse().unwrap(),
        );
        let uri: Uri = "/mcp?x=1".parse().unwrap();
        let m = http_message(&Method::POST, &uri, &h, &peer(true, true));
        assert_eq!(m.authority, "api.example.com");
        assert_eq!(m.scheme, "https");
        assert_eq!(m.path, "/mcp");
        assert_eq!(m.query.as_deref(), Some("x=1"));
        assert!(!m.has_signature());
    }

    #[test]
    fn http_message_ignores_forwarded_headers_from_untrusted_peer() {
        let mut h = HeaderMap::new();
        h.insert("host", "gw.internal".parse().unwrap());
        h.insert("x-forwarded-host", "api.example.com".parse().unwrap());
        h.insert("x-forwarded-proto", "http".parse().unwrap());
        let uri: Uri = "/mcp".parse().unwrap();
        let m = http_message(&Method::POST, &uri, &h, &peer(false, false));
        assert_eq!(m.authority, "gw.internal");
        assert_eq!(m.scheme, "https");

        // Angie, trusted by its name: a forwarded host is not from it.
        let m = http_message(&Method::POST, &uri, &h, &peer(true, false));
        assert_eq!(m.authority, "gw.internal");
        assert_eq!(m.scheme, "http");
    }
}
