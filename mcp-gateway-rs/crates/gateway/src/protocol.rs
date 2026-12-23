//! MCP protocol handler — Streamable HTTP JSON-RPC endpoint.
//!
//! Implements MCP spec 2025-11-25:
//! - POST /mcp: JSON-RPC request/notification/response
//! - Session management via Mcp-Session-Id header
//! - Virtual registry: merged tools/resources/prompts with namespace prefixing
//! - Catalog-based list responses
//! - Resource URI wrapping: mcp://{namespace}/{original_uri}
//! - Policy, DLP, guardrail, rate-limit enforcement
//! - Discovery modes (passthrough, meta-tools, hybrid)
//! - Meta-tools (list_servers, list_tools, search_tools, describe_tool, refresh_tools)
//! - Skills as virtual prompts
//! - resources/subscribe, resources/unsubscribe, notifications/resources/updated
//! - completion/complete
//! - list_changed notifications (actually emitted, fixing the Python advertisement bug)

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use corex_core::config::{ConfigBundle, ServerConfig};
use corex_core::mcp_types::{self, split_namespace};
use corex_identity::gate::{GateOutcome, Proceed};
use corex_identity::scope::Target;
use corex_policy::auth::AuthContext;
use corex_policy::policy::{
    check_prompt_call, check_resource_call, check_tool_call, filter_prompt_list,
    filter_resource_list, filter_tool_list, CallCheck, CallExtras, PolicyEngine,
};
use corex_policy::ratelimit::{get_team_rpm, RateLimiter, WINDOW_SECONDS};
use corex_policy::sessions::{SessionData, SessionStore};
use corex_scan::dlp::{self, CompiledDlpRule};
use corex_scan::guardrails::{self, CompiledGuardrailRule};

use crate::alerting::Alerter;
use crate::discovery::{
    execute_meta_tool, is_meta_tool, meta_tool_definitions, normalize_meta_tool, visible_servers,
    DiscoveryMode,
};
use crate::events::{Event, EventExtra, EventLogger};
use crate::governance;
use crate::metrics::Metrics;
use crate::skills::SkillsRegistry;
use corex_proxy::{CatalogStore, ProcessManager, UpstreamClient};

pub const PROTOCOL_VERSION: &str = "2025-11-25";
#[allow(dead_code)]
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

// JSON-RPC error codes.
#[allow(dead_code)]
pub const JSONRPC_PARSE_ERROR: i32 = -32700;
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
pub const MCP_GATEWAY_ERROR: i32 = -32000;
pub const MCP_POLICY_DENIED: i32 = -32010;
pub const MCP_RATE_LIMITED: i32 = -32029;
pub const MCP_DLP_BLOCKED: i32 = -32020;
pub const MCP_GUARDRAIL_BLOCKED: i32 = -32021;

/// Shared gateway state.
#[derive(Clone)]
pub struct GatewayState {
    /// The live config bundle, behind `Arc` so a snapshot is a pointer clone.
    pub config: Arc<parking_lot::RwLock<Option<Arc<ConfigBundle>>>>,
    pub reloads: crate::reload::Reloads,
    pub policy_engine: Arc<parking_lot::RwLock<PolicyEngine>>,
    pub dlp_rules: Arc<parking_lot::RwLock<Arc<Vec<CompiledDlpRule>>>>,
    pub guardrail_rules: Arc<parking_lot::RwLock<Arc<Vec<CompiledGuardrailRule>>>>,
    pub skills: SkillsRegistry,
    pub upstream: UpstreamClient,
    /// Serializes lazy upstream initialization per server so concurrent first
    /// calls cannot create duplicate upstream sessions and leak one of them.
    pub upstream_init_locks: Arc<parking_lot::Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>>,
    pub stdio: ProcessManager,
    pub catalog_store: Arc<CatalogStore>,
    pub sessions: SessionStore,
    pub rate_limiter: RateLimiter,
    pub brute: Arc<corex_policy::auth::BruteForceState>,
    pub jwks: Arc<corex_policy::auth::JwksCache>,
    pub auth_cache: corex_policy::auth::AuthCache,
    pub events: EventLogger,
    pub alerter: Alerter,
    pub metrics: Metrics,
    pub wba: Arc<corex_identity::wba::WbaVerifier>,
    /// Governance state (approvals, budgets); `None` without Valkey.
    pub valkey: Option<corex_policy::valkey::ValkeyClient>,
}

impl GatewayState {
    /// Get the current config bundle (cheap Arc clone).
    pub fn config(&self) -> Option<Arc<ConfigBundle>> {
        self.config.read().clone()
    }

    /// Get enabled servers for a team.
    pub fn team_servers(&self, team_id: i64) -> Vec<ServerConfig> {
        let config = self.config.read();
        match config.as_deref() {
            Some(c) => c
                .servers
                .iter()
                .filter(|s| s.enabled && s.team_id == team_id)
                .cloned()
                .collect(),
            None => vec![],
        }
    }

    /// Get the discovery mode for a team.
    pub fn discovery_mode(&self, team_id: i64) -> DiscoveryMode {
        let config = self.config.read();
        match config.as_deref() {
            Some(c) => {
                let team = c.teams.iter().find(|t| t.id == team_id);
                match team.and_then(|t| t.discovery_mode.as_deref()) {
                    Some(mode) => DiscoveryMode::parse(mode),
                    None => DiscoveryMode::Passthrough,
                }
            }
            None => DiscoveryMode::Passthrough,
        }
    }

    /// Find a server by namespace within a team.
    pub fn server_by_namespace(&self, namespace: &str, team_id: i64) -> Option<ServerConfig> {
        let config = self.config.read();
        config
            .as_deref()?
            .servers
            .iter()
            .find(|s| s.namespace == namespace && s.team_id == team_id && s.enabled)
            .cloned()
    }

    /// Look up an identity name by ID from the config bundle.
    pub fn identity_name(&self, identity_id: i64) -> Option<String> {
        let config = self.config.read();
        config
            .as_deref()?
            .identities
            .iter()
            .find(|i| i.id == identity_id)
            .map(|i| i.name.clone())
    }

    /// Look up a team name by ID from the config bundle.
    pub fn team_name(&self, team_id: i64) -> Option<String> {
        let config = self.config.read();
        config
            .as_deref()?
            .teams
            .iter()
            .find(|t| t.id == team_id)
            .map(|t| t.name.clone())
    }

    /// Look up a server name by ID from the config bundle.
    pub fn server_name(&self, server_id: i64) -> Option<String> {
        let config = self.config.read();
        config
            .as_deref()?
            .servers
            .iter()
            .find(|s| s.id == server_id)
            .map(|s| s.name.clone())
    }
}

/// Build a JSON-RPC error response.
pub fn error_response(id: &Value, code: i32, message: &str, status: StatusCode) -> Response {
    (
        status,
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message}
        })),
    )
        .into_response()
}

/// JSON-RPC error carrying a `data` object.
pub fn error_response_with_data(
    id: &Value,
    code: i32,
    message: &str,
    data: Value,
    status: StatusCode,
) -> Response {
    (
        status,
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message, "data": data}
        })),
    )
        .into_response()
}

/// Build a JSON-RPC success response.
pub fn success_response(id: &Value, result: Value) -> Response {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        })),
    )
        .into_response()
}

/// Check if a message is a notification (no "id" field).
fn is_notification(body: &Value) -> bool {
    !body
        .as_object()
        .map(|m| m.contains_key("id"))
        .unwrap_or(false)
}

/// Check if a message is a response (has "result" or "error" but no "method").
fn is_response(body: &Value) -> bool {
    let obj = match body.as_object() {
        Some(o) => o,
        None => return false,
    };
    !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error"))
}

/// Prefix a tool/prompt name: `{namespace}--{name}`.
pub fn prefix_name(namespace: &str, name: &str) -> String {
    mcp_types::prefix_name(namespace, name)
}

/// Wrap an upstream resource URI: mcp://{namespace}/{urlquoted original}.
pub fn wrap_resource_uri(namespace: &str, original_uri: &str) -> String {
    mcp_types::wrap_resource_uri(namespace, original_uri)
}

/// Unwrap a wrapped resource URI -> (namespace, original_uri).
pub fn unwrap_resource_uri(wrapped: &str) -> (Option<String>, String) {
    match mcp_types::unwrap_resource_uri(wrapped) {
        Some((ns, original)) => (Some(ns), original),
        None => (None, wrapped.to_string()),
    }
}

/// Prefix names in a list of items (tools, prompts).
pub fn prefix_list_items(items: &[Value], namespace: &str) -> Vec<Value> {
    items
        .iter()
        .map(|item| {
            let mut prefixed = item.clone();
            if let Some(name) = prefixed
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
            {
                prefixed["name"] = Value::String(prefix_name(namespace, &name));
                let mut meta = map_to_obj(
                    prefixed
                        .get("_meta")
                        .cloned()
                        .unwrap_or(Value::Object(Default::default())),
                );
                meta.insert("mcp_server".into(), Value::String(namespace.to_string()));
                meta.insert("mcp_original_name".into(), Value::String(name));
                prefixed["_meta"] = Value::Object(meta);
            }
            prefixed
        })
        .collect()
}

fn map_to_obj(v: Value) -> serde_json::Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Default::default(),
    }
}

/// Main POST /mcp handler.
pub async fn handle_post(
    state: State<GatewayState>,
    peer: ConnectInfo<SocketAddr>,
    http_method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: axum::Json<Value>,
) -> Response {
    let trace = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(corex_identity::util::trace_id);
    crate::events::TRACE_ID
        .scope(
            trace,
            handle_post_inner(state, peer, http_method, uri, headers, body),
        )
        .await
}

async fn handle_post_inner(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    http_method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    axum::Json(body): axum::Json<Value>,
) -> Response {
    state.metrics.inc_requests();

    // Generate a request ID for event logging (used across all paths below).
    let req_id = EventLogger::generate_request_id();

    // Check gateway is configured.
    let config = match state.config() {
        Some(c) => c,
        None => {
            log_event_unauth(
                &state,
                &req_id,
                "",
                "gateway_disabled",
                "error",
                "MCP gateway disabled or not configured",
            );
            return error_response(
                &Value::Null,
                MCP_GATEWAY_ERROR,
                "MCP gateway disabled or not configured",
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
    };

    // Validate Origin.
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !origin.is_empty() && !check_origin(&config, origin) {
        log_event_unauth(
            &state,
            &req_id,
            "",
            "invalid_origin",
            "error",
            "Invalid Origin",
        );
        return error_response(
            &Value::Null,
            MCP_GATEWAY_ERROR,
            "Invalid Origin",
            StatusCode::FORBIDDEN,
        );
    }

    // Extract client IP.
    let client_ip = extract_client_ip(&headers, peer_addr);

    // Per-IP rate limiting (before auth).
    let ip_limit = config.per_ip_limit as i64;
    let ip_decision = state
        .rate_limiter
        .check_ip_rate_limit(&client_ip, Some(ip_limit))
        .await;
    if !ip_decision.allowed {
        state.metrics.inc_rate_limited();
        log_event_unauth(
            &state,
            &req_id,
            "",
            "ip_rate_limited",
            "rate_limited",
            "IP rate limit exceeded",
        );
        return error_response(
            &Value::Null,
            MCP_RATE_LIMITED,
            "IP rate limit exceeded",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }

    // Authenticate: Bearer (PAT / OIDC / CoreX delegation) or Web Bot Auth.
    let auth_ctx = match crate::governance::authenticate(
        &state,
        &config,
        &http_method,
        &uri,
        &headers,
        &client_ip,
        peer_is_trusted_proxy(peer_addr),
    )
    .await
    {
        Ok(ctx) => {
            state.metrics.inc_auth_success();
            ctx
        }
        Err(failure) => {
            let pending = matches!(failure, crate::governance::AuthFailure::Pending);
            if !matches!(failure, crate::governance::AuthFailure::Missing) {
                state.metrics.inc_auth_failure();
                state.alerter.record_event("auth_failed");
            }
            log_event_unauth(
                &state,
                &req_id,
                "",
                "auth_failed",
                "auth_failed",
                &failure.detail(),
            );
            if pending {
                return error_response(
                    &Value::Null,
                    MCP_GATEWAY_ERROR,
                    &failure.detail(),
                    StatusCode::SERVICE_UNAVAILABLE,
                );
            }
            return unauthorized_response(&headers);
        }
    };

    // Parse message fields.
    let msg_id = body.get("id").cloned().unwrap_or(Value::Null);
    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = body
        .get("params")
        .cloned()
        .unwrap_or(Value::Object(Default::default()));

    // Session handling.
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // One Valkey round trip for the whole request:
    //   EXISTS rev:identity:{id} (+ rev:jti:{jti} for JWTs),
    //   GET + EXPIRE sess:{id} when a session id is present,
    //   INCR rl:{id}:{tool} (+ EXPIRE … NX) when the method is a call and a
    //   quota is configured.
    // The rate-limit counter is incremented before policy evaluation, so
    // denied calls also consume quota (documented semantic change).
    let jti = auth_ctx.claims.get("jti").and_then(|v| v.as_str());
    let token_iat = auth_ctx.claims.get("iat").and_then(|v| v.as_i64());
    let pat_prefix = (auth_ctx.kind == corex_identity::record::KIND_PAT)
        .then_some(auth_ctx.key_id.as_deref())
        .flatten();
    let chain_ids = crate::governance::chain_ids(&auth_ctx);
    let rl = call_rl(&config, method, &params, &auth_ctx);
    let sess_arg = if method != "initialize" && !session_id.is_empty() {
        Some(session_id)
    } else {
        None
    };
    let check = state
        .sessions
        .fetch_bundle(
            sess_arg,
            auth_ctx.identity_id,
            jti,
            token_iat,
            pat_prefix,
            &chain_ids,
            rl.as_ref().map(|(k, _)| (k.as_str(), WINDOW_SECONDS)),
        )
        .await;
    if check.revoked {
        state.metrics.inc_auth_failure();
        state.alerter.record_event("auth_failed");
        log_event_unauth(
            &state,
            &req_id,
            "",
            "auth_failed",
            "auth_failed",
            "Token revoked",
        );
        return unauthorized_response(&headers);
    }

    // Notifications/responses → 202 Accepted. Only protocol notifications
    // clients are allowed to originate are forwarded; arbitrary id-less
    // methods must never become an uncontrolled broadcast to every upstream.
    if is_notification(&body) {
        if method.is_empty() || !is_allowed_client_notification(method) {
            return error_response(
                &Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Unsupported client notification",
                StatusCode::BAD_REQUEST,
            );
        }
        if session_id.is_empty() {
            return error_response(
                &Value::Null,
                MCP_GATEWAY_ERROR,
                "Missing session ID",
                StatusCode::BAD_REQUEST,
            );
        }
        let Some(session_data) = check.data.as_ref() else {
            return error_response(
                &Value::Null,
                MCP_GATEWAY_ERROR,
                "Unknown or expired session",
                StatusCode::NOT_FOUND,
            );
        };
        if session_data.identity_id != auth_ctx.identity_id
            || session_data.team_id != auth_ctx.team_id
        {
            return error_response(
                &Value::Null,
                MCP_GATEWAY_ERROR,
                "Session identity/team mismatch",
                StatusCode::FORBIDDEN,
            );
        }
        handle_notification(
            &state,
            session_id,
            method,
            &params,
            &auth_ctx,
            Some(session_data),
        )
        .await;
        log_event(
            &state,
            &req_id,
            session_id,
            &auth_ctx,
            None,
            method,
            "",
            "",
            "notification",
            "accepted",
            "",
            None,
            None,
            None,
        );
        return StatusCode::ACCEPTED.into_response();
    }
    if is_response(&body) {
        return StatusCode::ACCEPTED.into_response();
    }

    // It's a request — must have method.
    if method.is_empty() {
        log_event(
            &state,
            &req_id,
            "",
            &auth_ctx,
            None,
            "",
            "",
            "",
            "invalid_request",
            "error",
            "Missing method",
            None,
            None,
            None,
        );
        return error_response(
            &msg_id,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request",
            StatusCode::BAD_REQUEST,
        );
    }

    // initialize creates the session.
    if method == "initialize" {
        let t0 = std::time::Instant::now();
        let resp = handle_initialize(&state, &msg_id, &params, &auth_ctx).await;
        let latency_ms = t0.elapsed().as_millis() as u64;
        log_event(
            &state,
            &req_id,
            "",
            &auth_ctx,
            None,
            "initialize",
            "",
            "",
            "allow",
            "ok",
            "",
            Some(latency_ms),
            None,
            None,
        );
        return resp;
    }

    // All other requests require a valid session.
    if session_id.is_empty() {
        log_event(
            &state,
            &req_id,
            "",
            &auth_ctx,
            None,
            method,
            "",
            "",
            "error",
            "no_session",
            "Invalid or missing session. Call initialize first.",
            None,
            None,
            None,
        );
        return error_response(
            &msg_id,
            MCP_GATEWAY_ERROR,
            "Invalid or missing session. Call initialize first.",
            StatusCode::BAD_REQUEST,
        );
    }
    let session_data = match check.data {
        Some(d) => d,
        None => {
            log_event(
                &state,
                &req_id,
                session_id,
                &auth_ctx,
                None,
                method,
                "",
                "",
                "error",
                "invalid_session",
                "Invalid or missing session. Call initialize first.",
                None,
                None,
                None,
            );
            return error_response(
                &msg_id,
                MCP_GATEWAY_ERROR,
                "Unknown or expired session. Call initialize first.",
                StatusCode::NOT_FOUND,
            );
        }
    };
    if session_data.identity_id != auth_ctx.identity_id || session_data.team_id != auth_ctx.team_id
    {
        log_event(
            &state,
            &req_id,
            session_id,
            &auth_ctx,
            None,
            method,
            "",
            "",
            "error",
            "session_mismatch",
            "Session identity/team mismatch",
            None,
            None,
            None,
        );
        return error_response(
            &msg_id,
            MCP_GATEWAY_ERROR,
            "Session identity/team mismatch",
            StatusCode::FORBIDDEN,
        );
    }

    // Streamable HTTP: a missing MCP-Protocol-Version header means the
    // backwards-compatible 2025-03-26 version. Present values must be
    // supported and match the version negotiated for this session.
    let wire_protocol_version = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("2025-03-26");
    if !SUPPORTED_PROTOCOL_VERSIONS.contains(&wire_protocol_version)
        || wire_protocol_version != session_data.protocol_version
    {
        return error_response(
            &msg_id,
            JSONRPC_INVALID_REQUEST,
            "Invalid or mismatched MCP-Protocol-Version",
            StatusCode::BAD_REQUEST,
        );
    }

    // Route to handler.
    match method {
        "ping" | "logging/setLevel" => {
            log_event(
                &state, &req_id, session_id, &auth_ctx, None, method, "", "", "allow", "ok", "",
                None, None, None,
            );
            success_response(&msg_id, serde_json::json!({}))
        }
        "tools/list" => {
            let resp = handle_tools_list(&state, &msg_id, &auth_ctx, &client_ip).await;
            log_event(
                &state,
                &req_id,
                session_id,
                &auth_ctx,
                None,
                "tools/list",
                "",
                "",
                "allow",
                "ok",
                "",
                None,
                None,
                None,
            );
            resp
        }
        "resources/list" => {
            let resp = handle_resources_list(&state, &msg_id, &auth_ctx, &client_ip).await;
            log_event(
                &state,
                &req_id,
                session_id,
                &auth_ctx,
                None,
                "resources/list",
                "",
                "",
                "allow",
                "ok",
                "",
                None,
                None,
                None,
            );
            resp
        }
        "resources/templates/list" => {
            let resp =
                handle_resources_templates_list(&state, &msg_id, &auth_ctx, &client_ip).await;
            log_event(
                &state,
                &req_id,
                session_id,
                &auth_ctx,
                None,
                "resources/templates/list",
                "",
                "",
                "allow",
                "ok",
                "",
                None,
                None,
                None,
            );
            resp
        }
        "prompts/list" => {
            let resp = handle_prompts_list(&state, &msg_id, &auth_ctx, &client_ip).await;
            log_event(
                &state,
                &req_id,
                session_id,
                &auth_ctx,
                None,
                "prompts/list",
                "",
                "",
                "allow",
                "ok",
                "",
                None,
                None,
                None,
            );
            resp
        }
        "tools/call" => {
            handle_call(
                &state,
                session_id,
                &msg_id,
                &params,
                &auth_ctx,
                "tool",
                &session_data,
                rl_decision(check.rl_count, &rl, state.rate_limiter.fail_closed()),
                &client_ip,
            )
            .await
        }
        "resources/read" => {
            handle_call(
                &state,
                session_id,
                &msg_id,
                &params,
                &auth_ctx,
                "resource",
                &session_data,
                rl_decision(check.rl_count, &rl, state.rate_limiter.fail_closed()),
                &client_ip,
            )
            .await
        }
        "prompts/get" => {
            handle_call(
                &state,
                session_id,
                &msg_id,
                &params,
                &auth_ctx,
                "prompt",
                &session_data,
                rl_decision(check.rl_count, &rl, state.rate_limiter.fail_closed()),
                &client_ip,
            )
            .await
        }
        "resources/subscribe" => {
            let resp = handle_resource_subscribe(&state, &msg_id, &params, &auth_ctx).await;
            log_event(
                &state,
                &req_id,
                session_id,
                &auth_ctx,
                None,
                "resources/subscribe",
                "",
                "",
                "allow",
                "ok",
                "",
                None,
                None,
                None,
            );
            resp
        }
        "resources/unsubscribe" => {
            let resp = handle_resource_unsubscribe(&state, &msg_id, &params, &auth_ctx).await;
            log_event(
                &state,
                &req_id,
                session_id,
                &auth_ctx,
                None,
                "resources/unsubscribe",
                "",
                "",
                "allow",
                "ok",
                "",
                None,
                None,
                None,
            );
            resp
        }
        "completion/complete" => {
            handle_completion(
                &state,
                session_id,
                &msg_id,
                &params,
                &auth_ctx,
                &session_data,
                &client_ip,
            )
            .await
        }
        _ => {
            log_event(
                &state,
                &req_id,
                session_id,
                &auth_ctx,
                None,
                method,
                "",
                "",
                "error",
                "method_not_found",
                &format!("Method not found: {method}"),
                None,
                None,
                None,
            );
            error_response(
                &msg_id,
                JSONRPC_METHOD_NOT_FOUND,
                &format!("Method not found: {method}"),
                StatusCode::OK,
            )
        }
    }
}

/// GET /mcp — SSE listen (405 in v1; we don't offer unsolicited server messages).
pub async fn handle_get() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [("allow", "POST"), ("content-type", "application/json")],
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {"code": MCP_GATEWAY_ERROR, "message": "SSE not supported in v1"}
        })),
    )
        .into_response()
}

/// DELETE /mcp — upstream session deletion is deliberately not exposed in v1.
/// Streamable HTTP permits a clean 405 when DELETE is unsupported.
pub async fn handle_delete() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [("allow", "POST")],
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {"code": MCP_GATEWAY_ERROR, "message": "Session deletion not supported"}
        })),
    )
        .into_response()
}

/// OPTIONS /mcp — CORS preflight.
pub async fn handle_options(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let config = state.config();
    let allowed = config
        .as_ref()
        .map(|c| c.allowed_origins.clone())
        .unwrap_or_default();
    if !origin.is_empty() && allowed.iter().any(|o| o == origin) {
        return (
            StatusCode::NO_CONTENT,
            [
                ("access-control-allow-origin", origin),
                ("access-control-allow-methods", "POST, GET, DELETE, OPTIONS"),
                (
                    "access-control-allow-headers",
                    "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version",
                ),
                (
                    "access-control-expose-headers",
                    "Mcp-Session-Id, Mcp-Protocol-Version",
                ),
                ("access-control-max-age", "3600"),
            ],
        )
            .into_response();
    }
    StatusCode::FORBIDDEN.into_response()
}

fn unauthorized_response(headers: &HeaderMap) -> Response {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("https");
    let resource_metadata = format!("{scheme}://{host}/.well-known/oauth-protected-resource");
    (
        StatusCode::UNAUTHORIZED,
        [(
            "www-authenticate",
            format!("Bearer realm=\"mcp\", resource_metadata=\"{resource_metadata}\""),
        )],
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {"code": MCP_GATEWAY_ERROR, "message": "Unauthorized"}
        })),
    )
        .into_response()
}

fn check_origin(config: &ConfigBundle, origin: &str) -> bool {
    if config.allowed_origins.is_empty() {
        return true; // No restriction if not configured.
    }
    config.allowed_origins.iter().any(|o| o == origin)
}

fn is_allowed_client_notification(method: &str) -> bool {
    matches!(
        method,
        "notifications/initialized"
            | "notifications/cancelled"
            | "notifications/progress"
            | "notifications/roots/list_changed"
    )
}

fn parse_trusted_proxy_cidrs(raw: &str) -> Vec<ipnet::IpNet> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|entry| {
            if entry.contains('/') {
                entry.parse::<ipnet::IpNet>().ok()
            } else {
                entry.parse::<std::net::IpAddr>().ok().map(|ip| {
                    let bits = if ip.is_ipv4() { 32 } else { 128 };
                    ipnet::IpNet::new(ip, bits).expect("host prefix length is valid")
                })
            }
        })
        .collect()
}

fn extract_client_ip_with_trust(
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    trusted_proxies: &[ipnet::IpNet],
    trusted_hops: usize,
) -> String {
    let peer_ip = peer_addr.ip();
    let peer_is_trusted = trusted_proxies.iter().any(|net| net.contains(&peer_ip));
    // XFF is attacker-controlled input unless the immediate TCP peer is an
    // explicitly trusted reverse proxy. In particular, a client that can reach
    // the published gateway port directly must not be able to choose the IP
    // used for rate limits and ip_src policy evaluation merely by sending XFF.
    if peer_is_trusted {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let entries: Vec<&str> = xff
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            // With one appending edge proxy the right-most entry is the
            // client. Each additional trusted proxy in front of the gateway
            // contributes one right-most hop to discard. If the configured hop
            // count consumes the entire header, the proxy chain is misconfigured
            // or the client supplied every entry; fall back to the TCP peer
            // rather than accidentally trusting the spoofable left-most entry.
            if entries.len() > trusted_hops {
                let idx = entries.len() - 1 - trusted_hops;
                if let Ok(ip) = entries[idx].parse::<std::net::IpAddr>() {
                    return ip.to_string();
                }
            }
        }
    }
    peer_ip.to_string()
}

fn trusted_proxy_config() -> (&'static [ipnet::IpNet], usize) {
    static TRUSTED_PROXIES: once_cell::sync::OnceCell<Vec<ipnet::IpNet>> =
        once_cell::sync::OnceCell::new();
    static TRUSTED_HOPS: once_cell::sync::OnceCell<usize> = once_cell::sync::OnceCell::new();
    let proxies = TRUSTED_PROXIES.get_or_init(|| {
        parse_trusted_proxy_cidrs(&std::env::var("MCP_TRUSTED_PROXY_CIDRS").unwrap_or_default())
    });
    let hops = *TRUSTED_HOPS.get_or_init(|| {
        std::env::var("MCP_XFF_TRUSTED_HOPS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
    });
    (proxies, hops)
}

fn peer_is_trusted_proxy(peer_addr: SocketAddr) -> bool {
    let (trusted_proxies, _) = trusted_proxy_config();
    trusted_proxies
        .iter()
        .any(|net| net.contains(&peer_addr.ip()))
}

fn extract_client_ip(headers: &HeaderMap, peer_addr: SocketAddr) -> String {
    let (trusted_proxies, trusted_hops) = trusted_proxy_config();
    extract_client_ip_with_trust(headers, peer_addr, trusted_proxies, trusted_hops)
}

/// Per-tool rate-limit key suffix + limit for call methods. Returns None for
/// non-call methods, empty names, and disabled quotas. The counter is
/// incremented in the session batch; the limit is enforced in `handle_call`.
fn call_rl(
    config: &ConfigBundle,
    method: &str,
    params: &Value,
    auth: &AuthContext,
) -> Option<(String, i64)> {
    if !matches!(method, "tools/call" | "resources/read" | "prompts/get") {
        return None;
    }
    let name = params
        .get("name")
        .or_else(|| params.get("uri"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if name.is_empty() {
        return None;
    }
    let default_rpm = config.default_rpm as i64;
    let max_rpm = get_team_rpm(&config.team_rpm_overrides, auth.team_id, default_rpm);
    if max_rpm <= 0 {
        return None;
    }
    Some((format!("{}:{}", auth.identity_id, name), max_rpm))
}

/// Pair the batched rate-limit count with the configured limit for
/// enforcement inside `handle_call`.
fn rl_decision(
    rl_count: Option<i64>,
    rl: &Option<(String, i64)>,
    fail_closed: bool,
) -> Option<(i64, i64)> {
    rl_count.zip(rl.as_ref().map(|(_, max)| *max)).or_else(|| {
        if fail_closed {
            rl.as_ref().map(|(_, max)| (i64::MAX, *max))
        } else {
            None
        }
    })
}

/// Handle initialize — create session and answer capabilities from the
/// catalog. Upstreams are initialized lazily on the first call to each
/// server (see `upstream_session_id`) so a client handshake never fans out.
async fn handle_initialize(
    state: &GatewayState,
    msg_id: &Value,
    _params: &Value,
    auth: &AuthContext,
) -> Response {
    let servers = state.team_servers(auth.team_id);

    // Capabilities come from catalogs already in memory — no upstream calls.
    let mut has_tools = false;
    let mut has_resources = false;
    let mut has_prompts = false;

    for server in &servers {
        if let Some(catalog) = state.catalog_store.get(server.id).await {
            if !catalog.tools.is_empty() {
                has_tools = true;
            }
            if !catalog.resources.is_empty() {
                has_resources = true;
            }
            if !catalog.prompts.is_empty() {
                has_prompts = true;
            }
        }
    }

    // Negotiate the protocol version. If the client requested an unsupported
    // version, MCP negotiation returns the newest version this server supports
    // rather than failing the initialize request.
    let requested = _params
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .unwrap_or("2025-03-26");
    let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
        requested
    } else {
        PROTOCOL_VERSION
    };

    // Create session.
    let session_id = state
        .sessions
        .create(auth.identity_id, auth.team_id, negotiated)
        .await;

    // Build capabilities.
    let mut capabilities = serde_json::Map::new();
    let discovery_mode = state.discovery_mode(auth.team_id);
    if has_tools || discovery_mode != DiscoveryMode::Passthrough {
        capabilities.insert("tools".into(), serde_json::json!({"listChanged": true}));
    }
    if has_resources {
        // subscribe: true (we now support it, fixing the Python bug).
        capabilities.insert(
            "resources".into(),
            serde_json::json!({"listChanged": true, "subscribe": true}),
        );
    }
    if has_prompts || !state.skills.get_enabled_skills(auth).is_empty() {
        capabilities.insert("prompts".into(), serde_json::json!({"listChanged": true}));
    }
    capabilities.insert("logging".into(), serde_json::json!({}));

    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": {
            "protocolVersion": negotiated,
            "capabilities": capabilities,
            "serverInfo": {"name": "mcp-gateway", "version": mcp_types::GATEWAY_VERSION},
        }
    });

    let mut resp = (StatusCode::OK, axum::Json(response)).into_response();
    if let Ok(val) = axum::http::HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert("mcp-session-id", val);
    }
    resp
}

/// Handle tools/list — merge tools from catalogs with namespace prefixing.
async fn handle_tools_list(
    state: &GatewayState,
    msg_id: &Value,
    auth: &AuthContext,
    client_ip: &str,
) -> Response {
    state.metrics.inc_tools_listed();
    let servers = state.team_servers(auth.team_id);
    let discovery_mode = state.discovery_mode(auth.team_id);
    let visible = visible_servers(&servers, discovery_mode);
    let policy_engine = state.policy_engine.read().clone();

    let mut merged_tools: Vec<Value> = Vec::new();
    let mut warnings: Vec<Value> = Vec::new();

    for server in &visible {
        let catalog = match state.catalog_store.get(server.id).await {
            Some(c) => c,
            None => {
                warnings.push(serde_json::json!({"server": server.namespace, "error": "catalog not available"}));
                continue;
            }
        };
        let ns = &server.namespace;
        let prefixed = prefix_list_items(&catalog.tools, ns);
        let filtered = filter_tool_list(&prefixed, ns, auth, client_ip, &policy_engine);
        merged_tools.extend(filtered);
    }

    // Inject meta-tools if discovery mode is meta-tools or hybrid.
    if discovery_mode != DiscoveryMode::Passthrough {
        let meta_defs = meta_tool_definitions();
        merged_tools.extend(filter_tool_list(
            &meta_defs,
            "gateway",
            auth,
            client_ip,
            &policy_engine,
        ));
    }

    let mut result = serde_json::Map::new();
    result.insert("tools".into(), Value::Array(merged_tools));
    if !warnings.is_empty() {
        result.insert("_meta".into(), serde_json::json!({"warnings": warnings}));
    }
    success_response(msg_id, Value::Object(result))
}

/// Handle resources/list — merge resources with URI wrapping.
async fn handle_resources_list(
    state: &GatewayState,
    msg_id: &Value,
    auth: &AuthContext,
    client_ip: &str,
) -> Response {
    let servers = state.team_servers(auth.team_id);
    let discovery_mode = state.discovery_mode(auth.team_id);
    let visible = visible_servers(&servers, discovery_mode);
    let policy_engine = state.policy_engine.read().clone();

    let mut merged: Vec<Value> = Vec::new();
    let mut warnings: Vec<Value> = Vec::new();

    for server in &visible {
        let catalog = match state.catalog_store.get(server.id).await {
            Some(c) => c,
            None => {
                warnings.push(serde_json::json!({"server": server.namespace, "error": "catalog not available"}));
                continue;
            }
        };
        let ns = &server.namespace;
        let wrapped: Vec<Value> = catalog
            .resources
            .iter()
            .map(|res| {
                let mut prefixed = res.clone();
                if let Some(uri) = prefixed
                    .get("uri")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                {
                    prefixed["uri"] = Value::String(wrap_resource_uri(ns, &uri));
                    let mut meta = map_to_obj(
                        prefixed
                            .get("_meta")
                            .cloned()
                            .unwrap_or(Value::Object(Default::default())),
                    );
                    meta.insert("mcp_server".into(), Value::String(ns.to_string()));
                    meta.insert("mcp_original_uri".into(), Value::String(uri));
                    prefixed["_meta"] = Value::Object(meta);
                }
                prefixed
            })
            .collect();
        let filtered = filter_resource_list(&wrapped, ns, auth, client_ip, &policy_engine);
        merged.extend(filtered);
    }

    let mut result = serde_json::Map::new();
    result.insert("resources".into(), Value::Array(merged));
    if !warnings.is_empty() {
        result.insert("_meta".into(), serde_json::json!({"warnings": warnings}));
    }
    success_response(msg_id, Value::Object(result))
}

/// Handle resources/templates/list.
async fn handle_resources_templates_list(
    state: &GatewayState,
    msg_id: &Value,
    auth: &AuthContext,
    client_ip: &str,
) -> Response {
    let servers = state.team_servers(auth.team_id);
    let discovery_mode = state.discovery_mode(auth.team_id);
    let visible = visible_servers(&servers, discovery_mode);
    let policy_engine = state.policy_engine.read().clone();

    let mut merged: Vec<Value> = Vec::new();
    for server in &visible {
        let catalog = match state.catalog_store.get(server.id).await {
            Some(c) => c,
            None => continue,
        };
        let ns = &server.namespace;
        let mut wrapped: Vec<Value> = Vec::new();
        for res in &catalog.resources {
            if let Some(template) = res.get("uriTemplate").and_then(|v| v.as_str()) {
                let mut prefixed = res.clone();
                prefixed["uriTemplate"] = Value::String(wrap_resource_uri(ns, template));
                let mut meta = map_to_obj(
                    prefixed
                        .get("_meta")
                        .cloned()
                        .unwrap_or(Value::Object(Default::default())),
                );
                meta.insert("mcp_server".into(), Value::String(ns.to_string()));
                meta.insert(
                    "mcp_original_uri".into(),
                    Value::String(template.to_string()),
                );
                prefixed["_meta"] = Value::Object(meta);
                wrapped.push(prefixed);
            }
        }
        merged.extend(filter_resource_list(
            &wrapped,
            ns,
            auth,
            client_ip,
            &policy_engine,
        ));
    }

    success_response(msg_id, serde_json::json!({"resourceTemplates": merged}))
}

/// Handle prompts/list — merge prompts with namespace prefixing, inject skills.
async fn handle_prompts_list(
    state: &GatewayState,
    msg_id: &Value,
    auth: &AuthContext,
    client_ip: &str,
) -> Response {
    let servers = state.team_servers(auth.team_id);
    let discovery_mode = state.discovery_mode(auth.team_id);
    let visible = visible_servers(&servers, discovery_mode);
    let policy_engine = state.policy_engine.read().clone();

    let mut merged: Vec<Value> = Vec::new();
    let mut warnings: Vec<Value> = Vec::new();

    for server in &visible {
        let catalog = match state.catalog_store.get(server.id).await {
            Some(c) => c,
            None => {
                warnings.push(serde_json::json!({"server": server.namespace, "error": "catalog not available"}));
                continue;
            }
        };
        let ns = &server.namespace;
        let prefixed = prefix_list_items(&catalog.prompts, ns);
        let filtered = filter_prompt_list(&prefixed, ns, auth, client_ip, &policy_engine);
        merged.extend(filtered);
    }

    // Inject enabled skills as virtual prompts.
    if state.skills.has_skills() {
        for skill in state.skills.get_enabled_skills(auth) {
            let entry = SkillsRegistry::build_prompt_entry(&skill);
            if !filter_prompt_list(
                std::slice::from_ref(&entry),
                "skill",
                auth,
                client_ip,
                &policy_engine,
            )
            .is_empty()
            {
                merged.push(entry);
            }
        }
    }

    let mut result = serde_json::Map::new();
    result.insert("prompts".into(), Value::Array(merged));
    if !warnings.is_empty() {
        result.insert("_meta".into(), serde_json::json!({"warnings": warnings}));
    }
    success_response(msg_id, Value::Object(result))
}

/// RAII guard for a concurrency slot. Cancellation, disconnects, panics, and
/// early returns all run Drop; the release itself is spawned because Drop
/// cannot await.
struct ConcurrentSlotGuard {
    limiter: RateLimiter,
    identity_id: i64,
    acquired: bool,
}

impl Drop for ConcurrentSlotGuard {
    fn drop(&mut self) {
        if !self.acquired {
            return;
        }
        let limiter = self.limiter.clone();
        let identity_id = self.identity_id;
        tokio::spawn(async move {
            limiter.release_concurrent_slot(identity_id).await;
        });
    }
}

/// Ensure an upstream session exists. HTTP upstreams are initialized lazily;
/// stdio initialization is idempotent inside ProcessManager.
async fn ensure_upstream_session(
    state: &GatewayState,
    session_id: &str,
    server: &ServerConfig,
    session: &SessionData,
) -> Option<String> {
    // `stdio:{id}` is only a local compatibility marker, not a durable upstream
    // session. A replacement child after restart has no memory of earlier
    // handshakes, so stdio initialization is re-validated through the process
    // manager every time instead of trusting a cached marker from Valkey.
    let is_stdio = server.transport_type == "stdio";
    if !is_stdio {
        if let Some(sid) = session.upstreams.get(&server.id.to_string()) {
            return Some(sid.clone());
        }
    }

    // Initialization is serialized per upstream server. The session object
    // passed by the caller is a snapshot from the start of the request, so
    // after acquiring the lock re-read the session: another concurrent first
    // call may already have written this server's upstream session.
    let lock = {
        let mut locks = state.upstream_init_locks.lock();
        locks
            .entry(server.id)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _init_guard = lock.lock().await;
    if is_stdio {
        return state
            .stdio
            .initialize_upstream(server)
            .await
            .map(|_| format!("stdio:{}", server.id));
    }
    if let Some(fresh) = state.sessions.get(session_id).await {
        if let Some(sid) = fresh.upstreams.get(&server.id.to_string()) {
            return Some(sid.clone());
        }
    }

    let upstream_sid = {
        match state.upstream.initialize(server).await {
            Some(sid) => {
                let note = serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                    "params": {},
                });
                let _ = state
                    .upstream
                    .send_notification(server, &note, Some(sid.as_str()).filter(|s| !s.is_empty()))
                    .await;
                Some(sid)
            }
            None => None,
        }
    };
    if let Some(sid) = &upstream_sid {
        state
            .sessions
            .set_upstream_session(session_id, server.id, sid)
            .await;
    }
    upstream_sid
}

/// Scan a request or response payload with same-team DLP and guardrail rules.
/// Returns Err((code, message)) when blocked; otherwise the possibly redacted
/// payload.
fn scan_payload_for_team(
    state: &GatewayState,
    payload: &Value,
    auth: &AuthContext,
    direction: ScanDirection,
    skip_dlp: bool,
) -> Result<Value, (i32, &'static str)> {
    let mut value = payload.clone();
    if !skip_dlp {
        let dlp_rules: Vec<_> = state
            .dlp_rules
            .read()
            .iter()
            .filter(|r| r.team_id == auth.team_id)
            .cloned()
            .collect();
        if !dlp_rules.is_empty() {
            let scan = match direction {
                ScanDirection::Request => dlp::scan_request(&value, &dlp_rules, None),
                ScanDirection::Response => dlp::scan_response(&value, &dlp_rules, None),
            };
            if scan.blocked {
                return Err((MCP_DLP_BLOCKED, "DLP blocked"));
            }
            if scan.modified {
                value = scan.modified_data;
            }
        }
    }

    let guardrail_rules: Vec<_> = state
        .guardrail_rules
        .read()
        .iter()
        .filter(|r| r.team_id == auth.team_id)
        .cloned()
        .collect();
    if !guardrail_rules.is_empty() {
        let scan = match direction {
            ScanDirection::Request => guardrails::scan_request(&value, &guardrail_rules),
            ScanDirection::Response => guardrails::scan_response(&value, &guardrail_rules),
        };
        if scan.blocked {
            return Err((MCP_GUARDRAIL_BLOCKED, "Guardrail blocked"));
        }
        if scan.modified {
            value = scan.modified_data;
        }
    }
    Ok(value)
}

#[derive(Clone, Copy)]
enum ScanDirection {
    Request,
    Response,
}

/// Handle a call (tools/call, resources/read, prompts/get) — route by namespace.
///
/// `session` was fetched (and its TTL slid) in the request batch; `rl` is the
/// already-incremented rate-limit count paired with the configured limit.
#[allow(clippy::too_many_arguments)]
async fn handle_call(
    state: &GatewayState,
    session_id: &str,
    msg_id: &Value,
    params: &Value,
    auth: &AuthContext,
    kind: &str,
    session: &SessionData,
    rl: Option<(i64, i64)>,
    client_ip: &str,
) -> Response {
    // Derive the JSON-RPC method from the call kind for event logging.
    let method = match kind {
        "resource" => "resources/read",
        "prompt" => "prompts/get",
        _ => "tools/call",
    };
    let name = params
        .get("name")
        .or_else(|| params.get("uri"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    // Compute request payload size for event logging.
    let bytes_in = serde_json::to_string(params).map(|s| s.len() as u64).ok();

    // Handle meta-tools. They are gateway-local, but still subject to the
    // same policy, scope, approval and budget evaluation as upstream tools
    // (`mcp.server = "gateway"`).
    if kind == "tool" && is_meta_tool(name) {
        let meta_req_id = EventLogger::generate_request_id();
        let policy_engine = state.policy_engine.read().clone();
        let config = state.config();
        let canonical_meta = normalize_meta_tool(name).unwrap_or(name);
        let meta_tool_name = split_namespace(canonical_meta)
            .map(|(_, o)| o)
            .unwrap_or(canonical_meta);
        let target = Target::McpTool {
            server: "gateway",
            tool: meta_tool_name,
        };
        let annotations = meta_tool_definitions()
            .into_iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some(canonical_meta))
            .and_then(|t| t.get("annotations").cloned());
        let budget_fields = match config.as_deref() {
            Some(c) => {
                let scope = policy_engine.scope_for(auth, &target);
                governance::budget_fields(state, c, &policy_engine, auth, &scope).await
            }
            None => Vec::new(),
        };
        let check = check_tool_call(
            "tools/call",
            name,
            "gateway",
            auth,
            params.get("arguments"),
            client_ip,
            &policy_engine,
            CallExtras {
                annotations: annotations.as_ref(),
                fields: &budget_fields,
            },
        );
        let pr = &check.policy;
        if pr.denied() {
            state.metrics.inc_policy_denied();
            state.alerter.record_event("policy_denied");
            log_event(
                state,
                &meta_req_id,
                session_id,
                auth,
                None,
                "tools/call",
                name,
                "tool",
                "deny",
                "policy_denied",
                &format!("Policy denied: {}", pr.rule_name),
                None,
                bytes_in,
                None,
            );
            return error_response(
                msg_id,
                MCP_POLICY_DENIED,
                &format!("Policy denied: {}", pr.rule_name),
                StatusCode::OK,
            );
        }
        let mut forward_params = params.clone();
        let presented = governance::presented_approval(params);
        governance::strip_approval_meta(&mut forward_params);
        let mut extra = EventExtra::default();
        let proceed = match enforce_call_gate(
            state,
            config.as_deref(),
            &meta_req_id,
            session_id,
            msg_id,
            auth,
            None,
            "tools/call",
            name,
            "tool",
            bytes_in,
            target,
            &check,
            forward_params.get("arguments"),
            presented,
            &mut extra,
        )
        .await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        let body = handle_meta_tool_call(state, msg_id, &forward_params, auth, client_ip).await;
        governance::settle(state, &proceed.lines, &body).await;
        let bytes_out = serde_json::to_string(&body).map(|s| s.len() as u64).ok();
        log_event_with(
            state,
            &meta_req_id,
            session_id,
            auth,
            None,
            "tools/call",
            name,
            "tool",
            "allow",
            "ok",
            "",
            None,
            bytes_in,
            bytes_out,
            &extra,
        );
        return (StatusCode::OK, axum::Json(body)).into_response();
    }

    // Determine namespace and original name.
    let (namespace, original_name) = if kind == "resource" {
        let (ns, orig) = unwrap_resource_uri(name);
        match ns {
            Some(n) => (n, orig),
            None => {
                // Fall back to the tool/prompt namespace separator.
                match split_namespace(name) {
                    Some((n, o)) => (n.to_string(), o.to_string()),
                    None => {
                        return error_response(
                            msg_id,
                            JSONRPC_METHOD_NOT_FOUND,
                            "Missing namespace in resource URI",
                            StatusCode::OK,
                        )
                    }
                }
            }
        }
    } else {
        match split_namespace(name) {
            Some((n, o)) => (n.to_string(), o.to_string()),
            None => {
                return error_response(
                    msg_id,
                    JSONRPC_METHOD_NOT_FOUND,
                    &format!("Missing namespace prefix in {kind} name"),
                    StatusCode::OK,
                )
            }
        }
    };

    // Handle skill namespace — render locally.
    if namespace == "skill" && kind == "prompt" {
        // Virtual skills are gateway-local, but they are still prompts and
        // must not bypass prompt policy, scope, approval or budget enforcement.
        let skill_req_id = EventLogger::generate_request_id();
        let policy_engine = state.policy_engine.read().clone();
        let config = state.config();
        let target = Target::McpPrompt {
            server: "skill",
            name: &original_name,
        };
        let budget_fields = match config.as_deref() {
            Some(c) => {
                let scope = policy_engine.scope_for(auth, &target);
                governance::budget_fields(state, c, &policy_engine, auth, &scope).await
            }
            None => Vec::new(),
        };
        let check = check_prompt_call(
            "prompts/get",
            name,
            "skill",
            auth,
            client_ip,
            &policy_engine,
            CallExtras {
                annotations: None,
                fields: &budget_fields,
            },
        );
        let pr = &check.policy;
        if pr.denied() {
            state.metrics.inc_policy_denied();
            state.alerter.record_event("policy_denied");
            log_event(
                state,
                &skill_req_id,
                session_id,
                auth,
                None,
                "prompts/get",
                name,
                "prompt",
                "deny",
                "policy_denied",
                &format!("Policy denied: {}", pr.rule_name),
                None,
                bytes_in,
                None,
            );
            return error_response(
                msg_id,
                MCP_POLICY_DENIED,
                &format!("Policy denied: {}", pr.rule_name),
                StatusCode::OK,
            );
        }
        let mut forward_params = params.clone();
        let presented = governance::presented_approval(params);
        governance::strip_approval_meta(&mut forward_params);
        let mut extra = EventExtra::default();
        let proceed = match enforce_call_gate(
            state,
            config.as_deref(),
            &skill_req_id,
            session_id,
            msg_id,
            auth,
            None,
            "prompts/get",
            name,
            "prompt",
            bytes_in,
            target,
            &check,
            forward_params.get("arguments"),
            presented,
            &mut extra,
        )
        .await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        if let Some(skill) = state.skills.get_skill_by_name(&original_name, auth) {
            if skill.published_version_id.is_none() {
                governance::refund(state, &proceed.lines).await;
                return error_response(
                    msg_id,
                    JSONRPC_METHOD_NOT_FOUND,
                    &format!("Skill not published: {original_name}"),
                    StatusCode::OK,
                );
            }
            let mut rendered = SkillsRegistry::render_skill_prompt(&skill);
            rendered["id"] = msg_id.clone();
            governance::settle(state, &proceed.lines, &rendered).await;
            let bytes_out = serde_json::to_string(&rendered)
                .map(|s| s.len() as u64)
                .ok();
            log_event_with(
                state,
                &skill_req_id,
                session_id,
                auth,
                None,
                "prompts/get",
                name,
                "prompt",
                "allow",
                "ok",
                "",
                None,
                bytes_in,
                bytes_out,
                &extra,
            );
            return (StatusCode::OK, axum::Json(rendered)).into_response();
        }
        governance::refund(state, &proceed.lines).await;
        return error_response(
            msg_id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Unknown skill: {original_name}"),
            StatusCode::OK,
        );
    }

    // Find server.
    let server = match state.server_by_namespace(&namespace, auth.team_id) {
        Some(s) => s,
        None => {
            return error_response(
                msg_id,
                JSONRPC_METHOD_NOT_FOUND,
                &format!("Unknown namespace: {namespace}"),
                StatusCode::OK,
            )
        }
    };

    // Call-time scope + policy evaluation.
    let policy_engine = state.policy_engine.read().clone();
    let config = state.config();
    let call_args = if kind == "tool" {
        params.get("arguments")
    } else {
        None
    };
    let target = match kind {
        "tool" => Target::McpTool {
            server: &namespace,
            tool: &original_name,
        },
        "resource" => Target::McpResource {
            server: &namespace,
            uri: &original_name,
        },
        _ => Target::McpPrompt {
            server: &namespace,
            name: &original_name,
        },
    };
    let annotations = if kind == "tool" {
        state.catalog_store.get(server.id).await.and_then(|c| {
            c.tools
                .iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(original_name.as_str()))
                .and_then(|t| t.get("annotations").cloned())
        })
    } else {
        None
    };
    let budget_fields = match config.as_deref() {
        Some(c) => {
            let scope = policy_engine.scope_for(auth, &target);
            governance::budget_fields(state, c, &policy_engine, auth, &scope).await
        }
        None => Vec::new(),
    };
    let extras = CallExtras {
        annotations: annotations.as_ref(),
        fields: &budget_fields,
    };
    let check = if kind == "tool" {
        check_tool_call(
            "tools/call",
            name,
            &namespace,
            auth,
            call_args,
            client_ip,
            &policy_engine,
            extras,
        )
    } else if kind == "resource" {
        check_resource_call(
            "resources/read",
            &original_name,
            &namespace,
            auth,
            client_ip,
            &policy_engine,
            extras,
        )
    } else {
        check_prompt_call(
            "prompts/get",
            name,
            &namespace,
            auth,
            client_ip,
            &policy_engine,
            extras,
        )
    };
    let pr = check.policy.clone();

    let req_id = EventLogger::generate_request_id();

    if pr.denied() {
        state.metrics.inc_policy_denied();
        state.alerter.record_event("policy_denied");
        log_event(
            state,
            &req_id,
            session_id,
            auth,
            Some(server.id),
            method,
            name,
            kind,
            "deny",
            "policy_denied",
            &format!("Policy denied: {}", pr.rule_name),
            None,
            bytes_in,
            None,
        );
        return error_response(
            msg_id,
            MCP_POLICY_DENIED,
            &format!("Policy denied: {}", pr.rule_name),
            StatusCode::OK,
        );
    }

    // Rate limiting — the counter was incremented in the request batch;
    // enforce the result here. `rl` is None when no quota is configured or
    // when the backend is unavailable in fail-open mode. In fail-closed mode a
    // missing backend count is converted into an always-over-quota decision.
    if !pr.skip_ratelimit {
        if let Some((count, max_rpm)) = rl {
            if count > max_rpm {
                state.metrics.inc_rate_limited();
                state.alerter.record_event("rate_limited");
                log_event(
                    state,
                    &req_id,
                    session_id,
                    auth,
                    Some(server.id),
                    method,
                    name,
                    kind,
                    "rate_limited",
                    "rate_limited",
                    &format!("Rate limit exceeded for {name}"),
                    None,
                    bytes_in,
                    None,
                );
                return error_response(
                    msg_id,
                    MCP_RATE_LIMITED,
                    &format!("Rate limit exceeded for {name}"),
                    StatusCode::TOO_MANY_REQUESTS,
                );
            }
        }
    }

    // DLP request scanning.
    let mut extra = EventExtra::default();
    let mut forward_params = params.clone();
    if !pr.skip_dlp {
        let dlp_rules: Vec<_> = state
            .dlp_rules
            .read()
            .iter()
            .filter(|r| r.team_id == auth.team_id)
            .cloned()
            .collect();
        if !dlp_rules.is_empty() {
            let scan_result = dlp::scan_request(&forward_params, &dlp_rules, None);
            extra.add_dlp(&scan_result.hits);
            if scan_result.blocked {
                state.metrics.inc_dlp_blocked();
                state.alerter.record_event("dlp_blocked");
                log_event_with(
                    state,
                    &req_id,
                    session_id,
                    auth,
                    Some(server.id),
                    method,
                    name,
                    kind,
                    "dlp_blocked",
                    "dlp_blocked",
                    "DLP blocked in request",
                    None,
                    bytes_in,
                    None,
                    &extra,
                );
                return error_response(
                    msg_id,
                    MCP_DLP_BLOCKED,
                    "DLP blocked in request",
                    StatusCode::OK,
                );
            }
            if scan_result.modified {
                forward_params = scan_result.modified_data;
            }
        }
    }

    // Guardrail request scanning.
    {
        let gr_rules: Vec<_> = state
            .guardrail_rules
            .read()
            .iter()
            .filter(|r| r.team_id == auth.team_id)
            .cloned()
            .collect();
        if !gr_rules.is_empty() {
            let scan_result = guardrails::scan_request(&forward_params, &gr_rules);
            extra.add_guardrail(&scan_result.hits);
            if scan_result.blocked {
                state.metrics.inc_guardrail_blocked();
                state.alerter.record_event("guardrail_blocked");
                log_event_with(
                    state,
                    &req_id,
                    session_id,
                    auth,
                    Some(server.id),
                    method,
                    name,
                    kind,
                    "guardrail_blocked",
                    "guardrail_blocked",
                    "Guardrail blocked in request",
                    None,
                    bytes_in,
                    None,
                    &extra,
                );
                return error_response(
                    msg_id,
                    MCP_GUARDRAIL_BLOCKED,
                    "Guardrail blocked in request",
                    StatusCode::OK,
                );
            }
            if scan_result.modified {
                forward_params = scan_result.modified_data;
            }
        }
    }

    // Scope, approval and budget (shared with the HTTP plane).
    let presented = governance::presented_approval(params);
    governance::strip_approval_meta(&mut forward_params);
    let proceed = match enforce_call_gate(
        state,
        config.as_deref(),
        &req_id,
        session_id,
        msg_id,
        auth,
        Some(server.id),
        method,
        name,
        kind,
        bytes_in,
        target,
        &check,
        forward_params.get("arguments"),
        presented,
        &mut extra,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    // Strip prefix from params.
    if let Some(obj) = forward_params.as_object_mut() {
        if obj.contains_key("name") {
            obj.insert("name".into(), Value::String(original_name.clone()));
        }
        if obj.contains_key("uri") {
            obj.insert("uri".into(), Value::String(original_name.clone()));
        }
    }

    let upstream_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": if kind == "tool" { "tools/call" } else if kind == "resource" { "resources/read" } else { "prompts/get" },
        "params": forward_params,
    });

    // Concurrent request limiting. Acquire before lazy upstream initialization
    // so excess concurrent requests cannot still fan out to upstream servers.
    let concurrent_limit = config
        .as_ref()
        .map(|c| c.concurrent_limit as i64)
        .unwrap_or(0);
    let slot_acquisition = state
        .rate_limiter
        .acquire_concurrent_slot(auth.identity_id, Some(concurrent_limit))
        .await;
    if !slot_acquisition.allowed {
        governance::refund(state, &proceed.lines).await;
        log_event_with(
            state,
            &req_id,
            session_id,
            auth,
            Some(server.id),
            method,
            name,
            kind,
            "rate_limited",
            "concurrent_limit",
            "Concurrent request limit exceeded",
            None,
            bytes_in,
            None,
            &extra,
        );
        return error_response(
            msg_id,
            MCP_RATE_LIMITED,
            "Concurrent request limit exceeded",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }

    let _concurrent_guard = ConcurrentSlotGuard {
        limiter: state.rate_limiter.clone(),
        identity_id: auth.identity_id,
        acquired: slot_acquisition.acquired,
    };

    // Get or lazily initialize the upstream session only after a concurrency
    // slot has been granted.
    let upstream_sid = ensure_upstream_session(state, session_id, &server, session).await;

    let t0 = std::time::Instant::now();
    let upstream_resp = if server.transport_type == "stdio" {
        state.stdio.send_request(&server, &upstream_body).await
    } else {
        // Some("") marks an initialized stateless upstream — send no header.
        let sid = upstream_sid.as_deref().filter(|s| !s.is_empty());
        let extra_headers = config
            .as_deref()
            .map(|c| governance::upstream_headers(c, &server, auth))
            .unwrap_or_default();
        let r = state
            .upstream
            .send_request_with(&server, &upstream_body, sid, &extra_headers)
            .await;
        (r.status, r.body)
    };
    let latency_ms = t0.elapsed().as_millis() as u64;
    if kind == "tool" {
        state.metrics.observe_latency(latency_ms);
    }

    let (status, body) = upstream_resp;
    if kind == "tool" {
        state.metrics.inc_tools_called();
    }

    // DLP response scanning.
    let mut body = body;
    if !pr.skip_dlp {
        let dlp_rules: Vec<_> = state
            .dlp_rules
            .read()
            .iter()
            .filter(|r| r.team_id == auth.team_id)
            .cloned()
            .collect();
        if !dlp_rules.is_empty() && body.as_object().is_some() {
            let scan_result = dlp::scan_response(&body, &dlp_rules, None);
            extra.add_dlp(&scan_result.hits);
            if scan_result.blocked {
                state.metrics.inc_dlp_blocked();
                state.alerter.record_event("dlp_blocked");
                log_event_with(
                    state,
                    &req_id,
                    session_id,
                    auth,
                    Some(server.id),
                    method,
                    name,
                    kind,
                    "dlp_blocked",
                    "dlp_blocked_response",
                    "DLP blocked in response",
                    Some(latency_ms),
                    bytes_in,
                    None,
                    &extra,
                );
                return error_response(
                    msg_id,
                    MCP_DLP_BLOCKED,
                    "DLP blocked in response",
                    StatusCode::OK,
                );
            }
            if scan_result.modified {
                body = scan_result.modified_data;
            }
        }
    }

    // Guardrail response scanning.
    {
        let gr_rules: Vec<_> = state
            .guardrail_rules
            .read()
            .iter()
            .filter(|r| r.team_id == auth.team_id)
            .cloned()
            .collect();
        if !gr_rules.is_empty() && body.as_object().is_some() {
            let scan_result = guardrails::scan_response(&body, &gr_rules);
            extra.add_guardrail(&scan_result.hits);
            if scan_result.blocked {
                state.metrics.inc_guardrail_blocked();
                state.alerter.record_event("guardrail_blocked");
                log_event_with(
                    state,
                    &req_id,
                    session_id,
                    auth,
                    Some(server.id),
                    method,
                    name,
                    kind,
                    "guardrail_blocked",
                    "guardrail_blocked_response",
                    "Guardrail blocked in response",
                    Some(latency_ms),
                    bytes_in,
                    None,
                    &extra,
                );
                return error_response(
                    msg_id,
                    MCP_GUARDRAIL_BLOCKED,
                    "Guardrail blocked in response",
                    StatusCode::OK,
                );
            }
            if scan_result.modified {
                body = scan_result.modified_data;
            }
        }
    }

    governance::settle(state, &proceed.lines, &body).await;

    // Log the event.
    let action = if status == 200 {
        "ok"
    } else {
        "upstream_error"
    };
    let bytes_out = serde_json::to_string(&body).map(|s| s.len() as u64).ok();
    log_event_with(
        state,
        &req_id,
        session_id,
        auth,
        Some(server.id),
        method,
        name,
        kind,
        "allow",
        action,
        "",
        Some(latency_ms),
        bytes_in,
        bytes_out,
        &extra,
    );

    if status >= 500 {
        state.metrics.inc_upstream_errors();
    }

    // Return response with original id.
    let mut resp_body = body;
    if let Some(obj) = resp_body.as_object_mut() {
        obj.insert("id".into(), msg_id.clone());
        obj.insert("jsonrpc".into(), Value::String("2.0".into()));
    }
    let _transport_status = status;
    (StatusCode::OK, axum::Json(resp_body)).into_response()
}

#[allow(clippy::too_many_arguments, clippy::result_large_err)]
async fn enforce_call_gate(
    state: &GatewayState,
    config: Option<&ConfigBundle>,
    req_id: &str,
    session_id: &str,
    msg_id: &Value,
    auth: &AuthContext,
    server_id: Option<i64>,
    method: &str,
    name: &str,
    kind: &str,
    bytes_in: Option<u64>,
    target: Target<'_>,
    check: &CallCheck,
    args: Option<&Value>,
    presented: Option<String>,
    extra: &mut EventExtra,
) -> Result<Proceed, Response> {
    let outcome = governance::gate_call(state, config, auth, target, check, args, presented).await;
    if config.is_some() {
        extra.decision = Some(outcome.label());
    }
    match outcome {
        GateOutcome::Proceed(proceed) => {
            extra.scope = proceed.scope.as_ref().map(|m| m.scope.clone());
            extra.approval_id = proceed.approval_id.clone();
            extra.budget = governance::budget_summary(&proceed);
            Ok(proceed)
        }
        other => {
            extra.decision = Some(other.label());
            let (code, message, data) = governance::outcome_error(&other);
            if let GateOutcome::Pending { id, .. } = &other {
                extra.approval_id = Some(id.clone());
            } else {
                state.metrics.inc_policy_denied();
                state.alerter.record_event("policy_denied");
            }
            extra.scope = check.scope.matched().map(|m| m.scope.clone());
            let (action, status) = match &other {
                GateOutcome::Pending { .. } => (
                    "approval_pending".to_string(),
                    "approval_required".to_string(),
                ),
                GateOutcome::Denied(d) => ("deny".to_string(), d.code().to_string()),
                GateOutcome::Proceed(_) => unreachable!(),
            };
            log_event_with(
                state, req_id, session_id, auth, server_id, method, name, kind, &action, &status,
                &message, None, bytes_in, None, extra,
            );
            Err(error_response_with_data(
                msg_id,
                code,
                &message,
                data,
                StatusCode::OK,
            ))
        }
    }
}

/// Handle meta-tool calls.
async fn handle_meta_tool_call(
    state: &GatewayState,
    msg_id: &Value,
    params: &Value,
    auth: &AuthContext,
    client_ip: &str,
) -> Value {
    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or(Value::Object(Default::default()));
    let servers = state.team_servers(auth.team_id);

    // Gather catalogs for all visible servers.
    let discovery_mode = state.discovery_mode(auth.team_id);
    let visible = visible_servers(&servers, discovery_mode);
    let mut catalogs = Vec::new();
    for server in &visible {
        if let Some(catalog) = state.catalog_store.get(server.id).await {
            catalogs.push((server.id, catalog));
        }
    }

    let result = execute_meta_tool(name, &args, &servers, &catalogs);
    let policy_engine = state.policy_engine.read().clone();
    let result = filter_meta_tool_result(result, auth, client_ip, &policy_engine);
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": result,
    })
}

/// Meta-tools aggregate catalog entries after namespace prefixing. Filter the
/// aggregate output so expressions written against public namespaced tool
/// names (`jira--write`, canonically `jira__write`) behave exactly as they do
/// in `tools/list` and cannot be bypassed through search/describe/list.
fn filter_meta_tool_result(
    mut result: Value,
    auth: &AuthContext,
    client_ip: &str,
    engine: &PolicyEngine,
) -> Value {
    fn allowed_tool(
        tool: &Value,
        auth: &AuthContext,
        client_ip: &str,
        engine: &PolicyEngine,
    ) -> bool {
        let Some(name) = tool.get("name").and_then(|v| v.as_str()) else {
            return false;
        };
        let Some((namespace, _)) = split_namespace(name) else {
            return false;
        };
        !filter_tool_list(
            std::slice::from_ref(tool),
            namespace,
            auth,
            client_ip,
            engine,
        )
        .is_empty()
    }

    if let Some(tools) = result.get_mut("tools").and_then(|v| v.as_array_mut()) {
        tools.retain(|tool| allowed_tool(tool, auth, client_ip, engine));
    }
    if result.get("tool").is_some() {
        let tool = result.get("tool").cloned().unwrap_or(Value::Null);
        if !allowed_tool(&tool, auth, client_ip, engine) {
            result = serde_json::json!({"error": "Tool not found"});
        }
    }
    result
}

/// Handle resources/subscribe — track subscription in session.
async fn handle_resource_subscribe(
    _state: &GatewayState,
    msg_id: &Value,
    _params: &Value,
    _auth: &AuthContext,
) -> Response {
    // In v1 we accept the subscription and acknowledge. Resource update
    // notifications are emitted when the catalog worker detects changes.
    success_response(msg_id, serde_json::json!({}))
}

/// Handle resources/unsubscribe.
async fn handle_resource_unsubscribe(
    _state: &GatewayState,
    msg_id: &Value,
    _params: &Value,
    _auth: &AuthContext,
) -> Response {
    success_response(msg_id, serde_json::json!({}))
}

/// Handle completion/complete through the same control pipeline as normal
/// calls: tenant/policy checks, rate limiting, concurrency slots, DLP and
/// guardrail scanning, lazy upstream initialization, and response scanning.
async fn handle_completion(
    state: &GatewayState,
    session_id: &str,
    msg_id: &Value,
    params: &Value,
    auth: &AuthContext,
    session: &SessionData,
    client_ip: &str,
) -> Response {
    let req_id = EventLogger::generate_request_id();
    let bytes_in = serde_json::to_string(params).map(|s| s.len() as u64).ok();

    let Some(ref_obj) = params.get("ref") else {
        return error_response(
            msg_id,
            JSONRPC_INVALID_REQUEST,
            "Missing ref",
            StatusCode::OK,
        );
    };
    let ref_type = ref_obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let ref_name = ref_obj
        .get("name")
        .or_else(|| ref_obj.get("uri"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let (namespace, original, kind) = if ref_type == "ref/resource" {
        let (ns, orig) = unwrap_resource_uri(ref_name);
        match ns {
            Some(ns) => (ns, orig, "resource"),
            None => {
                return error_response(
                    msg_id,
                    JSONRPC_METHOD_NOT_FOUND,
                    "Missing namespace in completion resource ref",
                    StatusCode::OK,
                )
            }
        }
    } else if ref_type == "ref/prompt" {
        match split_namespace(ref_name) {
            Some((ns, orig)) => (ns.to_string(), orig.to_string(), "prompt"),
            None => {
                return error_response(
                    msg_id,
                    JSONRPC_METHOD_NOT_FOUND,
                    "Missing namespace in completion prompt ref",
                    StatusCode::OK,
                )
            }
        }
    } else {
        return error_response(
            msg_id,
            JSONRPC_INVALID_REQUEST,
            "Unsupported completion ref type",
            StatusCode::OK,
        );
    };

    let server = match state.server_by_namespace(&namespace, auth.team_id) {
        Some(s) => s,
        None => {
            return error_response(
                msg_id,
                JSONRPC_METHOD_NOT_FOUND,
                &format!("Unknown namespace: {namespace}"),
                StatusCode::OK,
            )
        }
    };

    let policy_engine = state.policy_engine.read().clone();
    let config = state.config();
    let target = if kind == "resource" {
        Target::McpResource {
            server: &namespace,
            uri: &original,
        }
    } else {
        Target::McpPrompt {
            server: &namespace,
            name: &original,
        }
    };
    let budget_fields = match config.as_deref() {
        Some(c) => {
            let scope = policy_engine.scope_for(auth, &target);
            governance::budget_fields(state, c, &policy_engine, auth, &scope).await
        }
        None => Vec::new(),
    };
    let extras = CallExtras {
        annotations: None,
        fields: &budget_fields,
    };
    let check = if kind == "resource" {
        check_resource_call(
            "completion/complete",
            &original,
            &namespace,
            auth,
            client_ip,
            &policy_engine,
            extras,
        )
    } else {
        check_prompt_call(
            "completion/complete",
            ref_name,
            &namespace,
            auth,
            client_ip,
            &policy_engine,
            extras,
        )
    };
    let pr = &check.policy;
    if pr.denied() {
        state.metrics.inc_policy_denied();
        state.alerter.record_event("policy_denied");
        log_event(
            state,
            &req_id,
            session_id,
            auth,
            Some(server.id),
            "completion/complete",
            ref_name,
            kind,
            "deny",
            "policy_denied",
            &format!("Policy denied: {}", pr.rule_name),
            None,
            bytes_in,
            None,
        );
        return error_response(
            msg_id,
            MCP_POLICY_DENIED,
            &format!("Policy denied: {}", pr.rule_name),
            StatusCode::OK,
        );
    }

    // Completion was not part of the legacy per-tool batch key, so enforce a
    // direct fixed-window check here using the same team quota.
    if !pr.skip_ratelimit {
        if let Some(c) = config.as_deref() {
            let max_rpm = get_team_rpm(&c.team_rpm_overrides, auth.team_id, c.default_rpm as i64);
            let decision = state
                .rate_limiter
                .check_rate_limit(auth.identity_id, &format!("completion:{ref_name}"), max_rpm)
                .await;
            if !decision.allowed {
                state.metrics.inc_rate_limited();
                state.alerter.record_event("rate_limited");
                log_event(
                    state,
                    &req_id,
                    session_id,
                    auth,
                    Some(server.id),
                    "completion/complete",
                    ref_name,
                    kind,
                    "rate_limited",
                    "rate_limited",
                    "Rate limit exceeded",
                    None,
                    bytes_in,
                    None,
                );
                return error_response(
                    msg_id,
                    MCP_RATE_LIMITED,
                    "Rate limit exceeded",
                    StatusCode::TOO_MANY_REQUESTS,
                );
            }
        }
    }

    // Scan the completion request, including argument name/value/context.
    let forward_params =
        match scan_payload_for_team(state, params, auth, ScanDirection::Request, pr.skip_dlp) {
            Ok(v) => v,
            Err((code, message)) => {
                if code == MCP_DLP_BLOCKED {
                    state.metrics.inc_dlp_blocked();
                } else {
                    state.metrics.inc_guardrail_blocked();
                }
                log_event(
                    state,
                    &req_id,
                    session_id,
                    auth,
                    Some(server.id),
                    "completion/complete",
                    ref_name,
                    kind,
                    "blocked",
                    "scan_blocked",
                    message,
                    None,
                    bytes_in,
                    None,
                );
                return error_response(msg_id, code, message, StatusCode::OK);
            }
        };

    // Scope, approval and budget (shared with normal MCP calls).
    let mut forward_params = forward_params;
    let presented = governance::presented_approval(params);
    governance::strip_approval_meta(&mut forward_params);
    let gate_args = serde_json::json!({
        "method": "completion/complete",
        "params": forward_params,
    });
    let mut extra = EventExtra::default();
    let proceed = match enforce_call_gate(
        state,
        config.as_deref(),
        &req_id,
        session_id,
        msg_id,
        auth,
        Some(server.id),
        "completion/complete",
        ref_name,
        kind,
        bytes_in,
        target,
        &check,
        Some(&gate_args),
        presented,
        &mut extra,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    // Strip gateway namespace/wrapping before forwarding.
    if let Some(ref_mut) = forward_params
        .get_mut("ref")
        .and_then(|v| v.as_object_mut())
    {
        if ref_mut.contains_key("name") {
            ref_mut.insert("name".into(), Value::String(original.clone()));
        }
        if ref_mut.contains_key("uri") {
            ref_mut.insert("uri".into(), Value::String(original.clone()));
        }
    }

    let upstream_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "completion/complete",
        "params": forward_params,
    });
    let concurrent_limit = config
        .as_ref()
        .map(|c| c.concurrent_limit as i64)
        .unwrap_or(0);
    let slot_acquisition = state
        .rate_limiter
        .acquire_concurrent_slot(auth.identity_id, Some(concurrent_limit))
        .await;
    if !slot_acquisition.allowed {
        governance::refund(state, &proceed.lines).await;
        log_event_with(
            state,
            &req_id,
            session_id,
            auth,
            Some(server.id),
            "completion/complete",
            ref_name,
            kind,
            "rate_limited",
            "concurrent_limit",
            "Concurrent request limit exceeded",
            None,
            bytes_in,
            None,
            &extra,
        );
        return error_response(
            msg_id,
            MCP_RATE_LIMITED,
            "Concurrent request limit exceeded",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let _concurrent_guard = ConcurrentSlotGuard {
        limiter: state.rate_limiter.clone(),
        identity_id: auth.identity_id,
        acquired: slot_acquisition.acquired,
    };
    let upstream_sid = ensure_upstream_session(state, session_id, &server, session).await;

    let t0 = std::time::Instant::now();
    let (status, body) = if server.transport_type == "stdio" {
        state.stdio.send_request(&server, &upstream_body).await
    } else {
        let sid = upstream_sid.as_deref().filter(|s| !s.is_empty());
        let extra_headers = config
            .as_deref()
            .map(|c| governance::upstream_headers(c, &server, auth))
            .unwrap_or_default();
        let r = state
            .upstream
            .send_request_with(&server, &upstream_body, sid, &extra_headers)
            .await;
        (r.status, r.body)
    };
    let latency_ms = t0.elapsed().as_millis() as u64;

    let body = match scan_payload_for_team(state, &body, auth, ScanDirection::Response, pr.skip_dlp)
    {
        Ok(v) => v,
        Err((code, message)) => {
            governance::settle(state, &proceed.lines, &body).await;
            if code == MCP_DLP_BLOCKED {
                state.metrics.inc_dlp_blocked();
            } else {
                state.metrics.inc_guardrail_blocked();
            }
            log_event_with(
                state,
                &req_id,
                session_id,
                auth,
                Some(server.id),
                "completion/complete",
                ref_name,
                kind,
                "blocked",
                "scan_blocked_response",
                message,
                Some(latency_ms),
                bytes_in,
                None,
                &extra,
            );
            return error_response(msg_id, code, message, StatusCode::OK);
        }
    };

    governance::settle(state, &proceed.lines, &body).await;

    let bytes_out = serde_json::to_string(&body).map(|s| s.len() as u64).ok();
    log_event_with(
        state,
        &req_id,
        session_id,
        auth,
        Some(server.id),
        "completion/complete",
        ref_name,
        kind,
        "allow",
        if status == 200 {
            "ok"
        } else {
            "upstream_error"
        },
        "",
        Some(latency_ms),
        bytes_in,
        bytes_out,
        &extra,
    );

    let mut body = body;
    if let Some(obj) = body.as_object_mut() {
        obj.insert("id".into(), msg_id.clone());
        obj.insert("jsonrpc".into(), Value::String("2.0".into()));
    }
    (StatusCode::OK, axum::Json(body)).into_response()
}

/// Handle a client notification (no response expected).
///
/// `session` is the payload already fetched in the request batch; upstream
/// session ids come from its `upstreams` map (no extra Valkey reads).
async fn handle_notification(
    state: &GatewayState,
    session_id: &str,
    method: &str,
    params: &Value,
    auth: &AuthContext,
    session: Option<&SessionData>,
) {
    if method == "notifications/cancelled" {
        // Cancellation — in-flight tracking is per-request, so we log it.
        tracing::debug!("Cancellation notification for session {session_id}: {params}");
        return;
    }

    let upstream_sid = |server_id: i64| -> Option<String> {
        session.and_then(|d| d.upstreams.get(&server_id.to_string()).cloned())
    };

    if method == "notifications/initialized" {
        // Fan-out to upstream servers that already have a session. Servers
        // without one get initialized (and notified) lazily on first call.
        let servers = state.team_servers(auth.team_id);
        for server in &servers {
            let Some(sid) = upstream_sid(server.id) else {
                continue;
            };
            let notification = serde_json::json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
            });
            if server.transport_type == "stdio" {
                let _ = state.stdio.send_notification(server, &notification).await;
            } else {
                let _ = state
                    .upstream
                    .send_notification(server, &notification, Some(&sid))
                    .await;
            }
        }
        return;
    }

    // Forward other notifications to all upstream servers.
    let servers = state.team_servers(auth.team_id);
    for server in &servers {
        let sid = upstream_sid(server.id);
        let notification = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        if server.transport_type == "stdio" {
            let _ = state.stdio.send_notification(server, &notification).await;
        } else {
            let _ = state
                .upstream
                .send_notification(server, &notification, sid.as_deref())
                .await;
        }
    }
}

/// Log an event.
#[allow(clippy::too_many_arguments)]
fn log_event(
    state: &GatewayState,
    req_id: &str,
    session_id: &str,
    auth: &AuthContext,
    server_id: Option<i64>,
    method: &str,
    name: &str,
    kind: &str,
    action: &str,
    status: &str,
    error: &str,
    latency_ms: Option<u64>,
    bytes_in: Option<u64>,
    bytes_out: Option<u64>,
) {
    log_event_with(
        state,
        req_id,
        session_id,
        auth,
        server_id,
        method,
        name,
        kind,
        action,
        status,
        error,
        latency_ms,
        bytes_in,
        bytes_out,
        &EventExtra::default(),
    );
}

#[allow(clippy::too_many_arguments)]
fn log_event_with(
    state: &GatewayState,
    req_id: &str,
    session_id: &str,
    auth: &AuthContext,
    server_id: Option<i64>,
    method: &str,
    name: &str,
    kind: &str,
    action: &str,
    status: &str,
    error: &str,
    latency_ms: Option<u64>,
    bytes_in: Option<u64>,
    bytes_out: Option<u64>,
    extra: &EventExtra,
) {
    let hits = |v: &[Value]| (!v.is_empty()).then(|| Value::Array(v.to_vec()));
    let chain = (!auth.chain.is_empty()).then(|| {
        Value::Array(
            auth.chain
                .iter()
                .map(|a| serde_json::json!({"sub": a.sub, "iid": a.iid}))
                .collect(),
        )
    });
    let event = Event {
        ts: time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into()),
        request_id: req_id.to_string(),
        session_id: session_id.to_string(),
        identity_id: Some(auth.identity_id),
        identity_name: state.identity_name(auth.identity_id),
        team_id: Some(auth.team_id),
        team_name: state.team_name(auth.team_id),
        server_id,
        server_name: server_id.and_then(|sid| state.server_name(sid)),
        method: method.to_string(),
        tool: if kind == "tool" {
            Some(name.to_string())
        } else {
            None
        },
        resource_uri: if kind == "resource" {
            Some(name.to_string())
        } else {
            None
        },
        prompt: if kind == "prompt" {
            Some(name.to_string())
        } else {
            None
        },
        action: action.to_string(),
        status: status.to_string(),
        latency_ms,
        error: if error.is_empty() {
            None
        } else {
            Some(error.to_string())
        },
        bytes_in,
        bytes_out,
        dlp_hits: hits(&extra.dlp_hits),
        guardrail_hits: hits(&extra.guardrail_hits),
        params: None,
        result: None,
        cred_kind: Some(auth.kind.clone()),
        key_id: auth.key_id.clone(),
        root_subject: Some(auth.root().to_string()),
        chain,
        decision: extra.decision.clone(),
        scope: extra.scope.clone(),
        approval_id: extra.approval_id.clone(),
        budget: extra.budget.clone(),
        trace_id: crate::events::current_trace_id(),
    };
    state.events.log(event);
}

/// Log an event for a pre-auth request (no AuthContext available).
/// Used for auth failures, missing tokens, and gateway-disabled errors.
#[allow(clippy::too_many_arguments)]
fn log_event_unauth(
    state: &GatewayState,
    req_id: &str,
    method: &str,
    action: &str,
    status: &str,
    error: &str,
) {
    let event = Event {
        ts: time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into()),
        request_id: req_id.to_string(),
        session_id: String::new(),
        identity_id: None,
        identity_name: None,
        team_id: None,
        team_name: None,
        server_id: None,
        server_name: None,
        method: method.to_string(),
        tool: None,
        resource_uri: None,
        prompt: None,
        action: action.to_string(),
        status: status.to_string(),
        latency_ms: None,
        error: if error.is_empty() {
            None
        } else {
            Some(error.to_string())
        },
        bytes_in: None,
        bytes_out: None,
        dlp_hits: None,
        guardrail_hits: None,
        params: None,
        result: None,
        trace_id: crate::events::current_trace_id(),
        ..Default::default()
    };
    state.events.log(event);
}

#[cfg(test)]
pub(crate) fn test_gateway_state() -> GatewayState {
    let ssrf = corex_core::ssrf::SsrfPolicy::from_env();
    let breaker = corex_proxy::CircuitBreaker::new();
    GatewayState {
        config: Arc::new(parking_lot::RwLock::new(None)),
        reloads: Default::default(),
        policy_engine: Arc::new(parking_lot::RwLock::new(PolicyEngine::default())),
        dlp_rules: Arc::new(parking_lot::RwLock::new(Arc::new(Vec::new()))),
        guardrail_rules: Arc::new(parking_lot::RwLock::new(Arc::new(Vec::new()))),
        skills: SkillsRegistry::new(),
        upstream: UpstreamClient::new(breaker, ssrf),
        upstream_init_locks: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        stdio: ProcessManager::new(),
        catalog_store: Arc::new(CatalogStore::new(None)),
        sessions: SessionStore::new(None),
        rate_limiter: RateLimiter::new(None, corex_policy::ratelimit::RateLimitConfig::default()),
        brute: Arc::new(corex_policy::auth::BruteForceState::new()),
        jwks: Arc::new(corex_policy::auth::JwksCache::new()),
        auth_cache: corex_policy::auth::AuthCache::new(),
        events: EventLogger::new(),
        alerter: Alerter::new(),
        metrics: Metrics::new(),
        wba: Arc::new(corex_identity::wba::WbaVerifier::from_env()),
        valkey: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_unwrap() {
        assert_eq!(prefix_name("jira", "create"), "jira--create");
        assert_eq!(mcp_types::GATEWAY_VERSION, env!("CARGO_PKG_VERSION"));
        let (ns, orig) = unwrap_resource_uri("mcp://jira/issues%2F123");
        assert_eq!(ns, Some("jira".into()));
        assert_eq!(orig, "issues/123");
        let (ns, orig) = unwrap_resource_uri("https://example.com");
        assert_eq!(ns, None);
        assert_eq!(orig, "https://example.com");
    }

    #[test]
    fn notification_vs_response() {
        assert!(is_notification(&serde_json::json!({"method": "ping"})));
        assert!(!is_notification(
            &serde_json::json!({"id": 1, "method": "ping"})
        ));
        assert!(is_response(&serde_json::json!({"result": {}})));
        assert!(is_response(&serde_json::json!({"error": {"code": -1}})));
        assert!(!is_response(&serde_json::json!({"method": "ping"})));
    }

    #[test]
    fn wrap_uri() {
        assert_eq!(
            wrap_resource_uri("jira", "issues/123"),
            "mcp://jira/issues%2F123"
        );
    }
    #[test]
    fn client_notification_allowlist() {
        assert!(is_allowed_client_notification("notifications/initialized"));
        assert!(is_allowed_client_notification("notifications/cancelled"));
        assert!(is_allowed_client_notification("notifications/progress"));
        assert!(is_allowed_client_notification(
            "notifications/roots/list_changed"
        ));
        assert!(!is_allowed_client_notification("tools/call"));
        assert!(!is_allowed_client_notification("notifications/admin"));
        assert!(!is_allowed_client_notification(""));
    }
    #[test]
    fn client_ip_ignores_xff_from_untrusted_peer() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        let peer: SocketAddr = "198.51.100.20:4444".parse().unwrap();
        assert_eq!(
            extract_client_ip_with_trust(&headers, peer, &[], 0),
            "198.51.100.20"
        );
    }

    #[test]
    fn client_ip_uses_rightmost_xff_only_from_trusted_proxy() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.9".parse().unwrap(),
        );
        let peer: SocketAddr = "10.0.0.2:4444".parse().unwrap();
        let trusted = parse_trusted_proxy_cidrs("10.0.0.0/24");
        assert_eq!(
            extract_client_ip_with_trust(&headers, peer, &trusted, 0),
            "203.0.113.9"
        );
        // A second trusted proxy hop is discarded when explicitly configured.
        assert_eq!(
            extract_client_ip_with_trust(&headers, peer, &trusted, 1),
            "198.51.100.1"
        );
        // Overstating the chain length must not wrap around to the spoofable
        // left-most entry, and malformed selected values are not IP identities.
        assert_eq!(
            extract_client_ip_with_trust(&headers, peer, &trusted, 2),
            "10.0.0.2"
        );
        headers.insert("x-forwarded-for", "not-an-ip".parse().unwrap());
        assert_eq!(
            extract_client_ip_with_trust(&headers, peer, &trusted, 0),
            "10.0.0.2"
        );
    }

    fn auth_for_team(team_id: i64) -> AuthContext {
        AuthContext {
            identity_id: team_id,
            team_id,
            team_slug: format!("team-{team_id}"),
            name: "test".into(),
            subject: "test".into(),
            kind: "pat".into(),
            claims: serde_json::json!({}),
            ..Default::default()
        }
    }

    #[test]
    fn scan_payload_is_partitioned_by_team() {
        let state = test_gateway_state();
        let raw = vec![
            corex_core::config::DlpRuleConfig {
                id: 1,
                team_id: 1,
                name: "team-one-secret".into(),
                enabled: true,
                priority: 0,
                direction: "both".into(),
                detector: None,
                find_regex: Some("topsecret".into()),
                action: "block".into(),
                token_prefix: None,
                token_ttl: None,
                apply_to: None,
            },
            corex_core::config::DlpRuleConfig {
                id: 2,
                team_id: 2,
                name: "team-two-other".into(),
                enabled: true,
                priority: 0,
                direction: "both".into(),
                detector: None,
                find_regex: Some("otherteamonly".into()),
                action: "block".into(),
                token_prefix: None,
                token_ttl: None,
                apply_to: None,
            },
        ];
        let compiled = dlp::compile_rules(&raw).unwrap();
        *state.dlp_rules.write() = Arc::new(compiled);

        let payload = serde_json::json!({"text": "contains topsecret"});
        let team_one = scan_payload_for_team(
            &state,
            &payload,
            &auth_for_team(1),
            ScanDirection::Request,
            false,
        );
        assert!(team_one.is_err(), "team 1 rule must block team 1 payload");

        let team_two = scan_payload_for_team(
            &state,
            &payload,
            &auth_for_team(2),
            ScanDirection::Request,
            false,
        );
        assert!(
            team_two.is_ok(),
            "team 1 rule must not leak into team 2 enforcement"
        );
    }

    #[test]
    fn meta_tool_results_are_policy_filtered() {
        let raw = vec![
            corex_core::config::PolicyConfig {
                id: 1,
                team_id: 1,
                name: "deny_create".into(),
                enabled: true,
                priority: 0,
                expression: r#"mcp.tool ~ "create""#.into(),
                expression_ast: None,
                action: "deny".into(),
                log: true,
                no_log: false,
                applies_to: "mcp".into(),
            },
            corex_core::config::PolicyConfig {
                id: 2,
                team_id: 1,
                name: "allow_rest".into(),
                enabled: true,
                priority: 1,
                expression: r#"mcp.server = "jira""#.into(),
                expression_ast: None,
                action: "allow".into(),
                log: true,
                no_log: false,
                applies_to: "mcp".into(),
            },
        ];
        let engine =
            PolicyEngine::load_sorted(&raw, &corex_core::config::SecurityListsConfig::default())
                .unwrap();
        let auth = auth_for_team(1);
        let result = serde_json::json!({"tools": [
            {"name": "jira--create", "description": "write"},
            {"name": "jira--read", "description": "read"}
        ]});
        let filtered = filter_meta_tool_result(result, &auth, "", &engine);
        let tools = filtered["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "jira--read");

        let describe = serde_json::json!({"tool": {"name": "jira--create"}});
        let filtered = filter_meta_tool_result(describe, &auth, "", &engine);
        assert_eq!(filtered["error"], "Tool not found");
    }

    async fn response_json(resp: Response) -> Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn meta_tools_and_skill_prompts_enforce_governance_gate() {
        let state = test_gateway_state();
        state
            .skills
            .load(&[corex_core::config::SkillConfig {
                id: 1,
                team_id: 1,
                name: "deploy".into(),
                description: Some("deploy runbook".into()),
                enabled: true,
                enable_when: None,
                enable_when_ast: None,
                tags: None,
                published_version_id: Some(1),
                published_body: Some("# Deploy\nRun checks first.".into()),
                published_frontmatter: None,
                published_files: None,
            }])
            .unwrap();

        let bundle: ConfigBundle = serde_json::from_value(serde_json::json!({
            "servers": [
                {
                    "id": 10,
                    "team_id": 1,
                    "name": "ops",
                    "namespace": "ops",
                    "url": "http://127.0.0.1:9"
                }
            ],
            "governance": {
                "enabled": true,
                "bindings": [
                    {
                        "id": 1,
                        "team_id": 1,
                        "scope": "gateway:refresh",
                        "target_kind": "mcp",
                        "mcp_server": "gateway",
                        "tool_glob": "refresh_tools",
                        "requires_approval": false
                    },
                    {
                        "id": 2,
                        "team_id": 1,
                        "scope": "skill:deploy",
                        "target_kind": "mcp",
                        "mcp_server": "skill",
                        "prompt_glob": "deploy",
                        "requires_approval": true
                    },
                    {
                        "id": 3,
                        "team_id": 1,
                        "scope": "ops:runbook",
                        "target_kind": "mcp",
                        "mcp_server": "ops",
                        "prompt_glob": "runbook",
                        "requires_approval": true
                    }
                ],
                "policies": [
                    {
                        "id": 1,
                        "name": "approve-secret-resource",
                        "action": "require_approval",
                        "applies_to": "mcp",
                        "expression": "mcp.resource = \"secret://keys\""
                    }
                ]
            }
        }))
        .unwrap();
        let engine = PolicyEngine::load_with_governance(
            &[],
            &corex_core::config::SecurityListsConfig::default(),
            &bundle.governance,
        )
        .unwrap();
        *state.config.write() = Some(Arc::new(bundle));
        *state.policy_engine.write() = engine;

        let session = SessionData {
            identity_id: 1,
            team_id: 1,
            created_at: 0.0,
            protocol_version: PROTOCOL_VERSION.into(),
            upstreams: Default::default(),
        };
        let msg_id = serde_json::json!(1);

        // Missing bound scope on gateway meta-tool -> insufficient_scope (-32010).
        let unauthed_scope = auth_for_team(1);
        let resp = handle_call(
            &state,
            "s1",
            &msg_id,
            &serde_json::json!({"name": "gateway--refresh_tools", "arguments": {}}),
            &unauthed_scope,
            "tool",
            &session,
            None,
            "127.0.0.1",
        )
        .await;
        let body = response_json(resp).await;
        assert_eq!(body["error"]["code"], MCP_POLICY_DENIED);
        assert_eq!(body["error"]["data"]["error"], "insufficient_scope");
        assert_eq!(body["error"]["data"]["scope"], "gateway:refresh");

        // Holding gateway:refresh allows the meta-tool call.
        let mut with_refresh = auth_for_team(1);
        with_refresh.scopes = vec!["gateway:refresh".into()];
        let resp = handle_call(
            &state,
            "s1",
            &msg_id,
            &serde_json::json!({"name": "gateway--refresh_tools", "arguments": {}}),
            &with_refresh,
            "tool",
            &session,
            None,
            "127.0.0.1",
        )
        .await;
        let body = response_json(resp).await;
        assert!(body.get("result").is_some(), "unexpected error: {body}");

        // Missing bound scope on skill virtual prompt -> insufficient_scope (-32010).
        let resp = handle_call(
            &state,
            "s1",
            &msg_id,
            &serde_json::json!({"name": "skill--deploy", "arguments": {}}),
            &unauthed_scope,
            "prompt",
            &session,
            None,
            "127.0.0.1",
        )
        .await;
        let body = response_json(resp).await;
        assert_eq!(body["error"]["code"], MCP_POLICY_DENIED);
        assert_eq!(body["error"]["data"]["error"], "insufficient_scope");
        assert_eq!(body["error"]["data"]["scope"], "skill:deploy");

        // Holding skill:deploy still hits requires_approval (and fails closed
        // without Valkey instead of rendering the skill prompt).
        let mut with_deploy = auth_for_team(1);
        with_deploy.scopes = vec!["skill:deploy".into()];
        let resp = handle_call(
            &state,
            "s1",
            &msg_id,
            &serde_json::json!({"name": "skill--deploy", "arguments": {}}),
            &with_deploy,
            "prompt",
            &session,
            None,
            "127.0.0.1",
        )
        .await;
        let body = response_json(resp).await;
        assert!(
            body.get("result").is_none(),
            "must not bypass approval gate"
        );
        assert_eq!(body["error"]["data"]["error"], "governance_unavailable");

        // completion/complete enforces scope bindings, binding requires_approval,
        // and require_approval policies before forwarding upstream.
        let completion_prompt = serde_json::json!({
            "ref": {"type": "ref/prompt", "name": "ops--runbook"},
            "argument": {"name": "env", "value": "pr"}
        });
        let resp = handle_completion(
            &state,
            "s1",
            &msg_id,
            &completion_prompt,
            &unauthed_scope,
            &session,
            "127.0.0.1",
        )
        .await;
        let body = response_json(resp).await;
        assert_eq!(body["error"]["code"], MCP_POLICY_DENIED);
        assert_eq!(body["error"]["data"]["error"], "insufficient_scope");
        assert_eq!(body["error"]["data"]["scope"], "ops:runbook");

        let mut with_runbook = auth_for_team(1);
        with_runbook.scopes = vec!["ops:runbook".into()];
        let resp = handle_completion(
            &state,
            "s1",
            &msg_id,
            &completion_prompt,
            &with_runbook,
            &session,
            "127.0.0.1",
        )
        .await;
        let body = response_json(resp).await;
        assert!(
            body.get("result").is_none(),
            "completion/complete must not bypass binding approval gate"
        );
        assert_eq!(body["error"]["data"]["error"], "governance_unavailable");

        let completion_resource = serde_json::json!({
            "ref": {"type": "ref/resource", "uri": wrap_resource_uri("ops", "secret://keys")},
            "argument": {"name": "key", "value": "prod"}
        });
        let resp = handle_completion(
            &state,
            "s1",
            &msg_id,
            &completion_resource,
            &unauthed_scope,
            &session,
            "127.0.0.1",
        )
        .await;
        let body = response_json(resp).await;
        assert!(
            body.get("result").is_none(),
            "completion/complete must not bypass require_approval policy"
        );
        assert_eq!(body["error"]["data"]["error"], "governance_unavailable");
    }
}
