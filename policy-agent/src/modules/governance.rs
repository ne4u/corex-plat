//! Agent governance on the HTTP plane — stage 1.5b of `decide_request`,
//! right after API Armor. Opt-in per backend / listener
//! (`governance.http.governed_*`).
//!
//! Credential (Bearer PAT / OIDC JWT / CoreX delegation token, or a Web Bot
//! Auth signature) → `Principal` → revocation → scope binding → agent
//! policies (`applies_to` http|both) → approval → budget reservation, the
//! last four through the shared `corex_identity::gate`. Budget lines are
//! settled from the response (`settle`), found by the engine's request id.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde_json::{json, Value};
use tracing::warn;
use xngin_rs::{Request, Verdict};

use corex_identity::approval;
use corex_identity::authn::{self, AuthCache, AuthSource, BruteForceState, JwksCache, DEFAULT_JWT_ALGS};
use corex_identity::budget::{self, Line};
use corex_identity::gate::{self, Denial, GateInput, GateOutcome, PolicyVerdict};
use corex_identity::record::KIND_WBA;
use corex_identity::scope::{decide_scope, ScopeDecision, Target};
use corex_identity::wba::{HttpMessage, WbaOutcome, WbaVerifier};
use corex_identity::{assertion, revocation, GovernanceConfig, Principal};

use crate::config::PolicyBundle;
use crate::modules::events::{Action as EvAction, EventLog};
use crate::modules::rid::Rid;
use crate::modules::rules::{PreparedAst, RuleCtx};
use crate::modules::state::ValkeyClient;

const WBA_FETCH_BUDGET: Duration = Duration::from_millis(500);
const INFLIGHT_TTL: Duration = Duration::from_secs(300);
const INFLIGHT_MAX: usize = 50_000;
const LOCAL_NONCES_MAX: usize = 100_000;
const ASSERTION_ISSUER: &str = "urn:corex:policy-agent";
const PREVIEW_MAX: usize = 1024;

/// `principal.*`, `target.*` and `budget.*` expression fields.
#[derive(Debug, Default, Clone)]
pub struct GovFields(HashMap<String, String>);

impl GovFields {
    pub fn get(&self, field: &str) -> Option<&str> {
        self.0.get(field).map(String::as_str)
    }

    fn set(&mut self, k: impl Into<String>, v: impl Into<String>) {
        self.0.insert(k.into(), v.into());
    }

    pub fn from_pairs<K: Into<String>, V: Into<String>>(pairs: impl IntoIterator<Item = (K, V)>) -> Self {
        let mut f = Self::default();
        for (k, v) in pairs {
            f.set(k, v);
        }
        f
    }

    fn for_principal(p: &Principal) -> Self {
        let mut f = Self::default();
        for (k, v) in p.expression_fields() {
            f.set(k, v);
        }
        f
    }
}

/// Fields that resolve as integers in rule / policy expressions.
pub fn integer_field(field: &str) -> bool {
    matches!(field, "principal.id" | "principal.team_id" | "principal.chain_depth")
        || (field.starts_with("budget.") && (field.ends_with(".remaining_pct") || field.ends_with(".used")))
}

/// Verified identity for rate-limit keys (`principal`, `user_id`).
#[derive(Debug, Default, Clone)]
pub struct RateWho {
    pub principal: Option<String>,
    pub user: Option<String>,
    /// The application's logged-in user (`logins.rs`), for the `login` key.
    pub login: Option<String>,
}

impl RateWho {
    fn of(p: &Principal) -> Self {
        Self { principal: Some(p.rate_key()), user: Some(p.root().to_string()), login: None }
    }
}

struct CompiledPolicy {
    team_id: Option<i64>,
    name: String,
    action: String,
    /// `None` = empty expression (matches every governed call).
    ast: Option<PreparedAst>,
}

/// Per-bundle compiled HTTP-plane agent policies.
#[derive(Default)]
pub(crate) struct CompiledGovernance {
    policies: Vec<CompiledPolicy>,
    /// A response-phase rate limit keys on the principal, so the response
    /// stream needs the request's identity.
    response_needs_who: bool,
}

impl CompiledGovernance {
    pub(crate) fn load(bundle: &PolicyBundle) -> anyhow::Result<Self> {
        let cfg = &bundle.governance;
        let mut policies = Vec::new();
        let mut sorted = cfg.policies_for("http");
        // Global (team-less) policies run before team policies.
        sorted.sort_by_key(|p| (p.team_id.is_some(), p.priority, p.id));
        for p in sorted {
            let ast = match &p.expression_ast {
                Some(ast) if !ast.is_null() => Some(PreparedAst::compile(ast).map_err(|e| {
                    anyhow::anyhow!("invalid expression in agent policy '{}' (id {}): {e}", p.name, p.id)
                })?),
                _ if p.expression.trim().is_empty() => None,
                _ => {
                    warn!(policy = %p.name, "governance: agent policy without expression_ast skipped");
                    continue;
                }
            };
            policies.push(CompiledPolicy {
                team_id: p.team_id,
                name: p.name.clone(),
                action: p.action.clone(),
                ast,
            });
        }
        let response_needs_who = bundle.rate_limits.iter().any(|r| {
            r.enabled
                && r.limit_type == crate::config::LimitType::ResponseCode
                && matches!(r.rate_key.as_str(), "principal" | "user_id")
        });
        Ok(Self { policies, response_needs_who })
    }

    fn evaluate(&self, p: &Principal, req: &Request, ctx: &RuleCtx<'_>) -> (PolicyVerdict, bool) {
        for pol in &self.policies {
            if pol.team_id.is_some_and(|t| t != p.team_id) {
                continue;
            }
            if !pol.ast.as_ref().is_none_or(|a| a.eval(req, ctx, false)) {
                continue;
            }
            let name = pol.name.clone();
            return match pol.action.as_str() {
                "deny" => (PolicyVerdict::Deny(name), false),
                "require_approval" => (PolicyVerdict::RequireApproval(name), false),
                "skip_ratelimit" => (PolicyVerdict::Allow(name), true),
                _ => (PolicyVerdict::Allow(name), false),
            };
        }
        (PolicyVerdict::NoMatch, false)
    }
}

struct InFlight {
    lines: Vec<Line>,
    who: RateWho,
    at: Instant,
}

#[derive(Debug)]
enum AuthFailure {
    Missing,
    Invalid(String),
    Revoked,
    Pending,
    Replay,
    RevocationUnavailable,
}

/// What the stage decided.
pub(crate) enum Stage {
    /// Target not governed.
    Off,
    Deny(Verdict),
    Pass(Box<Passed>),
}

pub(crate) struct Passed {
    pub principal: Option<Principal>,
    pub fields: GovFields,
    pub vars: crate::modules::Vars,
    pub set_headers: Vec<(String, String)>,
    pub skip_ratelimit: bool,
}

impl Passed {
    pub fn who(&self) -> RateWho {
        self.principal.as_ref().map(RateWho::of).unwrap_or_default()
    }
}

/// Agent-owned governance state: survives bundle reloads.
pub struct GovRuntime {
    pub wba: Arc<WbaVerifier>,
    auth_cache: AuthCache,
    brute: BruteForceState,
    local_nonces: Mutex<HashMap<String, Instant>>,
    inflight: DashMap<Rid, InFlight>,
}

impl Default for GovRuntime {
    fn default() -> Self {
        Self::new(Arc::new(WbaVerifier::from_env()))
    }
}

fn header(req: &Request, name: &str) -> Option<String> {
    crate::modules::rules::header_last(req, name).map(str::to_string)
}

fn http_message(req: &Request) -> HttpMessage {
    let uri = req.get("uri").unwrap_or("/");
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (uri.to_string(), None),
    };
    HttpMessage {
        method: req.get("method").unwrap_or("GET").to_string(),
        scheme: crate::modules::rules::visitor_scheme(req).unwrap_or("https").to_ascii_lowercase(),
        authority: req.get("host").unwrap_or("").to_ascii_lowercase(),
        path,
        query,
        headers: req
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.iter().map(|v| v.to_string()).collect()))
            .collect(),
    }
}

/// The body the agent saw is the whole body (approval hashes need it).
fn body_complete(req: &Request) -> bool {
    !req.body_truncated && crate::modules::request_body_len(req) as usize <= req.body.len()
}

fn preview(method: &str, uri: &str, req: &Request) -> String {
    let body = if req.body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice::<Value>(&req.body) {
            Ok(v) => approval::redact(&v),
            Err(_) => Value::String(format!("<{} bytes>", req.body.len())),
        }
    };
    approval::preview(&json!({"method": method, "uri": uri, "body": body}), PREVIEW_MAX)
}

fn json_deny(status: i32, reason: &str, body: Value, headers: Vec<(String, String)>) -> Verdict {
    let mut v = Verdict::deny(status, reason);
    v.body = Some(body.to_string().into_bytes());
    v.content_type = Some("application/json".into());
    v.res_set_headers = headers;
    v
}

fn principal_vars(p: Option<&Principal>, decision: &str, scope: &str, approval_id: &str) -> crate::modules::Vars {
    let mut vars = vec![
        ("gov_decision".into(), decision.to_string().into()),
        ("gov_scope".into(), scope.to_string().into()),
        ("gov_approval_id".into(), approval_id.to_string().into()),
    ];
    if let Some(p) = p {
        let chain = p.chain.iter().map(|a| a.sub.as_str()).collect::<Vec<_>>().join(">");
        vars.extend([
            ("principal_id".into(), p.identity_id.to_string().into()),
            ("principal_team".into(), p.team_slug.clone().into()),
            ("principal_kind".into(), p.kind.clone().into()),
            ("principal_key_id".into(), p.key_id.clone().unwrap_or_default().into()),
            ("principal_root".into(), p.root().to_string().into()),
            ("principal_chain".into(), chain.into()),
        ]);
    }
    vars
}

/// Top-level audit fields on a governance event line.
fn event_fields(p: Option<&Principal>, decision: &str, scope: &str, approval_id: &str, budget: Value) -> Value {
    json!({
        "plane": "http",
        "principal_id": p.map(|p| p.identity_id),
        "principal_name": p.map(|p| p.name.clone()),
        "team_id": p.map(|p| p.team_id),
        "cred_kind": p.map(|p| p.kind.clone()),
        "key_id": p.and_then(|p| p.key_id.clone()),
        "root_subject": p.map(|p| p.root().to_string()),
        "chain": p.map(|p| p.chain.iter().map(|a| json!({"sub": a.sub, "iid": a.iid})).collect::<Vec<_>>()),
        "decision": decision,
        "scope": scope,
        "approval_id": approval_id,
        "budget": budget,
    })
}

impl GovRuntime {
    pub fn new(wba: Arc<WbaVerifier>) -> Self {
        Self {
            wba,
            auth_cache: AuthCache::new(),
            brute: BruteForceState::new(),
            local_nonces: Mutex::new(HashMap::new()),
            inflight: DashMap::new(),
        }
    }

    /// Bundle (re)load: prefetch WBA directories and drop cached principals
    /// (identities, scopes or the issuer may have changed).
    pub fn reconfigure(&self, cfg: &GovernanceConfig) {
        self.auth_cache.clear();
        if cfg.enabled {
            self.wba.warm(&cfg.identities);
        }
    }

    pub fn stats_json(&self) -> Value {
        let (hits, misses) = self.auth_cache.stats();
        json!({"auth_cache_hits": hits, "auth_cache_misses": misses, "inflight": self.inflight.len()})
    }

    fn local_nonce_fresh(&self, thumbprint: &str, nonce: &str, ttl: u64) -> bool {
        let key = corex_identity::wba::nonce_key(thumbprint, nonce);
        let mut map = self.local_nonces.lock().unwrap();
        let now = Instant::now();
        if map.len() >= LOCAL_NONCES_MAX {
            map.retain(|_, until| *until > now);
        }
        match map.get(&key) {
            Some(until) if *until > now => false,
            _ => {
                map.insert(key, now + Duration::from_secs(ttl));
                true
            }
        }
    }

    async fn authenticate(
        &self,
        cfg: &GovernanceConfig,
        jwks: &JwksCache,
        req: &Request,
        client_ip: &str,
        valkey: Option<&ValkeyClient>,
        conn: Option<&mut redis::aio::MultiplexedConnection>,
    ) -> Result<Option<Principal>, AuthFailure> {
        let slug = |t: i64| cfg.team_slug(t);
        let src = AuthSource {
            identities: &cfg.identities,
            team_slug: &slug,
            jwt_issuer: cfg.jwt_issuer.as_deref(),
            jwt_audience: cfg.jwt_audience.as_deref(),
            jwt_jwks_url: cfg.jwt_jwks_url.as_deref(),
            corex_issuer: cfg.issuer.as_ref(),
            allowed_algs: DEFAULT_JWT_ALGS,
        };
        let bearer = header(req, "authorization").and_then(|h| {
            let (scheme, token) = h.trim().split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| token.trim().to_string())
        });
        if let Some(token) = bearer.filter(|t| !t.is_empty()) {
            return authn::authenticate(&token, &src, client_ip, &self.brute, jwks, &self.auth_cache)
                .await
                .map(Some)
                .map_err(|e| AuthFailure::Invalid(e.to_string()));
        }
        let msg = http_message(req);
        match self.wba.authenticate(&msg, &cfg.identities, WBA_FETCH_BUDGET).await {
            WbaOutcome::Absent => Ok(None),
            WbaOutcome::Pending if cfg.http.wba_pending_fail_closed => Err(AuthFailure::Pending),
            WbaOutcome::Pending => Ok(None),
            WbaOutcome::Failed(m) => Err(AuthFailure::Invalid(m)),
            WbaOutcome::Verified { identity_id, thumbprint, nonce, nonce_ttl } => {
                // Only a deployment without Valkey uses the local map: another
                // replica cannot see it, so a Valkey failure counts as a replay.
                let fresh = match (conn, valkey) {
                    (Some(c), Some(v)) => v
                        .note(corex_identity::wba::nonce_fresh(c, &thumbprint, &nonce, nonce_ttl).await)
                        .await
                        .unwrap_or(false),
                    (None, Some(_)) => false,
                    (_, None) => self.local_nonce_fresh(&thumbprint, &nonce, nonce_ttl),
                };
                if !fresh {
                    return Err(AuthFailure::Replay);
                }
                let ident = cfg
                    .identities
                    .iter()
                    .find(|i| i.id == identity_id)
                    .ok_or_else(|| AuthFailure::Invalid("identity vanished".into()))?;
                Ok(Some(authn::principal_for(
                    ident,
                    &src,
                    KIND_WBA,
                    Some(thumbprint),
                    Value::Null,
                    ident.scopes.clone(),
                )))
            }
        }
    }

    fn auth_deny(&self, f: &AuthFailure) -> Verdict {
        match f {
            AuthFailure::Pending => json_deny(
                503,
                "governance: web bot auth key directory pending",
                json!({"error": "temporarily_unavailable", "error_description": "Web Bot Auth key directory not yet available"}),
                vec![("Retry-After".into(), "2".into())],
            ),
            AuthFailure::RevocationUnavailable => json_deny(
                503,
                "governance: revocation check unavailable",
                json!({"error": "temporarily_unavailable", "error_description": "credential revocation could not be checked"}),
                vec![("Retry-After".into(), "2".into())],
            ),
            other => {
                let (code, desc) = match other {
                    AuthFailure::Missing => ("unauthorized", "credentials required".to_string()),
                    AuthFailure::Invalid(m) => ("invalid_token", m.clone()),
                    AuthFailure::Revoked => ("invalid_token", "credential revoked".into()),
                    AuthFailure::Replay => ("invalid_token", "Web Bot Auth nonce replayed".into()),
                    AuthFailure::Pending | AuthFailure::RevocationUnavailable => unreachable!(),
                };
                let www = if code == "unauthorized" {
                    "Bearer realm=\"corex\"".to_string()
                } else {
                    format!("Bearer realm=\"corex\", error=\"{code}\"")
                };
                json_deny(
                    401,
                    &format!("governance: {desc}"),
                    json!({"error": code, "error_description": desc}),
                    vec![("WWW-Authenticate".into(), www)],
                )
            }
        }
    }

    fn denial_verdict(d: &Denial) -> Verdict {
        let msg = d.message();
        let reason = format!("governance: {msg}");
        match d {
            Denial::InsufficientScope(s) => json_deny(
                403,
                &reason,
                json!({"error": "insufficient_scope", "scope": s, "error_description": msg}),
                vec![(
                    "WWW-Authenticate".into(),
                    format!("Bearer realm=\"corex\", error=\"insufficient_scope\", scope=\"{s}\""),
                )],
            ),
            Denial::BudgetExceeded { slug, used, limit } => json_deny(
                429,
                &reason,
                json!({"error": "budget_exceeded", "budget": slug, "used": used, "limit": limit}),
                vec![("Corex-Budget".into(), slug.clone())],
            ),
            Denial::Unavailable(_) => json_deny(
                503,
                &reason,
                json!({"error": d.code(), "error_description": msg}),
                vec![("Retry-After".into(), "1".into())],
            ),
            Denial::ApprovalDenied(id) => json_deny(
                403,
                &reason,
                json!({"error": d.code(), "approval_id": id, "error_description": msg}),
                vec![("Corex-Approval-Id".into(), id.clone())],
            ),
            _ => json_deny(403, &reason, json!({"error": d.code(), "error_description": msg}), Vec::new()),
        }
    }

    fn remember(&self, req: &Request, lines: Vec<Line>, who: RateWho) {
        let Some(id) = Rid::of(req) else { return };
        if self.inflight.len() >= INFLIGHT_MAX {
            let now = Instant::now();
            self.inflight.retain(|_, f| now.duration_since(f.at) < INFLIGHT_TTL);
        }
        self.inflight.insert(id, InFlight { lines, who, at: Instant::now() });
    }

    /// Identity of a governed request seen on its response stream.
    pub fn response_who(&self, req: &Request) -> RateWho {
        Rid::of(req).and_then(|id| self.inflight.get(&id).map(|f| f.who.clone())).unwrap_or_default()
    }

    /// Settle budget lines reserved for this request with the usage in
    /// the response headers / JSON body. The response does not wait for it:
    /// until it is done, the reservation counts.
    pub fn settle(&self, valkey: Option<&Arc<ValkeyClient>>, req: &Request) {
        let Some((_, f)) = Rid::of(req).and_then(|id| self.inflight.remove(&id)) else { return };
        let Some(v) = valkey.filter(|_| !f.lines.is_empty()).cloned() else { return };
        let headers: HashMap<String, String> = f
            .lines
            .iter()
            .filter_map(|l| Some(l.usage_header.as_deref()?.to_ascii_lowercase()))
            .filter_map(|name| Some((name.clone(), header(req, &name)?)))
            .collect();
        let body = if req.body_truncated { Vec::new() } else { req.body.clone() };
        tokio::spawn(async move {
            let parse = move || serde_json::from_slice::<Value>(&body).ok();
            let body = tokio::task::spawn_blocking(parse).await.ok().flatten();
            let hdr = |name: &str| headers.get(&name.to_ascii_lowercase()).cloned();
            let Some(mut conn) = v.connection().await else { return };
            v.note(gate::settle(&mut conn, &f.lines, body.as_ref(), &hdr).await).await;
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn stage(
        &self,
        bundle: &PolicyBundle,
        compiled: &CompiledGovernance,
        valkey: Option<&Arc<ValkeyClient>>,
        jwks: &JwksCache,
        lists: &crate::modules::lists::Lists,
        geoip: &crate::modules::geoip::GeoIp,
        armor: Option<&crate::modules::armor::ArmorData>,
        events: &EventLog,
        req: &Request,
        listener: Option<i64>,
    ) -> Stage {
        let cfg = &bundle.governance;
        let backend_id = crate::modules::armor::request_backend_id(req);
        if !cfg.http_governed(listener, backend_id) {
            return Stage::Off;
        }
        let method = req.get("method").unwrap_or("GET").to_ascii_uppercase();
        let uri = req.get("uri").unwrap_or("/").to_string();
        let (path, query) = uri.split_once('?').unwrap_or((uri.as_str(), ""));
        let client_ip = crate::modules::rules::src_ip(req).map(|a| a.to_string()).unwrap_or_default();
        let valkey = valkey.map(Arc::as_ref);
        let mut conn = match valkey {
            Some(v) => v.connection().await,
            None => None,
        };

        let trace = header(req, "traceparent").and_then(|t| corex_identity::util::trace_id(&t));
        let record = |action: EvAction, msg: String, p: Option<&Principal>, decision: &str, scope: &str, apr: &str, budget: Value| {
            let mut fields = event_fields(p, decision, scope, apr, budget);
            if let Some(t) = &trace {
                fields["trace_id"] = json!(t);
            }
            events.record_with(req, "governance", action, json!({"msg": msg}), Some(fields));
        };

        let principal = match self.authenticate(cfg, jwks, req, &client_ip, valkey, conn.as_mut()).await {
            Ok(Some(p)) => Some(p),
            Ok(None) if cfg.http.anonymous == "allow" => None,
            Ok(None) => {
                let v = self.auth_deny(&AuthFailure::Missing);
                record(EvAction::Deny(401), "credentials required".into(), None, "deny:unauthenticated", "", "", Value::Null);
                return Stage::Deny(v);
            }
            Err(f) => {
                let v = self.auth_deny(&f);
                let status = v.status.unwrap_or(401) as u16;
                record(EvAction::Deny(status), format!("{f:?}"), None, "deny:unauthenticated", "", "", Value::Null);
                return Stage::Deny(v);
            }
        };

        if let (Some(p), Some(v)) = (principal.as_ref(), valkey) {
            let revoked = match conn.as_mut() {
                Some(c) => v.note(revocation::is_revoked(c, p).await).await,
                None => None,
            };
            match revoked {
                Some(true) => {
                    record(EvAction::Deny(401), "credential revoked".into(), Some(p), "deny:revoked", "", "", Value::Null);
                    return Stage::Deny(self.auth_deny(&AuthFailure::Revoked));
                }
                None if cfg.http.revocation_fail_closed => {
                    record(EvAction::Deny(503), "revocation check unavailable".into(), Some(p), "deny:revocation_unavailable", "", "", Value::Null);
                    return Stage::Deny(self.auth_deny(&AuthFailure::RevocationUnavailable));
                }
                _ => {}
            }
        }

        let target = Target::Http { backend_id, method: &method, path };
        let Some(p) = principal else {
            // Anonymous on a governed target: scope-bound endpoints still deny.
            if let ScopeDecision::Missing(_) = decide_scope(None, &target, &cfg.bindings) {
                record(EvAction::Deny(401), "credentials required".into(), None, "deny:unauthenticated", "", "", Value::Null);
                return Stage::Deny(self.auth_deny(&AuthFailure::Missing));
            }
            let mut fields = GovFields::default();
            fields.set("target.kind", "http");
            fields.set("principal.kind", "anonymous");
            return Stage::Pass(Box::new(Passed {
                principal: None,
                fields,
                vars: principal_vars(None, "allow:anonymous", "", ""),
                set_headers: Vec::new(),
                skip_ratelimit: false,
            }));
        };

        let scope = decide_scope(Some(&p), &target, &cfg.bindings);
        let scope_name = scope.matched().map(|m| m.scope.clone()).unwrap_or_default();
        let mut fields = GovFields::for_principal(&p);
        fields.set("target.kind", "http");
        fields.set("target.scope", scope_name.clone());
        if cfg.policies_use_budget {
            let lines = budget::plan_now(
                &cfg.budgets,
                &p,
                "http",
                scope.matched().map(|m| m.scope.as_str()),
                0,
            );
            if let (false, Some(c), Some(v)) = (lines.is_empty(), conn.as_mut(), valkey) {
                if let Some(used) = v.note(budget::peek(c, &lines).await).await {
                    for (k, val) in budget::expression_fields(&lines, &used) {
                        fields.set(k, val);
                    }
                }
            }
        }
        let ctx = RuleCtx {
            lists,
            geoip,
            armor,
            risk: None,
            beacon_trusted: false,
            crowdsec: None,
            bot: None,
            gov: Some(&fields),
            logic: Default::default(),
        };
        let (policy, skip_ratelimit) = compiled.evaluate(&p, req, &ctx);
        let args_hash = body_complete(req).then(|| approval::http_args_hash(backend_id, &method, path, query, &req.body));
        let presented = header(req, approval::HTTP_APPROVAL_HEADER)
            .or_else(|| header(req, approval::HTTP_APPROVAL_ID_HEADER))
            .map(|s| s.trim().to_string());
        let outcome = gate::gate(
            conn.as_mut(),
            cfg,
            &p,
            GateInput {
                plane: "http",
                target,
                governed: true,
                scope,
                policy,
                args_hash,
                preview: preview(&method, &uri, req),
                presented_approval: presented,
            },
        )
        .await;
        let decision = outcome.label();
        match outcome {
            GateOutcome::Proceed(pr) => {
                let apr = pr.approval_id.clone().unwrap_or_default();
                let budget = json!(pr
                    .lines
                    .iter()
                    .zip(pr.used.iter().chain(std::iter::repeat(&0)))
                    .map(|(l, u)| json!({"slug": l.slug, "reserved": l.amount, "used": u, "limit": l.limit}))
                    .collect::<Vec<_>>());
                record(EvAction::Allow, decision.clone(), Some(&p), &decision, &scope_name, &apr, budget);
                let mut set_headers = Vec::new();
                if cfg.http.propagate_principal {
                    if let Some(secret) = cfg.assertion_secret.as_deref().filter(|s| !s.is_empty()) {
                        let aud = backend_id.map(|b| format!("corex-backend:{b}")).unwrap_or_else(|| "corex-backend".into());
                        set_headers.push((assertion::HEADER.to_string(), assertion::mint(&p, secret, ASSERTION_ISSUER, &aud)));
                    }
                }
                let needs_settle = pr.lines.iter().any(|l| l.metric != "requests");
                if needs_settle || compiled.response_needs_who {
                    let lines = if needs_settle { pr.lines.clone() } else { Vec::new() };
                    self.remember(req, lines, RateWho::of(&p));
                    events.uids.keep(req);
                }
                let vars = principal_vars(Some(&p), &decision, &scope_name, &apr);
                Stage::Pass(Box::new(Passed { principal: Some(p), fields, vars, set_headers, skip_ratelimit }))
            }
            GateOutcome::Denied(d) => {
                let mut v = Self::denial_verdict(&d);
                let status = v.status.unwrap_or(403) as u16;
                let apr = match &d {
                    Denial::ApprovalDenied(id) => id.clone(),
                    _ => String::new(),
                };
                record(EvAction::Deny(status), d.message(), Some(&p), &decision, &scope_name, &apr, Value::Null);
                v.vars.extend(principal_vars(Some(&p), &decision, &scope_name, &apr));
                Stage::Deny(v)
            }
            GateOutcome::Pending { id, expires_at, reason } => {
                let mut v = json_deny(
                    403,
                    "governance: approval required",
                    json!({
                        "error": "approval_required",
                        "approval_id": id,
                        "expires_at": expires_at,
                        "reason": reason,
                        "status_url": format!("/api/v1/agents/approvals/{id}"),
                        "retry_header": "Corex-Approval",
                    }),
                    vec![("Corex-Approval-Id".into(), id.clone())],
                );
                record(EvAction::Deny(403), reason, Some(&p), &decision, &scope_name, &id, Value::Null);
                v.vars.extend(principal_vars(Some(&p), &decision, &scope_name, &id));
                Stage::Deny(v)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xngin_rs::Value as XV;

    fn bundle(gov: Value) -> PolicyBundle {
        serde_json::from_value(json!({"governance": gov})).unwrap()
    }

    fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request {
        let mut req = Request::default();
        req.msg = "http-request".into();
        req.fields.insert("method".into(), XV::Str(method.to_string().into()));
        req.fields.insert("uri".into(), XV::Str(uri.to_string().into()));
        req.fields.insert("host".into(), XV::Str("api.example.com".into()));
        req.fields.insert(
            "vars".into(),
            XV::Kvl(vec![("backend_id".into(), XV::Str("4".into()))]),
        );
        for (k, v) in headers {
            req.headers.entry((*k).to_string().into()).or_default().push((*v).to_string().into());
        }
        req
    }

    async fn run(b: &PolicyBundle, req: &Request) -> Stage {
        run_with(b, req, None).await
    }

    async fn run_with(b: &PolicyBundle, req: &Request, valkey: Option<&Arc<ValkeyClient>>) -> Stage {
        let compiled = CompiledGovernance::load(b).unwrap();
        let gov = GovRuntime::default();
        let jwks = crate::modules::armor::new_jwks_cache();
        let lists = crate::modules::lists::Lists::load(b);
        let geoip = crate::modules::geoip::GeoIp::load(&b.geoip_dbs);
        let events = EventLog::open(None);
        gov.stage(b, &compiled, valkey, &jwks, &lists, &geoip, None, &events, req, None).await
    }

    fn pat_identity() -> (String, Value) {
        let token = "mcp_0123abcd.s3cret-s3cret".to_string();
        let hash = bcrypt::hash(&token, 4).unwrap();
        (
            token,
            json!({"id": 9, "team_id": 1, "name": "billing-bot", "kind": "pat",
                   "pat_prefix": "mcp_0123abcd", "pat_hash": hash, "scopes": ["billing:read"]}),
        )
    }

    fn governed(identity: Value, extra: Value) -> PolicyBundle {
        let mut g = json!({
            "enabled": true,
            "teams": [{"id": 1, "slug": "payments"}],
            "identities": [identity],
            "bindings": [
                {"id": 1, "scope": "billing:read", "target_kind": "http", "backend_id": 4,
                 "methods": ["GET"], "path_pattern": "/v1/invoices/**"},
                {"id": 2, "scope": "billing:write", "target_kind": "http", "backend_id": 4,
                 "methods": ["POST"], "path_pattern": "/v1/invoices/**"}
            ],
            "http": {"governed_backend_ids": [4]},
            "assertion_secret": "k"
        });
        if let (Some(dst), Some(src)) = (g.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        bundle(g)
    }

    #[tokio::test]
    async fn ungoverned_backend_is_off() {
        let b = bundle(json!({"enabled": true, "http": {"governed_backend_ids": [5]}}));
        assert!(matches!(run(&b, &request("GET", "/", &[])).await, Stage::Off));
    }

    #[tokio::test]
    async fn missing_credentials_deny_401() {
        let (_, ident) = pat_identity();
        let b = governed(ident, json!({}));
        let Stage::Deny(v) = run(&b, &request("GET", "/v1/invoices/1", &[])).await else { panic!() };
        assert_eq!(v.status, Some(401));
        assert!(v.res_set_headers.iter().any(|(k, _)| k == "WWW-Authenticate"));
    }

    #[tokio::test]
    async fn pat_scope_allows_and_signs_assertion() {
        let (token, ident) = pat_identity();
        let b = governed(ident, json!({}));
        let auth = format!("Bearer {token}");
        let Stage::Pass(p) = run(&b, &request("GET", "/v1/invoices/1", &[("authorization", &auth)])).await else {
            panic!("expected pass")
        };
        let principal = p.principal.as_ref().unwrap();
        assert_eq!(principal.identity_id, 9);
        assert_eq!(p.fields.get("target.scope"), Some("billing:read"));
        let (_, tok) = p.set_headers.iter().find(|(k, _)| k == assertion::HEADER).unwrap();
        let claims = assertion::verify("k", tok).unwrap();
        assert_eq!(claims["cx_iid"], 9);
        assert_eq!(claims["aud"], "corex-backend:4");
        assert!(p.vars.iter().any(|(k, v)| k == "principal_id" && v == "9"));
    }

    #[tokio::test]
    async fn missing_scope_is_403_insufficient_scope() {
        let (token, ident) = pat_identity();
        let b = governed(ident, json!({}));
        let auth = format!("Bearer {token}");
        let Stage::Deny(v) = run(&b, &request("POST", "/v1/invoices/1", &[("authorization", &auth)])).await else {
            panic!()
        };
        assert_eq!(v.status, Some(403));
        let body: Value = serde_json::from_slice(v.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["error"], "insufficient_scope");
        assert_eq!(body["scope"], "billing:write");
    }

    #[tokio::test]
    async fn unbound_path_on_governed_backend_denies() {
        let (token, ident) = pat_identity();
        let b = governed(ident, json!({}));
        let auth = format!("Bearer {token}");
        let Stage::Deny(v) = run(&b, &request("GET", "/v1/other", &[("authorization", &auth)])).await else {
            panic!()
        };
        let body: Value = serde_json::from_slice(v.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["error"], "no_scope_binding");
    }

    #[tokio::test]
    async fn approval_without_valkey_fails_closed() {
        let (token, ident) = pat_identity();
        let b = governed(
            ident,
            json!({"policies": [{"id": 1, "name": "gate-all", "action": "require_approval",
                                  "applies_to": "both", "expression": ""}]}),
        );
        let auth = format!("Bearer {token}");
        let Stage::Deny(v) = run(&b, &request("GET", "/v1/invoices/1", &[("authorization", &auth)])).await else {
            panic!()
        };
        assert_eq!(v.status, Some(503));
    }

    #[tokio::test]
    async fn unreachable_revocation_store_fails_closed_by_default() {
        let (token, ident) = pat_identity();
        let auth = format!("Bearer {token}");
        let req = request("GET", "/v1/invoices/1", &[("authorization", &auth)]);
        let down = ValkeyClient::from_legacy_url("redis://127.0.0.1:1").unwrap();

        let b = governed(ident.clone(), json!({}));
        let Stage::Deny(v) = run_with(&b, &req, Some(&down)).await else { panic!("expected deny") };
        assert_eq!(v.status, Some(503));
        let body: Value = serde_json::from_slice(v.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["error"], "temporarily_unavailable");

        let b = governed(ident, json!({"http": {"governed_backend_ids": [4], "revocation_fail_closed": false}}));
        assert!(matches!(run_with(&b, &req, Some(&down)).await, Stage::Pass(_)));
    }

    #[tokio::test]
    async fn anonymous_allow_still_denies_bound_paths() {
        let (_, ident) = pat_identity();
        let b = governed(ident, json!({"http": {"governed_backend_ids": [4], "anonymous": "allow"}}));
        let Stage::Deny(v) = run(&b, &request("GET", "/v1/invoices/1", &[])).await else { panic!() };
        assert_eq!(v.status, Some(401));
        assert!(matches!(run(&b, &request("GET", "/public", &[])).await, Stage::Pass(_)));
    }

    #[test]
    fn integer_fields() {
        assert!(integer_field("principal.id"));
        assert!(integer_field("budget.llm.remaining_pct"));
        assert!(!integer_field("principal.scopes"));
    }
}
