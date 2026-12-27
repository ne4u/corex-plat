//! API Armor — request-fingerprint, GraphQL analysis, schema and auth
//! validation, learned-profile anomaly detection. Port of the
//! `haproxy/api-armor` Rust workspace (body_parser's Lua pipeline) onto
//! the NOTIFY request object.
//!
//! Pipeline position (HAProxy emit parity): the listener-scoped parse
//! ran BEFORE security rules — so armor fields (graphql.*, api.*,
//! auth.*, http.request.fingerprint.*) resolve for rule expressions,
//! and schema/auth/anomaly denies fire before rule evaluation (rules
//! cannot skip armor; skip_all only gated the sections after it).
//!
//! Backend scope (`api_armor_scope=backend`) and backend-scoped auth /
//! schema rows match when the NOTIFY request carries `backend_id`
//! (Angie/XNGIN injects it before armor runs). Without `backend_id`,
//! backend-scoped policies do not match — see the API warning and
//! docs/parity.md.

pub mod discovery;
pub mod fingerprint;
pub mod graphql;
pub mod jwt;
pub mod pathutil;
pub mod pii;
pub mod schema;

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use corex_jwks::JwksCache;
use regex::Regex;
use serde_json::{Map, Value as Json};
use xngin_rs::Request;

use crate::config::ApiArmorCfg;

use self::fingerprint::Fingerprint;

/// Per-request armor extraction — carries every armor-derived field the
/// rules evaluator + pipeline decisions need.
#[derive(Debug)]
pub struct ArmorData {
    /// false for fp-only mode (req_fp without api_armor): graphql/
    /// schema/auth fields report missing like the old pipeline where
    /// api_body_parse never ran.
    pub armored: bool,
    pub fp: Fingerprint,
    /// GraphQL metrics — non-graphql traffic reports valid=true with
    /// empty fields (parity: `graphql.valid = false` must not match
    /// non-GraphQL requests).
    pub gql: Option<graphql::GraphqlAnalysis>,
    /// true when no schema applied OR validation passed (parity: the
    /// var was set to bool true by default and only flipped on failure).
    pub schema_valid: bool,
    pub schema_errors: String,
    pub auth_valid: bool,
    /// n | jwt | api_key (auth_type var parity — 'n' = none detected)
    pub auth_kind: String,
    pub auth_error: String,
    pub claims: Map<String, Json>,
    /// The matched policy's failure action (block|challenge|log_only).
    pub on_failure: String,
    /// A policy matched this listener at all.
    pub policy_matched: bool,
    /// Matched policy identity — challenge-ctx attribution
    /// (cap:cid "i"/"n": api_armor_auth policy id + label).
    pub policy_id: i64,
    pub policy_name: String,
    pub profile_anomaly: bool,
    /// Learned profile is in `enforce` mode (default is log-only).
    pub profile_enforce: bool,
    /// Schema exists for this endpoint but the media type cannot be validated.
    pub unsupported_media: bool,
    /// `%2F` / `%00` or another rejected path encoding.
    pub path_rejected: bool,
    /// Configured claim-header names. Always unset before any claim is copied.
    pub strip_headers: Vec<String>,
    /// Claim headers safe to set. Empty unless JWT validation fully succeeded.
    pub claim_headers: Vec<(String, String)>,
    /// Stable validated identity (`ak:<sha256>` or `jwt:<sub>`). Empty when invalid.
    pub identity: String,
    /// Parsed JSON body, when the media type was JSON. Shared via `Arc` so
    /// discovery PII sampling never clones the parsed tree. Not logged raw.
    pub body_json: Option<Arc<Json>>,
}

pub struct Armor {
    pub enabled: bool,
    max_body_bytes: u64,
    scope: String,
    path_res: Vec<Regex>,
    schemas: Vec<SchemaEntry>,
    /// method → schema indexes into `schemas` for first-pass filtering.
    schemas_by_method: HashMap<String, Vec<usize>>,
    policies: Vec<crate::config::AuthPolicyCfg>,
    key_lists: HashMap<i64, Vec<String>>,
    profiles: Vec<crate::config::ProfileCfg>,
    /// `(METHOD, learning_path)` → profile index for O(1) lookup.
    profiles_by_key: HashMap<(String, String), usize>,
    profiling: bool, // learning_enabled || schema_learning_enabled
    profiling_path: Arc<str>,
    profiling_max_body: usize,
    profiling_max_bytes: u64,
    backend_ids: Vec<i64>,
    /// Path patterns were configured but none compiled. Fail closed.
    path_patterns_failed: bool,
    /// JWKS key sets for asymmetric JWT policies. Agent-owned so bundle
    /// reloads keep the warm cache; `analyze` only ever `peek`s it.
    jwks: Arc<JwksCache>,
    /// One background refresh per JWKS URL at a time; waiters park on the
    /// `Notify`. Also the liveness token for the periodic refresher: it stops
    /// once the `Armor` that spawned it is replaced by a bundle reload.
    jwks_inflight: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Notify>>>>,
    /// Coalesced post-cooldown refresh timers (at most one queued per URL)
    /// when an unknown `kid` arrives while `refresh_cooldown` is active.
    jwks_deferred: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

/// Longest a request waits inline for a JWKS fetch (cold cache or unknown
/// `kid`). Must stay well under Angie's 50 ms default `xngin_timeout`; the
/// fetch itself carries on in the background and serves later requests.
///
/// Fail-closed behavior: if the cache is completely cold (before warmup
/// finishes) or a newly rotated `kid` arrives and the IdP takes longer than
/// 25 ms (or an earlier unknown-`kid` miss started the 30 s `refresh_cooldown`),
/// requests for that uncached key return 401 (`on_failure = block`) until the
/// background or post-cooldown fetch completes.
const JWKS_INLINE_BUDGET: std::time::Duration = std::time::Duration::from_millis(25);

/// JWKS cache for the agent: SSRF policy from `API_ARMOR_*` env vars
/// (private ranges stay reachable by default — internal IdPs are common).
pub fn new_jwks_cache() -> Arc<JwksCache> {
    Arc::new(JwksCache::with_policy(
        corex_ssrf::SsrfPolicy::from_env_vars(
            "API_ARMOR_SSRF_PROTECTION",
            "API_ARMOR_SSRF_BLOCK_PRIVATE",
            "API_ARMOR_JWKS_ALLOWLIST",
        ),
        corex_jwks::JwksConfig::default(),
    ))
}

struct SchemaEntry {
    id: i64,
    method: String,
    pattern: String,
    schema: Json,
    source_rank: u8,
    wildcards: i32,
    scope_rank: u8,
    listener_ids: Vec<i64>,
    backend_ids: Vec<i64>,
    body_required: bool,
    patterns: std::collections::HashMap<String, regex::Regex>,
}

impl Armor {
    pub fn load(cfg: &ApiArmorCfg) -> Self {
        Self::load_with_jwks(cfg, new_jwks_cache())
    }

    pub fn load_with_jwks(cfg: &ApiArmorCfg, jwks: Arc<JwksCache>) -> Self {
        let path_res: Vec<Regex> = cfg
            .path_patterns
            .iter()
            .filter_map(|p| Regex::new(&format!("(?i){p}")).ok())
            .collect();
        let mut schemas: Vec<SchemaEntry> = cfg
            .schemas
            .iter()
            .map(|s| {
                let pattern = pathutil::canonicalize_path(&s.path).unwrap_or_else(|_| s.path.clone());
                let wildcards = pattern.split('/').filter(|seg| seg.starts_with(':')).count() as i32;
                SchemaEntry {
                    id: s.id,
                    method: s.method.to_uppercase(),
                    pattern,
                    source_rank: if s.source.eq_ignore_ascii_case("openapi") { 0 } else { 1 },
                    wildcards,
                    scope_rank: if s.listener_ids.is_empty() && s.backend_ids.is_empty() { 1 } else { 0 },
                    listener_ids: s.listener_ids.clone(),
                    backend_ids: s.backend_ids.clone(),
                    body_required: s.body_required,
                    patterns: schema::compile_patterns(&s.schema),
                    schema: s.schema.clone(),
                }
            })
            .collect();
        schemas.sort_by(|a, b| {
            a.source_rank
                .cmp(&b.source_rank)
                .then(a.wildcards.cmp(&b.wildcards))
                .then(a.scope_rank.cmp(&b.scope_rank))
                .then(b.pattern.len().cmp(&a.pattern.len()))
                .then(a.id.cmp(&b.id))
        });
        let mut schemas_by_method: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, entry) in schemas.iter().enumerate() {
            schemas_by_method
                .entry(entry.method.clone())
                .or_default()
                .push(idx);
        }
        let profiles = cfg.profiles.clone();
        let mut profiles_by_key: HashMap<(String, String), usize> = HashMap::new();
        for (idx, p) in profiles.iter().enumerate() {
            if !p.learned {
                continue;
            }
            profiles_by_key.insert((p.method.to_uppercase(), p.path.clone()), idx);
        }
        let path_patterns_failed = !cfg.path_patterns.is_empty() && path_res.is_empty();
        let key_lists = cfg
            .api_key_lists
            .iter()
            .filter_map(|(k, v)| k.parse::<i64>().ok().map(|id| (id, v.clone())))
            .collect();
        let profiling = cfg.profiling_learning_enabled || cfg.schema_learning_enabled;
        if profiling && !cfg.profiling_log_path.is_empty() {
            if let Some(parent) = std::path::Path::new(&cfg.profiling_log_path).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
        }
        Self {
            enabled: cfg.enabled,
            max_body_bytes: cfg.max_body_bytes,
            scope: cfg.scope.clone(),
            path_res,
            schemas,
            schemas_by_method,
            policies: cfg.auth_policies.clone(),
            key_lists,
            profiles,
            profiles_by_key,
            profiling,
            profiling_path: cfg.profiling_log_path.as_str().into(),
            profiling_max_body: cfg.profile_log_max_body_bytes.max(1),
            profiling_max_bytes: if cfg.profile_log_max_bytes == 0 {
                100 * 1024 * 1024
            } else {
                cfg.profile_log_max_bytes
            },
            backend_ids: cfg.backend_ids.clone(),
            path_patterns_failed,
            jwks,
            jwks_inflight: Arc::default(),
            jwks_deferred: Arc::default(),
        }
    }

    /// Warm the JWKS cache for every enabled asymmetric policy, then renew
    /// proactively every half TTL (`refresh_now`) so steady-state traffic never
    /// hits an expired entry. While any URL is failing, retries tighten to the
    /// `failure_ttl` cadence so stale-if-error (`stale_max_age`) rides out IdP
    /// outages and recovers promptly. The loop ends when this `Armor` is
    /// dropped (bundle reload). No-op outside a tokio runtime (sync unit tests).
    pub fn spawn_jwks_warmup(&self) {
        let urls = self.jwks_urls();
        if urls.is_empty() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let jwks = self.jwks.clone();
        let alive = Arc::downgrade(&self.jwks_inflight);
        let every = (jwks.config().ttl / 2).max(std::time::Duration::from_millis(50));
        handle.spawn(async move {
            loop {
                let mut next_sleep = every;
                for url in &urls {
                    if alive.strong_count() == 0 {
                        return;
                    }
                    if let Err(e) = jwks.refresh_now(url).await {
                        tracing::warn!("API Armor JWKS refresh failed for {url}: {e}");
                        let retry = jwks
                            .retry_delay(url)
                            .unwrap_or(jwks.config().failure_ttl)
                            .max(std::time::Duration::from_millis(10));
                        next_sleep = next_sleep.min(retry);
                    }
                }
                tokio::time::sleep(next_sleep).await;
                if alive.strong_count() == 0 {
                    return;
                }
            }
        });
    }

    fn jwks_urls(&self) -> Vec<String> {
        let mut urls: Vec<String> = self
            .policies
            .iter()
            .filter(|p| p.enabled && jwt::is_asymmetric_alg(&p.jwt_algorithm))
            .filter_map(|p| p.jwt_jwks_url.clone())
            .filter(|u| !u.trim().is_empty())
            .collect();
        urls.sort();
        urls.dedup();
        urls
    }

    pub fn jwks_cache(&self) -> &Arc<JwksCache> {
        &self.jwks
    }

    /// Make sure a fresh signing key set for this request's bearer token is
    /// cached before the synchronous `analyze` pass. Configured URLs are kept
    /// warm in the background by `spawn_jwks_warmup`; when a request still hits
    /// a cold/expired entry or an unknown `kid` (cooldown-limited), one
    /// background refresh per URL runs and this request waits at most
    /// `JWKS_INLINE_BUDGET` for it to finish. If an unknown `kid` arrives while
    /// `refresh_cooldown` is active, a single coalesced background refresh is
    /// scheduled for the end of the cooldown so rotated keys are picked up
    /// without exceeding the 1-per-cooldown IdP rate limit. Expired key sets
    /// are never used unless refreshes since `fetched_at` are failing
    /// (stale-if-error up to `stale_max_age`).
    pub async fn prefetch_jwks(&self, req: &Request, listener_id: Option<i64>) {
        if self.policies.is_empty() {
            return;
        }
        let policy = select_policy(&self.policies, listener_id, request_backend_id(req));
        let Some(p) = policy else { return };
        if !matches!(p.auth_type.as_str(), "jwt" | "both") || !jwt::is_asymmetric_alg(&p.jwt_algorithm) {
            return;
        }
        let Some(url) = p.jwt_jwks_url.as_deref().filter(|u| !u.trim().is_empty()) else {
            return;
        };
        let Ok(token) = policy_token(req, p) else {
            return;
        };
        let kid = jwt::token_kid(token);
        if !self.jwks.needs_refresh(url, kid.as_deref()) {
            if let Some(wait) = self.jwks.cooldown_remaining(url, kid.as_deref()) {
                self.schedule_post_cooldown_refresh(url, kid, wait);
            }
            return;
        }

        let notify = self.start_jwks_fetch(url, kid);
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Re-check in case the background task finished before `enable()`.
        if !self.jwks.needs_refresh(url, None) && self.jwks.peek(url).is_some() {
            let inflight_done = !self
                .jwks_inflight
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(url);
            if inflight_done {
                return;
            }
        }

        let _ = tokio::time::timeout(JWKS_INLINE_BUDGET, notified).await;
    }

    fn start_jwks_fetch(&self, url: &str, kid: Option<String>) -> Arc<tokio::sync::Notify> {
        let (notify, leader) = {
            let mut inflight = self.jwks_inflight.lock().unwrap_or_else(|p| p.into_inner());
            match inflight.get(url) {
                Some(n) => (n.clone(), false),
                None => {
                    let n = Arc::new(tokio::sync::Notify::new());
                    inflight.insert(url.to_string(), n.clone());
                    (n, true)
                }
            }
        };
        if leader {
            let jwks = self.jwks.clone();
            let inflight = self.jwks_inflight.clone();
            let done = notify.clone();
            let url = url.to_string();
            tokio::spawn(async move {
                let _ = jwks.keys_for_kid(&url, kid.as_deref()).await;
                inflight.lock().unwrap_or_else(|p| p.into_inner()).remove(&url);
                done.notify_waiters();
            });
        }
        notify
    }

    fn schedule_post_cooldown_refresh(
        &self,
        url: &str,
        kid: Option<String>,
        wait: std::time::Duration,
    ) {
        let queued = self
            .jwks_deferred
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(url.to_string());
        if !queued {
            return;
        }
        let jwks = self.jwks.clone();
        let inflight = self.jwks_inflight.clone();
        let deferred = self.jwks_deferred.clone();
        let alive = Arc::downgrade(&self.jwks_inflight);
        let url = url.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(wait + std::time::Duration::from_millis(5)).await;
            deferred.lock().unwrap_or_else(|p| p.into_inner()).remove(&url);
            if alive.strong_count() == 0 || !jwks.needs_refresh(&url, kid.as_deref()) {
                return;
            }
            let (done, leader) = {
                let mut map = inflight.lock().unwrap_or_else(|p| p.into_inner());
                match map.get(&url) {
                    Some(n) => (n.clone(), false),
                    None => {
                        let n = Arc::new(tokio::sync::Notify::new());
                        map.insert(url.clone(), n.clone());
                        (n, true)
                    }
                }
            };
            if leader {
                let _ = jwks.keys_for_kid(&url, kid.as_deref()).await;
                inflight.lock().unwrap_or_else(|p| p.into_inner()).remove(&url);
                done.notify_waiters();
            }
        });
    }

    /// In-scope requests are armored regardless of method or Content-Type.
    /// `scope=backend` matches `backend_id` only; an unknown backend does
    /// not fall open onto every listener.
    pub fn gated(&self, req: &Request, listener_opted: bool) -> bool {
        if !self.enabled {
            return false;
        }
        let backend_id = request_backend_id(req);
        let path_ok = |raw: &str| {
            if self.path_patterns_failed {
                // Uncompilable patterns must not disable authentication.
                return true;
            }
            if self.path_res.is_empty() {
                return false;
            }
            let Ok(path) = pathutil::canonicalize_path(raw) else {
                return true; // rejected paths are still in scope so auth runs
            };
            self.path_res.iter().any(|r| r.is_match(&path))
        };
        match self.scope.as_str() {
            "backend" => {
                let Some(id) = backend_id else {
                    return false;
                };
                if self.backend_ids.is_empty() || !self.backend_ids.contains(&id) {
                    return false;
                }
                if self.path_res.is_empty() && !self.path_patterns_failed {
                    true
                } else {
                    path_ok(req.get("uri").unwrap_or(""))
                }
            }
            "path" => path_ok(req.get("uri").unwrap_or("")),
            _ => listener_opted,
        }
    }

    /// Body cap parity — `deny 413 if req.body_len gt max_body_bytes`.
    /// Callers deny when the wire body exceeds the cap.
    pub fn body_oversize(&self, req: &Request) -> bool {
        let len = crate::modules::request_body_len(req);
        self.max_body_bytes > 0 && len > self.max_body_bytes
    }

    /// The full analyze pass — api_body_parse parity. Called only after
    /// `gated()` returns true.
    pub fn analyze(&self, req: &Request, listener_id: Option<i64>) -> ArmorData {
        let backend_id = request_backend_id(req);
        let methods = effective_methods(req);
        let header_ct = req.header("content-type").unwrap_or("");
        let media = pathutil::classify_media(header_ct);
        let content_type = pathutil::canonical_media_type(header_ct);
        let raw_uri = req.get("uri").unwrap_or("/");
        let (path_rejected, path) = match pathutil::canonicalize_path(raw_uri) {
            Ok(path) => (false, path),
            Err(_) => (true, "/".to_string()),
        };
        let body_str = String::from_utf8_lossy(&req.body);
        let body_json = parse_json_body(media, &body_str);
        let fp = fingerprint::compute(req, match (&body_json, &body_str) {
            // The same bytes: read them once.
            (Some(json), Cow::Borrowed(_)) => fingerprint::Body::Parsed(json),
            _ => fingerprint::Body::Parse,
        });
        let json_invalid = media == pathutil::MediaKind::Json && !body_str.trim().is_empty() && body_json.is_none();

        let gql = analyze_graphql(req, &path, media, body_json.as_ref(), &body_str);

        let mut schema_valid = true;
        let mut schema_errors = String::new();
        let mut unsupported_media = false;
        if !path_rejected {
            for method in &methods {
                let idxs = self
                    .schemas_by_method
                    .get(&method.to_uppercase())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let Some(entry) = idxs.iter().map(|&i| &self.schemas[i]).find(|e| {
                    schema_applies(e, method, &path, listener_id, backend_id)
                }) else {
                    continue;
                };
                let body_absent = req.body.is_empty() && media == pathutil::MediaKind::Missing;
                if body_absent && !entry.body_required {
                    continue;
                }
                match media {
                    pathutil::MediaKind::Json | pathutil::MediaKind::Missing => {
                        if json_invalid {
                            schema_valid = false;
                            schema_errors = "invalid JSON".into();
                        } else {
                            let value = body_json.as_ref().unwrap_or(&Json::Null);
                            let result = schema::validate_compiled(value, &entry.schema, &entry.patterns);
                            if !result.valid {
                                schema_valid = false;
                                if schema_errors.is_empty() {
                                    schema_errors = result.errors.join("; ");
                                }
                            }
                        }
                    }
                    _ => unsupported_media = true,
                }
            }
        }

        // ---- Auth policy select + validate ----
        // Listener-scoped or global (empty listener_ids & backend_ids) policies.
        // Prefer a listener-specific policy over a global fallback so global
        // credentials cannot override stricter per-listener authentication.
        let policy = select_policy(&self.policies, listener_id, backend_id);
        let mut auth_valid = true;
        let mut auth_kind = "n".to_string();
        let mut auth_error = String::new();
        let mut claims = Map::new();
        let mut on_failure = "block".to_string();
        let mut strip_headers = Vec::new();
        let mut claim_headers = Vec::new();
        let mut identity = String::new();

        if let Some(p) = policy {
            auth_valid = false;
            on_failure = p.on_failure.clone();
            prepare_claim_headers(p, &mut strip_headers);
            match p.auth_type.as_str() {
                "jwt" => {
                    auth_kind = "jwt".into();
                    apply_jwt(self, req, p, &mut auth_valid, &mut auth_error, &mut claims, &mut identity);
                }
                "api_key" => {
                    auth_kind = "api_key".into();
                    apply_api_key(self, req, p, &mut auth_valid, &mut auth_error, &mut identity);
                }
                "both" => {
                    auth_kind = "jwt".into();
                    apply_jwt(self, req, p, &mut auth_valid, &mut auth_error, &mut claims, &mut identity);
                    if !auth_valid {
                        auth_kind = "api_key".into();
                        claims.clear();
                        identity.clear();
                        apply_api_key(self, req, p, &mut auth_valid, &mut auth_error, &mut identity);
                    }
                }
                other => {
                    // "none" used to fall through to JWT-or-API-key. It is not
                    // a supported mode; leaving it open would drop auth on
                    // policies saved before the UI stopped offering it.
                    auth_valid = false;
                    auth_error = format!("unsupported auth_type {other}");
                }
            }
            if auth_valid && auth_kind == "jwt" {
                fill_claim_headers(p, &claims, &mut claim_headers);
            } else {
                claims.clear();
            }
        }

        let primary_method = methods.first().map(String::as_str).unwrap_or("GET");
        let (profile_anomaly, profile_enforce) =
            self.profile_decision(primary_method, &path, &content_type, &auth_kind, body_json.as_ref(), gql.as_ref(), &fp);

        ArmorData {
            armored: true,
            fp,
            gql,
            schema_valid,
            schema_errors,
            auth_valid,
            auth_kind,
            auth_error,
            claims,
            on_failure,
            policy_matched: policy.is_some(),
            policy_id: policy.map(|p| p.id).unwrap_or(0),
            policy_name: policy.map(|p| p.name.clone()).unwrap_or_default(),
            profile_anomaly,
            profile_enforce,
            unsupported_media,
            path_rejected,
            strip_headers,
            claim_headers,
            identity,
            body_json: body_json.map(Arc::new),
        }
    }

    /// Compare the request to a learned profile using the profiler's dimension contract.
    /// Returns `(anomaly, enforce)`. `enforce` is true only when the profile mode is `enforce`.
    #[allow(clippy::too_many_arguments)]
    fn profile_decision(
        &self,
        method: &str,
        path: &str,
        content_type: &str,
        auth_kind: &str,
        body: Option<&Json>,
        gql: Option<&graphql::GraphqlAnalysis>,
        fp: &Fingerprint,
    ) -> (bool, bool) {
        let Ok(norm) = pathutil::learning_path(path) else {
            return (false, false);
        };
        let key = (method.to_uppercase(), norm);
        let Some(&idx) = self.profiles_by_key.get(&key) else {
            return (false, false);
        };
        let profile = &self.profiles[idx];
        let enforce = profile.enforcement.eq_ignore_ascii_case("enforce");
        let Some(dims) = profile.dimensions.as_object() else {
            return (false, enforce);
        };
        let mut keys = body
            .and_then(|v| v.as_object())
            .map(|o| o.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        keys.sort();
        for (dim, allowed) in dims {
            let Some(token) = dimension_token(dim, content_type, auth_kind, &keys, gql, fp) else {
                continue;
            };
            let values = allowed.get("values").unwrap_or(allowed);
            if !token_in_values(&token, values) {
                return (true, enforce);
            }
        }
        (false, enforce)
    }

    /// Profiling-log emit — one JSON line per armored request, appended
    /// to `profiling_log_path` when either learning flag is on
    /// (`write_profiling_log` parity; the backend profiler tails it).
    /// Takes what the decision was based on once it is made: the log's own
    /// thread makes the line. Without room there, the sample is dropped.
    /// `uid` is the ID of the request in the access log. Nothing is learned from a
    /// request that was `blocked`, by whatever check: it is only logged for the list
    /// of anomalies, if it differs from its profile.
    pub fn learn(&self, req: &Request, data: ArmorData, listener: Option<i64>, uid: &str, blocked: bool) {
        if !self.profiling || self.profiling_path.is_empty() || !data.armored {
            return;
        }
        if blocked && !data.profile_anomaly {
            return;
        }
        // Unauthenticated traffic is not a learning sample.
        if data.policy_matched && !data.auth_valid {
            return;
        }
        if data.path_rejected || data.unsupported_media || !data.schema_valid {
            return;
        }
        let uri = req.get("uri").unwrap_or("/");
        // A parsed body takes up several times what it was sent as.
        let size = 2048 + uri.len() + 8 * req.body.len();
        if !samples::room(size) {
            return;
        }
        samples::send(samples::Sample {
            time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            method: req.get("method").unwrap_or("GET").to_ascii_uppercase(),
            uri: uri.to_string(),
            content_type: req.header("content-type").unwrap_or("").to_string(),
            listener,
            // Only for a request that somebody may want to look into.
            sender: data
                .profile_anomaly
                .then(|| (req.get_ip("src-ip").map(|ip| ip.to_string()), uid.to_string())),
            blocked,
            data,
            path: Arc::clone(&self.profiling_path),
            max_bytes: self.profiling_max_bytes,
            max_body: self.profiling_max_body,
            size,
        });
    }
}

/// First failure warns on stderr; later failures stay quiet (the
/// request keeps flowing either way — parity with PROFILE_LOG_WARNED).
fn warn_profiling_log_once(msg: &str) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!("{msg}");
    }
}

impl ArmorData {
    /// req_fp-only mode — fingerprint fields populated, everything else
    /// defaults (graphql.valid → missing semantics via `armored=false`).
    pub fn fp_only(fp: Fingerprint) -> Self {
        Self {
            armored: false,
            fp,
            gql: None,
            schema_valid: true,
            schema_errors: String::new(),
            auth_valid: true,
            auth_kind: "n".into(),
            auth_error: String::new(),
            claims: Map::new(),
            on_failure: "block".into(),
            policy_matched: false,
            policy_id: 0,
            policy_name: String::new(),
            profile_anomaly: false,
            profile_enforce: false,
            unsupported_media: false,
            path_rejected: false,
            strip_headers: Vec::new(),
            claim_headers: Vec::new(),
            identity: String::new(),
            body_json: None,
        }
    }
}

pub(crate) fn request_backend_id(req: &Request) -> Option<i64> {
    let vars = req.fields.get("vars")?;
    let xngin_rs::Value::Kvl(pairs) = vars else {
        return None;
    };
    for (k, v) in pairs {
        if k == "backend_id" {
            if let xngin_rs::Value::Str(s) = v {
                return s.parse().ok();
            }
        }
    }
    None
}

pub(crate) fn effective_methods(req: &Request) -> Vec<String> {
    let wire = req.get("method").unwrap_or("GET").to_ascii_uppercase();
    let mut methods = vec![wire.clone()];
    for name in ["x-http-method-override", "x-http-method", "x-method-override"] {
        if let Some(value) = req.header(name) {
            let method = value.trim().to_ascii_uppercase();
            if !method.is_empty() && method != wire && !methods.contains(&method) {
                methods.push(method);
            }
        }
    }
    methods
}

fn schema_applies(
    entry: &SchemaEntry,
    method: &str,
    path: &str,
    listener_id: Option<i64>,
    backend_id: Option<i64>,
) -> bool {
    if !entry.method.eq_ignore_ascii_case(method) || !pathutil::path_matches(&entry.pattern, path) {
        return false;
    }
    if !entry.listener_ids.is_empty() && !listener_id.is_some_and(|id| entry.listener_ids.contains(&id)) {
        return false;
    }
    if !entry.backend_ids.is_empty() && !backend_id.is_some_and(|id| entry.backend_ids.contains(&id)) {
        return false;
    }
    true
}

fn parse_json_body(media: pathutil::MediaKind, body: &str) -> Option<Json> {
    match media {
        pathutil::MediaKind::Json => {
            if body.trim().is_empty() {
                Some(Json::Null)
            } else {
                serde_json::from_str(body).ok()
            }
        }
        pathutil::MediaKind::Missing if body.trim().is_empty() => Some(Json::Null),
        _ => None,
    }
}

fn analyze_graphql(
    req: &Request,
    path: &str,
    media: pathutil::MediaKind,
    body: Option<&Json>,
    body_str: &str,
) -> Option<graphql::GraphqlAnalysis> {
    if media == pathutil::MediaKind::Graphql {
        return Some(graphql::analyze(body_str));
    }
    if let Some(Json::Array(items)) = body {
        if !items.is_empty()
            && (path.contains("graphql") || items.iter().all(looks_like_graphql_value))
        {
            let batch: Vec<(&str, Option<&str>)> = items
                .iter()
                .filter_map(|item| {
                    let obj = item.as_object()?;
                    let query = obj.get("query")?.as_str()?;
                    let name = obj.get("operationName").and_then(|v| v.as_str());
                    Some((query, name))
                })
                .collect();
            if !batch.is_empty() {
                return Some(graphql::analyze_batch(&batch));
            }
        }
    }
    if let Some(obj) = body.and_then(|v| v.as_object()) {
        if looks_like_graphql_json(path, &Json::Object(obj.clone())) {
            let query = obj.get("query").and_then(|v| v.as_str())?;
            let name = obj.get("operationName").and_then(|v| v.as_str());
            return Some(graphql::analyze_named(query, name));
        }
    }
    let method = req.get("method").unwrap_or("");
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        if let Some(query) = query_param(req.get("uri").unwrap_or(""), "query") {
            if path.to_ascii_lowercase().contains("graphql") || looks_like_graphql_text(&query) {
                let name = query_param(req.get("uri").unwrap_or(""), "operationName");
                return Some(graphql::analyze_named(&query, name.as_deref()));
            }
        }
    }
    None
}

fn looks_like_graphql_text(query: &str) -> bool {
    let trimmed = query.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    trimmed.starts_with('{')
        || trimmed.starts_with('#')
        || trimmed.starts_with("query")
        || trimmed.starts_with("mutation")
        || trimmed.starts_with("subscription")
        || trimmed.starts_with("fragment")
}

fn looks_like_graphql_value(value: &Json) -> bool {
    value
        .as_object()
        .and_then(|obj| obj.get("query"))
        .and_then(|q| q.as_str())
        .is_some_and(|q| !q.trim().is_empty())
}

fn query_param(uri: &str, name: &str) -> Option<String> {
    let query = uri.split_once('?')?.1.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == name {
            return Some(percent_decode_query(value));
        }
    }
    None
}

fn percent_decode_query(value: &str) -> String {
    let value = value.replace('+', " ");
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn select_policy(
    policies: &[crate::config::AuthPolicyCfg],
    listener_id: Option<i64>,
    backend_id: Option<i64>,
) -> Option<&crate::config::AuthPolicyCfg> {
    let matches = |policy: &crate::config::AuthPolicyCfg| -> bool {
        if !policy.enabled {
            return false;
        }
        if !policy.listener_ids.is_empty() {
            let listener_ok = listener_id.is_some_and(|id| policy.listener_ids.contains(&id));
            let backend_ok = policy.backend_ids.is_empty()
                || backend_id.is_some_and(|id| policy.backend_ids.contains(&id));
            return listener_ok && backend_ok;
        }
        if !policy.backend_ids.is_empty() {
            return backend_id.is_some_and(|id| policy.backend_ids.contains(&id));
        }
        true
    };
    policies
        .iter()
        .find(|policy| matches(policy) && !policy.listener_ids.is_empty())
        .or_else(|| {
            policies
                .iter()
                .find(|policy| matches(policy) && policy.listener_ids.is_empty() && !policy.backend_ids.is_empty())
        })
        .or_else(|| {
            policies.iter().find(|policy| {
                matches(policy) && policy.listener_ids.is_empty() && policy.backend_ids.is_empty()
            })
        })
}

fn policy_secret(policy: &crate::config::AuthPolicyCfg) -> String {
    if let Some(secret) = policy.jwt_secret.as_ref().filter(|s| !s.is_empty()) {
        return secret.clone();
    }
    let Some(name) = policy.jwt_secret_env.as_deref() else {
        return String::new();
    };
    if !pathutil::jwt_secret_env_ok(name) {
        return String::new();
    }
    std::env::var(name).unwrap_or_default()
}

/// The request's JWT: the bearer token, or the policy's cookie. Two
/// different tokens are an error: the application might trust the one
/// that was not verified here.
fn policy_token<'r>(
    req: &'r Request,
    policy: &crate::config::AuthPolicyCfg,
) -> Result<&'r str, &'static str> {
    let bearer = jwt::extract_bearer_token(req.header("authorization").unwrap_or(""));
    let Some(cookie) = policy.jwt_cookie.as_deref().filter(|c| !c.is_empty()) else {
        return bearer.ok_or("invalid authorization header");
    };
    let mut tokens = crate::modules::params::cookie_values(req, cookie);
    tokens.extend(bearer.filter(|b| !tokens.contains(b)));
    match tokens[..] {
        [token] => Ok(token),
        [] => Err("missing token"),
        _ => Err("conflicting tokens"),
    }
}

fn apply_jwt(
    armor: &Armor,
    req: &Request,
    policy: &crate::config::AuthPolicyCfg,
    auth_valid: &mut bool,
    auth_error: &mut String,
    claims: &mut Map<String, Json>,
    identity: &mut String,
) {
    let token = match policy_token(req, policy) {
        Ok(token) => token,
        Err(error) => {
            *auth_valid = false;
            *auth_error = error.into();
            return;
        }
    };
    let result = if jwt::is_asymmetric_alg(&policy.jwt_algorithm) {
        let Some(url) = policy.jwt_jwks_url.as_deref().filter(|u| !u.trim().is_empty()) else {
            *auth_valid = false;
            *auth_error = "JWKS URL not configured".into();
            return;
        };
        // Populated by `prefetch_jwks` (async) just before `analyze`.
        let Some(keys) = armor.jwks.peek(url) else {
            *auth_valid = false;
            *auth_error = "JWKS unavailable".into();
            return;
        };
        jwt::validate_policy_jwt_jwks(
            token,
            &policy.jwt_algorithm,
            &keys,
            policy.jwt_require_exp,
            policy.jwt_issuer.as_deref(),
            policy.jwt_audience.as_deref(),
        )
    } else {
        let secret = policy_secret(policy);
        if secret.is_empty() {
            *auth_valid = false;
            *auth_error = "JWT secret not configured".into();
            return;
        }
        jwt::validate_policy_jwt(
            token,
            &secret,
            &policy.jwt_algorithm,
            policy.jwt_require_exp,
            policy.jwt_issuer.as_deref(),
            policy.jwt_audience.as_deref(),
        )
    };
    *auth_valid = result.valid;
    *auth_error = result.error;
    if result.valid {
        if let Json::Object(map) = result.claims {
            match map.get("sub") {
                Some(Json::String(sub)) => *identity = format!("jwt:{sub}"),
                // Not a string as RFC 7519 asks, but common.
                Some(Json::Number(sub)) => *identity = format!("jwt:{sub}"),
                _ => {}
            }
            *claims = map;
        }
    } else {
        claims.clear();
    }
}

fn apply_api_key(
    armor: &Armor,
    req: &Request,
    policy: &crate::config::AuthPolicyCfg,
    auth_valid: &mut bool,
    auth_error: &mut String,
    identity: &mut String,
) {
    let header = policy.api_key_header.as_deref().unwrap_or("X-API-Key");
    let key = req.header(&header.to_lowercase()).unwrap_or("");
    let valid = policy
        .api_key_list_id
        .and_then(|id| armor.key_lists.get(&id).cloned())
        .unwrap_or_default();
    let result = jwt::validate_api_key(key, &valid);
    *auth_valid = result.valid;
    if result.valid {
        auth_error.clear();
        *identity = format!("ak:{}", jwt::hash_api_key(key));
    } else {
        *auth_error = result.error;
        identity.clear();
    }
}

fn prepare_claim_headers(policy: &crate::config::AuthPolicyCfg, strip: &mut Vec<String>) {
    for entry in &policy.jwt_claim_headers {
        let header = entry.get("header").and_then(|v| v.as_str()).unwrap_or("").trim();
        if header.is_empty() {
            continue;
        }
        if !strip.iter().any(|existing| existing.eq_ignore_ascii_case(header)) {
            strip.push(header.to_string());
        }
    }
}

fn fill_claim_headers(policy: &crate::config::AuthPolicyCfg, claims: &Map<String, Json>, out: &mut Vec<(String, String)>) {
    for entry in &policy.jwt_claim_headers {
        let header = entry.get("header").and_then(|v| v.as_str()).unwrap_or("").trim();
        let claim = entry.get("claim").and_then(|v| v.as_str()).unwrap_or("");
        if header.is_empty() || !pathutil::claim_header_allowed(header) {
            continue;
        }
        if let Some(value) = claims.get(claim) {
            let text = value.as_str().map(str::to_string).unwrap_or_else(|| value.to_string());
            out.push((header.to_string(), text));
        }
    }
}

fn dimension_token(
    dim: &str,
    content_type: &str,
    auth_kind: &str,
    keys: &[String],
    gql: Option<&graphql::GraphqlAnalysis>,
    fp: &Fingerprint,
) -> Option<String> {
    match dim {
        "content_type" => Some(content_type.to_string()),
        "auth_type" => Some(auth_kind.to_string()),
        "body_structure" => {
            if keys.is_empty() {
                None
            } else {
                Some(pathutil::python_json_string_list(keys))
            }
        }
        "req_fp" => Some(fp.partial().to_string()).filter(|v| !v.is_empty()),
        "req_fp_param_keys" => Some(fp.param_keys().to_string()).filter(|v| !v.is_empty()),
        "req_fp_param_types" => Some(fp.param_types().to_string()).filter(|v| !v.is_empty()),
        "graphql" => gql.filter(|g| !g.operation.is_empty()).map(|g| {
            pathutil::python_json_graphql(&g.operation, g.depth, &g.query_hash)
        }),
        _ => None,
    }
}

fn token_in_values(token: &str, allowed: &Json) -> bool {
    match allowed {
        Json::Array(items) => items.iter().any(|item| item.as_str() == Some(token)),
        Json::String(value) => value == token,
        _ => false,
    }
}

fn profiling_record(sample: &samples::Sample) -> Json {
    let data = &sample.data;
    let fp = &data.fp;
    let raw_path = sample.uri.as_str();
    let path = pathutil::learning_path(raw_path)
        .or_else(|_| pathutil::canonicalize_path(raw_path))
        .unwrap_or_else(|_| raw_path.split(['?', '#']).next().unwrap_or("/").to_string());
    let mut entry = serde_json::json!({
        "ts": sample.time.to_string(),
        "method": sample.method,
        "path": path,
        "content_type": pathutil::canonical_media_type(&sample.content_type),
        "auth_type": data.auth_kind,
        "auth_valid": data.auth_valid,
        "schema_valid": data.schema_valid,
        "profile_anomaly": data.profile_anomaly,
        "req_fp": fp.partial(),
        "req_fp_ctype": fp.ctype(),
        "req_fp_param_keys": fp.param_keys(),
        "req_fp_param_types": fp.param_types(),
        "req_fp_path_depth": fp.path_depth(),
        "req_fp_hdr_count": fp.hdr_count(),
        "req_fp_body_depth": fp.body_depth.to_string(),
        "listener_id": sample.listener,
    });
    if let Some((client_ip, request_id)) = &sample.sender {
        entry["client_ip"] = serde_json::json!(client_ip);
        entry["request_id"] = serde_json::json!(request_id);
    }
    if sample.blocked {
        entry["denied"] = Json::Bool(true);
    }
    if let Some(g) = &data.gql {
        if !g.operation.is_empty() {
            entry["graphql"] = serde_json::json!({
                "operation": g.operation,
                "operation_name": g.operation_name,
                "depth": g.depth,
                "complexity": g.complexity,
                "field_count": g.field_count,
                "alias_count": g.alias_count,
                "fragment_count": g.fragment_count,
                "query_hash": g.query_hash,
                "valid": g.valid,
            });
        }
    }
    if let Some(json) = &data.body_json {
        if let Some(obj) = json.as_object() {
            let mut keys: Vec<String> = obj.keys().cloned().collect();
            keys.sort();
            entry["body_structure"] = serde_json::json!({"is_json": true, "top_keys": keys});
        }
        // No schema is to be learned from what was blocked.
        if !sample.blocked {
            entry["body_sample"] = serde_json::json!({
                "__armor_shape": true,
                "node": structural_shape(json, 0, sample.max_body),
            });
        }
    }
    entry
}

fn structural_shape(value: &Json, depth: u32, max_body: usize) -> Json {
    if depth > 8 {
        return serde_json::json!({"t": "object"});
    }
    match value {
        Json::Null => serde_json::json!({"t": "null"}),
        Json::Bool(_) => serde_json::json!({"t": "boolean"}),
        Json::Number(n) if n.is_i64() || n.is_u64() => serde_json::json!({"t": "integer"}),
        Json::Number(_) => serde_json::json!({"t": "number"}),
        Json::String(s) => serde_json::json!({"t": "string", "len": s.chars().count().min(max_body)}),
        Json::Array(items) => serde_json::json!({
            "t": "array",
            "len": items.len(),
            "items": items.first().map(|item| structural_shape(item, depth + 1, max_body)).unwrap_or(serde_json::json!({"t": "null"})),
        }),
        Json::Object(map) => {
            let mut fields = Map::new();
            for (key, child) in map.iter().take(64) {
                fields.insert(key.clone(), structural_shape(child, depth + 1, max_body));
            }
            serde_json::json!({"t": "object", "fields": fields})
        }
    }
}

/// The way of learning samples to the profiling log.
mod samples {
    use super::{profiling_record, warn_profiling_log_once, write_profiling_batch, ArmorData};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    const QUEUE: usize = 4096;
    /// Memory that waiting samples may take up, roughly.
    const QUEUE_BYTES: usize = 64 * 1024 * 1024;
    const BATCH: usize = 256;
    /// How long samples gather once the writer has caught up, so that few
    /// requests have to wake it.
    const GATHER: Duration = Duration::from_millis(5);

    static WAITING: AtomicUsize = AtomicUsize::new(0);
    static WAITING_BYTES: AtomicUsize = AtomicUsize::new(0);

    pub(super) struct Sample {
        pub time: u64,
        pub method: String,
        pub uri: String,
        pub content_type: String,
        pub listener: Option<i64>,
        /// The client's address and the ID of the request, if it differs from the profile.
        pub sender: Option<(Option<String>, String)>,
        pub blocked: bool,
        pub data: ArmorData,
        /// The log, and when it is rotated.
        pub path: Arc<str>,
        pub max_bytes: u64,
        pub max_body: usize,
        pub size: usize,
    }

    /// Asked before a request does any work for a sample.
    pub(super) fn room(size: usize) -> bool {
        static BEHIND: AtomicBool = AtomicBool::new(false);
        let room = WAITING.load(Relaxed) < QUEUE && WAITING_BYTES.load(Relaxed) + size <= QUEUE_BYTES;
        if !room && !BEHIND.swap(true, Relaxed) {
            tracing::warn!("API Armor profiling log cannot keep up with traffic: samples are dropped");
        }
        room
    }

    pub(super) fn send(sample: Sample) {
        static TX: OnceLock<SyncSender<Sample>> = OnceLock::new();
        let tx = TX.get_or_init(|| {
            let (tx, rx) = sync_channel(QUEUE);
            let writer = std::thread::Builder::new().name("armor-profile-log".into());
            if let Err(e) = writer.spawn(move || write(rx)) {
                warn_profiling_log_once(&format!("API Armor profiling log is off: {e}"));
            }
            tx
        });
        let size = sample.size;
        WAITING.fetch_add(1, Relaxed);
        WAITING_BYTES.fetch_add(size, Relaxed);
        if tx.try_send(sample).is_err() {
            taken(size);
        }
    }

    fn taken(size: usize) {
        WAITING.fetch_sub(1, Relaxed);
        WAITING_BYTES.fetch_sub(size, Relaxed);
    }

    fn write(rx: Receiver<Sample>) {
        let mut open = None;
        while let Ok(first) = rx.recv() {
            let mut batch = vec![first];
            batch.extend(rx.try_iter().take(BATCH - 1));
            for same_log in batch.chunk_by(|a, b| a.path == b.path) {
                let lines: Vec<String> = same_log
                    .iter()
                    .filter_map(|sample| serde_json::to_string(&profiling_record(sample)).ok())
                    .collect();
                let (path, max_bytes) = (&same_log[0].path, same_log[0].max_bytes);
                if let Err(e) = write_profiling_batch(&mut open, path, max_bytes, &lines) {
                    warn_profiling_log_once(&format!("API Armor profiling log write failed ({path}): {e}"));
                }
            }
            batch.iter().for_each(|sample| taken(sample.size));
            if batch.len() < BATCH {
                std::thread::sleep(GATHER);
            }
        }
    }
}

fn write_profiling_batch(
    open: &mut Option<(String, std::io::BufWriter<std::fs::File>, u64)>,
    path: &str,
    max_bytes: u64,
    lines: &[String],
) -> std::io::Result<()> {
    use std::io::Write;
    if lines.is_empty() {
        return Ok(());
    }
    let add: u64 = lines.iter().map(|l| l.len() as u64 + 1).sum();
    let need_reopen = match open {
        Some((p, _, size)) => p != path || (max_bytes > 0 && *size + add > max_bytes),
        None => true,
    };
    if need_reopen {
        if let Some((_, mut w, size)) = open.take() {
            let _ = w.flush();
            if max_bytes > 0 && size + add > max_bytes {
                // Rotation is handled below after drop.
                let _ = size;
            }
        }
        if let Some(parent) = std::path::Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
                }
            }
        }
        let mut size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if max_bytes > 0 && size + add > max_bytes && size > 0 {
            let _ = std::fs::rename(path, format!("{path}.1"));
            size = 0;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        *open = Some((path.to_string(), std::io::BufWriter::new(file), size));
    }
    if let Some((_, w, size)) = open.as_mut() {
        for line in lines {
            writeln!(w, "{line}")?;
        }
        w.flush()?;
        *size += add;
    }
    Ok(())
}

#[cfg(test)]
fn append_rotated(path: &str, max_bytes: u64, line: &str) -> std::io::Result<()> {
    // Test helper / sync path — keep open-writer semantics for unit tests.
    let mut open = None;
    write_profiling_batch(&mut open, path, max_bytes, &[line.to_string()])
}

fn looks_like_graphql_json(path: &str, body: &Json) -> bool {
    let Some(obj) = body.as_object() else {
        return false;
    };
    let Some(q) = obj.get("query").and_then(|v| v.as_str()) else {
        return false;
    };
    if path.to_ascii_lowercase().contains("graphql")
        || obj.contains_key("operationName")
        || obj.contains_key("variables")
    {
        return true;
    }
    let trimmed = q.trim_start_matches(|c: char| c.is_whitespace() || c == ',' || c == '\u{FEFF}');
    trimmed.starts_with('{')
        || trimmed.starts_with('#')
        || trimmed.starts_with("query")
        || trimmed.starts_with("mutation")
        || trimmed.starts_with("subscription")
        || trimmed.starts_with("fragment")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthPolicyCfg;
    use xngin_rs::Value;

    fn make_req(headers: &[(&str, &str)]) -> Request {
        let mut hdrs: xngin_rs::Map<xngin_rs::Values> = xngin_rs::Map::new();
        hdrs.insert("content-type".into(), vec!["application/json".into()]);
        for (k, v) in headers {
            hdrs.entry(k.to_ascii_lowercase().into())
                .or_default()
                .push(v.to_string().into());
        }
        let mut fields = xngin_rs::Map::new();
        fields.insert("method".into(), Value::Str("POST".into()));
        fields.insert("uri".into(), Value::Str("/api/test".into()));
        Request {
            msg: "http-request".into(),
            async_mode: false,
            fields,
            headers: hdrs,
            body: b"{}".to_vec(),
            full_body: true,
            body_truncated: false,
            headers_truncated: false,
        }
    }

    fn armor_with_both_policy(listener_ids: Vec<i64>) -> Armor {
        let mut api_key_lists = HashMap::new();
        api_key_lists.insert("1".into(), vec![jwt::hash_api_key("secret-key")]);
        let cfg = ApiArmorCfg {
            enabled: true,
            auth_policies: vec![AuthPolicyCfg {
                id: 42,
                name: "both-policy".into(),
                enabled: true,
                listener_ids,
                backend_ids: vec![],
                auth_type: "both".into(),
                jwt_secret: Some("jwt-secret".into()),
                api_key_header: Some("X-API-Key".into()),
                api_key_list_id: Some(1),
                on_failure: "block".into(),
                ..Default::default()
            }],
            api_key_lists,
            ..Default::default()
        };
        Armor::load(&cfg)
    }

    const JWKS_URL: &str = "https://idp.example/.well-known/jwks.json";

    fn jwks_armor(alg: &str, url: Option<&str>) -> Armor {
        let cfg = ApiArmorCfg {
            enabled: true,
            auth_policies: vec![AuthPolicyCfg {
                id: 9,
                name: "oidc".into(),
                enabled: true,
                auth_type: "jwt".into(),
                jwt_algorithm: alg.into(),
                jwt_jwks_url: url.map(str::to_string),
                jwt_issuer: Some("https://idp".into()),
                jwt_audience: Some("api".into()),
                on_failure: "block".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        Armor::load(&cfg)
    }

    fn seed_all(armor: &Armor) {
        use corex_jwks::testkeys::*;
        armor.jwks_cache().seed(
            JWKS_URL,
            [RSA_JWK, P256_JWK, ED25519_JWK]
                .iter()
                .map(|j| corex_jwks::Jwk::from_json(j).unwrap())
                .collect(),
        );
    }

    fn sign_jwt(alg: jsonwebtoken::Algorithm, pem: &str, kid: &str, exp_delta: i64) -> String {
        use jsonwebtoken::{encode, EncodingKey, Header};
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut h = Header::new(alg);
        h.kid = Some(kid.into());
        let key = match alg {
            jsonwebtoken::Algorithm::ES256 => EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
            jsonwebtoken::Algorithm::EdDSA => EncodingKey::from_ed_pem(pem.as_bytes()).unwrap(),
            _ => EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        };
        encode(
            &h,
            &serde_json::json!({"sub":"user-1","iss":"https://idp","aud":"api","exp": now + exp_delta}),
            &key,
        )
        .unwrap()
    }

    fn bearer(token: &str) -> Request {
        make_req(&[("authorization", &format!("Bearer {token}"))])
    }

    #[test]
    fn jwt_may_come_from_the_policy_cookie() {
        use corex_jwks::testkeys::*;
        let mut armor = jwks_armor("rs256", Some(JWKS_URL));
        seed_all(&armor);
        let alg = jsonwebtoken::Algorithm::RS256;
        let good = sign_jwt(alg, RSA_PRIVATE_PEM, "rsa-1", 600);
        let other = sign_jwt(alg, RSA_PRIVATE_PEM, "rsa-1", 900);
        let cookie = |c: String| make_req(&[("cookie", &c)]);
        let run = |armor: &Armor, req: &Request| {
            let d = armor.analyze(req, None);
            assert_eq!(d.auth_valid, d.identity == "jwt:user-1", "{}", d.auth_error);
            (d.auth_valid, d.auth_error)
        };

        // Not configured: a cookie is no credential.
        let r = cookie(format!("access_token={good}"));
        assert_eq!(run(&armor, &r), (false, "invalid authorization header".into()));

        armor.policies[0].jwt_cookie = Some("access_token".into());
        assert!(run(&armor, &r).0);
        assert!(run(&armor, &bearer(&good)).0, "the header still works");
        let same = make_req(&[
            ("authorization", &format!("Bearer {good}")),
            ("cookie", &format!("x=1; access_token={good}")),
        ]);
        assert!(run(&armor, &same).0);
        assert_eq!(run(&armor, &cookie("other=1".into())), (false, "missing token".into()));
        assert!(!run(&armor, &cookie("access_token=not.a.jwt".into())).0);

        // The application may trust whichever token was not verified here.
        let conflict = (false, "conflicting tokens".to_string());
        for req in [
            cookie(format!("access_token={good}; access_token=forged")),
            cookie(format!("access.token=forged; access_token={good}")),
            make_req(&[
                ("authorization", &format!("Bearer {good}")),
                ("cookie", &format!("access_token={other}")),
            ]),
        ] {
            assert_eq!(run(&armor, &req), conflict);
        }
    }

    async fn wait_for_jwks_hits(hits: &std::sync::atomic::AtomicUsize, expected: usize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let n = hits.load(std::sync::atomic::Ordering::SeqCst);
            if n >= expected {
                assert_eq!(n, expected, "JWKS endpoint hit count jumped past {expected}");
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "JWKS hits stayed at {n}, expected {expected}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn jwks_policy_accepts_rs_es_and_eddsa() {
        use corex_jwks::testkeys::*;
        use jsonwebtoken::Algorithm as A;
        let cases = [
            ("rs256", A::RS256, RSA_PRIVATE_PEM, "rsa-1"),
            ("ps256", A::PS256, RSA_PRIVATE_PEM, "rsa-1"),
            ("es256", A::ES256, P256_PRIVATE_PEM, "p256-1"),
            ("eddsa", A::EdDSA, ED25519_PRIVATE_PEM, "ed-1"),
        ];
        for (name, alg, pem, kid) in cases {
            let armor = jwks_armor(name, Some(JWKS_URL));
            seed_all(&armor);
            let res = armor.analyze(&bearer(&sign_jwt(alg, pem, kid, 300)), None);
            assert!(res.policy_matched && res.auth_valid, "{name}: {}", res.auth_error);
            assert_eq!(res.auth_kind, "jwt");
        }
    }

    #[test]
    fn jwks_policy_rejects_wrong_alg_expired_and_claims() {
        use corex_jwks::testkeys::*;
        use jsonwebtoken::Algorithm as A;
        let armor = jwks_armor("rs256", Some(JWKS_URL));
        seed_all(&armor);
        // Policy pins RS256: a PS256 token signed by the same key is refused.
        let ps = sign_jwt(A::PS256, RSA_PRIVATE_PEM, "rsa-1", 300);
        assert!(!armor.analyze(&bearer(&ps), None).auth_valid);
        // Expired beyond leeway.
        let old = sign_jwt(A::RS256, RSA_PRIVATE_PEM, "rsa-1", -3600);
        assert!(!armor.analyze(&bearer(&old), None).auth_valid);
        // Unknown kid.
        let unknown = sign_jwt(A::RS256, RSA_PRIVATE_PEM, "nope", 300);
        assert!(!armor.analyze(&bearer(&unknown), None).auth_valid);
        // Wrong issuer.
        let mut cfg_iss = jwks_armor("rs256", Some(JWKS_URL));
        cfg_iss.policies[0].jwt_issuer = Some("https://other".into());
        seed_all(&cfg_iss);
        let ok = sign_jwt(A::RS256, RSA_PRIVATE_PEM, "rsa-1", 300);
        assert!(!cfg_iss.analyze(&bearer(&ok), None).auth_valid);
        assert!(armor.analyze(&bearer(&ok), None).auth_valid);
    }

    #[test]
    fn jwks_policy_fails_closed_without_url_or_keys() {
        use corex_jwks::testkeys::*;
        let tok = sign_jwt(jsonwebtoken::Algorithm::RS256, RSA_PRIVATE_PEM, "rsa-1", 300);
        let no_url = jwks_armor("rs256", None);
        let r = no_url.analyze(&bearer(&tok), None);
        assert!(!r.auth_valid);
        assert_eq!(r.auth_error, "JWKS URL not configured");
        // Not prefetched / unreachable: nothing cached.
        let cold = jwks_armor("rs256", Some(JWKS_URL));
        let r = cold.analyze(&bearer(&tok), None);
        assert!(!r.auth_valid);
        assert_eq!(r.auth_error, "JWKS unavailable");
    }

    #[test]
    fn jwks_policy_rejects_hs_token_and_es512() {
        // HS256 token signed with the RSA public modulus text as secret
        // (classic alg-confusion) must never validate on the JWKS path.
        let armor = jwks_armor("rs256", Some(JWKS_URL));
        seed_all(&armor);
        let confused = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &serde_json::json!({"sub":"x","iss":"https://idp","aud":"api","exp": 4102444800i64}),
            &jsonwebtoken::EncodingKey::from_secret(corex_jwks::testkeys::RSA_JWK.as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert!(!armor.analyze(&bearer(&confused), None).auth_valid);
        let es512 = jwks_armor("es512", Some(JWKS_URL));
        seed_all(&es512);
        let tok = sign_jwt(
            jsonwebtoken::Algorithm::ES256,
            corex_jwks::testkeys::P256_PRIVATE_PEM,
            "p256-1",
            300,
        );
        assert!(!es512.analyze(&bearer(&tok), None).auth_valid);
    }

    #[test]
    fn hs_policy_still_rejects_asymmetric_token() {
        use corex_jwks::testkeys::*;
        let armor = Armor::load(&ApiArmorCfg {
            enabled: true,
            auth_policies: vec![AuthPolicyCfg {
                id: 1,
                enabled: true,
                auth_type: "jwt".into(),
                jwt_secret: Some("jwt-secret".into()),
                ..Default::default()
            }],
            ..Default::default()
        });
        let tok = sign_jwt(jsonwebtoken::Algorithm::RS256, RSA_PRIVATE_PEM, "rsa-1", 300);
        assert!(!armor.analyze(&bearer(&tok), None).auth_valid);
    }

    #[tokio::test]
    async fn prefetch_is_a_noop_for_hmac_and_missing_token() {
        let armor = jwks_armor("rs256", Some(JWKS_URL));
        // No Authorization header: nothing fetched, nothing cached.
        armor.prefetch_jwks(&make_req(&[]), None).await;
        assert!(armor.jwks_cache().status().is_empty());
        let hs = armor_with_both_policy(vec![]);
        hs.prefetch_jwks(&bearer("a.b.c"), None).await;
        assert!(hs.jwks_cache().status().is_empty());
    }

    /// JWKS endpoint on 127.0.0.1 that answers after `delay`.
    async fn slow_jwks_server(delay: std::time::Duration) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let h = h.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    let body = format!(r#"{{"keys":[{}]}}"#, corex_jwks::testkeys::RSA_JWK);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}/jwks.json"), hits)
    }

    fn jwks_armor_with_local_idp(url: &str) -> Armor {
        std::env::set_var("CX_ARMOR_TEST_JWKS_ALLOW", "127.0.0.1");
        let cache = Arc::new(JwksCache::with_policy(
            corex_ssrf::SsrfPolicy::from_env_vars("CX_ARMOR_TEST_PROT", "CX_ARMOR_TEST_PRIV", "CX_ARMOR_TEST_JWKS_ALLOW"),
            corex_jwks::JwksConfig::default(),
        ));
        let mut cfg = ApiArmorCfg {
            enabled: true,
            ..Default::default()
        };
        cfg.auth_policies = vec![AuthPolicyCfg {
            id: 9,
            name: "oidc".into(),
            enabled: true,
            auth_type: "jwt".into(),
            jwt_algorithm: "rs256".into(),
            jwt_jwks_url: Some(url.into()),
            jwt_issuer: Some("https://idp".into()),
            jwt_audience: Some("api".into()),
            on_failure: "block".into(),
            ..Default::default()
        }];
        Armor::load_with_jwks(&cfg, cache)
    }

    #[tokio::test]
    async fn slow_idp_never_holds_a_request_past_the_inline_budget() {
        use corex_jwks::testkeys::RSA_PRIVATE_PEM;
        let (url, hits) = slow_jwks_server(std::time::Duration::from_millis(150)).await;
        let armor = jwks_armor_with_local_idp(&url);
        let req = bearer(&sign_jwt(jsonwebtoken::Algorithm::RS256, RSA_PRIVATE_PEM, "rsa-1", 300));

        // Cold cache: the request waits at most the budget, then fails closed.
        let t = std::time::Instant::now();
        armor.prefetch_jwks(&req, None).await;
        assert!(t.elapsed() < std::time::Duration::from_millis(100), "{:?}", t.elapsed());
        assert!(!armor.analyze(&req, None).auth_valid);

        // Concurrent requests share the single in-flight fetch.
        armor.prefetch_jwks(&req, None).await;
        armor.prefetch_jwks(&req, None).await;

        // The background fetch completes and later requests pass immediately.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        let t = std::time::Instant::now();
        armor.prefetch_jwks(&req, None).await;
        assert!(t.elapsed() < std::time::Duration::from_millis(10));
        let res = armor.analyze(&req, None);
        assert!(res.auth_valid, "{}", res.auth_error);
    }

    #[tokio::test]
    async fn expired_key_set_never_authorizes_removed_key_while_refresh_runs() {
        use corex_jwks::testkeys::{P256_JWK, RSA_JWK, RSA_PRIVATE_PEM};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(std::sync::Mutex::new((
            std::time::Duration::ZERO,
            format!(r#"{{"keys":[{RSA_JWK}]}}"#),
        )));
        let st = state.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let st = st.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let (delay, body) = st.lock().unwrap().clone();
                    tokio::time::sleep(delay).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        let url = format!("http://127.0.0.1:{port}/jwks.json");

        std::env::set_var("CX_ARMOR_TEST_JWKS_ALLOW", "127.0.0.1");
        let cache = Arc::new(JwksCache::with_policy(
            corex_ssrf::SsrfPolicy::from_env_vars(
                "CX_ARMOR_TEST_PROT",
                "CX_ARMOR_TEST_PRIV",
                "CX_ARMOR_TEST_JWKS_ALLOW",
            ),
            corex_jwks::JwksConfig {
                ttl: std::time::Duration::from_millis(40),
                refresh_cooldown: std::time::Duration::ZERO,
                ..Default::default()
            },
        ));
        let mut cfg = ApiArmorCfg {
            enabled: true,
            ..Default::default()
        };
        cfg.auth_policies = vec![AuthPolicyCfg {
            id: 9,
            name: "oidc".into(),
            enabled: true,
            auth_type: "jwt".into(),
            jwt_algorithm: "rs256".into(),
            jwt_jwks_url: Some(url.clone()),
            jwt_issuer: Some("https://idp".into()),
            jwt_audience: Some("api".into()),
            on_failure: "block".into(),
            ..Default::default()
        }];
        let armor = Armor::load_with_jwks(&cfg, cache);

        let removed_req = bearer(&sign_jwt(
            jsonwebtoken::Algorithm::RS256,
            RSA_PRIVATE_PEM,
            "rsa-1",
            300,
        ));
        // prefetch waits at most JWKS_INLINE_BUDGET (25 ms). On a loaded runner
        // the local IdP can miss that window, so wait until the current key set
        // is cached before exercising expiry. The later checks still require
        // that a removed key is never authorized.
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            armor.prefetch_jwks(&removed_req, None).await;
            if armor.analyze(&removed_req, None).auth_valid {
                break;
            }
            assert!(
                std::time::Instant::now() < ready_deadline,
                "initial JWKS fetch did not authorize the current RSA key"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // Issuer removes rsa-1 and takes longer than JWKS_INLINE_BUDGET to reply.
        *state.lock().unwrap() = (
            std::time::Duration::from_millis(120),
            format!(r#"{{"keys":[{P256_JWK}]}}"#),
        );
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;

        // Past TTL while refresh is still in flight: removed key must NOT pass.
        let t = std::time::Instant::now();
        armor.prefetch_jwks(&removed_req, None).await;
        assert!(t.elapsed() < std::time::Duration::from_millis(100));
        assert!(
            !armor.analyze(&removed_req, None).auth_valid,
            "expired key set must not authorize while refresh is in flight"
        );

        // After the background refresh finishes, the removed key stays rejected.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!armor.analyze(&removed_req, None).auth_valid);
    }

    #[tokio::test]
    async fn background_warmup_renews_before_ttl_so_slow_idp_never_stalls_requests() {
        use corex_jwks::testkeys::RSA_PRIVATE_PEM;
        let (url, hits) = slow_jwks_server(std::time::Duration::from_millis(60)).await;
        std::env::set_var("CX_ARMOR_TEST_JWKS_ALLOW", "127.0.0.1");
        let cache = Arc::new(JwksCache::with_policy(
            corex_ssrf::SsrfPolicy::from_env_vars(
                "CX_ARMOR_TEST_PROT",
                "CX_ARMOR_TEST_PRIV",
                "CX_ARMOR_TEST_JWKS_ALLOW",
            ),
            corex_jwks::JwksConfig {
                ttl: std::time::Duration::from_millis(240),
                ..Default::default()
            },
        ));
        let mut cfg = ApiArmorCfg {
            enabled: true,
            ..Default::default()
        };
        cfg.auth_policies = vec![AuthPolicyCfg {
            id: 9,
            name: "oidc".into(),
            enabled: true,
            auth_type: "jwt".into(),
            jwt_algorithm: "rs256".into(),
            jwt_jwks_url: Some(url),
            jwt_issuer: Some("https://idp".into()),
            jwt_audience: Some("api".into()),
            on_failure: "block".into(),
            ..Default::default()
        }];
        let armor = Armor::load_with_jwks(&cfg, cache);
        armor.spawn_jwks_warmup();

        // Wait past the initial 240 ms TTL: warmup should have proactively
        // refreshed at ~120 ms so the cache is still fresh.
        tokio::time::sleep(std::time::Duration::from_millis(320)).await;
        assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 2);

        let req = bearer(&sign_jwt(
            jsonwebtoken::Algorithm::RS256,
            RSA_PRIVATE_PEM,
            "rsa-1",
            300,
        ));
        let t = std::time::Instant::now();
        armor.prefetch_jwks(&req, None).await;
        assert!(t.elapsed() < std::time::Duration::from_millis(10));
        assert!(armor.analyze(&req, None).auth_valid);
    }

    #[tokio::test]
    async fn idp_outage_longer_than_failure_ttl_serves_stale_keys_and_warmup_recovers() {
        use corex_jwks::testkeys::{P256_JWK, P256_PRIVATE_PEM, RSA_JWK, RSA_PRIVATE_PEM};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(std::sync::Mutex::new((
            200u16,
            format!(r#"{{"keys":[{RSA_JWK}]}}"#),
        )));
        let st = state.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let st = st.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let (code, body) = st.lock().unwrap().clone();
                    let status = if code == 200 { "200 OK" } else { "503 Service Unavailable" };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        let url = format!("http://127.0.0.1:{port}/jwks.json");

        std::env::set_var("CX_ARMOR_TEST_JWKS_ALLOW", "127.0.0.1");
        let cache = Arc::new(JwksCache::with_policy(
            corex_ssrf::SsrfPolicy::from_env_vars(
                "CX_ARMOR_TEST_PROT",
                "CX_ARMOR_TEST_PRIV",
                "CX_ARMOR_TEST_JWKS_ALLOW",
            ),
            corex_jwks::JwksConfig {
                ttl: std::time::Duration::from_millis(80),
                failure_ttl: std::time::Duration::from_millis(30),
                stale_max_age: std::time::Duration::from_secs(5),
                ..Default::default()
            },
        ));
        let mut cfg = ApiArmorCfg {
            enabled: true,
            ..Default::default()
        };
        cfg.auth_policies = vec![AuthPolicyCfg {
            id: 11,
            name: "oidc".into(),
            enabled: true,
            auth_type: "jwt".into(),
            jwt_algorithm: "rs256".into(),
            jwt_jwks_url: Some(url),
            jwt_issuer: Some("https://idp".into()),
            jwt_audience: Some("api".into()),
            on_failure: "block".into(),
            ..Default::default()
        }];
        let armor = Armor::load_with_jwks(&cfg, cache);
        armor.spawn_jwks_warmup();

        let rsa_req = bearer(&sign_jwt(
            jsonwebtoken::Algorithm::RS256,
            RSA_PRIVATE_PEM,
            "rsa-1",
            300,
        ));
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if armor.analyze(&rsa_req, None).auth_valid {
                break;
            }
            assert!(
                std::time::Instant::now() < ready_deadline,
                "JWKS warmup did not authorize the current RSA key"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // IdP goes down and stays down for > 3x failure_ttl past TTL.
        *state.lock().unwrap() = (503, String::new());
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        armor.prefetch_jwks(&rsa_req, None).await;
        let res = armor.analyze(&rsa_req, None);
        assert!(
            res.auth_valid,
            "stale keys must stay valid past failure_ttl while within stale_max_age: {}",
            res.auth_error
        );

        // IdP recovers with rotated key set; failure_ttl warmup cadence picks it up.
        *state.lock().unwrap() = (200, format!(r#"{{"keys":[{RSA_JWK},{P256_JWK}]}}"#));
        tokio::time::sleep(std::time::Duration::from_millis(90)).await;
        assert!(armor
            .jwks_cache()
            .status()
            .first()
            .is_some_and(|s| s.last_error.is_none() && s.kids.contains(&"p256-1".to_string())));
        let _ = P256_PRIVATE_PEM;
    }

    #[tokio::test]
    async fn unknown_kid_during_cooldown_triggers_deferred_background_refresh() {
        use corex_jwks::testkeys::{P256_JWK, P256_PRIVATE_PEM, RSA_JWK};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = Arc::new(std::sync::Mutex::new(format!(r#"{{"keys":[{RSA_JWK}]}}"#)));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let b = body.clone();
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let b = b.clone();
                let h = h.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let payload = b.lock().unwrap().clone();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        let url = format!("http://127.0.0.1:{port}/jwks.json");

        std::env::set_var("CX_ARMOR_TEST_JWKS_ALLOW", "127.0.0.1");
        let cache = Arc::new(JwksCache::with_policy(
            corex_ssrf::SsrfPolicy::from_env_vars(
                "CX_ARMOR_TEST_PROT",
                "CX_ARMOR_TEST_PRIV",
                "CX_ARMOR_TEST_JWKS_ALLOW",
            ),
            corex_jwks::JwksConfig {
                // Long enough that a slow unknown-kid fetch cannot exhaust the
                // cooldown before the in-cooldown assertions run.
                refresh_cooldown: std::time::Duration::from_millis(400),
                ..Default::default()
            },
        ));
        let mut cfg = ApiArmorCfg {
            enabled: true,
            ..Default::default()
        };
        cfg.auth_policies = vec![AuthPolicyCfg {
            id: 12,
            name: "oidc".into(),
            enabled: true,
            auth_type: "jwt".into(),
            jwt_algorithm: "es256".into(),
            jwt_jwks_url: Some(url.clone()),
            jwt_issuer: Some("https://idp".into()),
            jwt_audience: Some("api".into()),
            on_failure: "block".into(),
            ..Default::default()
        }];
        let armor = Armor::load_with_jwks(&cfg, cache);
        armor.jwks_cache().keys(&url).await.unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // An unknown kid starts the cooldown before the IdP publishes p256-1.
        let rotated = bearer(&sign_jwt(
            jsonwebtoken::Algorithm::ES256,
            P256_PRIVATE_PEM,
            "p256-1",
            300,
        ));
        armor.prefetch_jwks(&rotated, None).await;
        assert!(!armor.analyze(&rotated, None).auth_valid);
        // prefetch waits at most 25 ms; the unknown-kid refresh can still be
        // in flight on a loaded runner.
        wait_for_jwks_hits(&hits, 2).await;
        let refresh_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let status = armor.jwks_cache().status();
            let refreshed = status.first().is_some_and(|s| {
                s.last_error.is_none()
                    && s.kids.iter().any(|k| k == "rsa-1")
                    && !s.kids.iter().any(|k| k == "p256-1")
            });
            if refreshed && armor.jwks_cache().peek(&url).is_some() {
                break;
            }
            assert!(
                std::time::Instant::now() < refresh_deadline,
                "unknown kid refresh did not finish: {status:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(!armor.analyze(&rotated, None).auth_valid);

        // IdP publishes p256-1 during the cooldown; multiple requests arrive
        // inside the cooldown — none hit the IdP early, and one coalesced
        // refresh runs automatically once the cooldown expires.
        *body.lock().unwrap() = format!(r#"{{"keys":[{RSA_JWK},{P256_JWK}]}}"#);
        for _ in 0..4 {
            armor.prefetch_jwks(&rotated, None).await;
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        wait_for_jwks_hits(&hits, 3).await;
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            armor.prefetch_jwks(&rotated, None).await;
            if armor.analyze(&rotated, None).auth_valid {
                break;
            }
            assert!(
                std::time::Instant::now() < ready_deadline,
                "deferred JWKS refresh did not authorize the rotated key"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn token_kid_reads_unverified_header() {
        let tok = sign_jwt(
            jsonwebtoken::Algorithm::RS256,
            corex_jwks::testkeys::RSA_PRIVATE_PEM,
            "rsa-1",
            300,
        );
        assert_eq!(jwt::token_kid(&tok).as_deref(), Some("rsa-1"));
        assert_eq!(jwt::token_kid("garbage"), None);
    }

    #[test]
    fn auth_both_rejects_missing_credentials() {
        let armor = armor_with_both_policy(vec![7]);
        let res = armor.analyze(&make_req(&[]), Some(7));
        assert!(res.policy_matched);
        assert!(!res.auth_valid, "auth_type=both must reject unauthenticated requests");
    }

    #[test]
    fn auth_both_accepts_api_key_fallback() {
        let armor = armor_with_both_policy(vec![7]);
        let res = armor.analyze(&make_req(&[("x-api-key", "secret-key")]), Some(7));
        assert!(res.policy_matched);
        assert!(res.auth_valid);
        assert_eq!(res.auth_kind, "api_key");
    }

    #[test]
    fn auth_global_policy_matches_without_listener_id() {
        let armor = armor_with_both_policy(vec![]);
        let res = armor.analyze(&make_req(&[]), None);
        assert!(res.policy_matched);
        assert_eq!(res.policy_id, 42);
        assert!(!res.auth_valid);
    }

    #[test]
    fn auth_listener_policy_takes_precedence_over_global_policy() {
        let mut api_key_lists = HashMap::new();
        api_key_lists.insert("1".into(), vec![jwt::hash_api_key("global-key")]);
        api_key_lists.insert("2".into(), vec![jwt::hash_api_key("listener-key")]);
        let cfg = ApiArmorCfg {
            enabled: true,
            auth_policies: vec![
                AuthPolicyCfg {
                    id: 1,
                    name: "global".into(),
                    enabled: true,
                    listener_ids: vec![],
                    backend_ids: vec![],
                    auth_type: "api_key".into(),
                    api_key_header: Some("X-API-Key".into()),
                    api_key_list_id: Some(1),
                    on_failure: "block".into(),
                    ..Default::default()
                },
                AuthPolicyCfg {
                    id: 2,
                    name: "listener-7".into(),
                    enabled: true,
                    listener_ids: vec![7],
                    backend_ids: vec![],
                    auth_type: "api_key".into(),
                    api_key_header: Some("X-API-Key".into()),
                    api_key_list_id: Some(2),
                    on_failure: "block".into(),
                    ..Default::default()
                },
            ],
            api_key_lists,
            ..Default::default()
        };
        let armor = Armor::load(&cfg);
        let res = armor.analyze(&make_req(&[("x-api-key", "global-key")]), Some(7));
        assert_eq!(res.policy_id, 2);
        assert!(!res.auth_valid, "global key must not satisfy listener-specific policy");
    }

    #[test]
    fn json_search_query_field_is_not_treated_as_invalid_graphql() {
        let armor = Armor::load(&ApiArmorCfg {
            enabled: true,
            ..Default::default()
        });
        let mut req = make_req(&[]);
        req.fields.insert("uri".into(), Value::Str("/api/search".into()));
        req.body = br#"{"query":"running shoes"}"#.to_vec();
        let res = armor.analyze(&req, None);
        assert!(res.gql.is_none(), "non-GraphQL JSON search must not be parsed as GraphQL");

        // Malformed query on /graphql is still validated and rejected.
        req.fields.insert("uri".into(), Value::Str("/graphql".into()));
        let res_gql = armor.analyze(&req, None);
        assert!(!res_gql.gql.unwrap().valid);
    }

    fn req_with(method: &str, uri: &str, content_type: Option<&str>, body: &str) -> Request {
        let mut req = make_req(&[]);
        if content_type.is_none() {
            req.headers.remove("content-type");
        } else if let Some(ct) = content_type {
            req.headers.insert("content-type".into(), vec![ct.to_string().into()]);
        }
        req.fields.insert("method".into(), Value::Str(method.to_string().into()));
        req.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
        req.body = body.as_bytes().to_vec();
        req
    }

    #[test]
    fn auth_runs_for_get_delete_and_non_json_types() {
        let armor = armor_with_both_policy(vec![7]);
        for (method, ct) in [
            ("GET", None),
            ("DELETE", None),
            ("POST", Some("text/plain")),
            ("POST", Some("application/vnd.api+json")),
            ("POST", Some("multipart/form-data")),
        ] {
            let req = req_with(method, "/api/test", ct, "");
            assert!(armor.gated(&req, true), "{method} {ct:?} must be in scope");
            let res = armor.analyze(&req, Some(7));
            assert!(res.policy_matched, "{method}");
            assert!(!res.auth_valid, "{method} {ct:?} must not skip auth");
        }
        assert!(!armor.gated(&req_with("GET", "/api/test", None, ""), false));
    }

    #[test]
    fn schema_returns_unsupported_media_and_validates_json_suffix() {
        let cfg = ApiArmorCfg {
            enabled: true,
            schemas: vec![crate::config::SchemaCfg {
                method: "POST".into(),
                path: "/api/test".into(),
                schema: serde_json::json!({"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}),
                source: "openapi".into(),
                body_required: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let armor = Armor::load(&cfg);
        let plain = armor.analyze(&req_with("POST", "/api/test", Some("text/plain"), "name=a"), None);
        assert!(plain.unsupported_media);
        let vendor = armor.analyze(
            &req_with("POST", "/api/test/", Some("application/vnd.api+json"), r#"{"name":"a"}"#),
            None,
        );
        assert!(!vendor.unsupported_media);
        assert!(vendor.schema_valid, "{}", vendor.schema_errors);
        let missing = armor.analyze(&req_with("POST", "/api/test", None, ""), None);
        assert!(!missing.unsupported_media);
        assert!(!missing.schema_valid);

        let optional = Armor::load(&ApiArmorCfg {
            enabled: true,
            schemas: vec![crate::config::SchemaCfg {
                method: "POST".into(),
                path: "/api/test".into(),
                schema: serde_json::json!({"type": "object"}),
                body_required: false,
                ..Default::default()
            }],
            ..Default::default()
        });
        let absent = optional.analyze(&req_with("POST", "/api/test", None, ""), None);
        assert!(absent.schema_valid);
        assert!(!absent.unsupported_media);
    }

    #[test]
    fn backend_policy_matches_backend_id_and_none_does_not_allow() {
        let mut fields = xngin_rs::Map::new();
        fields.insert("method".into(), Value::Str("GET".into()));
        fields.insert("uri".into(), Value::Str("/api/test".into()));
        fields.insert(
            "vars".into(),
            Value::Kvl(vec![("backend_id".into(), Value::Str("9".into()))]),
        );
        let req = Request {
            msg: "http-request".into(),
            async_mode: false,
            fields,
            headers: Default::default(),
            body: Vec::new(),
            full_body: true,
            body_truncated: false,
            headers_truncated: false,
        };
        let cfg = ApiArmorCfg {
            enabled: true,
            scope: "backend".into(),
            backend_ids: vec![9],
            auth_policies: vec![AuthPolicyCfg {
                id: 3,
                name: "backend-only".into(),
                enabled: true,
                backend_ids: vec![9],
                auth_type: "api_key".into(),
                api_key_header: Some("X-API-Key".into()),
                api_key_list_id: Some(1),
                on_failure: "block".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let armor = Armor::load(&cfg);
        assert!(armor.gated(&req, false));
        let res = armor.analyze(&req, None);
        assert!(res.policy_matched);
        assert!(!res.auth_valid);

        let none = Armor::load(&ApiArmorCfg {
            enabled: true,
            auth_policies: vec![AuthPolicyCfg {
                id: 4,
                name: "legacy-none".into(),
                enabled: true,
                auth_type: "none".into(),
                on_failure: "block".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let res = none.analyze(&req_with("GET", "/api/test", None, ""), Some(1));
        assert!(res.policy_matched);
        assert!(!res.auth_valid);
    }

    #[test]
    fn listener_schema_wins_over_older_global_schema() {
        let cfg = ApiArmorCfg {
            enabled: true,
            schemas: vec![
                crate::config::SchemaCfg {
                    method: "POST".into(),
                    path: "/api/test".into(),
                    schema: serde_json::json!({"type": "object", "properties": {"id": {"type": "string"}}}),
                    source: "openapi".into(),
                    body_required: true,
                    ..Default::default()
                },
                crate::config::SchemaCfg {
                    method: "POST".into(),
                    path: "/api/test".into(),
                    schema: serde_json::json!({"type": "object", "properties": {"id": {"type": "integer"}}}),
                    source: "openapi".into(),
                    listener_ids: vec![7],
                    body_required: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let armor = Armor::load(&cfg);
        let req = req_with("POST", "/api/test", Some("application/json"), r#"{"id":1}"#);
        let scoped = armor.analyze(&req, Some(7));
        assert!(scoped.schema_valid, "{}", scoped.schema_errors);
        let global = armor.analyze(&req, Some(8));
        assert!(!global.schema_valid);
    }

    #[test]
    fn learned_profile_contract_matches_profiler_shape() {
        let dims = serde_json::json!({
            "content_type": {"values": ["application/json"], "count": 2},
            "auth_type": {"values": ["n"], "count": 2},
            "body_structure": {"values": ["[\"email\", \"name\"]"], "count": 2}
        });
        let cfg = ApiArmorCfg {
            enabled: true,
            profiles: vec![crate::config::ProfileCfg {
                method: "POST".into(),
                path: "/users/:id".into(),
                dimensions: dims,
                learned: true,
                enforcement: "log_only".into(),
            }],
            ..Default::default()
        };
        let armor = Armor::load(&cfg);
        let ok = armor.analyze(
            &req_with("POST", "/users/2/", Some("application/json"), r#"{"name":"a","email":"b"}"#),
            None,
        );
        assert!(!ok.profile_anomaly, "profiler values must not 403 a matching request");
        assert!(!ok.profile_enforce);
        let bad = armor.analyze(
            &req_with("POST", "/users/2", Some("text/plain"), "nope"),
            None,
        );
        assert!(bad.profile_anomaly);
        assert!(!bad.profile_enforce);

        let mut enforce = cfg_profile_enforce();
        enforce.profiles[0].enforcement = "enforce".into();
        let enforcing = Armor::load(&enforce);
        let denied = enforcing.analyze(
            &req_with("POST", "/users/2", Some("text/plain"), "nope"),
            None,
        );
        assert!(denied.profile_anomaly && denied.profile_enforce);
    }

    fn cfg_profile_enforce() -> ApiArmorCfg {
        ApiArmorCfg {
            enabled: true,
            profiles: vec![crate::config::ProfileCfg {
                method: "POST".into(),
                path: "/users/:id".into(),
                dimensions: serde_json::json!({"content_type": {"values": ["application/json"], "count": 1}}),
                learned: true,
                enforcement: "enforce".into(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn rejected_token_does_not_keep_claims_or_set_reserved_headers() {
        let mut policy = AuthPolicyCfg {
            id: 7,
            name: "jwt".into(),
            enabled: true,
            listener_ids: vec![1],
            auth_type: "jwt".into(),
            jwt_secret: Some("jwt-secret".into()),
            jwt_issuer: Some("good-iss".into()),
            jwt_algorithm: "hs256".into(),
            jwt_require_exp: true,
            jwt_claim_headers: vec![
                serde_json::json!({"claim": "sub", "header": "X-User-Id"}),
                serde_json::json!({"claim": "sub", "header": "X-Forwarded-For"}),
            ],
            on_failure: "block".into(),
            ..Default::default()
        };
        let cfg = ApiArmorCfg {
            enabled: true,
            auth_policies: vec![policy.clone()],
            ..Default::default()
        };
        let armor = Armor::load(&cfg);
        let header = format!(
            "Bearer {}",
            signed_jwt(r#"{"sub":"user-1","iss":"evil","exp":9999999999}"#)
        );
        let mut req = req_with("GET", "/api/test", None, "");
        req.headers.insert("authorization".into(), vec![header.into()]);
        let res = armor.analyze(&req, Some(1));
        assert!(!res.auth_valid);
        assert!(res.claims.is_empty());
        assert!(res.claim_headers.is_empty());
        assert!(res.strip_headers.iter().any(|h| h == "X-User-Id"));
        assert!(res.strip_headers.iter().any(|h| h == "X-Forwarded-For"));

        policy.jwt_issuer = Some("good-iss".into());
        let ok_header = format!(
            "Bearer {}",
            signed_jwt(r#"{"sub":"user-1","iss":"good-iss","exp":9999999999}"#)
        );
        let mut ok_req = req_with("GET", "/api/test", None, "");
        ok_req.headers.insert("authorization".into(), vec![ok_header.into()]);
        let cfg = ApiArmorCfg {
            enabled: true,
            auth_policies: vec![policy],
            ..Default::default()
        };
        let res = Armor::load(&cfg).analyze(&ok_req, Some(1));
        assert!(res.auth_valid, "{}", res.auth_error);
        assert_eq!(res.claim_headers, vec![("X-User-Id".into(), "user-1".into())]);
        assert!(res.identity.starts_with("jwt:"));
    }

    fn signed_jwt(payload: &str) -> String {
        use base64::Engine as _;
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let input = format!("{header}.{payload}");
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"jwt-secret").unwrap();
        mac.update(input.as_bytes());
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{input}.{sig}")
    }

    #[test]
    fn graphql_get_batch_and_method_override_are_covered() {
        let armor = Armor::load(&ApiArmorCfg { enabled: true, ..Default::default() });
        let get = req_with("GET", "/graphql?query=%7Buser%7Bid%7D%7D", None, "");
        let res = armor.analyze(&get, None);
        assert!(res.gql.as_ref().unwrap().valid, "{}", res.gql.as_ref().unwrap().error);
        let batch = req_with(
            "POST",
            "/graphql",
            Some("application/json"),
            r#"[{"query":"{ a { id } }"},{"query":"mutation { b { id } }"}]"#,
        );
        let res = armor.analyze(&batch, None);
        assert_eq!(res.gql.unwrap().operation, "mutation");
        let cfg = ApiArmorCfg {
            enabled: true,
            schemas: vec![crate::config::SchemaCfg {
                method: "DELETE".into(),
                path: "/api/test".into(),
                schema: serde_json::json!({"type": "object"}),
                ..Default::default()
            }],
            ..Default::default()
        };
        let armor = Armor::load(&cfg);
        let mut req = req_with("POST", "/api/test", Some("application/json"), "{}");
        req.headers.insert("x-http-method-override".into(), vec!["DELETE".into()]);
        let res = armor.analyze(&req, None);
        assert!(res.schema_valid, "override method must be schema-checked");
    }

    #[test]
    fn path_encoding_is_rejected() {
        let armor = Armor::load(&ApiArmorCfg { enabled: true, ..Default::default() });
        let res = armor.analyze(&req_with("GET", "/api/%2Fsecret", None, ""), None);
        assert!(res.path_rejected);
    }

    #[test]
    fn append_rotated_archives_previous_file_before_overwrite() {
        let dir = std::env::temp_dir().join(format!("armor-profile-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiling.log");
        let path_s = path.to_string_lossy().into_owned();
        let max = 64u64;
        append_rotated(&path_s, max, &"a".repeat(40)).unwrap();
        append_rotated(&path_s, max, &"b".repeat(40)).unwrap();
        let archived = std::fs::read_to_string(format!("{path_s}.1")).expect(".1 archive");
        assert!(archived.contains('a'), "first record must survive in .1");
        let active = std::fs::read_to_string(&path_s).unwrap();
        assert!(active.contains('b'));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
