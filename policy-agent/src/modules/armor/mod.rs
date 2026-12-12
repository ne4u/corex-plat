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
//! Backend scope (`api_armor_scope=backend`) is not evaluated at
//! NOTIFY time — the backend is chosen by routing later. Backend-scoped
//! auth policies are skipped here; listener policies match by
//! listener_id. See docs/parity.md.

pub mod fingerprint;
pub mod graphql;
pub mod jwt;
pub mod schema;

use std::collections::HashMap;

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
}

pub struct Armor {
    pub enabled: bool,
    max_body_bytes: u64,
    scope: String,
    path_res: Vec<Regex>,
    schemas: Vec<SchemaEntry>,
    policies: Vec<crate::config::AuthPolicyCfg>,
    key_lists: HashMap<i64, Vec<String>>,
    profiles: Vec<crate::config::ProfileCfg>,
    profiling: bool, // learning_enabled || schema_learning_enabled
    profiling_path: String,
    profiling_max_body: usize,
}

struct SchemaEntry {
    method: String,
    pattern: String,
    schema: Json,
}

impl Armor {
    pub fn load(cfg: &ApiArmorCfg) -> Self {
        let path_res = cfg
            .path_patterns
            .iter()
            .filter_map(|p| Regex::new(&format!("(?i){p}")).ok())
            .collect();
        let schemas = cfg
            .schemas
            .iter()
            .map(|s| SchemaEntry {
                method: s.method.to_uppercase(),
                pattern: s.path.clone(),
                schema: s.schema.clone(),
            })
            .collect();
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
            policies: cfg.auth_policies.clone(),
            key_lists,
            profiles: cfg.profiles.clone(),
            profiling,
            profiling_path: cfg.profiling_log_path.clone(),
            profiling_max_body: cfg.profile_log_max_body_bytes.max(1),
        }
    }

    /// `is_api_armor` ACL parity: gated content-type + optional path
    /// patterns + the listener's api_armor option (xngin_var api_armor).
    /// Returns None when the request isn't armored.
    pub fn gated(&self, req: &Request, listener_opted: bool) -> bool {
        if !self.enabled {
            return false;
        }
        let ct = req.header("content-type").unwrap_or("").to_ascii_lowercase();
        let ctype_ok = ct.starts_with("application/json")
            || ct.starts_with("application/graphql")
            || ct.starts_with("application/x-www-form-urlencoded");
        if !ctype_ok {
            return false;
        }
        match self.scope.as_str() {
            "listener" => listener_opted,
            _ => {
                // backend|path — path_patterns gate (backend_ids need
                // post-routing context — see module docs).
                if self.path_res.is_empty() {
                    true
                } else {
                    let path = req.get("uri").unwrap_or("").split('?').next().unwrap_or("");
                    self.path_res.iter().any(|r| r.is_match(path))
                }
            }
        }
    }

    /// Body cap parity — `deny 413 if req.body_len gt max_body_bytes`.
    /// Callers deny when the wire body exceeds the cap.
    pub fn body_oversize(&self, req: &Request) -> bool {
        let len = req
            .get("body-len")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(req.body.len() as u64);
        self.max_body_bytes > 0 && len > self.max_body_bytes
    }

    /// The full analyze pass — api_body_parse parity. Called only after
    /// `gated()` returns true.
    pub fn analyze(&self, req: &Request, listener_id: Option<i64>) -> ArmorData {
        let fp = fingerprint::compute(req, true);
        let body_str = String::from_utf8_lossy(&req.body);
        let content_type = req.header("content-type").unwrap_or("");

        let method = req.get("method").unwrap_or("GET");
        let path = req.get("uri").unwrap_or("/").split('?').next().unwrap_or("/");

        // ---- GraphQL ----
        let ct_lower = content_type.to_ascii_lowercase();
        let is_graphql = ct_lower.contains("application/graphql");
        let json_body: Option<Json> = if ct_lower.contains("application/json")
            || ct_lower.contains("application/+json")
        {
            serde_json::from_str(&body_str).ok()
        } else {
            None
        };
        let gql = if is_graphql {
            Some(graphql::analyze(&body_str))
        } else {
            json_body
                .as_ref()
                .filter(|v| looks_like_graphql_json(path, v))
                .and_then(|v| v.get("query"))
                .and_then(|q| q.as_str())
                .map(graphql::analyze)
        };

        // ---- Schema validation (find_schema_json parity) ----
        let mut schema_valid = true;
        let mut schema_errors = String::new();
        if let Some(entry) = self.schemas.iter().find(|e| {
            e.method.eq_ignore_ascii_case(method) && path_matches(&e.pattern, path)
        }) {
            let value = json_body.clone().unwrap_or(Json::Null);
            let result = schema::validate(&value, &entry.schema);
            schema_valid = result.valid;
            if !result.valid {
                schema_errors = result.errors.join("; ");
            }
        }

        // ---- Auth policy select + validate ----
        // Listener-scoped or global (empty listener_ids & backend_ids) policies.
        // Prefer a listener-specific policy over a global fallback so global
        // credentials cannot override stricter per-listener authentication.
        let policy = listener_id
            .and_then(|lid| {
                self.policies
                    .iter()
                    .find(|p| p.enabled && p.listener_ids.contains(&lid))
            })
            .or_else(|| {
                self.policies
                    .iter()
                    .find(|p| p.enabled && p.listener_ids.is_empty() && p.backend_ids.is_empty())
            });
        let mut auth_valid = true;
        let mut auth_kind = "n".to_string();
        let mut auth_error = String::new();
        let mut claims = Map::new();
        let mut on_failure = "block".to_string();

        if let Some(p) = policy {
            auth_valid = false;
            on_failure = p.on_failure.clone();
            match p.auth_type.as_str() {
                "jwt" => {
                    auth_kind = "jwt".into();
                    let auth_hdr = req.header("authorization").unwrap_or("");
                    match jwt::extract_bearer_token(auth_hdr) {
                        Some(token) => {
                            // jwt_secret (bundle-resolved, setenv parity)
                            // first; jwt_secret_env resolves in the
                            // agent's env like Lua's os.getenv.
                            let secret = p
                                .jwt_secret
                                .clone()
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    p.jwt_secret_env
                                        .as_deref()
                                        .and_then(|env| std::env::var(env).ok())
                                })
                                .unwrap_or_default();
                            if secret.is_empty() {
                                auth_valid = false;
                                auth_error = "JWT secret not configured".into();
                            } else {
                                let r = jwt::validate_jwt_with_claims(
                                    token,
                                    &secret,
                                    p.jwt_issuer.as_deref(),
                                    p.jwt_audience.as_deref(),
                                );
                                auth_valid = r.valid;
                                auth_error = r.error;
                                if let Json::Object(m) = r.claims {
                                    claims = m;
                                }
                            }
                        }
                        None => {
                            auth_valid = false;
                            auth_error = "invalid authorization header".into();
                        }
                    }
                }
                "api_key" => {
                    auth_kind = "api_key".into();
                    let header = p.api_key_header.as_deref().unwrap_or("X-API-Key");
                    let key = req.header(&header.to_lowercase()).unwrap_or("");
                    let valid: Vec<String> = p
                        .api_key_list_id
                        .and_then(|id| self.key_lists.get(&id).cloned())
                        .unwrap_or_default();
                    let r = jwt::validate_api_key(key, &valid);
                    auth_valid = r.valid;
                    auth_error = r.error;
                }
                _ => {
                    // "both" — JWT then API key fallback
                    auth_kind = "jwt".into();
                    let auth_hdr = req.header("authorization").unwrap_or("");
                    if let Some(token) = jwt::extract_bearer_token(auth_hdr) {
                        let secret = p
                            .jwt_secret
                            .clone()
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                p.jwt_secret_env
                                    .as_deref()
                                    .and_then(|env| std::env::var(env).ok())
                            })
                            .unwrap_or_default();
                        if !secret.is_empty() {
                            let r = jwt::validate_jwt_with_claims(
                                token,
                                &secret,
                                p.jwt_issuer.as_deref(),
                                p.jwt_audience.as_deref(),
                            );
                            auth_valid = r.valid;
                            auth_error = r.error;
                            if let Json::Object(m) = r.claims {
                                claims = m;
                            }
                        }
                    }
                    if !auth_valid {
                        auth_kind = "api_key".into();
                        let header = p.api_key_header.as_deref().unwrap_or("X-API-Key");
                        let key = req.header(&header.to_lowercase()).unwrap_or("");
                        let valid: Vec<String> = p
                            .api_key_list_id
                            .and_then(|id| self.key_lists.get(&id).cloned())
                            .unwrap_or_default();
                        let r = jwt::validate_api_key(key, &valid);
                        auth_valid = r.valid;
                        if r.valid {
                            auth_error.clear();
                        } else {
                            auth_error = r.error;
                        }
                    }
                }
            }
        }

        // ---- Profile anomaly (check_profile_anomaly parity) ----
        let profile_anomaly = self.check_anomaly(method, path, content_type, &fp);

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
        }
    }

    /// Behavioral anomaly check — only `learned` profiles enforce.
    fn check_anomaly(&self, method: &str, path: &str, content_type: &str, fp: &Fingerprint) -> bool {
        let norm = normalize_path(path);
        let Some(profile) = self.profiles.iter().find(|p| {
            p.learned && p.method.eq_ignore_ascii_case(method) && p.path == norm
        }) else {
            return false;
        };
        let Some(dims) = profile.dimensions.as_object() else {
            return false;
        };
        let auth_type = fp.auth_type.clone();
        let observed = serde_json::json!({
            "content_type": content_type,
            "auth_type": auth_type,
        });
        for (dim, allowed) in dims {
            if let Some(value) = observed.get(dim) {
                if !value_in_set(value, allowed) {
                    let values = allowed.get("values").unwrap_or(allowed);
                    if !value_in_set(value, values) {
                        return true;
                    }
                }
            }
        }
        if let Some(body_structure) = dims.get("body_structure") {
            let keys: Vec<&str> = fp
                .param_keys
                .split(',')
                .filter(|s| !s.is_empty())
                .collect();
            let value = Json::from(keys.iter().map(|s| s.to_string()).collect::<Vec<_>>());
            if !value_in_set(&value, body_structure) {
                return true;
            }
        }
        false
    }

    /// Profiling-log emit — one JSON line per armored request, appended
    /// to `profiling_log_path` when either learning flag is on
    /// (`write_profiling_log` parity; the backend profiler tails it).
    /// Called before deny checks — the original emitted inside the parse
    /// action regardless of the ACL outcome.
    pub fn write_profiling_line(&self, req: &Request, data: &ArmorData, listener: Option<i64>) {
        if !self.profiling || self.profiling_path.is_empty() {
            return;
        }
        let fp = &data.fp;
        let mut entry = serde_json::json!({
            "ts": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .to_string(),
            "method": req.get("method").unwrap_or("GET"),
            "path": req.get("uri").unwrap_or("/").split('?').next().unwrap_or("/"),
            "content_type": fp.ctype,
            "auth_type": data.auth_kind,
            "auth_valid": data.auth_valid,
            "schema_valid": data.schema_valid,
            "profile_anomaly": data.profile_anomaly,
            "req_fp": fp.partial,
            "req_fp_ctype": fp.ctype,
            "req_fp_param_keys": fp.param_keys,
            "req_fp_param_types": fp.param_types,
            "req_fp_path_depth": fp.path_depth,
            "req_fp_hdr_count": fp.hdr_count,
            "req_fp_body_depth": fp.body_depth.to_string(),
            // consumed by ingest_profiling_entry when present (the old
            // module never emitted them — harmless additions).
            "listener_id": listener,
            "client_ip": crate::modules::rules::src_ip(req).map(|a| a.to_string()).unwrap_or_default(),
        });
        if let Some(g) = &data.gql {
            if !g.operation.is_empty() {
                entry["graphql"] = serde_json::json!({
                    "operation": g.operation,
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
        if let Ok(json) = serde_json::from_slice::<Json>(&req.body) {
            entry["body_structure"] = serde_json::json!({
                "is_json": true,
                "top_keys": json.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>())
                    .unwrap_or_default(),
            });
            let mut sample = json;
            truncate_body_sample(&mut sample, self.profiling_max_body);
            entry["body_sample"] = sample;
        }
        let line = serde_json::to_string(&entry).unwrap_or_default();
        if let Err(e) = append_profiling_line(&self.profiling_path, &line) {
            warn_profiling_log_once(&format!(
                "API Armor profiling log write failed ({}): {e}",
                self.profiling_path
            ));
        }
    }
}

/// `truncate_body_sample` parity — cap strings at max_bytes, keep only
/// the first array element (schema learning needs shape, not bulk).
fn truncate_body_sample(value: &mut Json, max_bytes: usize) {
    match value {
        Json::String(s) => {
            if s.len() > max_bytes {
                *s = s.chars().take(max_bytes).collect();
            }
        }
        Json::Object(map) => map.values_mut().for_each(|v| truncate_body_sample(v, max_bytes)),
        Json::Array(arr) => {
            arr.truncate(1);
            arr.iter_mut().for_each(|v| truncate_body_sample(v, max_bytes));
        }
        _ => {}
    }
}

fn append_profiling_line(path: &str, line: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{line}")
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
        }
    }
}

/// Schema path matching — `:`-prefixed segments are wildcards
/// (body_parser path_matches parity).
fn path_matches(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let segs: Vec<&str> = path.split('/').collect();
    if pat.len() != segs.len() {
        return false;
    }
    pat.iter()
        .zip(segs.iter())
        .all(|(p, v)| p.starts_with(':') || p == v)
}

/// Numeric/UUID/ObjectId segments → `:id` (profiler parity).
fn normalize_path(path: &str) -> String {
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.parse::<i64>().is_ok() || seg.parse::<u64>().is_ok()
            || is_uuid(seg) || is_objectid(seg)
        {
            parts.push(":id".to_string());
        } else {
            parts.push(seg.to_string());
        }
    }
    format!("/{}", parts.join("/"))
}

fn is_uuid(s: &str) -> bool {
    let lens = [8, 4, 4, 4, 12];
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == lens.len()
        && parts
            .iter()
            .zip(lens.iter())
            .all(|(p, &l)| p.len() == l && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn is_objectid(s: &str) -> bool {
    s.len() == 24 && s.chars().all(|c| c.is_ascii_hexdigit())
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

fn value_in_set(value: &Json, allowed: &Json) -> bool {
    match allowed {
        Json::Array(arr) => arr.contains(value),
        Json::String(s) => value.as_str() == Some(s.as_str()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthPolicyCfg;
    use xngin_rs::Value;

    fn make_req(headers: &[(&str, &str)]) -> Request {
        let mut hdrs: HashMap<String, Vec<String>> = HashMap::new();
        hdrs.insert("content-type".into(), vec!["application/json".into()]);
        for (k, v) in headers {
            hdrs.entry((*k).to_ascii_lowercase())
                .or_default()
                .push((*v).into());
        }
        let mut fields = HashMap::new();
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
        }
    }

    fn armor_with_both_policy(listener_ids: Vec<i64>) -> Armor {
        let mut api_key_lists = HashMap::new();
        api_key_lists.insert("1".into(), vec!["secret-key".into()]);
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
        api_key_lists.insert("1".into(), vec!["global-key".into()]);
        api_key_lists.insert("2".into(), vec!["listener-key".into()]);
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
}
