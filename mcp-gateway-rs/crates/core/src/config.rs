//! Config bundle: serde structs + loader + file watch.
//!
//! The bundle is produced by the backend (`mcp_secrets.py`/`mcp_config.py`) and
//! read here. On disk it is either plaintext JSON or the AES-256-GCM envelope
//! (see `crypto`). An optional HMAC `_sig` field is verified when a signing
//! key is set.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tracing::info;

use crate::crypto;
use crate::error::GatewayError;

/// The full config bundle.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ConfigBundle {
    /// Schema version (greenfield contract; absent on legacy bundles).
    #[serde(default)]
    pub version: Option<u32>,

    #[serde(default)]
    pub servers: Vec<ServerConfig>,
    #[serde(default)]
    pub identities: Vec<IdentityConfig>,
    #[serde(default)]
    pub teams: Vec<TeamConfig>,
    #[serde(default)]
    pub policies: Vec<PolicyConfig>,
    #[serde(default)]
    pub dlp_rules: Vec<DlpRuleConfig>,
    #[serde(default)]
    pub guardrails: Vec<GuardrailConfig>,
    #[serde(default)]
    pub skills: Vec<SkillConfig>,

    #[serde(default)]
    pub jwt_issuer: Option<String>,
    #[serde(default)]
    pub jwt_audience: Option<String>,
    #[serde(default)]
    pub jwt_jwks_url: Option<String>,

    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub log_payloads: bool,
    #[serde(default)]
    pub default_rpm: u32,
    #[serde(default)]
    pub per_ip_limit: u32,
    #[serde(default)]
    pub concurrent_limit: u32,
    #[serde(default)]
    pub catalog_refresh_seconds: u32,

    /// Per-team RPM overrides: `{team_id: rpm}`.
    #[serde(default)]
    pub team_rpm_overrides: Value,

    /// When to alert, and where. What is missing comes from the environment.
    #[serde(default)]
    pub alerts: AlertsConfig,

    /// Security list contents referenced by MCP policy expressions.
    #[serde(default)]
    pub security_lists: SecurityListsConfig,

    /// Unified agent governance (scopes, delegation, approvals, budgets),
    /// the same section the policy agent receives.
    #[serde(default)]
    pub governance: GovernanceConfig,

    /// HMAC signature (removed after verification).
    #[serde(default, rename = "_sig")]
    pub sig: Option<String>,
}

/// Alerts about refused calls.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AlertsConfig {
    /// Often all it takes to post there, so it is never logged.
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Refused calls in a minute, by the kind of event. 0 is for no alert.
    #[serde(default)]
    pub thresholds: HashMap<String, usize>,
}

/// Security lists included in the bundle for policy `$listtype:name`
/// resolution. Keys are list names and values are normalized entries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityListsConfig {
    #[serde(default)]
    pub network: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub asn: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub geo: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub ja4: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub pattern: HashMap<String, Vec<String>>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ServerConfig {
    pub id: i64,
    pub team_id: i64,
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default, rename = "original_url")]
    pub original_url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    #[serde(default)]
    pub auth_type: Option<String>,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_secret: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: u32,
    #[serde(default)]
    pub has_replicas: bool,
    #[serde(default)]
    pub replica_count: u32,
    #[serde(default = "default_transport")]
    pub transport_type: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env_vars: Value,
    /// Marketplace metadata (carried, not used for proxying).
    #[serde(default)]
    pub package_manager: Option<String>,
    #[serde(default)]
    pub source_package_name: Option<String>,
    #[serde(default)]
    pub installed_version: Option<String>,
    /// Discovery: expose this server's tools directly in meta-tools mode.
    #[serde(default)]
    pub expose: Option<bool>,
    /// Caller identity forwarded upstream: "none" (default) |
    /// "signed_assertion" (short-lived HS256 `X-Corex-Principal`).
    #[serde(default)]
    pub identity_propagation: Option<String>,
    // OAuth fields are carried for completeness but the gateway does not broker.
    #[serde(default)]
    pub oauth_enabled: bool,
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    #[serde(default)]
    pub oauth_client_secret: Option<String>,
    #[serde(default)]
    pub oauth_scopes: Option<String>,
    #[serde(default)]
    pub oauth_access_token: Option<String>,
    #[serde(default)]
    pub oauth_refresh_token: Option<String>,
}

impl std::fmt::Debug for ConfigBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigBundle")
            .field("version", &self.version)
            .field("servers", &self.servers.len())
            .field("identities", &self.identities.len())
            .field("teams", &self.teams.len())
            .field("policies", &self.policies.len())
            .field("dlp_rules", &self.dlp_rules.len())
            .field("guardrails", &self.guardrails.len())
            .field("skills", &self.skills.len())
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("id", &self.id)
            .field("team_id", &self.team_id)
            .field("name", &self.name)
            .field("namespace", &self.namespace)
            .field("url", &self.url)
            .field("enabled", &self.enabled)
            .field("verify_tls", &self.verify_tls)
            .field("transport_type", &self.transport_type)
            .field(
                "auth_secret",
                &self.auth_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("env_vars", &"<redacted>")
            .field(
                "oauth_client_secret",
                &self.oauth_client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "oauth_access_token",
                &self.oauth_access_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "oauth_refresh_token",
                &self.oauth_refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl ServerConfig {
    pub fn is_stdio(&self) -> bool {
        self.transport_type == "stdio"
    }
}

pub use corex_identity::GovernanceConfig;
/// Agent identity: the record shared with the policy agent.
pub use corex_identity::IdentityRecord as IdentityConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TeamConfig {
    pub id: i64,
    pub name: String,
    pub slug: String,
    /// Discovery mode: "passthrough" (default) | "meta_tools".
    #[serde(default)]
    pub discovery_mode: Option<String>,
}

impl TeamConfig {
    pub fn discovery_mode(&self) -> DiscoveryMode {
        match self.discovery_mode.as_deref() {
            Some("meta_tools") | Some("meta-tools") => DiscoveryMode::MetaTools,
            _ => DiscoveryMode::Passthrough,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryMode {
    Passthrough,
    MetaTools,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub id: i64,
    pub team_id: i64,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub priority: i32,
    pub expression: String,
    #[serde(default)]
    pub expression_ast: Option<Value>,
    /// "allow" | "deny" | "require_approval" | "skip_dlp" | "skip_ratelimit"
    pub action: String,
    /// "mcp" | "both" (team policies shared with the HTTP plane)
    #[serde(default = "default_applies_to")]
    pub applies_to: String,
    #[serde(default = "default_true")]
    pub log: bool,
    #[serde(default)]
    pub no_log: bool,
}

fn default_applies_to() -> String {
    "mcp".into()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DlpRuleConfig {
    pub id: i64,
    pub team_id: i64,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub priority: i32,
    /// "request" | "response" | "both"
    pub direction: String,
    /// Built-in detector id (e.g. "credit_card") or empty for custom regex.
    #[serde(default)]
    pub detector: Option<String>,
    #[serde(default)]
    pub find_regex: Option<String>,
    /// "block" | "redact" | "tokenize"
    pub action: String,
    #[serde(default)]
    pub token_prefix: Option<String>,
    #[serde(default)]
    pub token_ttl: Option<u32>,
    /// "string_values" | "all_text"
    #[serde(default)]
    pub apply_to: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuardrailConfig {
    pub id: i64,
    pub team_id: i64,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub priority: i32,
    pub direction: String,
    /// Built-in pack id (e.g. "builtin:jailbreak_v1") or empty for custom.
    #[serde(default)]
    pub pack: Option<String>,
    #[serde(default)]
    pub find_regex: Option<String>,
    /// "block" | "redact" | "log" | "fence"
    pub action: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SkillConfig {
    pub id: i64,
    pub team_id: i64,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub enable_when: Option<String>,
    #[serde(default)]
    pub enable_when_ast: Option<Value>,
    #[serde(default)]
    pub tags: Option<Value>,
    #[serde(default)]
    pub published_version_id: Option<i64>,
    #[serde(default)]
    pub published_body: Option<String>,
    #[serde(default)]
    pub published_frontmatter: Option<Value>,
    #[serde(default)]
    pub published_files: Option<Value>,
}

fn default_true() -> bool {
    true
}
fn default_timeout_ms() -> u32 {
    30000
}
fn default_max_body_bytes() -> u32 {
    1_048_576
}
fn default_transport() -> String {
    "streamable_http".to_string()
}

/// Load and authenticate one config bundle from disk without committing it as
/// the active config. Callers can compile/validate security engines first and
/// only then atomically swap state.
///
/// Trust rules:
/// - with a non-empty encryption key, plaintext JSON bundles are rejected;
/// - encrypted bundles require the key and AES-GCM authentication;
/// - with a non-empty signing key, the HKDF `_sig` field is mandatory and
///   must verify over canonical JSON;
/// - malformed input is always an error, never an implicit empty config.
pub fn load_config_bundle(
    path: impl AsRef<Path>,
    encryption_key: Option<&str>,
    signing_key: Option<&str>,
) -> Result<ConfigBundle, GatewayError> {
    let path = path.as_ref();
    let raw = std::fs::read(path)
        .map_err(|e| GatewayError::server_error(format!("read config {}: {e}", path.display())))?;
    parse_config_bundle(&raw, encryption_key, signing_key)
}

/// [`load_config_bundle`] for a file that has been read already.
pub fn parse_config_bundle(
    raw: &[u8],
    encryption_key: Option<&str>,
    signing_key: Option<&str>,
) -> Result<ConfigBundle, GatewayError> {
    if raw.is_empty() {
        return Err(GatewayError::server_error("empty config bundle"));
    }

    let encrypted = raw[0] == 0x01;
    if !encrypted && encryption_key.map(|k| !k.is_empty()).unwrap_or(false) {
        return Err(GatewayError::server_error(
            "plaintext config bundle rejected while MCP_SECRETS_KEY is configured",
        ));
    }

    let (plaintext, _was_encrypted) = crypto::decrypt_bundle(encryption_key, raw)?;
    let mut bundle: ConfigBundle = serde_json::from_slice(&plaintext)?;

    if let Some(sk) = signing_key.filter(|k| !k.is_empty()) {
        // Only the HKDF `_sig` format is accepted. The legacy `_signature`
        // field used a different Python-only key derivation and is explicitly
        // not a production substitute; unknown fields are ignored by serde.
        let sig = bundle
            .sig
            .take()
            .ok_or_else(|| GatewayError::server_error("config bundle signature missing"))?;
        let canonical = canonical_json_without_sig(&plaintext);
        if !crypto::verify_bundle_sig(sk, canonical.as_bytes(), &sig) {
            return Err(GatewayError::server_error(
                "config bundle signature verification FAILED",
            ));
        }
        info!("MCP config bundle signature verified");
    }

    Ok(bundle)
}

/// Produce a canonical JSON string (sorted keys, no whitespace) with `_sig`
/// and `_signature` fields removed, for HMAC verification.
fn canonical_json_without_sig(plaintext: &[u8]) -> String {
    let mut value: Value = match serde_json::from_slice(plaintext) {
        Ok(v) => v,
        Err(_) => return String::from_utf8_lossy(plaintext).into_owned(),
    };
    if let Value::Object(ref mut map) = value {
        map.remove("_sig");
        map.remove("_signature");
    }
    // serde_json with sorted keys requires manual handling; canonicalize by
    // sorting object keys recursively.
    canonicalize_value(&value).to_string()
}

fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut pairs: Vec<(String, Value)> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_value(v)))
                .collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = serde_json::Map::new();
            for (k, v) in pairs {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

/// Read the config path from env, returning a sensible default.
pub fn config_path_from_env() -> PathBuf {
    Path::new(
        &std::env::var("MCP_CONFIG_PATH")
            .unwrap_or_else(|_| "/app/data/mcp/config.bundle.json".into()),
    )
    .to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bundle() -> &'static str {
        r#"{
            "version": 1,
            "servers": [
                {"id":1,"team_id":1,"name":"jira","namespace":"jira","url":"https://up.example.com/mcp","enabled":true,"verify_tls":true,"auth_type":"bearer","auth_header":"Authorization","auth_secret":"s","timeout_ms":30000,"max_body_bytes":1048576,"transport_type":"streamable_http","expose":true}
            ],
            "identities": [
                {"id":1,"team_id":1,"name":"ci","subject":"ci","kind":"pat","pat_hash":"$2b$xx","enabled":true}
            ],
            "teams": [{"id":1,"name":"Eng","slug":"eng","discovery_mode":"meta_tools"}],
            "policies": [],
            "dlp_rules": [],
            "guardrails": [],
            "skills": [],
            "allowed_origins": ["https://app.example.com"],
            "log_payloads": false,
            "default_rpm": 600,
            "per_ip_limit": 0,
            "concurrent_limit": 0,
            "catalog_refresh_seconds": 60
        }"#
    }

    #[test]
    fn parse_bundle() {
        let bundle: ConfigBundle = serde_json::from_str(sample_bundle()).unwrap();
        assert_eq!(bundle.servers.len(), 1);
        assert_eq!(bundle.servers[0].namespace, "jira");
        assert!(bundle.servers[0].expose == Some(true));
        assert!(!bundle.servers[0].is_stdio());
        assert_eq!(bundle.identities.len(), 1);
        assert_eq!(bundle.teams[0].discovery_mode(), DiscoveryMode::MetaTools);
        assert_eq!(bundle.version, Some(1));
    }

    #[test]
    fn team_servers_filtered() {
        let bundle: ConfigBundle = serde_json::from_str(sample_bundle()).unwrap();
        let team1: Vec<_> = bundle
            .servers
            .iter()
            .filter(|s| s.enabled && s.team_id == 1)
            .collect();
        assert_eq!(team1.len(), 1);
        assert!(bundle.servers.iter().any(|s| s.namespace == "jira"));
        assert!(!bundle.servers.iter().any(|s| s.namespace == "nope"));
    }

    #[test]
    fn encrypted_bundle_round_trip() {
        let tmp = std::env::temp_dir().join("corex_core_config_test.json");
        let secret = "round-trip-secret";
        let plaintext = sample_bundle().as_bytes().to_vec();
        let ct = crypto::encrypt_bundle(secret, &plaintext).unwrap();
        std::fs::write(&tmp, &ct).unwrap();
        let loaded = load_config_bundle(&tmp, Some(secret), None).unwrap();
        assert_eq!(loaded.servers.len(), 1);
        assert_eq!(loaded.teams[0].discovery_mode(), DiscoveryMode::MetaTools);
        let _ = std::fs::remove_file(&tmp);
    }
    fn temp_config_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("corex-config-{name}-{}", std::process::id()))
    }

    fn signed_sample(secret: &str) -> Vec<u8> {
        let value: Value = serde_json::from_str(sample_bundle()).unwrap();
        let canonical = canonicalize_value(&value).to_string();
        let sig = crypto::sign_bundle(secret, canonical.as_bytes());
        let mut value = value;
        value["_sig"] = Value::String(sig);
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn plaintext_rejected_when_encryption_key_configured() {
        let tmp = temp_config_path("plaintext-rejected");
        std::fs::write(&tmp, sample_bundle()).unwrap();
        let err = load_config_bundle(&tmp, Some("secret"), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("plaintext"), "unexpected error: {err}");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn signed_encrypted_bundle_verifies() {
        let tmp = temp_config_path("signed");
        let secret = "signing-secret";
        let plaintext = signed_sample(secret);
        std::fs::write(&tmp, crypto::encrypt_bundle(secret, &plaintext).unwrap()).unwrap();
        let loaded = load_config_bundle(&tmp, Some(secret), Some(secret)).unwrap();
        assert_eq!(loaded.servers.len(), 1);
        assert!(
            loaded.sig.is_none(),
            "signature is consumed after verification"
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn bad_or_missing_signature_rejected() {
        let tmp = temp_config_path("bad-sig");
        let secret = "signing-secret";
        let mut value: Value = serde_json::from_str(sample_bundle()).unwrap();
        value["_sig"] = Value::String("00".repeat(32));
        std::fs::write(
            &tmp,
            crypto::encrypt_bundle(secret, &serde_json::to_vec(&value).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(load_config_bundle(&tmp, Some(secret), Some(secret)).is_err());

        std::fs::write(
            &tmp,
            crypto::encrypt_bundle(secret, sample_bundle().as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(
            load_config_bundle(&tmp, Some(secret), Some(secret)).is_err(),
            "missing signature must fail"
        );

        let mut legacy: Value = serde_json::from_str(sample_bundle()).unwrap();
        legacy["_signature"] = Value::String("00".repeat(32));
        std::fs::write(
            &tmp,
            crypto::encrypt_bundle(secret, &serde_json::to_vec(&legacy).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(
            load_config_bundle(&tmp, Some(secret), Some(secret)).is_err(),
            "legacy _signature must not satisfy HKDF bundle authentication"
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn secret_debug_output_is_redacted() {
        let bundle: ConfigBundle = serde_json::from_str(sample_bundle()).unwrap();
        let dbg = format!("{:?}", bundle.servers[0]);
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("auth_secret: Some(\"s\")"));
        let bundle_dbg = format!("{:?}", bundle);
        assert!(bundle_dbg.contains("<redacted>"));
    }
}
