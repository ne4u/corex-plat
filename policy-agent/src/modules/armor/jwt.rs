//! API Armor JWT validator — JWT and API key validation at the proxy layer.
//!
//! Validates JWT tokens and API keys. HMAC (HS256/384/512) tokens are checked
//! here against a shared secret; asymmetric tokens (RS*/PS*/ES*/EdDSA) are
//! verified against a JWKS key set by the shared `corex-jwks` crate (see
//! [`validate_policy_jwt_jwks`]). The validator is called from the armor
//! analyze pass.
//!
//! JWT format: header.payload.signature
//! - header: JSON with alg + typ
//! - payload: JSON with claims (sub, iss, aud, exp, iat, etc.)
//! - signature: HMAC-SHA256(header.payload, secret) base64url-encoded

use corex_jwks::{Alg, Jwk, VerifyOpts};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha384, Sha512};
use base64::{Engine as _, engine::general_purpose};

/// JWT validation result.
#[derive(Debug, Clone, Default)]
pub struct JwtResult {
    pub valid: bool,
    pub claims: serde_json::Value,
    pub error: String,
    pub auth_type: String,  // "jwt" or "api_key" or "n" (none)
}

impl JwtResult {
    pub fn valid(claims: serde_json::Value) -> Self {
        JwtResult {
            valid: true,
            claims,
            auth_type: "jwt".to_string(),
            ..Default::default()
        }
    }

    pub fn invalid(error: impl Into<String>) -> Self {
        JwtResult {
            valid: false,
            error: error.into(),
            auth_type: "jwt".to_string(),
            ..Default::default()
        }
    }
}

/// API key validation result.
#[derive(Debug, Clone, Default)]
pub struct ApiKeyResult {
    pub valid: bool,
    pub error: String,
    pub auth_type: String,
}

/// Options for HMAC JWT checks. `expected_alg` is the policy's `jwt_algorithm`
/// (`hs256` / `hs384` / `hs512`). Asymmetric algorithms are rejected by the caller.
#[derive(Debug, Clone)]
pub struct JwtOptions<'a> {
    pub expected_alg: Option<&'a str>,
    pub require_exp: bool,
}

/// Validate a JWT token with the given HMAC secret.
/// Requires `exp` and accepts HS256, HS384, and HS512.
pub fn validate_jwt(token: &str, secret: &str) -> JwtResult {
    validate_jwt_with_options(
        token,
        secret,
        JwtOptions {
            expected_alg: None,
            require_exp: true,
        },
    )
}

/// Validate a JWT token with algorithm pinning and an optional `exp` requirement.
pub fn validate_jwt_with_options(token: &str, secret: &str, opts: JwtOptions<'_>) -> JwtResult {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return JwtResult::invalid("invalid token format");
    }

    // Decode header
    let header_json = match decode_base64url(parts[0]) {
        Ok(json) => json,
        Err(e) => return JwtResult::invalid(format!("invalid header encoding: {}", e)),
    };

    let header: serde_json::Value = match serde_json::from_slice(&header_json) {
        Ok(v) => v,
        Err(e) => return JwtResult::invalid(format!("invalid header JSON: {}", e)),
    };

    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("none");

    let alg_l = alg.to_ascii_lowercase();
    if matches!(
        alg_l.as_str(),
        "rs256" | "rs384" | "rs512" | "es256" | "es384" | "es512" | "ps256" | "none"
    ) {
        if alg_l == "none" {
            return JwtResult::invalid("none algorithm not allowed");
        }
        return JwtResult::invalid(format!(
            "asymmetric JWT algorithm {alg} requires a JWKS key set; the shared-secret path only accepts hs256, hs384, or hs512"
        ));
    }
    if let Some(expected) = opts.expected_alg {
        let expected = expected.trim();
        if !expected.is_empty() && !alg.eq_ignore_ascii_case(expected) {
            return JwtResult::invalid(format!("algorithm {alg} does not match policy {expected}"));
        }
    }

    // Verify signature
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let signature = match decode_base64url(parts[2]) {
        Ok(s) => s,
        Err(e) => return JwtResult::invalid(format!("invalid signature encoding: {}", e)),
    };

    let verified = match alg {
        "HS256" => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
                .expect("HMAC can take key of any size");
            mac.update(signing_input.as_bytes());
            mac.verify_slice(&signature).is_ok()
        }
        "HS384" => {
            let mut mac = Hmac::<Sha384>::new_from_slice(secret.as_bytes())
                .expect("HMAC can take key of any size");
            mac.update(signing_input.as_bytes());
            mac.verify_slice(&signature).is_ok()
        }
        "HS512" => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret.as_bytes())
                .expect("HMAC can take key of any size");
            mac.update(signing_input.as_bytes());
            mac.verify_slice(&signature).is_ok()
        }
        _ => {
            return JwtResult::invalid(format!("unsupported algorithm: {}", alg));
        }
    };

    if !verified {
        return JwtResult::invalid("signature verification failed");
    }

    // Decode payload
    let payload_json = match decode_base64url(parts[1]) {
        Ok(json) => json,
        Err(e) => return JwtResult::invalid(format!("invalid payload encoding: {}", e)),
    };

    let claims: serde_json::Value = match serde_json::from_slice(&payload_json) {
        Ok(v) => v,
        Err(e) => return JwtResult::invalid(format!("invalid payload JSON: {}", e)),
    };

    let now_dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let now = now_dur.as_secs() as i64;
    let now_f = now_dur.as_secs_f64();

    // Check expiration (RFC 7519 §4.1.4: current time must be before exp;
    // accept both integer and float NumericDate values).
    if opts.require_exp && claims.get("exp").is_none() {
        return JwtResult::invalid("missing exp claim");
    }
    if let Some(exp_val) = claims.get("exp") {
        let expired = if let Some(exp) = exp_val.as_i64() {
            now >= exp
        } else if let Some(exp) = exp_val.as_f64().filter(|f| f.is_finite()) {
            now_f >= exp
        } else {
            return JwtResult::invalid("invalid exp claim");
        };
        if expired {
            return JwtResult::invalid("token expired");
        }
    }

    // Check not-before (RFC 7519 §4.1.5: fractional nbf must not activate early).
    if let Some(nbf_val) = claims.get("nbf") {
        let not_yet_valid = if let Some(nbf) = nbf_val.as_i64() {
            now < nbf
        } else if let Some(nbf) = nbf_val.as_f64().filter(|f| f.is_finite()) {
            now_f < nbf
        } else {
            return JwtResult::invalid("invalid nbf claim");
        };
        if not_yet_valid {
            return JwtResult::invalid("token not yet valid");
        }
    }

    JwtResult::valid(claims)
}

/// Clock-skew allowance for IdP-issued (JWKS) tokens.
const JWKS_LEEWAY_SECS: u64 = 30;

/// True for policy algorithms that verify against a JWKS key set.
pub fn is_asymmetric_alg(algorithm: &str) -> bool {
    Alg::parse(algorithm).is_some()
        || matches!(algorithm.trim().to_ascii_lowercase().as_str(), "es512")
}

/// Validate a JWT against a JWKS key set with the policy's pinned algorithm,
/// then apply the issuer / audience checks.
pub fn validate_policy_jwt_jwks(
    token: &str,
    algorithm: &str,
    keys: &[Jwk],
    require_exp: bool,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) -> JwtResult {
    let Some(alg) = Alg::parse(algorithm) else {
        return JwtResult::invalid(format!("unsupported JWT algorithm {algorithm}"));
    };
    let opts = VerifyOpts {
        allowed_algs: &[alg],
        issuer: None,
        audience: None,
        // `apply_claim_checks` enforces issuer/audience with the same
        // semantics as the HMAC path.
        skip_audience: true,
        require_exp,
        leeway_secs: JWKS_LEEWAY_SECS,
    };
    match corex_jwks::verify(token, keys, &opts) {
        Ok(claims) => {
            let mut result = JwtResult::valid(claims);
            apply_claim_checks(&mut result, expected_issuer, expected_audience);
            result
        }
        Err(e) => JwtResult::invalid(e.to_string()),
    }
}

/// Validate a JWT token with additional claim checks (issuer, audience).
pub fn validate_policy_jwt(
    token: &str,
    secret: &str,
    algorithm: &str,
    require_exp: bool,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) -> JwtResult {
    let alg = algorithm.trim().to_ascii_lowercase();
    if matches!(alg.as_str(), "rs256" | "rs384" | "rs512" | "es256" | "es384" | "es512" | "ps256") {
        return JwtResult::invalid(format!(
            "asymmetric JWT algorithm {alg} requires a JWKS key set; the shared-secret path only accepts hs256, hs384, or hs512"
        ));
    }
    let mut result = validate_jwt_with_options(
        token,
        secret,
        JwtOptions {
            expected_alg: if alg.is_empty() { None } else { Some(alg.as_str()) },
            require_exp,
        },
    );
    if !result.valid {
        result.claims = serde_json::Value::Null;
        return result;
    }
    apply_claim_checks(&mut result, expected_issuer, expected_audience);
    result
}

pub fn validate_jwt_with_claims(
    token: &str,
    secret: &str,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) -> JwtResult {
    let mut result = validate_jwt(token, secret);
    if !result.valid {
        result.claims = serde_json::Value::Null;
        return result;
    }
    apply_claim_checks(&mut result, expected_issuer, expected_audience);
    result
}

fn apply_claim_checks(
    result: &mut JwtResult,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) {
    if let Some(expected_iss) = expected_issuer {
        let actual_iss = result.claims.get("iss").and_then(|v| v.as_str());
        if actual_iss != Some(expected_iss) {
            result.valid = false;
            result.error = format!("invalid issuer: expected {}, got {:?}", expected_iss, actual_iss);
            result.claims = serde_json::Value::Null;
            return;
        }
    }
    if let Some(expected_aud) = expected_audience {
        let actual_aud = result.claims.get("aud");
        let aud_match = match actual_aud {
            Some(serde_json::Value::String(s)) => s == expected_aud,
            Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected_aud)),
            _ => false,
        };
        if !aud_match {
            result.valid = false;
            result.error = format!("invalid audience: expected {}", expected_aud);
            result.claims = serde_json::Value::Null;
        }
    }
}

/// SHA-256 hex digest of an API key. The bundle stores digests, not plaintext.
pub fn hash_api_key(key: &str) -> String {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// Validate an API key against a list of valid keys.
pub fn validate_api_key(key: &str, valid_keys: &[String]) -> ApiKeyResult {
    if key.is_empty() {
        return ApiKeyResult {
            valid: false,
            error: "invalid API key".to_string(),
            auth_type: "api_key".to_string(),
        };
    }
    let presented = hash_api_key(key);
    for valid_key in valid_keys {
        if constant_time_eq(presented.as_bytes(), valid_key.as_bytes()) {
            return ApiKeyResult {
                valid: true,
                auth_type: "api_key".to_string(),
                ..Default::default()
            };
        }
    }
    ApiKeyResult {
        valid: false,
        error: "invalid API key".to_string(),
        auth_type: "api_key".to_string(),
    }
}

/// Extract a JWT token from an Authorization header value.
/// Only the `Bearer ` prefix is accepted.
pub fn extract_bearer_token(auth_header: &str) -> Option<&str> {
    let trimmed = auth_header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;
    let token = rest.trim();
    if token.is_empty() || token.contains(' ') {
        None
    } else {
        Some(token)
    }
}

/// `kid` from the (unverified) JOSE header, used only to decide whether the
/// JWKS cache needs a refresh.
pub fn token_kid(token: &str) -> Option<String> {
    let header_b64 = token.split('.').next()?;
    let header = decode_base64url(header_b64).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&header).ok()?;
    value.get("kid")?.as_str().map(str::to_string)
}

/// Detect the auth type from an Authorization header.
/// Returns "jwt", "api_key", or "n" (none).
pub fn detect_auth_type(auth_header: &str, api_key_header: Option<&str>) -> String {
    if auth_header.starts_with("Bearer ") || auth_header.starts_with("bearer ") {
        // Could be JWT or Bearer API key — check if it looks like a JWT (3 dot-separated parts)
        let token = &auth_header[7..].trim();
        if token.split('.').count() == 3 {
            return "jwt".to_string();
        }
        return "api_key".to_string();
    }
    if let Some(api_key_hdr) = api_key_header {
        if !api_key_hdr.is_empty() {
            return "api_key".to_string();
        }
    }
    "n".to_string()
}

// --- Internal helpers ---

#[cfg(test)]
fn hmac_sha256(data: &[u8], key: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key error");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn decode_base64url(input: &str) -> Result<Vec<u8>, String> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| e.to_string())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt(payload: &str, secret: &str) -> String {
        let header = r#"{"alg":"HS256","typ":"JWT"}"#;
        let header_b64 = general_purpose::URL_SAFE_NO_PAD.encode(header);
        let payload_b64 = general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let sig = hmac_sha256(signing_input.as_bytes(), secret.as_bytes());
        let sig_b64 = general_purpose::URL_SAFE_NO_PAD.encode(&sig);
        format!("{}.{}.{}", header_b64, payload_b64, sig_b64)
    }

    #[test]
    fn test_validate_valid_jwt() {
        let payload = r#"{"sub":"user-123","iss":"test-issuer","aud":"test-audience","exp":9999999999}"#;
        let token = make_jwt(payload, "secret123");
        let result = validate_jwt(&token, "secret123");
        assert!(result.valid);
        assert_eq!(result.claims.get("sub").unwrap(), "user-123");
    }

    #[test]
    fn test_validate_wrong_secret() {
        let payload = r#"{"sub":"user-123","exp":9999999999}"#;
        let token = make_jwt(payload, "secret123");
        let result = validate_jwt(&token, "wrong-secret");
        assert!(!result.valid);
        assert!(result.error.contains("signature"));
    }

    #[test]
    fn test_validate_expired_jwt() {
        let payload = r#"{"sub":"user-123","exp":1}"#;
        let token = make_jwt(payload, "secret123");
        let result = validate_jwt(&token, "secret123");
        assert!(!result.valid);
        assert!(result.error.contains("expired"));
    }

    #[test]
    fn test_validate_with_issuer_check() {
        let payload = r#"{"sub":"user-123","iss":"correct-issuer","exp":9999999999}"#;
        let token = make_jwt(payload, "secret123");
        let result = validate_jwt_with_claims(&token, "secret123", Some("correct-issuer"), None);
        assert!(result.valid);

        let result = validate_jwt_with_claims(&token, "secret123", Some("wrong-issuer"), None);
        assert!(!result.valid);
        assert!(result.error.contains("issuer"));
        assert!(result.claims.is_null());
    }

    #[test]
    fn test_validate_with_audience_check() {
        let payload = r#"{"sub":"user-123","aud":"my-api","exp":9999999999}"#;
        let token = make_jwt(payload, "secret123");
        let result = validate_jwt_with_claims(&token, "secret123", None, Some("my-api"));
        assert!(result.valid);

        let result = validate_jwt_with_claims(&token, "secret123", None, Some("wrong-api"));
        assert!(!result.valid);
        assert!(result.error.contains("audience"));
    }

    #[test]
    fn test_validate_invalid_format() {
        let result = validate_jwt("not.a.jwt.token", "secret");
        assert!(!result.valid);
        assert!(result.error.contains("format"));
    }

    #[test]
    fn test_validate_none_algorithm() {
        let header = general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let payload = general_purpose::URL_SAFE_NO_PAD.encode(r#"{"sub":"user-123"}"#);
        let token = format!("{}.{}.", header, payload);
        let result = validate_jwt(&token, "secret");
        assert!(!result.valid);
        assert!(result.error.contains("none"));
    }

    #[test]
    fn test_validate_api_key_valid() {
        let keys = vec![hash_api_key("key1"), hash_api_key("key2"), hash_api_key("key3")];
        let result = validate_api_key("key2", &keys);
        assert!(result.valid);
        assert_eq!(result.auth_type, "api_key");
    }

    #[test]
    fn test_validate_api_key_invalid() {
        let keys = vec![hash_api_key("key1"), hash_api_key("key2")];
        let result = validate_api_key("wrong-key", &keys);
        assert!(!result.valid);
        assert!(result.error.contains("invalid API key"));
    }

    #[test]
    fn test_extract_bearer_token() {
        assert_eq!(extract_bearer_token("Bearer abc123"), Some("abc123"));
        assert_eq!(extract_bearer_token("bearer abc123"), Some("abc123"));
        assert_eq!(extract_bearer_token("abc123"), None);
        assert_eq!(extract_bearer_token(""), None);
        assert_eq!(extract_bearer_token("Basic abc123"), None);
    }

    #[test]
    fn test_detect_auth_type() {
        assert_eq!(detect_auth_type("Bearer a.b.c", None), "jwt");
        assert_eq!(detect_auth_type("Bearer simplekey", None), "api_key");
        assert_eq!(detect_auth_type("", Some("my-api-key")), "api_key");
        assert_eq!(detect_auth_type("", None), "n");
    }

    #[test]
    fn test_validate_nbf_and_float_exp() {
        let future = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 3600;
        let tok_nbf = make_jwt(
            &serde_json::json!({"sub": "u", "nbf": future, "exp": future + 10}).to_string(),
            "secret",
        );
        assert!(!validate_jwt(&tok_nbf, "secret").valid);

        let tok_float_exp = make_jwt(&serde_json::json!({"sub": "u", "exp": 1000.5}).to_string(), "secret");
        assert!(!validate_jwt(&tok_float_exp, "secret").valid);
    }
}
