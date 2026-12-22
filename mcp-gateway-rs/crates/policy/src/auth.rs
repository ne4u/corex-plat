//! Auth module — the gateway's adapter over `corex-identity`.
//!
//! Identity resolution (PAT bcrypt, OIDC JWT via JWKS, CoreX delegation
//! tokens), the verify cache and brute-force lockout live in the shared crate
//! so the policy agent authenticates agents exactly the same way.

use corex_core::config::ConfigBundle;
pub use corex_identity::authn::{AuthCache, AuthError, BruteForceState, JwksCache};
use corex_identity::authn::{AuthSource, DEFAULT_JWT_ALGS};

/// The authenticated caller (shared with the policy agent).
pub type AuthContext = corex_identity::Principal;

/// JSON-RPC error code for auth failures (HTTP 401 with WWW-Authenticate).
pub const MCP_UNAUTHORIZED: i32 = -32001;

fn team_slug_of(config: &ConfigBundle) -> impl Fn(i64) -> String + Sync + '_ {
    move |team_id| {
        config
            .teams
            .iter()
            .find(|t| t.id == team_id)
            .map(|t| t.slug.clone())
            .unwrap_or_else(|| team_id.to_string())
    }
}

/// Authenticate a bearer token.
///
/// Verification is memoized in `cache` (SHA-256 keyed, TTL, cleared on config
/// reload). Revocation is deliberately NOT checked here — the caller batches
/// the `rev:*` reads into the same Valkey round trip as the session fetch so
/// every request, including cache hits, is still revocation-checked.
pub async fn authenticate(
    token: &str,
    config: &ConfigBundle,
    client_ip: &str,
    brute: &BruteForceState,
    jwks: &JwksCache,
    cache: &AuthCache,
) -> Result<AuthContext, AuthError> {
    let slug = team_slug_of(config);
    let gov = &config.governance;
    let src = AuthSource {
        identities: &config.identities,
        team_slug: &slug,
        jwt_issuer: config.jwt_issuer.as_deref(),
        jwt_audience: config.jwt_audience.as_deref(),
        jwt_jwks_url: config.jwt_jwks_url.as_deref(),
        corex_issuer: gov.enabled.then_some(gov.issuer.as_ref()).flatten(),
        allowed_algs: DEFAULT_JWT_ALGS,
    };
    corex_identity::authn::authenticate(token, &src, client_ip, brute, jwks, cache).await
}

/// Principal for a verified Web Bot Auth signature.
pub fn principal_for_identity(
    config: &ConfigBundle,
    identity_id: i64,
    thumbprint: &str,
) -> Option<AuthContext> {
    let ident = config.identities.iter().find(|i| i.id == identity_id)?;
    let slug = team_slug_of(config);
    let src = AuthSource {
        identities: &config.identities,
        team_slug: &slug,
        jwt_issuer: None,
        jwt_audience: None,
        jwt_jwks_url: None,
        corex_issuer: None,
        allowed_algs: DEFAULT_JWT_ALGS,
    };
    Some(corex_identity::authn::principal_for(
        ident,
        &src,
        corex_identity::record::KIND_WBA,
        Some(thumbprint.to_string()),
        serde_json::Value::Null,
        ident.scopes.clone(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use corex_core::config::{IdentityConfig, TeamConfig};

    fn pat_identity(prefix: &str, hash: &str) -> IdentityConfig {
        IdentityConfig {
            id: 1,
            team_id: 1,
            name: "ci".into(),
            subject: "ci".into(),
            kind: "pat".into(),
            pat_hash: Some(hash.into()),
            pat_prefix: Some(prefix.into()),
            enabled: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn bundle_identities_authenticate_with_team_slug() {
        let token = "mcp_test.secretvalue";
        let hash = bcrypt::hash(token, 4).unwrap();
        let config = ConfigBundle {
            identities: vec![pat_identity("mcp_test", &hash)],
            teams: vec![TeamConfig {
                id: 1,
                name: "Eng".into(),
                slug: "eng".into(),
                discovery_mode: None,
            }],
            ..Default::default()
        };
        let cache = AuthCache::new();
        let ctx = authenticate(
            token,
            &config,
            "",
            &BruteForceState::new(),
            &JwksCache::new(),
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(ctx.identity_id, 1);
        assert_eq!(ctx.team_slug, "eng");
        assert_eq!(ctx.kind, "pat");
        assert_eq!(ctx.key_id.as_deref(), Some("mcp_test"));
        assert!(authenticate(
            "mcp_test.wrong",
            &config,
            "",
            &BruteForceState::new(),
            &JwksCache::new(),
            &AuthCache::new()
        )
        .await
        .is_err());
    }

    const TEST_JWK_JSON: &str = r#"{"kty":"RSA","kid":"test-key","use":"sig","n":"rVbmdqghKUdpYiJtag92dB0seKIzrFoWIsWTNG3akMquZ3RkcMTru7HmUPHLoAvzVVVw680b9LoA8tABHwwykXSvkFiNnBwiMtZ72Z8bFc043Vxx57txrl6QnAozYp6dYyS5ZUIENQYWmRfyuxT5KA-9dGJnTTI-4PEvl4tPE8xJzhcnNUVKpR59sn1V-5sTQrEfcz3ssrL6FnseZLTJce2M5PP-SFfwFIxLJgRFZJ_8XKJpJwnHuXnB2fOvxtlOpXbg08_vT4zM88l5ENYTsMycKdaVsJ3LAr37S0TUK4gKYb9CbwKWaLXi4sGfebrp3jVJuv3ZDvOt1g12pV0PHw","e":"AQAB"}"#;

    #[tokio::test]
    async fn jwt_algorithms_match_policy_agent() {
        // The gateway now accepts the same asymmetric algorithm set as the
        // policy agent (RS*/PS*/ES256/ES384/EdDSA).
        let jwks = JwksCache::new();
        let key = corex_jwks::Jwk::from_json(TEST_JWK_JSON).unwrap();
        jwks.seed("https://jwks.example.test/keys", vec![key]);
        let identity = IdentityConfig {
            id: 1,
            team_id: 1,
            name: "jwt".into(),
            subject: "subject".into(),
            kind: "jwt".into(),
            jwt_issuer: Some("issuer".into()),
            jwt_audience: Some("aud".into()),
            jwt_jwks_url: Some("https://jwks.example.test/keys".into()),
            enabled: true,
            ..Default::default()
        };
        let config = ConfigBundle {
            identities: vec![identity],
            ..Default::default()
        };
        let enc = jsonwebtoken::EncodingKey::from_rsa_pem(
            corex_jwks::testkeys::RSA_PRIVATE_PEM.as_bytes(),
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let claims =
            serde_json::json!({"sub": "subject", "iss": "issuer", "aud": "aud", "exp": now + 300});
        for alg in [
            jsonwebtoken::Algorithm::RS256,
            jsonwebtoken::Algorithm::PS256,
        ] {
            let mut header = jsonwebtoken::Header::new(alg);
            header.kid = Some("test-key".into());
            let token = jsonwebtoken::encode(&header, &claims, &enc).unwrap();
            assert!(
                authenticate(
                    &token,
                    &config,
                    "",
                    &BruteForceState::new(),
                    &jwks,
                    &AuthCache::new()
                )
                .await
                .is_ok(),
                "{alg:?} must verify"
            );
        }
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some("test-key".into());
        let hs = jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(b"x").unwrap(),
        )
        .unwrap();
        assert!(authenticate(
            &hs,
            &config,
            "",
            &BruteForceState::new(),
            &jwks,
            &AuthCache::new()
        )
        .await
        .is_err());
    }
}
