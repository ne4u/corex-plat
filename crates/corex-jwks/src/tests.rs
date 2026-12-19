use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::testkeys::*;
use crate::*;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn claims() -> serde_json::Value {
    json!({"sub": "u1", "iss": "https://idp", "aud": "api", "exp": now() + 300})
}

/// Options matching `claims()` (whose tokens carry `aud: "api"`).
fn api_opts() -> VerifyOpts<'static> {
    VerifyOpts {
        audience: Some("api"),
        ..Default::default()
    }
}

fn sign(alg: Algorithm, pem: &str, kid: Option<&str>, claims: &serde_json::Value) -> String {
    let mut h = Header::new(alg);
    h.kid = kid.map(str::to_string);
    let key = match alg {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512 => EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        Algorithm::ES256 | Algorithm::ES384 => EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
        Algorithm::EdDSA => EncodingKey::from_ed_pem(pem.as_bytes()).unwrap(),
        _ => unreachable!(),
    };
    encode(&h, claims, &key).unwrap()
}

fn all_keys() -> Vec<Jwk> {
    [RSA_JWK, P256_JWK, P384_JWK, ED25519_JWK]
        .iter()
        .map(|j| Jwk::from_json(j).unwrap())
        .collect()
}

#[test]
fn verifies_every_supported_algorithm() {
    let keys = all_keys();
    let cases = [
        (Algorithm::RS256, RSA_PRIVATE_PEM, "rsa-1"),
        (Algorithm::RS384, RSA_PRIVATE_PEM, "rsa-1"),
        (Algorithm::RS512, RSA_PRIVATE_PEM, "rsa-1"),
        (Algorithm::PS256, RSA_PRIVATE_PEM, "rsa-1"),
        (Algorithm::PS384, RSA_PRIVATE_PEM, "rsa-1"),
        (Algorithm::PS512, RSA_PRIVATE_PEM, "rsa-1"),
        (Algorithm::ES256, P256_PRIVATE_PEM, "p256-1"),
        (Algorithm::ES384, P384_PRIVATE_PEM, "p384-1"),
        (Algorithm::EdDSA, ED25519_PRIVATE_PEM, "ed-1"),
    ];
    for (alg, pem, kid) in cases {
        let tok = sign(alg, pem, Some(kid), &claims());
        let out = verify(&tok, &keys, &api_opts());
        assert!(out.is_ok(), "{alg:?}: {out:?}");
        assert_eq!(out.unwrap()["sub"], "u1");
    }
}

#[test]
fn policy_algorithm_pin_is_enforced() {
    let keys = all_keys();
    let tok = sign(Algorithm::PS256, RSA_PRIVATE_PEM, Some("rsa-1"), &claims());
    let opts = VerifyOpts {
        allowed_algs: &[Alg::Rs256],
        ..Default::default()
    };
    assert!(matches!(
        verify(&tok, &keys, &opts),
        Err(VerifyError::AlgorithmNotAllowed(_))
    ));
}

#[test]
fn hmac_with_public_key_material_is_rejected() {
    // Classic confusion: HS256 token keyed with the RSA modulus string.
    let jwk = Jwk::from_json(RSA_JWK).unwrap();
    let secret = jwk.n.clone().unwrap();
    let tok = encode(
        &Header {
            kid: Some("rsa-1".into()),
            ..Header::new(Algorithm::HS256)
        },
        &claims(),
        &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        verify(&tok, &[jwk], &api_opts()),
        Err(VerifyError::AlgorithmNotAllowed(_))
    ));
}

#[test]
fn none_algorithm_is_rejected() {
    use base64::Engine as _;
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let tok = format!(
        "{}.{}.",
        b64(r#"{"alg":"none","typ":"JWT"}"#),
        b64(&claims().to_string())
    );
    assert!(verify(&tok, &all_keys(), &api_opts()).is_err());
}

#[test]
fn key_selection_rules() {
    let keys = all_keys();
    let tok_unknown = sign(Algorithm::RS256, RSA_PRIVATE_PEM, Some("nope"), &claims());
    assert_eq!(
        verify(&tok_unknown, &keys, &api_opts()),
        Err(VerifyError::KeyNotFound)
    );
    let tok_nokid = sign(Algorithm::RS256, RSA_PRIVATE_PEM, None, &claims());
    assert_eq!(
        verify(&tok_nokid, &keys, &api_opts()),
        Err(VerifyError::KeyNotFound)
    );
    let single = vec![Jwk::from_json(RSA_JWK).unwrap()];
    assert!(verify(&tok_nokid, &single, &api_opts()).is_ok());
}

#[test]
fn key_type_and_restrictions_must_match_algorithm() {
    let keys = all_keys();
    // RS256 token claiming the EC key's kid.
    let tok = sign(Algorithm::RS256, RSA_PRIVATE_PEM, Some("p256-1"), &claims());
    assert!(matches!(
        verify(&tok, &keys, &api_opts()),
        Err(VerifyError::KeyMismatch(_))
    ));
    // ES256 token against the P-384 key.
    let tok = sign(
        Algorithm::ES256,
        P256_PRIVATE_PEM,
        Some("p384-1"),
        &claims(),
    );
    assert!(matches!(
        verify(&tok, &keys, &api_opts()),
        Err(VerifyError::KeyMismatch(_))
    ));
    // JWK restricted to RS256 must not verify PS256.
    let mut restricted = Jwk::from_json(RSA_JWK).unwrap();
    restricted.alg = Some("RS256".into());
    let tok = sign(Algorithm::PS256, RSA_PRIVATE_PEM, Some("rsa-1"), &claims());
    assert!(matches!(
        verify(&tok, &[restricted], &api_opts()),
        Err(VerifyError::KeyMismatch(_))
    ));
    // Encryption keys are not signing keys.
    let mut enc = Jwk::from_json(RSA_JWK).unwrap();
    enc.use_ = Some("enc".into());
    let tok = sign(Algorithm::RS256, RSA_PRIVATE_PEM, Some("rsa-1"), &claims());
    assert!(matches!(
        verify(&tok, &[enc], &api_opts()),
        Err(VerifyError::KeyMismatch(_))
    ));
}

#[test]
fn tampered_signature_and_wrong_key_fail() {
    let keys = all_keys();
    let tok = sign(
        Algorithm::ES256,
        P256_PRIVATE_PEM,
        Some("p256-1"),
        &claims(),
    );
    let mut bad = tok.clone();
    bad.pop();
    bad.push(if tok.ends_with('A') { 'B' } else { 'A' });
    assert!(verify(&bad, &keys, &api_opts()).is_err());
    // Signed by the P-256 key but labelled with another key of the same family.
    let other = {
        let mut k = Jwk::from_json(P256_JWK).unwrap();
        k.x = Jwk::from_json(P256_JWK).unwrap().y; // swap -> not the signer
        k
    };
    assert!(verify(&tok, &[other], &api_opts()).is_err());
}

#[test]
fn audience_is_strict_unless_explicitly_skipped() {
    let keys = all_keys();
    let tok = sign(Algorithm::RS256, RSA_PRIVATE_PEM, Some("rsa-1"), &claims());
    // No configured audience: a token minted for some audience is refused.
    assert!(verify(&tok, &keys, &VerifyOpts::default()).is_err());
    // A token without `aud` is still fine when none is configured.
    let no_aud = sign(
        Algorithm::RS256,
        RSA_PRIVATE_PEM,
        Some("rsa-1"),
        &json!({"sub": "u1", "exp": now() + 300}),
    );
    assert!(verify(&no_aud, &keys, &VerifyOpts::default()).is_ok());
    // Callers that check `aud` themselves can opt out.
    let skip = VerifyOpts {
        skip_audience: true,
        ..Default::default()
    };
    assert!(verify(&tok, &keys, &skip).is_ok());
}

#[test]
fn claim_validation() {
    let keys = all_keys();
    let opts = VerifyOpts {
        issuer: Some("https://idp"),
        audience: Some("api"),
        ..Default::default()
    };
    let good = sign(Algorithm::RS256, RSA_PRIVATE_PEM, Some("rsa-1"), &claims());
    assert!(verify(&good, &keys, &opts).is_ok());

    let wrong_iss = sign(
        Algorithm::RS256,
        RSA_PRIVATE_PEM,
        Some("rsa-1"),
        &json!({"iss": "evil", "aud": "api", "exp": now() + 300}),
    );
    assert!(verify(&wrong_iss, &keys, &opts).is_err());
    let wrong_aud = sign(
        Algorithm::RS256,
        RSA_PRIVATE_PEM,
        Some("rsa-1"),
        &json!({"iss": "https://idp", "aud": "other", "exp": now() + 300}),
    );
    assert!(verify(&wrong_aud, &keys, &opts).is_err());
    let expired = sign(
        Algorithm::RS256,
        RSA_PRIVATE_PEM,
        Some("rsa-1"),
        &json!({"exp": now() - 3600}),
    );
    assert!(verify(&expired, &keys, &api_opts()).is_err());
    let future_nbf = sign(
        Algorithm::RS256,
        RSA_PRIVATE_PEM,
        Some("rsa-1"),
        &json!({"nbf": now() + 3600, "exp": now() + 7200}),
    );
    assert!(verify(&future_nbf, &keys, &api_opts()).is_err());

    let no_exp = sign(
        Algorithm::RS256,
        RSA_PRIVATE_PEM,
        Some("rsa-1"),
        &json!({"sub": "u"}),
    );
    assert!(
        verify(&no_exp, &keys, &api_opts()).is_err(),
        "exp required by default"
    );
    let lax = VerifyOpts {
        require_exp: false,
        ..api_opts()
    };
    assert!(verify(&no_exp, &keys, &lax).is_ok());
    // exp is still enforced when present and not required.
    assert!(verify(&expired, &keys, &lax).is_err());
}

#[test]
fn alg_parse_roundtrip() {
    for a in Alg::ALL {
        assert_eq!(Alg::parse(a.name()), Some(a));
        assert_eq!(Alg::parse(&a.name().to_lowercase()), Some(a));
    }
    assert_eq!(Alg::parse("hs256"), None);
    assert_eq!(Alg::parse("es512"), None);
}

// ---------------------------------------------------------------- cache --

struct TestServer {
    url: String,
    hits: Arc<AtomicUsize>,
    body: Arc<parking_lot::Mutex<(u16, String)>>,
}

async fn serve(initial: (u16, String)) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let body = Arc::new(parking_lot::Mutex::new(initial));
    let (h, b) = (hits.clone(), body.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let (h, b) = (h.clone(), b.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                h.fetch_add(1, Ordering::SeqCst);
                let (code, text) = b.lock().clone();
                let resp = format!(
                    "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    TestServer {
        url: format!("http://127.0.0.1:{port}/jwks.json"),
        hits,
        body,
    }
}

fn policy(tag: &str) -> corex_ssrf::SsrfPolicy {
    let var = format!("CX_JWKS_TEST_ALLOW_{tag}");
    std::env::set_var(&var, "127.0.0.1");
    corex_ssrf::SsrfPolicy::from_env_vars("CX_JWKS_TEST_PROT", "CX_JWKS_TEST_PRIV", &var)
}

fn jwks_body(jwks: &[&str]) -> String {
    format!(r#"{{"keys":[{}]}}"#, jwks.join(","))
}

fn cfg() -> JwksConfig {
    JwksConfig {
        refresh_cooldown: Duration::ZERO,
        ..Default::default()
    }
}

#[tokio::test]
async fn fetches_once_and_serves_from_cache() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cache = JwksCache::with_policy(policy("a"), cfg());
    assert!(cache.peek(&srv.url).is_none());
    assert_eq!(cache.keys(&srv.url).await.unwrap().len(), 1);
    assert_eq!(cache.keys(&srv.url).await.unwrap().len(), 1);
    assert_eq!(srv.hits.load(Ordering::SeqCst), 1);
    assert!(cache.peek(&srv.url).is_some());
    assert_eq!(cache.status()[0].kids, vec!["rsa-1".to_string()]);
}

#[tokio::test]
async fn unknown_kid_refreshes_for_rotation() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cache = JwksCache::with_policy(policy("b"), cfg());
    cache.keys(&srv.url).await.unwrap();
    *srv.body.lock() = (200, jwks_body(&[RSA_JWK, P256_JWK]));
    let keys = cache.keys_for_kid(&srv.url, Some("p256-1")).await.unwrap();
    assert!(keys.iter().any(|k| k.kid.as_deref() == Some("p256-1")));
    assert_eq!(srv.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unknown_kid_refresh_respects_cooldown() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cfg = JwksConfig {
        refresh_cooldown: Duration::from_secs(3600),
        ..Default::default()
    };
    let cache = JwksCache::with_policy(policy("c"), cfg);
    cache.keys(&srv.url).await.unwrap();
    for _ in 0..5 {
        let keys = cache
            .keys_for_kid(&srv.url, Some("attacker-kid"))
            .await
            .unwrap();
        assert_eq!(keys.len(), 1);
    }
    // The first unknown kid may refresh once; the rest wait for the cooldown.
    assert_eq!(
        srv.hits.load(Ordering::SeqCst),
        2,
        "kid spraying must not hammer the IdP"
    );
}

#[tokio::test]
async fn scheduled_renewal_does_not_start_the_rotation_cooldown() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cfg = JwksConfig {
        refresh_cooldown: Duration::from_secs(30),
        ..Default::default()
    };
    let cache = JwksCache::with_policy(policy("j"), cfg);
    cache.keys(&srv.url).await.unwrap();
    cache.refresh_now(&srv.url).await.unwrap();
    assert_eq!(srv.hits.load(Ordering::SeqCst), 2);

    // The issuer rotates right after the scheduled renewal.
    *srv.body.lock() = (200, jwks_body(&[RSA_JWK, P256_JWK]));
    assert!(cache.needs_refresh(&srv.url, Some("p256-1")));
    let keys = cache.keys_for_kid(&srv.url, Some("p256-1")).await.unwrap();
    assert!(keys.iter().any(|k| k.kid.as_deref() == Some("p256-1")));
    assert_eq!(srv.hits.load(Ordering::SeqCst), 3);

    // The kid-driven fetch itself does start the cooldown.
    assert!(!cache.needs_refresh(&srv.url, Some("attacker-kid")));
    cache
        .keys_for_kid(&srv.url, Some("attacker-kid"))
        .await
        .unwrap();
    assert_eq!(srv.hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn stale_keys_survive_a_failed_refresh() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cfg = JwksConfig {
        ttl: Duration::from_millis(20),
        failure_ttl: Duration::ZERO,
        ..Default::default()
    };
    let cache = JwksCache::with_policy(policy("d"), cfg);
    cache.keys(&srv.url).await.unwrap();
    *srv.body.lock() = (500, String::new());
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        cache.keys(&srv.url).await.unwrap().len(),
        1,
        "stale-if-error"
    );
    assert!(cache.status()[0].last_error.is_some());
}

#[tokio::test]
async fn failures_are_negatively_cached_without_stale_keys() {
    let srv = serve((500, String::new())).await;
    let cache = JwksCache::with_policy(policy("e"), cfg());
    assert!(cache.keys(&srv.url).await.is_err());
    assert!(cache.keys(&srv.url).await.is_err());
    assert_eq!(srv.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn ssrf_blocks_loopback_by_default() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cache = JwksCache::with_policy(
        corex_ssrf::SsrfPolicy::from_env_vars("CX_NOPE1", "CX_NOPE2", "CX_NOPE3"),
        cfg(),
    );
    assert_eq!(
        cache.keys(&srv.url).await.unwrap_err(),
        JwksError::UrlNotAllowed
    );
    assert_eq!(srv.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn oversize_and_malformed_bodies_are_rejected() {
    let big = serve((
        200,
        format!(r#"{{"keys":[],"pad":"{}"}}"#, "x".repeat(4096)),
    ))
    .await;
    let cfg_small = JwksConfig {
        max_bytes: 1024,
        ..cfg()
    };
    let cache = JwksCache::with_policy(policy("f"), cfg_small);
    assert_eq!(cache.keys(&big.url).await.unwrap_err(), JwksError::TooLarge);
    let bad = serve((200, "not json".into())).await;
    let cache = JwksCache::with_policy(policy("g"), cfg());
    assert_eq!(cache.keys(&bad.url).await.unwrap_err(), JwksError::Parse);
}

#[tokio::test]
async fn concurrent_misses_share_one_fetch() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cache = Arc::new(JwksCache::with_policy(policy("h"), cfg()));
    let mut hs = Vec::new();
    for _ in 0..8 {
        let (c, u) = (cache.clone(), srv.url.clone());
        hs.push(tokio::spawn(async move { c.keys(&u).await.unwrap().len() }));
    }
    for h in hs {
        assert_eq!(h.await.unwrap(), 1);
    }
    assert_eq!(srv.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn peek_drops_expired_keys_until_refresh_and_refresh_now_renews_early() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cfg = JwksConfig {
        ttl: Duration::from_millis(40),
        failure_ttl: Duration::from_millis(200),
        ..cfg()
    };
    let cache = JwksCache::with_policy(policy("i"), cfg);
    cache.keys(&srv.url).await.unwrap();
    assert!(cache.peek(&srv.url).is_some());

    // Proactive refresh renews a still-fresh entry before `ttl` elapses.
    *srv.body.lock() = (200, jwks_body(&[P256_JWK]));
    let renewed = cache.refresh_now(&srv.url).await.unwrap();
    assert_eq!(renewed[0].kid.as_deref(), Some("p256-1"));
    assert_eq!(srv.hits.load(Ordering::SeqCst), 2);

    // Once `ttl` expires without a failed refresh, `peek` must not serve the
    // expired key set.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(cache.peek(&srv.url).is_none());

    // A failed refresh opens the bounded stale-if-error window.
    *srv.body.lock() = (500, String::new());
    assert_eq!(
        cache.keys(&srv.url).await.unwrap()[0].kid.as_deref(),
        Some("p256-1")
    );
    assert!(cache.peek(&srv.url).is_some());
}

#[tokio::test]
async fn stale_keys_survive_outage_longer_than_failure_ttl_until_stale_max_age() {
    let srv = serve((200, jwks_body(&[RSA_JWK]))).await;
    let cfg = JwksConfig {
        ttl: Duration::from_millis(30),
        failure_ttl: Duration::from_millis(30),
        stale_max_age: Duration::from_millis(180),
        ..cfg()
    };
    let cache = JwksCache::with_policy(policy("k"), cfg);
    cache.keys(&srv.url).await.unwrap();

    // IdP goes down and stays down well past `failure_ttl`.
    *srv.body.lock() = (503, String::new());
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(cache.refresh_now(&srv.url).await.is_err());
    assert!(cache.peek(&srv.url).is_some());

    // Past `failure_ttl` (even before the next retry finishes), `peek` and
    // `keys` must keep serving stale keys while within `stale_max_age`.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        cache.peek(&srv.url).is_some(),
        "stale keys must not expire at failure_ttl while within stale_max_age"
    );
    assert_eq!(cache.keys(&srv.url).await.unwrap().len(), 1);

    // Once `ttl + stale_max_age` elapses, stale keys are dropped.
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert!(cache.peek(&srv.url).is_none());
    assert!(cache.keys(&srv.url).await.is_err());

    // When the IdP recovers, a refresh after `failure_ttl` restores service.
    *srv.body.lock() = (200, jwks_body(&[P256_JWK]));
    tokio::time::sleep(Duration::from_millis(40)).await;
    let recovered = cache.refresh_now(&srv.url).await.unwrap();
    assert_eq!(recovered[0].kid.as_deref(), Some("p256-1"));
    assert!(cache.peek(&srv.url).is_some());
}
