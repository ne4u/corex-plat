//! Bearer-token authentication shared by both engines.
//!
//! 1. PAT `mcp_<hex>.<secret>` → prefix lookup, bcrypt verify (blocking
//!    pool), enabled/expiry check.
//! 2. CoreX delegation token (issuer from the governance section) → verify
//!    against the inline issuer JWKS, validate the `act` chain, narrow
//!    scopes.
//! 3. Other JWT → map (`iss`, `sub`) to an identity, verify via JWKS.
//!
//! Revocation is not checked here: callers batch it with their other
//! per-request Valkey work (see [`crate::revocation`]).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use corex_jwks::{verify as verify_jwks_token, Alg, VerifyOpts};
use parking_lot::{Mutex, RwLock};

use crate::delegation;
use crate::governance::IssuerConfig;
use crate::principal::{intersect_scopes, Principal};
use crate::record::{IdentityRecord, KIND_JWT, KIND_PAT};
use crate::util::{is_expired, now_secs_f64, sha256_hex};

pub use corex_jwks::JwksCache;

pub const KIND_DELEGATED: &str = "delegated";

/// Asymmetric algorithms accepted for OIDC JWTs on both planes.
pub const DEFAULT_JWT_ALGS: &[Alg] = &[
    Alg::Rs256,
    Alg::Rs384,
    Alg::Rs512,
    Alg::Ps256,
    Alg::Ps384,
    Alg::Ps512,
    Alg::Es256,
    Alg::Es384,
    Alg::EdDsa,
];

const AUTH_FAIL_WINDOW: u64 = 60;
const AUTH_FAIL_THRESHOLD: usize = 10;
const AUTH_LOCKOUT_SECONDS: i64 = 300;
const AUTH_CACHE_DEFAULT_TTL_SECONDS: u64 = 60;
const AUTH_CACHE_MAX_ENTRIES: usize = 10_000;
const BRUTE_FORCE_MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone)]
pub struct AuthError(pub String);

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Everything identity resolution needs from a bundle.
pub struct AuthSource<'a> {
    pub identities: &'a [IdentityRecord],
    pub team_slug: &'a (dyn Fn(i64) -> String + Sync),
    pub jwt_issuer: Option<&'a str>,
    pub jwt_audience: Option<&'a str>,
    pub jwt_jwks_url: Option<&'a str>,
    pub corex_issuer: Option<&'a IssuerConfig>,
    pub allowed_algs: &'a [Alg],
}

/// In-memory brute-force state (per instance).
#[derive(Default)]
pub struct BruteForceState {
    fail_counts: Mutex<HashMap<String, Vec<f64>>>,
    lockouts: Mutex<HashMap<String, f64>>,
}

impl BruteForceState {
    pub fn new() -> Self {
        Self::default()
    }

    /// `Some(lockout_until_epoch)` when the IP is locked out.
    pub fn check(&self, ip: &str) -> Option<f64> {
        if ip.is_empty() {
            return None;
        }
        let now = now_secs_f64();
        let mut lockouts = self.lockouts.lock();
        let until = *lockouts.get(ip).unwrap_or(&0.0);
        if until > now {
            Some(until)
        } else {
            if until != 0.0 {
                lockouts.remove(ip);
            }
            None
        }
    }

    pub fn record_failure(&self, ip: &str) {
        if ip.is_empty() {
            return;
        }
        let now = now_secs_f64();
        let cutoff = now - AUTH_FAIL_WINDOW as f64;
        let mut counts = self.fail_counts.lock();
        counts.retain(|_, failures| failures.iter().any(|t| *t > cutoff));
        if counts.len() >= BRUTE_FORCE_MAX_ENTRIES && !counts.contains_key(ip) {
            // Bounded-memory degradation: keep tracking existing offenders and
            // do not evict active lockout evidence in favor of new random IPs.
            return;
        }
        let failures = counts.entry(ip.to_string()).or_default();
        failures.retain(|t| *t > cutoff);
        failures.push(now);
        if failures.len() >= AUTH_FAIL_THRESHOLD {
            let until = now + AUTH_LOCKOUT_SECONDS as f64;
            let mut lockouts = self.lockouts.lock();
            lockouts.retain(|_, until| *until > now);
            if lockouts.len() < BRUTE_FORCE_MAX_ENTRIES || lockouts.contains_key(ip) {
                lockouts.insert(ip.to_string(), until);
            }
            tracing::warn!(
                "Auth brute-force lockout for {ip} ({} failures in {AUTH_FAIL_WINDOW}s)",
                failures.len()
            );
        }
    }

    pub fn record_success(&self, ip: &str) {
        if ip.is_empty() {
            return;
        }
        self.fail_counts.lock().remove(ip);
        self.lockouts.lock().remove(ip);
    }
}

type VerifiedMap = HashMap<String, (Principal, Instant, Duration)>;
type InflightMap = HashMap<String, Arc<tokio::sync::OnceCell<Result<Principal, AuthError>>>>;

/// PATs known to match a stored hash, as the SHA-256 of both.
///
/// That a token matches a hash stays true, so unlike [`AuthCache`] entries
/// these survive the TTL and config reloads: only the first use of a PAT pays
/// for bcrypt. They say nothing about the identity, which every verify looks
/// up in the current bundle (present, enabled, unexpired, same hash).
#[derive(Clone, Default)]
pub struct PatMatches(Arc<Mutex<HashSet<String>>>);

impl PatMatches {
    fn key(token: &str, hash: &str) -> String {
        sha256_hex(format!("{hash}\0{token}"))
    }

    fn contains(&self, token: &str, hash: &str) -> bool {
        self.0.lock().contains(&Self::key(token, hash))
    }

    /// Check a PAT against its bcrypt hash, on the blocking pool when needed.
    async fn verify(&self, token: &str, hash: &str) -> bool {
        let key = Self::key(token, hash);
        if self.0.lock().contains(&key) {
            return true;
        }
        let (token, hash) = (token.to_string(), hash.to_string());
        let ok =
            tokio::task::spawn_blocking(move || bcrypt::verify(&token, &hash).unwrap_or(false))
                .await
                .unwrap_or(false);
        if ok {
            let mut known = self.0.lock();
            if known.len() >= AUTH_CACHE_MAX_ENTRIES {
                known.clear();
            }
            known.insert(key);
        }
        ok
    }
}

/// Successful-verify memo for bearer tokens.
///
/// bcrypt::verify at cost 12 is ~200 ms of CPU — far too expensive to run on
/// every request. This cache memoizes a *successful* verify keyed by the
/// SHA-256 of the token (the raw token is never stored). Entries expire after
/// `MCP_AUTH_CACHE_TTL_SECONDS` (default 60 s), JWT entries never outlive
/// `exp`, and the whole cache is cleared on config reload so a rotated hash or
/// disabled identity cannot keep passing. Concurrent misses for the same
/// token share a single verify, and [`PatMatches`] makes later ones cheap.
#[derive(Clone)]
pub struct AuthCache {
    verified: Arc<RwLock<VerifiedMap>>,
    inflight: Arc<Mutex<InflightMap>>,
    pats: PatMatches,
    ttl: Duration,
    hits: Arc<AtomicU64>,
    misses: Arc<AtomicU64>,
}

impl Default for AuthCache {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthCache {
    pub fn new() -> Self {
        Self::with_counters(Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)))
    }

    pub fn with_counters(hits: Arc<AtomicU64>, misses: Arc<AtomicU64>) -> Self {
        let ttl_secs = std::env::var("MCP_AUTH_CACHE_TTL_SECONDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(AUTH_CACHE_DEFAULT_TTL_SECONDS);
        Self {
            verified: Arc::new(RwLock::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            pats: PatMatches::default(),
            ttl: Duration::from_secs(ttl_secs),
            hits,
            misses,
        }
    }

    pub fn clear(&self) {
        self.verified.write().clear();
        self.inflight.lock().clear();
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.verified.read().is_empty()
    }

    pub async fn get_or_verify<F, Fut>(
        &self,
        token: &str,
        verify: F,
    ) -> Result<Principal, AuthError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Principal, AuthError>>,
    {
        let key = sha256_hex(token);
        if let Some((ctx, ts, ttl)) = self.verified.read().get(&key) {
            if ts.elapsed() < *ttl {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(ctx.clone());
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);

        let cell = {
            let mut m = self.inflight.lock();
            m.entry(key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::OnceCell::new()))
                .clone()
        };
        let result = cell.get_or_init(verify).await.clone();
        self.inflight.lock().remove(&key);

        match result {
            Ok(ctx) => {
                let mut m = self.verified.write();
                if m.len() >= AUTH_CACHE_MAX_ENTRIES {
                    m.clear();
                }
                let ttl = self.cache_ttl_for(&ctx);
                if !ttl.is_zero() {
                    m.insert(key, (ctx.clone(), Instant::now(), ttl));
                }
                Ok(ctx)
            }
            Err(e) => Err(e),
        }
    }

    pub fn cache_ttl_for(&self, ctx: &Principal) -> Duration {
        if ctx.kind == KIND_PAT {
            return self.ttl;
        }
        let Some(exp) = ctx.claims.get("exp").and_then(|v| v.as_i64()) else {
            return self.ttl.min(Duration::from_secs(1));
        };
        let now = now_secs_f64() as i64;
        let remaining = exp.saturating_sub(now);
        if remaining <= 0 {
            return Duration::ZERO;
        }
        self.ttl.min(Duration::from_secs(remaining as u64))
    }
}

/// Authenticate a bearer token with brute-force accounting and memoization.
///
/// Many clients can share an address (NAT, a proxy, the routing mesh of Docker
/// Swarm), so a lockout must not refuse those with a valid token. Nobody can
/// guess a token, so what is left to protect is the time that bcrypt takes. It
/// only runs for a PAT with the prefix of an identity. While the address is
/// locked, each such prefix therefore has failures of its own to use up. After
/// that, only a PAT that was right before still gets in with that prefix.
///
/// So somebody at the same address who knows a prefix can still keep out its
/// owner, if that PAT was not used since the start. That is on purpose: without
/// the limit, a known prefix would buy any amount of bcrypt time.
pub async fn authenticate(
    token: &str,
    src: &AuthSource<'_>,
    client_ip: &str,
    brute: &BruteForceState,
    jwks: &JwksCache,
    cache: &AuthCache,
) -> Result<Principal, AuthError> {
    let locked = brute.check(client_ip);
    let too_many = |until: f64| {
        AuthError(format!(
            "Too many auth failures from {client_ip}, locked until {until}"
        ))
    };
    let (prefix, _) = parse_pat(token);
    let pat = locked
        .filter(|_| is_pat(token))
        .and_then(|_| pat_candidate(prefix, src.identities));
    let pat_key = pat.map_or(String::new(), |_| format!("{client_ip} {prefix}"));
    if let (Some(until), Some(ident)) = (brute.check(&pat_key), pat) {
        let hash = ident.pat_hash.as_deref().unwrap_or_default();
        if !cache.pats.contains(token, hash) {
            return Err(too_many(until));
        }
    }
    let result = cache
        .get_or_verify(token, || verify_token(token, src, jwks, &cache.pats))
        .await;
    match (result, locked) {
        (Ok(ctx), None) => {
            brute.record_success(client_ip);
            Ok(ctx)
        }
        // The lockout is about somebody else at this address.
        (Ok(ctx), Some(_)) => Ok(ctx),
        (Err(e), None) => {
            brute.record_failure(client_ip);
            Err(e)
        }
        (Err(_), Some(until)) => {
            brute.record_failure(&pat_key);
            Err(too_many(until))
        }
    }
}

/// Principal for a directly authenticated identity.
pub fn principal_for(
    ident: &IdentityRecord,
    src: &AuthSource<'_>,
    kind: &str,
    key_id: Option<String>,
    claims: serde_json::Value,
    scopes: Vec<String>,
) -> Principal {
    Principal {
        identity_id: ident.id,
        team_id: ident.team_id,
        team_slug: (src.team_slug)(ident.team_id),
        name: ident.name.clone(),
        subject: ident.effective_subject(),
        kind: kind.into(),
        key_id,
        scopes,
        chain: Vec::new(),
        claims,
    }
}

/// Verify without revocation or brute-force accounting.
pub async fn verify_token(
    token: &str,
    src: &AuthSource<'_>,
    jwks: &JwksCache,
    pats: &PatMatches,
) -> Result<Principal, AuthError> {
    if is_pat(token) {
        let (prefix, _) = parse_pat(token);
        if let Some(ident) = pat_candidate(prefix, src.identities) {
            let hash = ident.pat_hash.as_deref().unwrap_or_default();
            if pats.verify(token, hash).await {
                return Ok(principal_for(
                    ident,
                    src,
                    KIND_PAT,
                    Some(prefix.to_string()),
                    serde_json::Value::Null,
                    ident.scopes.clone(),
                ));
            }
        }
        return Err(AuthError("Invalid or expired PAT".into()));
    }

    if let Some(issuer) = src.corex_issuer {
        if token_issuer(token).as_deref() == Some(issuer.iss.as_str()) {
            return verify_delegation_token(token, src, issuer);
        }
    }

    match verify_jwt(token, src, jwks).await {
        Some((ident, claims, kid)) => {
            // Token claims can only narrow what an operator granted; an
            // identity with no grants holds no scopes whatever the IdP says.
            let token_scopes = delegation::token_scopes(&claims);
            let scopes = if ident.scopes.is_empty() {
                Vec::new()
            } else if token_scopes.is_empty() {
                ident.scopes.clone()
            } else {
                intersect_scopes(&token_scopes, &[&ident.scopes])
            };
            Ok(principal_for(&ident, src, KIND_JWT, kid, claims, scopes))
        }
        None => Err(AuthError("Invalid or expired JWT".into())),
    }
}

fn token_issuer(token: &str) -> Option<String> {
    let payload = jsonwebtoken::dangerous::insecure_decode::<serde_json::Value>(token).ok()?;
    payload
        .claims
        .get("iss")
        .and_then(|v| v.as_str())
        .map(String::from)
}

/// CoreX-issued delegation token: inline issuer keys, `act` chain checks.
pub fn verify_delegation_token(
    token: &str,
    src: &AuthSource<'_>,
    issuer: &IssuerConfig,
) -> Result<Principal, AuthError> {
    let keys = issuer.keys();
    if keys.is_empty() {
        return Err(AuthError("delegation issuer has no keys".into()));
    }
    let kid = jsonwebtoken::decode_header(token).ok().and_then(|h| h.kid);
    let opts = VerifyOpts {
        allowed_algs: &[Alg::Es256, Alg::Es384, Alg::EdDsa],
        issuer: Some(issuer.iss.as_str()),
        audience: Some(issuer.audience.as_str()),
        skip_audience: false,
        require_exp: true,
        leeway_secs: 30,
    };
    let claims = verify_jwks_token(token, &keys, &opts)
        .map_err(|e| AuthError(format!("Invalid delegation token: {e}")))?;
    let resolved = delegation::resolve(&claims, src.identities)
        .map_err(|e| AuthError(format!("Invalid delegation chain: {e}")))?;
    let acting = resolved.acting;
    Ok(Principal {
        identity_id: acting.id,
        team_id: acting.team_id,
        team_slug: (src.team_slug)(acting.team_id),
        name: acting.name.clone(),
        subject: acting.effective_subject(),
        kind: KIND_DELEGATED.into(),
        key_id: kid,
        scopes: resolved.scopes,
        chain: resolved.chain,
        claims,
    })
}

pub fn is_pat(token: &str) -> bool {
    token.starts_with("mcp_") && token.contains('.')
}

pub fn parse_pat(token: &str) -> (&str, &str) {
    let idx = token.find('.').unwrap_or(token.len());
    let secret = token.get(idx + 1..).unwrap_or("");
    (&token[..idx], secret)
}

/// The enabled, unexpired PAT identity for a prefix. The bcrypt check is
/// the caller's job (it must run on the blocking pool).
pub fn pat_candidate<'a>(
    prefix: &str,
    identities: &'a [IdentityRecord],
) -> Option<&'a IdentityRecord> {
    for ident in identities {
        if ident.kind != KIND_PAT {
            continue;
        }
        if ident.pat_prefix.as_deref() != Some(prefix) {
            continue;
        }
        if !ident.enabled {
            return None;
        }
        if let Some(exp) = &ident.expires_at {
            if is_expired(exp) {
                return None;
            }
        }
        return Some(ident);
    }
    None
}

/// Map a JWT to an identity and verify it. Returns (identity, claims, kid).
pub async fn verify_jwt(
    token: &str,
    src: &AuthSource<'_>,
    jwks: &JwksCache,
) -> Option<(IdentityRecord, serde_json::Value, Option<String>)> {
    let header = jsonwebtoken::decode_header(token).ok()?;
    let kid = header.kid;
    let unverified = jsonwebtoken::dangerous::insecure_decode::<serde_json::Value>(token).ok()?;
    let payload = unverified.claims;
    let sub = payload.get("sub").and_then(|v| v.as_str()).unwrap_or("");
    let iss = payload.get("iss").and_then(|v| v.as_str()).unwrap_or("");

    let global_issuer = src.jwt_issuer;
    let mut target: Option<&IdentityRecord> = None;
    let mut jwks_url = src.jwt_jwks_url.map(|s| s.to_string());
    let mut expected_issuer = global_issuer.map(|s| s.to_string());
    let mut expected_audience = src.jwt_audience.map(|s| s.to_string());

    // Prefer an exact subject match. Issuer-only mapping is a fallback for
    // identities that do not pin a subject; it must never select an identity
    // whose configured subject contradicts the token subject.
    let mut issuer_fallback: Option<&IdentityRecord> = None;
    let mut issuer_fallback_count = 0usize;
    let mut exact_subject_count = 0usize;
    for ident in src.identities {
        if ident.kind != KIND_JWT {
            continue;
        }
        // Subjects are only unique within an issuer namespace.
        let effective_issuer = ident.jwt_issuer.as_deref().or(global_issuer);
        if effective_issuer
            .map(|expected| expected != iss)
            .unwrap_or(false)
        {
            continue;
        }
        if !ident.subject.is_empty() {
            if ident.subject == sub {
                exact_subject_count += 1;
                if target.is_none() {
                    target = Some(ident);
                }
            }
            continue;
        }
        if ident
            .jwt_issuer
            .as_deref()
            .map(|issuer| issuer == iss)
            .unwrap_or(false)
        {
            issuer_fallback_count += 1;
            if issuer_fallback.is_none() {
                issuer_fallback = Some(ident);
            }
        }
    }
    // Duplicate mappings are ambiguous across teams; fail closed.
    if exact_subject_count > 1 || (exact_subject_count == 0 && issuer_fallback_count > 1) {
        return None;
    }
    if target.is_none() {
        target = issuer_fallback;
    }
    if let Some(ident) = target {
        if let Some(u) = &ident.jwt_jwks_url {
            jwks_url = Some(u.clone());
        }
        if let Some(i) = &ident.jwt_issuer {
            expected_issuer = Some(i.clone());
        }
        if let Some(a) = &ident.jwt_audience {
            expected_audience = Some(a.clone());
        }
    }

    let target = target?;
    if !target.is_active() {
        return None;
    }

    let jwks_url = jwks_url?;
    let keys = jwks.keys_for_kid(&jwks_url, kid.as_deref()).await.ok()?;
    let opts = VerifyOpts {
        allowed_algs: src.allowed_algs,
        issuer: expected_issuer.as_deref(),
        audience: expected_audience.as_deref(),
        skip_audience: false,
        require_exp: true,
        leeway_secs: 60,
    };
    match verify_jwks_token(token, &keys, &opts) {
        Ok(claims) => Some((target.clone(), claims, kid)),
        Err(e) => {
            tracing::warn!("JWT validation failed: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slug(id: i64) -> String {
        format!("team-{id}")
    }

    fn src(identities: &[IdentityRecord]) -> AuthSource<'_> {
        AuthSource {
            identities,
            team_slug: &slug,
            jwt_issuer: None,
            jwt_audience: None,
            jwt_jwks_url: None,
            corex_issuer: None,
            allowed_algs: DEFAULT_JWT_ALGS,
        }
    }

    fn pat_identity(prefix: &str, hash: &str, enabled: bool) -> IdentityRecord {
        IdentityRecord {
            id: 1,
            team_id: 1,
            name: "ci".into(),
            subject: "ci".into(),
            kind: KIND_PAT.into(),
            pat_hash: Some(hash.into()),
            pat_prefix: Some(prefix.into()),
            enabled,
            scopes: vec!["billing:read".into()],
            ..Default::default()
        }
    }

    #[test]
    fn pat_detection_and_parse() {
        assert!(is_pat("mcp_abc123.secret"));
        assert!(!is_pat("eyJhbGci.payload.sig"));
        assert_eq!(parse_pat("mcp_abc.def"), ("mcp_abc", "def"));
    }

    #[tokio::test]
    async fn pat_principal_carries_scopes_and_prefix() {
        let token = "mcp_test.secretvalue";
        let hash = bcrypt::hash(token, 4).unwrap();
        let idents = vec![pat_identity("mcp_test", &hash, true)];
        let p = verify_token(
            token,
            &src(&idents),
            &JwksCache::new(),
            &PatMatches::default(),
        )
        .await
        .unwrap();
        assert_eq!(p.identity_id, 1);
        assert_eq!(p.team_slug, "team-1");
        assert_eq!(p.kind, "pat");
        assert_eq!(p.key_id.as_deref(), Some("mcp_test"));
        assert_eq!(p.scopes, vec!["billing:read".to_string()]);
        assert!(verify_token(
            "mcp_test.wrong",
            &src(&idents),
            &JwksCache::new(),
            &PatMatches::default()
        )
        .await
        .is_err());
        let disabled = vec![pat_identity("mcp_test", &hash, false)];
        assert!(verify_token(
            token,
            &src(&disabled),
            &JwksCache::new(),
            &PatMatches::default()
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn cache_hit_and_clear() {
        let token = "mcp_test.secretvalue";
        let hash = bcrypt::hash(token, 4).unwrap();
        let idents = vec![pat_identity("mcp_test", &hash, true)];
        let cache = AuthCache::new();
        let brute = BruteForceState::new();
        let jwks = JwksCache::new();
        authenticate(token, &src(&idents), "", &brute, &jwks, &cache)
            .await
            .unwrap();
        assert_eq!(cache.stats(), (0, 1));
        authenticate(token, &src(&[]), "", &brute, &jwks, &cache)
            .await
            .unwrap();
        assert_eq!(cache.stats(), (1, 1));
        cache.clear();
        assert!(authenticate(token, &src(&[]), "", &brute, &jwks, &cache)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn slow_hash_check_runs_once_per_token() {
        let token = "mcp_test.secretvalue";
        let hash = bcrypt::hash(token, 10).unwrap();
        let idents = vec![pat_identity("mcp_test", &hash, true)];
        let (cache, brute, jwks) = (AuthCache::new(), BruteForceState::new(), JwksCache::new());
        let started = Instant::now();
        authenticate(token, &src(&idents), "", &brute, &jwks, &cache)
            .await
            .unwrap();
        let first = started.elapsed();
        // An expired entry and a config reload both drop the cached principal.
        cache.clear();
        let started = Instant::now();
        authenticate(token, &src(&idents), "", &brute, &jwks, &cache)
            .await
            .unwrap();
        let again = started.elapsed();
        assert!(again * 5 < first, "{again:?} after {first:?}");
    }

    #[tokio::test]
    async fn remembered_token_is_still_checked_against_the_current_identity() {
        let token = "mcp_test.secretvalue";
        let hash = bcrypt::hash(token, 4).unwrap();
        let (cache, brute, jwks) = (AuthCache::new(), BruteForceState::new(), JwksCache::new());
        let good = vec![pat_identity("mcp_test", &hash, true)];
        let mut expired = good.clone();
        expired[0].expires_at = Some("2020-01-01T00:00:00Z".into());
        // The same prefix with another secret, as if the token had been replaced.
        let replaced = bcrypt::hash("mcp_test.othersecret", 4).unwrap();
        for (idents, accepted) in [
            (good.clone(), true),
            (vec![pat_identity("mcp_test", &hash, false)], false),
            (expired, false),
            (vec![pat_identity("mcp_test", &replaced, true)], false),
            (Vec::new(), false),
            (good, true),
        ] {
            cache.clear();
            let got = authenticate(token, &src(&idents), "", &brute, &jwks, &cache).await;
            assert_eq!(got.is_ok(), accepted, "{idents:?}");
            let wrong =
                authenticate("mcp_test.wrong", &src(&idents), "", &brute, &jwks, &cache).await;
            assert!(wrong.is_err());
        }
    }

    fn issuer() -> IssuerConfig {
        let jwk: serde_json::Value = serde_json::from_str(corex_jwks::testkeys::P256_JWK).unwrap();
        IssuerConfig {
            iss: "https://corex.test/agents".into(),
            audience: "corex-agents".into(),
            jwks: serde_json::json!({"keys": [jwk]}),
        }
    }

    fn delegation_token(claims: serde_json::Value) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some("p256-1".into());
        let key = jsonwebtoken::EncodingKey::from_ec_pem(
            corex_jwks::testkeys::P256_PRIVATE_PEM.as_bytes(),
        )
        .unwrap();
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    #[tokio::test]
    async fn delegation_token_resolves_chain() {
        let mut root = pat_identity("mcp_root", "x", true);
        root.max_delegation_depth = 1;
        root.scopes = vec!["billing:*".into()];
        let mut agent = pat_identity("mcp_agent", "x", true);
        agent.id = 2;
        agent.name = "agent".into();
        agent.subject = "agent".into();
        let idents = vec![root, agent];
        let iss = issuer();
        let mut s = src(&idents);
        s.corex_issuer = Some(&iss);
        let now = now_secs_f64() as i64;
        let tok = delegation_token(serde_json::json!({
            "iss": "https://corex.test/agents", "aud": "corex-agents", "exp": now + 120, "iat": now,
            "sub": "ci", "cx_iid": 1, "scope": "billing:read billing:write",
            "act": {"sub": "agent", "cx_iid": 2}
        }));
        let p = verify_token(&tok, &s, &JwksCache::new(), &PatMatches::default())
            .await
            .unwrap();
        assert_eq!(p.kind, KIND_DELEGATED);
        assert_eq!(p.identity_id, 2);
        assert_eq!(p.root(), "ci");
        assert_eq!(p.chain_depth(), 1);
        assert_eq!(p.scopes, vec!["billing:read".to_string()]);

        // Wrong audience is rejected.
        let bad = delegation_token(serde_json::json!({
            "iss": "https://corex.test/agents", "aud": "other", "exp": now + 120,
            "sub": "ci", "cx_iid": 1, "scope": "billing:read", "act": {"sub": "agent", "cx_iid": 2}
        }));
        assert!(
            verify_token(&bad, &s, &JwksCache::new(), &PatMatches::default())
                .await
                .is_err()
        );
    }

    #[test]
    fn brute_force_lockout() {
        let bf = BruteForceState::new();
        for _ in 0..AUTH_FAIL_THRESHOLD {
            bf.record_failure("1.2.3.4");
        }
        assert!(bf.check("1.2.3.4").is_some());
        assert!(bf.check("5.6.7.8").is_none());
        bf.record_success("1.2.3.4");
        assert!(bf.check("1.2.3.4").is_none());
    }

    #[tokio::test]
    async fn a_lockout_refuses_wrong_tokens_but_no_valid_ones() {
        const IP: &str = "203.0.113.9";
        let hash = |token: &str| bcrypt::hash(token, 4).unwrap();
        let idents = vec![
            pat_identity("mcp_aaaa", &hash("mcp_aaaa.right"), true),
            pat_identity("mcp_bbbb", &hash("mcp_bbbb.right"), true),
        ];
        let iss = issuer();
        let (jwks, cache, brute) = (JwksCache::new(), AuthCache::new(), BruteForceState::new());
        let s = AuthSource {
            corex_issuer: Some(&iss),
            ..src(&idents)
        };
        let auth = async |token: &str| authenticate(token, &s, IP, &brute, &jwks, &cache).await;

        for _ in 0..AUTH_FAIL_THRESHOLD {
            let e = auth("mcp_none.wrong").await.unwrap_err();
            assert!(!e.0.contains("locked"), "{e}");
        }
        for wrong in ["mcp_none.wrong", "mcp_aaaa.wrong", "no.jwt.token"] {
            let e = auth(wrong).await.unwrap_err();
            assert!(e.0.contains("locked until"), "{wrong}: {e}");
        }

        // Never seen before, and valid.
        assert!(auth("mcp_aaaa.right").await.is_ok());
        let jwt = delegation_token(serde_json::json!({
            "iss": iss.iss, "aud": iss.audience, "exp": now_secs_f64() as i64 + 120,
            "sub": "ci", "cx_iid": 1, "scope": "billing:read"
        }));
        auth(&jwt).await.unwrap();
        assert!(brute.check(IP).is_some(), "still locked for wrong tokens");

        // Wrong secrets for one prefix run out of bcrypt checks: then only a
        // token that was right before is let in. Other prefixes do not notice.
        for _ in 0..AUTH_FAIL_THRESHOLD {
            assert!(auth("mcp_aaaa.wrong").await.is_err());
        }
        let key = format!("{IP} mcp_aaaa");
        assert!(brute.check(&key).is_some());
        let failures = || brute.fail_counts.lock()[&key].len();
        let before = failures();
        assert!(auth("mcp_aaaa.other").await.is_err());
        assert_eq!(failures(), before, "refused without a check");
        cache.clear();
        assert!(auth("mcp_aaaa.right").await.is_ok());
        assert!(auth("mcp_bbbb.right").await.is_ok());

        // Known or not, a token that is no longer valid stays out.
        let gone = src(&idents[1..]);
        cache.clear();
        assert!(
            authenticate("mcp_aaaa.right", &gone, IP, &brute, &jwks, &cache)
                .await
                .is_err()
        );
    }

    #[test]
    fn cache_ttl_capped_by_exp() {
        let cache = AuthCache::new();
        let ctx = Principal {
            kind: "jwt".into(),
            claims: serde_json::json!({"exp": now_secs_f64() as i64 + 5}),
            ..Default::default()
        };
        let ttl = cache.cache_ttl_for(&ctx);
        assert!(ttl <= Duration::from_secs(5) && ttl > Duration::ZERO);
        let expired = Principal {
            claims: serde_json::json!({"exp": now_secs_f64() as i64 - 1}),
            ..ctx
        };
        assert_eq!(cache.cache_ttl_for(&expired), Duration::ZERO);
    }
}
