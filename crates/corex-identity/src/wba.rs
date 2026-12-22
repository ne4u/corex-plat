//! Web Bot Auth (RFC 9421 HTTP Message Signatures) as an agent identity.
//!
//! Unlike verified-bot classification (vendor-level `bot.*` fields), this
//! binds a signature to one CoreX identity: the signature's `keyid` (a JWK
//! thumbprint) must be allowlisted on a `wba` identity, and the key must come
//! from that identity's inline JWK Set or its `Signature-Agent` directory.
//! Nonces are replay-checked in Valkey by the caller ([`nonce_fresh`]).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use web_bot_auth::components::{
    CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters,
};
use web_bot_auth::keyring::{JSONWebKeySet, KeyRing};
use web_bot_auth::message_signatures::SignedMessage;
use web_bot_auth::WebBotAuthVerifier;

use crate::record::{IdentityRecord, KIND_WBA};
use crate::GOV_PREFIX;

pub const DIR_PATH: &str = "/.well-known/http-message-signatures-directory";
const DIR_TTL: Duration = Duration::from_secs(3600);
const DIR_NEGATIVE_TTL: Duration = Duration::from_secs(60);
const DIR_MAX_BYTES: usize = 64 * 1024;
const CACHE_MAX: usize = 4096;
/// Nonce replay window; WBA signatures are short-lived (`expires`).
pub const NONCE_TTL_SECS: u64 = 600;

/// A plain HTTP request view implementing [`SignedMessage`]. Header names
/// must be lower-case.
#[derive(Debug, Clone, Default)]
pub struct HttpMessage {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: HashMap<String, Vec<String>>,
}

impl HttpMessage {
    pub fn has_signature(&self) -> bool {
        self.headers.contains_key("signature") && self.headers.contains_key("signature-input")
    }
}

fn dictionary_member(dict: &str, key: &str) -> Option<String> {
    dict.split(',').find_map(|m| {
        let (label, value) = m.trim().split_once('=')?;
        (label.trim() == key).then(|| value.trim().to_string())
    })
}

impl SignedMessage for HttpMessage {
    fn lookup_component(&self, component: &CoveredComponent) -> Vec<String> {
        let one = |s: String| vec![s];
        match component {
            CoveredComponent::HTTP(HTTPField { name, parameters }) => {
                let values = self.headers.get(name.as_str()).cloned().unwrap_or_default();
                let key = parameters.0.iter().find_map(|p| match p {
                    HTTPFieldParameters::Key(k) => Some(k.as_str()),
                    _ => None,
                });
                match key {
                    Some(key) => dictionary_member(&values.join(", "), key)
                        .into_iter()
                        .collect(),
                    None => values,
                }
            }
            CoveredComponent::Derived(d) => match d {
                DerivedComponent::Authority { .. } => one(self.authority.to_ascii_lowercase()),
                DerivedComponent::Method { .. } => one(self.method.clone()),
                DerivedComponent::Path { .. } => one(self.path.clone()),
                DerivedComponent::Query { .. } => {
                    one(format!("?{}", self.query.as_deref().unwrap_or("")))
                }
                DerivedComponent::Scheme { .. } => one(self.scheme.to_ascii_lowercase()),
                DerivedComponent::RequestTarget { .. } => one(self.target()),
                DerivedComponent::TargetUri { .. } => one(format!(
                    "{}://{}{}",
                    self.scheme,
                    self.authority,
                    self.target()
                )),
                _ => Vec::new(),
            },
        }
    }
}

impl HttpMessage {
    fn target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }
}

pub type FetchFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>>;

/// Fetches `{origin}/.well-known/http-message-signatures-directory`.
pub trait DirectoryFetcher: Send + Sync {
    fn fetch<'a>(&'a self, origin: &'a str) -> FetchFuture<'a>;
}

/// SSRF-guarded HTTPS fetcher (no redirects, size and time capped).
pub struct HttpDirectoryFetcher {
    ssrf: corex_ssrf::SsrfPolicy,
    client: Option<reqwest::Client>,
}

impl HttpDirectoryFetcher {
    pub fn new(ssrf: corex_ssrf::SsrfPolicy) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .connect_timeout(Duration::from_secs(1))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(corex_ssrf::SsrfResolver::new(ssrf.clone())))
            .build()
            .map_err(|e| tracing::error!("wba: directory client: {e}"))
            .ok();
        Self { ssrf, client }
    }

    pub fn from_env() -> Self {
        Self::new(corex_ssrf::SsrfPolicy::from_env())
    }
}

impl DirectoryFetcher for HttpDirectoryFetcher {
    fn fetch<'a>(&'a self, origin: &'a str) -> FetchFuture<'a> {
        Box::pin(async move {
            let client = self.client.as_ref().ok_or("no HTTP client")?;
            let url = format!("{origin}{DIR_PATH}");
            let (safe, reason) = self.ssrf.is_url_safe(&url).await;
            if !safe {
                return Err(format!("SSRF blocked {url}: {reason}"));
            }
            let mut resp = client
                .get(&url)
                .send()
                .await
                .and_then(|r| r.error_for_status())
                .map_err(|e| e.to_string())?;
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                if body.len() + chunk.len() > DIR_MAX_BYTES {
                    return Err(format!("{url}: directory too large"));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        })
    }
}

/// `https://host[:port]` for an origin or URL; anything else is rejected.
pub fn origin_of(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches('"').trim();
    if !s
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        return None;
    }
    let authority = s[8..].split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains(char::is_whitespace) {
        return None;
    }
    Some(format!("https://{}", authority.to_ascii_lowercase()))
}

fn keyring_from(set_json: &[u8]) -> Option<KeyRing> {
    let set: JSONWebKeySet = serde_json::from_slice(set_json).ok()?;
    let mut ring = KeyRing::default();
    let imported = ring.import_jwks(set).iter().filter(|e| e.is_none()).count();
    (imported > 0).then_some(ring)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WbaOutcome {
    /// No `Signature` / `Signature-Input` headers.
    Absent,
    Verified {
        identity_id: i64,
        thumbprint: String,
        nonce: String,
        /// How long the nonce must be remembered: until the signature
        /// expires, and at least [`NONCE_TTL_SECS`].
        nonce_ttl: u64,
    },
    /// The signing identity's key directory is still being fetched.
    Pending,
    Failed(String),
}

type CachedRing = (Option<Arc<KeyRing>>, Instant);

/// Agent-owned verifier; key rings survive bundle reloads.
pub struct WbaVerifier {
    fetcher: Arc<dyn DirectoryFetcher>,
    dir_cache: RwLock<HashMap<String, CachedRing>>,
    inline_cache: RwLock<HashMap<(i64, String), Arc<KeyRing>>>,
    inflight: parking_lot::Mutex<HashMap<String, tokio::sync::watch::Receiver<bool>>>,
}

impl WbaVerifier {
    pub fn new(fetcher: Arc<dyn DirectoryFetcher>) -> Self {
        Self {
            fetcher,
            dir_cache: RwLock::new(HashMap::new()),
            inline_cache: RwLock::new(HashMap::new()),
            inflight: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    pub fn from_env() -> Self {
        Self::new(Arc::new(HttpDirectoryFetcher::from_env()))
    }

    /// Prefetch directories of WBA identities that publish keys remotely.
    pub fn warm(self: &Arc<Self>, identities: &[IdentityRecord]) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let origins: Vec<String> = identities
            .iter()
            .filter(|i| i.kind == KIND_WBA && i.wba_jwks.is_none())
            .filter_map(|i| i.wba_signature_agent.as_deref().and_then(origin_of))
            .collect();
        if origins.is_empty() {
            return;
        }
        let this = self.clone();
        handle.spawn(async move {
            for o in origins {
                let _ = this.directory_ring(&o, None).await;
            }
        });
    }

    fn inline_ring(&self, ident: &IdentityRecord) -> Option<Arc<KeyRing>> {
        let jwks = ident.wba_jwks.as_ref()?;
        let raw = jwks.to_string();
        let key = (ident.id, crate::util::sha256_hex(&raw));
        if let Some(r) = self.inline_cache.read().get(&key) {
            return Some(r.clone());
        }
        let ring = Arc::new(keyring_from(raw.as_bytes())?);
        let mut w = self.inline_cache.write();
        if w.len() >= CACHE_MAX {
            w.clear();
        }
        w.insert(key, ring.clone());
        Some(ring)
    }

    /// `Ok(Some)` ring, `Ok(None)` no usable keys, `Err(())` still fetching
    /// at the deadline.
    async fn directory_ring(
        self: &Arc<Self>,
        origin: &str,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Option<Arc<KeyRing>>, ()> {
        if let Some((ring, until)) = self.dir_cache.read().get(origin) {
            if *until > Instant::now() {
                return Ok(ring.clone());
            }
        }
        let mut rx = {
            let mut inflight = self.inflight.lock();
            match inflight.get(origin) {
                Some(rx) if rx.has_changed().is_ok() => rx.clone(),
                _ => {
                    let (tx, rx) = tokio::sync::watch::channel(false);
                    inflight.insert(origin.to_string(), rx.clone());
                    let this = self.clone();
                    let origin_owned = origin.to_string();
                    tokio::spawn(async move {
                        let ring = match this.fetcher.fetch(&origin_owned).await {
                            Ok(body) => keyring_from(&body).map(Arc::new),
                            Err(e) => {
                                tracing::warn!(origin = %origin_owned, "wba: directory fetch failed: {e}");
                                None
                            }
                        };
                        let ttl = if ring.is_some() {
                            DIR_TTL
                        } else {
                            DIR_NEGATIVE_TTL
                        };
                        {
                            let mut c = this.dir_cache.write();
                            if c.len() >= CACHE_MAX {
                                c.clear();
                            }
                            c.insert(origin_owned.clone(), (ring, Instant::now() + ttl));
                        }
                        this.inflight.lock().remove(&origin_owned);
                        let _ = tx.send(true);
                    });
                    rx
                }
            }
        };
        let wait = async { rx.wait_for(|done| *done).await.is_ok() };
        let finished = match deadline {
            Some(d) => tokio::time::timeout_at(d, wait).await.unwrap_or(false),
            None => wait.await,
        };
        if !finished {
            return Err(());
        }
        Ok(self
            .dir_cache
            .read()
            .get(origin)
            .and_then(|(r, _)| r.clone()))
    }

    /// Authenticate a signed request against the `wba` identities.
    pub async fn authenticate(
        self: &Arc<Self>,
        msg: &HttpMessage,
        identities: &[IdentityRecord],
        budget: Duration,
    ) -> WbaOutcome {
        if !msg.has_signature() {
            return WbaOutcome::Absent;
        }
        let (keyid, nonce, expires) = match WebBotAuthVerifier::parse(msg) {
            Ok(v) => {
                let d = &v.get_parsed_label().base.parameters.details;
                (d.keyid.clone(), d.nonce.clone(), d.expires)
            }
            Err(e) => return WbaOutcome::Failed(format!("signature parse: {e:?}")),
        };
        let Some(keyid) = keyid else {
            return WbaOutcome::Failed("signature without keyid".into());
        };
        // Without a nonce a captured signature replays until it expires.
        let Some(nonce) = nonce.filter(|n| !n.is_empty()) else {
            return WbaOutcome::Failed("signature without nonce".into());
        };
        let nonce_ttl = nonce_ttl(expires, crate::util::now_secs());
        let candidates: Vec<&IdentityRecord> = identities
            .iter()
            .filter(|i| i.kind == KIND_WBA && i.is_active())
            .filter(|i| i.wba_key_thumbprints.iter().any(|t| t == &keyid))
            .collect();
        if candidates.is_empty() {
            return WbaOutcome::Failed("no identity for signing key".into());
        }
        let deadline = tokio::time::Instant::now() + budget;
        let mut pending = false;
        for ident in candidates {
            let ring = if ident.wba_jwks.is_some() {
                self.inline_ring(ident)
            } else {
                let Some(origin) = ident.wba_signature_agent.as_deref().and_then(origin_of) else {
                    continue;
                };
                match self.directory_ring(&origin, Some(deadline)).await {
                    Ok(r) => r,
                    Err(()) => {
                        pending = true;
                        continue;
                    }
                }
            };
            let Some(ring) = ring else { continue };
            let ok = WebBotAuthVerifier::parse(msg)
                .and_then(|v| v.verify(ring.as_ref(), Some(keyid.clone())))
                .is_ok();
            if ok {
                return WbaOutcome::Verified {
                    identity_id: ident.id,
                    thumbprint: keyid,
                    nonce,
                    nonce_ttl,
                };
            }
        }
        if pending {
            WbaOutcome::Pending
        } else {
            WbaOutcome::Failed("signature verification failed".into())
        }
    }
}

pub fn nonce_key(thumbprint: &str, nonce: &str) -> String {
    format!(
        "{GOV_PREFIX}wba:nonce:{}:{}",
        thumbprint,
        crate::util::sha256_hex(nonce)
    )
}

/// Replay window for a nonce: the rest of the signature's lifetime, never
/// shorter than [`NONCE_TTL_SECS`].
pub fn nonce_ttl(expires: Option<i64>, now: i64) -> u64 {
    let remaining = expires.map_or(0, |e| e.saturating_sub(now).max(0) as u64);
    remaining.max(NONCE_TTL_SECS)
}

/// `SET NX EX`: true when the nonce had not been seen in the replay window.
pub async fn nonce_fresh<C>(
    conn: &mut C,
    thumbprint: &str,
    nonce: &str,
    ttl: u64,
) -> redis::RedisResult<bool>
where
    C: redis::aio::ConnectionLike + Send,
{
    let res: Option<String> = redis::cmd("SET")
        .arg(nonce_key(thumbprint, nonce))
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(ttl)
        .query_async(conn)
        .await?;
    Ok(res.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(
            origin_of("https://Agent.Example.com/x"),
            Some("https://agent.example.com".into())
        );
        assert_eq!(origin_of("http://agent.example.com"), None);
        assert_eq!(origin_of("https://user@host"), None);
    }

    #[test]
    fn nonces_are_kept_until_the_signature_expires() {
        assert_eq!(nonce_ttl(None, 1_000), NONCE_TTL_SECS);
        assert_eq!(nonce_ttl(Some(900), 1_000), NONCE_TTL_SECS);
        assert_eq!(nonce_ttl(Some(1_000 + 3_600), 1_000), 3_600);
    }

    #[tokio::test]
    async fn absent_and_unknown_key() {
        let v = Arc::new(WbaVerifier::from_env());
        let msg = HttpMessage::default();
        assert_eq!(
            v.authenticate(&msg, &[], Duration::from_millis(5)).await,
            WbaOutcome::Absent
        );

        let mut headers = HashMap::new();
        headers.insert("signature".into(), vec!["sig1=:AAAA:".into()]);
        headers.insert(
            "signature-input".into(),
            vec![r#"sig1=("@authority");created=1;keyid="k1";alg="ed25519";expires=2;tag="web-bot-auth""#.into()],
        );
        let msg = HttpMessage {
            authority: "example.com".into(),
            headers,
            ..Default::default()
        };
        assert!(matches!(
            v.authenticate(&msg, &[], Duration::from_millis(5)).await,
            WbaOutcome::Failed(_)
        ));
    }
}
