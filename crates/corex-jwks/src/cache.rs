use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use corex_ssrf::{SsrfPolicy, SsrfResolver};
use parking_lot::Mutex;

use crate::jwk::{Jwk, JwkSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwksError {
    /// SSRF policy rejected the URL.
    UrlNotAllowed,
    /// Network/HTTP failure (details are logged, not returned).
    Fetch,
    TooLarge,
    Parse,
    /// A recent failed fetch is still inside the negative-cache window and no
    /// usable stale key set exists.
    CachedFailure,
}

impl fmt::Display for JwksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            JwksError::UrlNotAllowed => "JWKS URL is not allowed",
            JwksError::Fetch => "Cannot fetch JWKS",
            JwksError::TooLarge => "JWKS response too large",
            JwksError::Parse => "Cannot parse JWKS",
            JwksError::CachedFailure => "Cannot fetch JWKS (cached failure)",
        })
    }
}

impl std::error::Error for JwksError {}

#[derive(Debug, Clone)]
pub struct JwksConfig {
    /// How long a fetched key set is considered fresh.
    pub ttl: Duration,
    /// Negative-cache window after a failed fetch.
    pub failure_ttl: Duration,
    /// Minimum spacing between forced refreshes triggered by an unknown `kid`.
    pub refresh_cooldown: Duration,
    /// On refresh failure keep serving the last good key set this long after
    /// it was fetched. Zero disables stale-if-error.
    pub stale_max_age: Duration,
    pub max_bytes: usize,
    pub max_urls: usize,
    pub timeout: Duration,
    pub connect_timeout: Duration,
}

impl Default for JwksConfig {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(300),
            failure_ttl: Duration::from_secs(30),
            refresh_cooldown: Duration::from_secs(30),
            stale_max_age: Duration::from_secs(3600),
            max_bytes: 1024 * 1024,
            max_urls: 256,
            timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct JwksStatus {
    pub url: String,
    pub kids: Vec<String>,
    pub key_count: usize,
    pub age_secs: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct Entry {
    keys: Option<Arc<Vec<Jwk>>>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
    /// Last fetch triggered by an unknown `kid`. Kept apart from
    /// `last_attempt` so scheduled renewals do not start the rotation
    /// cooldown and block the first fetch of a newly published key.
    last_kid_refresh: Option<Instant>,
    last_error: Option<String>,
}

pub struct JwksCache {
    inner: Mutex<HashMap<String, Entry>>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    ssrf: SsrfPolicy,
    cfg: JwksConfig,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksCache {
    /// Gateway defaults: SSRF policy from the `MCP_*` environment variables.
    pub fn new() -> Self {
        Self::with_policy(SsrfPolicy::from_env(), JwksConfig::default())
    }

    pub fn with_policy(ssrf: SsrfPolicy, cfg: JwksConfig) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
            ssrf,
            cfg,
        }
    }

    pub fn config(&self) -> &JwksConfig {
        &self.cfg
    }

    /// Insert a key set as if it had just been fetched (tests, static keys).
    pub fn seed(&self, url: &str, keys: Vec<Jwk>) {
        let now = Instant::now();
        self.insert_entry(
            url,
            Entry {
                keys: Some(Arc::new(keys)),
                fetched_at: Some(now),
                last_attempt: Some(now),
                last_kid_refresh: None,
                last_error: None,
            },
        );
    }

    /// Synchronous lookup: returns the cached key set while it is inside `ttl`,
    /// or inside the stale-if-error window (`stale_max_age`) while refreshes
    /// since `fetched_at` are failing. Never returns an expired key set when no
    /// refresh has failed, so keys removed by a reachable issuer stop
    /// authorizing once `ttl` elapses even while a refresh is pending or in
    /// flight.
    pub fn peek(&self, url: &str) -> Option<Arc<Vec<Jwk>>> {
        let inner = self.inner.lock();
        let e = inner.get(url)?;
        let keys = e.keys.as_ref()?;
        let fetched_at = e.fetched_at?;
        let age = fetched_at.elapsed();
        if age < self.cfg.ttl {
            return Some(keys.clone());
        }
        if e.last_error.is_some()
            && e.last_attempt.is_some_and(|t| t >= fetched_at)
            && age < self.cfg.ttl + self.cfg.stale_max_age
        {
            return Some(keys.clone());
        }
        None
    }

    /// Remaining backoff until a failed URL may be retried (`None` when the
    /// last attempt succeeded or no entry exists).
    pub fn retry_delay(&self, url: &str) -> Option<Duration> {
        let inner = self.inner.lock();
        let e = inner.get(url)?;
        e.last_error.as_ref()?;
        Some(match e.last_attempt {
            Some(t) => self.cfg.failure_ttl.saturating_sub(t.elapsed()),
            None => self.cfg.failure_ttl,
        })
    }

    /// When `url` is fresh, lacks `kid`, and is currently throttled by
    /// `refresh_cooldown` (or `failure_ttl`), returns how long until the next
    /// refresh attempt is allowed. `None` when no refresh is needed or one is
    /// already allowed now.
    pub fn cooldown_remaining(&self, url: &str, kid: Option<&str>) -> Option<Duration> {
        let kid = kid?;
        let inner = self.inner.lock();
        let e = inner.get(url)?;
        let fresh = e.fetched_at.is_some_and(|t| t.elapsed() < self.cfg.ttl);
        if !fresh {
            return None;
        }
        let keys = e.keys.as_ref()?;
        if keys.iter().any(|k| k.kid.as_deref() == Some(kid)) {
            return None;
        }
        if e.last_error.is_some() {
            let elapsed = e.last_attempt?.elapsed();
            return (elapsed < self.cfg.failure_ttl).then(|| self.cfg.failure_ttl - elapsed);
        }
        let elapsed = e.last_kid_refresh?.elapsed();
        (elapsed < self.cfg.refresh_cooldown).then(|| self.cfg.refresh_cooldown - elapsed)
    }

    /// True when the cached set is missing, past its TTL, or lacks `kid` and a
    /// forced refresh is currently allowed. Cheap pre-check for callers that
    /// want to avoid an async hop on the hot path.
    pub fn needs_refresh(&self, url: &str, kid: Option<&str>) -> bool {
        let inner = self.inner.lock();
        let Some(e) = inner.get(url) else {
            return true;
        };
        let fresh = match (&e.keys, e.fetched_at) {
            (Some(_), Some(t)) => t.elapsed() < self.cfg.ttl,
            _ => false,
        };
        if !fresh {
            return self.attempt_allowed(e, false);
        }
        if let (Some(kid), Some(keys)) = (kid, &e.keys) {
            if !keys.iter().any(|k| k.kid.as_deref() == Some(kid)) {
                return self.attempt_allowed(e, true);
            }
        }
        false
    }

    pub fn status(&self) -> Vec<JwksStatus> {
        let inner = self.inner.lock();
        let mut out: Vec<JwksStatus> = inner
            .iter()
            .map(|(url, e)| JwksStatus {
                url: url.clone(),
                kids: e
                    .keys
                    .as_ref()
                    .map(|k| k.iter().filter_map(|j| j.kid.clone()).collect())
                    .unwrap_or_default(),
                key_count: e.keys.as_ref().map(|k| k.len()).unwrap_or(0),
                age_secs: e.fetched_at.map(|t| t.elapsed().as_secs()),
                last_error: e.last_error.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.url.cmp(&b.url));
        out
    }

    /// Key set for `url`, fetching when missing or past TTL.
    pub async fn keys(&self, url: &str) -> Result<Arc<Vec<Jwk>>, JwksError> {
        self.keys_for_kid(url, None).await
    }

    /// Like [`keys`](Self::keys), but when `kid` is not in the cached set a
    /// refresh is attempted (at most once per `refresh_cooldown`) so a rotated
    /// signing key is picked up without waiting for the TTL.
    pub async fn keys_for_kid(
        &self,
        url: &str,
        kid: Option<&str>,
    ) -> Result<Arc<Vec<Jwk>>, JwksError> {
        if !self.needs_refresh(url, kid) {
            if let Some(keys) = self.fresh_keys(url) {
                return Ok(keys);
            }
        }
        self.refresh(url, kid, false).await
    }

    /// Proactively fetch `url` even when the cached key set has not reached
    /// `ttl` yet (used by background refreshers so steady-state traffic never
    /// hits an expired entry). Respects `failure_ttl` after recent errors.
    pub async fn refresh_now(&self, url: &str) -> Result<Arc<Vec<Jwk>>, JwksError> {
        self.refresh(url, None, true).await
    }

    fn fresh_keys(&self, url: &str) -> Option<Arc<Vec<Jwk>>> {
        let inner = self.inner.lock();
        let e = inner.get(url)?;
        (e.fetched_at?.elapsed() < self.cfg.ttl)
            .then(|| e.keys.clone())
            .flatten()
    }

    /// Whether a new network attempt is allowed right now: `failure_ttl` after
    /// a failed fetch, `refresh_cooldown` between unknown-`kid` fetches, and
    /// otherwise immediately.
    fn attempt_allowed(&self, e: &Entry, kid_driven: bool) -> bool {
        if e.last_error.is_some() {
            return e
                .last_attempt
                .is_none_or(|t| t.elapsed() >= self.cfg.failure_ttl);
        }
        if kid_driven {
            return e
                .last_kid_refresh
                .is_none_or(|t| t.elapsed() >= self.cfg.refresh_cooldown);
        }
        true
    }

    async fn refresh(
        &self,
        url: &str,
        kid: Option<&str>,
        force: bool,
    ) -> Result<Arc<Vec<Jwk>>, JwksError> {
        let lock = self.url_lock(url);
        let _guard = lock.lock().await;

        // Re-check under the lock: another task may have just refreshed.
        let mut kid_driven = false;
        let mut prev_kid_refresh = None;
        {
            let inner = self.inner.lock();
            if let Some(e) = inner.get(url) {
                prev_kid_refresh = e.last_kid_refresh;
                if !force {
                    let fresh = e.fetched_at.is_some_and(|t| t.elapsed() < self.cfg.ttl);
                    let has_kid = match (kid, &e.keys) {
                        (Some(k), Some(keys)) => keys.iter().any(|j| j.kid.as_deref() == Some(k)),
                        _ => true,
                    };
                    if fresh && has_kid {
                        if let Some(keys) = &e.keys {
                            return Ok(keys.clone());
                        }
                    }
                    kid_driven = fresh;
                    if !self.attempt_allowed(e, kid_driven) {
                        return self.fallback(e);
                    }
                } else if e.last_error.is_some() && !self.attempt_allowed(e, false) {
                    return Err(JwksError::CachedFailure);
                }
            }
        }

        let started = Instant::now();
        match self.fetch_remote(url).await {
            Ok(keys) => {
                let keys = Arc::new(keys);
                self.insert_entry(
                    url,
                    Entry {
                        keys: Some(keys.clone()),
                        fetched_at: Some(Instant::now()),
                        last_attempt: Some(started),
                        last_kid_refresh: if kid_driven {
                            Some(started)
                        } else {
                            prev_kid_refresh
                        },
                        last_error: None,
                    },
                );
                Ok(keys)
            }
            Err(err) => {
                let mut inner = self.inner.lock();
                if inner.len() >= self.cfg.max_urls && !inner.contains_key(url) {
                    inner.clear();
                }
                let e = inner.entry(url.to_string()).or_default();
                e.last_attempt = Some(Instant::now());
                if kid_driven {
                    e.last_kid_refresh = e.last_attempt;
                }
                e.last_error = Some(err.to_string());
                if force {
                    return Err(err);
                }
                match self.fallback(e) {
                    Ok(keys) => {
                        tracing::warn!("JWKS refresh failed for {url} ({err}); serving stale keys");
                        Ok(keys)
                    }
                    Err(_) => Err(err),
                }
            }
        }
    }

    /// Stale key set (inside the stale allowance) or the cached failure.
    fn fallback(&self, e: &Entry) -> Result<Arc<Vec<Jwk>>, JwksError> {
        if let (Some(keys), Some(t)) = (&e.keys, e.fetched_at) {
            if t.elapsed() < self.cfg.ttl + self.cfg.stale_max_age {
                return Ok(keys.clone());
            }
        }
        Err(JwksError::CachedFailure)
    }

    fn url_lock(&self, url: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock();
        if locks.len() >= self.cfg.max_urls && !locks.contains_key(url) {
            locks.clear();
        }
        locks.entry(url.to_string()).or_default().clone()
    }

    fn insert_entry(&self, url: &str, entry: Entry) {
        let mut inner = self.inner.lock();
        if inner.len() >= self.cfg.max_urls && !inner.contains_key(url) {
            inner.clear();
        }
        inner.insert(url.to_string(), entry);
    }

    async fn fetch_remote(&self, url: &str) -> Result<Vec<Jwk>, JwksError> {
        let (safe, reason) = self.ssrf.is_url_safe(url).await;
        if !safe {
            tracing::error!("SSRF blocked JWKS URL {url}: {reason}");
            return Err(JwksError::UrlNotAllowed);
        }
        let client = reqwest::Client::builder()
            .timeout(self.cfg.timeout)
            .connect_timeout(self.cfg.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(SsrfResolver::new(self.ssrf.clone())))
            .build()
            .map_err(|e| {
                tracing::error!("Failed to build JWKS client: {e}");
                JwksError::Fetch
            })?;
        let mut resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| {
                tracing::error!("Failed to fetch JWKS from {url}: {e}");
                JwksError::Fetch
            })?
            .error_for_status()
            .map_err(|e| {
                tracing::error!("JWKS endpoint returned error for {url}: {e}");
                JwksError::Fetch
            })?;
        if resp
            .content_length()
            .is_some_and(|n| n as usize > self.cfg.max_bytes)
        {
            return Err(JwksError::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            tracing::error!("Failed reading JWKS from {url}: {e}");
            JwksError::Fetch
        })? {
            if body.len() + chunk.len() > self.cfg.max_bytes {
                return Err(JwksError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice::<JwkSet>(&body)
            .map(|s| s.keys)
            .map_err(|e| {
                tracing::error!("Failed to parse JWKS from {url}: {e}");
                JwksError::Parse
            })
    }
}
