//! Response transforms — `haproxy-resp-transform` port.
//!
//! Per-backend rules that rewrite/inject/mask response bodies, plus the
//! request-side mask detokenizer:
//!   - **replace** — regex find/replace with `$1` backrefs
//!   - **inject**  — string before/after/replace the first regex anchor
//!   - **mask**    — PII detectors / user regex → reversible token
//!       - `tokenize`: token→original in Valkey (`resp_transform:token:*`,
//!         SET EX ttl) + local TTL cache; Valkey-down → AES-256-GCM
//!         fail-to-encrypt with the fallback key
//!       - `encrypt`:  prefix + base64(nonce ‖ AES-GCM(plain))
//!   - request side resolves tokens back via cache → Valkey → AES
//!     fallback and the result rides the verdict's `req-body`.
//!
//! `detokenize_query` does the same on URL query strings: resolved
//! values are re-encoded and the rebuilt args ride the verdict's
//! `req-args` (HAProxy `set-query %[var(txn.detok_query)]` parity).
//!
//! Compressed bodies are decompressed before rules and recompressed
//! with the same encoding; an unchanged body keeps the original
//! compressed bytes. The engine drops the origin's Content-Encoding,
//! Content-Type, cookies, cache policy and the like when a body is
//! replaced, so [`kept_headers`] sends them along.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use dashmap::DashMap;
use rand::Rng;
use regex::Regex;
use tracing::{info, warn};
use xngin_rs::Request;

use crate::config::{RespTransformCfg, TransformCfg};
use crate::modules::heavy::beside;
use crate::modules::state::ValkeyClient;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const CACHE_MAX_SIZE: usize = 10_000;
const CACHE_TTL: Duration = Duration::from_secs(300); // 5 min
const DEFAULT_FALLBACK_KEY_ENV: &str = "RESP_TRANSFORM_KEY";

pub struct Transforms {
    rules: Vec<CompiledRule>,
    /// mask rules flagged detokenize_query — run on the request's
    /// query string, resolved args ride the verdict's `req-args`.
    query_rules: Vec<CompiledRule>,
    valkey: Option<std::sync::Arc<ValkeyClient>>,
    fallback_key_env: Option<String>,
    cache: DashMap<String, (String, Instant)>,
    valkey_healthy: AtomicBool,
}

struct CompiledRule {
    rule: TransformCfg,
    find_re: Option<Regex>,
    /// tokenize/decrypt token matcher on the request side.
    token_re: Option<Regex>,
}

impl CompiledRule {
    fn compile(rule: TransformCfg) -> Option<Self> {
        let find_re = if let Some(ref pat) = rule.find_regex {
            match Regex::new(pat) {
                Ok(r) => Some(r),
                Err(e) => {
                    warn!("transform '{}': invalid regex '{}': {}", rule.name, pat, e);
                    None
                }
            }
        } else if rule.transform_type == "mask" && rule.mask_mode.as_deref() == Some("detector") {
            rule.detector.as_deref().and_then(detector_regex)
        } else {
            None
        };
        let token_re = if rule.transform_type == "mask" {
            let default_prefix = if rule.token_mode.as_deref() == Some("encrypt") {
                "ENC_"
            } else {
                "TOK_"
            };
            let prefix = rule
                .token_prefix
                .as_deref()
                .filter(|p| !p.is_empty())
                .unwrap_or(default_prefix);
            Regex::new(&format!(
                r"{}[A-Za-z0-9+/=_-]{{8,512}}",
                regex::escape(prefix)
            ))
            .ok()
        } else {
            None
        };
        Some(Self {
            rule,
            find_re,
            token_re,
        })
    }

    fn content_type_matches(&self, ct: &str) -> bool {
        self.rule.content_types.is_empty()
            || self
                .rule
                .content_types
                .iter()
                .any(|p| ct.starts_with(&p.to_ascii_lowercase()))
    }

    fn path_matches(&self, path: &str) -> bool {
        self.rule.path_patterns.is_empty()
            || self
                .rule
                .path_patterns
                .iter()
                .any(|p| path.starts_with(p.as_str()))
    }

    fn backend_matches(&self, backend_id: Option<i64>) -> bool {
        self.rule.backend_ids.is_empty()
            || backend_id.is_some_and(|id| self.rule.backend_ids.contains(&id))
    }
}

fn detector_regex(name: &str) -> Option<Regex> {
    let pattern = match name {
        "email" => r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        "phone" => r"\+?\d[\d\s().-]{7,}\d",
        "ssn" => r"\b\d{3}-\d{2}-\d{4}\b",
        "credit_card" => r"\b(?:\d[ -]*?){13,19}\b",
        "ip" => r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        _ => return None,
    };
    Regex::new(pattern).ok()
}

impl Transforms {
    pub fn load(cfg: &RespTransformCfg, shared: Option<std::sync::Arc<ValkeyClient>>) -> Self {
        let mut rules: Vec<CompiledRule> = Vec::new();
        let mut query_rules: Vec<CompiledRule> = Vec::new();
        if cfg.enabled {
            let mut src: Vec<&TransformCfg> = cfg.rules.iter().filter(|r| r.enabled).collect();
            src.sort_by_key(|r| r.priority);
            for r in src {
                if let Some(cr) = CompiledRule::compile(r.clone()) {
                    if cr.rule.detokenize_query && cr.rule.transform_type == "mask" {
                        if let Some(qr) = CompiledRule::compile(r.clone()) {
                            query_rules.push(qr);
                        }
                    }
                    rules.push(cr);
                }
            }
        }
        Self {
            rules,
            query_rules,
            valkey: shared
                .or_else(|| ValkeyClient::from_legacy_url(cfg.valkey_url.as_deref().unwrap_or(""))),
            fallback_key_env: cfg
                .fallback_key_env
                .clone()
                .or_else(|| Some(DEFAULT_FALLBACK_KEY_ENV.to_string())),
            cache: DashMap::new(),
            valkey_healthy: AtomicBool::new(true),
        }
    }

    /// Any mask rules → the request-detok stage may apply.
    pub fn has_mask_rules(&self) -> bool {
        self.rules.iter().any(|r| r.rule.transform_type == "mask")
    }

    pub fn has_query_rules(&self) -> bool {
        !self.query_rules.is_empty()
    }

    /// Response side — `transform_response_body` parity. `backend_id`
    /// comes from `xngin_var backend_id` in the proxy location.
    /// Returns Some(new_body) only when a rule changed the payload
    /// (None → leave res_body unset so the wire keeps the original).
    pub async fn transform_response(
        &self,
        backend_id: Option<i64>,
        req: &Request,
        status: u16,
        body: &[u8],
    ) -> Option<Vec<u8>> {
        if !(200..300).contains(&status) {
            return None;
        }
        let ct = resp_header(req, "content-type").to_ascii_lowercase();
        let path = req
            .get("uri")
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("")
            .to_string();
        let matching: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| {
                r.backend_matches(backend_id)
                    && r.content_type_matches(&ct)
                    && r.path_matches(&path)
            })
            .collect();
        if matching.is_empty() {
            return None;
        }
        let applicable_size = matching
            .iter()
            .map(|r| r.rule.max_body_size)
            .max()
            .unwrap_or(0);
        // Content-Length pre-check: bigger than every matching rule's
        // max → nothing would apply; don't touch the body.
        if let Ok(cl) = resp_header(req, "content-length").trim().parse::<usize>() {
            if cl > applicable_size {
                return None;
            }
        }

        // Decompress origin-compressed bodies; unchanged result keeps
        // the original compressed bytes (parity with the Lua filter).
        let encoding = canonical_encoding(&resp_header(req, "content-encoding"));
        let (mut work, original_compressed) = if encoding.is_empty() {
            (body.to_vec(), None)
        } else {
            match beside(body.len(), || decompress_response(&encoding, body, applicable_size)) {
                Some(d) => (d, Some(body.to_vec())),
                None => return None,
            }
        };
        let was_compressed = original_compressed.is_some();
        let decompressed = work.clone();

        for rule in matching {
            if work.len() > rule.rule.max_body_size {
                continue;
            }
            match rule.rule.transform_type.as_str() {
                "replace" => {
                    if let (Some(re), Some(repl)) = (&rule.find_re, &rule.rule.replace_string) {
                        let repl = convert_backrefs(repl);
                        if let Ok(s) = std::str::from_utf8(&work) {
                            work = beside(s.len(), || re.replace_all(s, repl.as_str()).as_bytes().to_vec());
                        }
                    }
                }
                "inject" => {
                    if let (Some(re), Some(inj), Some(pos)) = (
                        &rule.find_re,
                        &rule.rule.inject_string,
                        &rule.rule.inject_position,
                    ) {
                        work = beside(work.len(), || inject_at_anchor(re, inj, pos, &work));
                    }
                }
                "mask" => {
                    work = self.apply_mask(rule, &work).await;
                }
                _ => {}
            }
        }

        if was_compressed {
            if work == decompressed {
                return None; // unchanged — keep original compressed bytes
            }
            match beside(work.len(), || recompress_response(&encoding, &work)) {
                Some(recompressed) => Some(recompressed),
                None => {
                    warn!("transform: failed to recompress response for encoding '{encoding}'; keeping original body");
                    None
                }
            }
        } else if work == body {
            None
        } else {
            Some(work)
        }
    }

    /// Request side — `transform_request_body` parity: every mask rule's
    /// token_re is applied (tokenize → detokenize, encrypt → decrypt).
    /// Some(new_body) only when a token actually resolved.
    pub async fn detokenize_request(
        &self,
        backend_id: Option<i64>,
        body: &[u8],
    ) -> Option<Vec<u8>> {
        if body.is_empty() {
            return None;
        }
        let mut work = body.to_vec();
        let mut changed = false;
        for rule in self
            .rules
            .iter()
            .filter(|r| r.backend_matches(backend_id) && r.rule.transform_type == "mask")
        {
            let Some(token_re) = &rule.token_re else {
                continue;
            };
            if work.len() > rule.rule.max_body_size {
                continue;
            }
            match rule.rule.token_mode.as_deref().unwrap_or("tokenize") {
                "tokenize" => {
                    let prefix = rule
                        .rule
                        .token_prefix
                        .as_deref()
                        .filter(|p| !p.is_empty())
                        .unwrap_or("TOK_");
                    let (new, c) = self.detokenize(token_re, prefix, &work).await;
                    work = new;
                    changed |= c;
                }
                "encrypt" => {
                    if let Some(key) = rule.rule.encrypt_key_env.as_deref().and_then(get_aes_key) {
                        let (new, c) = decrypt_tokens(token_re, &work, &key, &rule.rule);
                        work = new;
                        changed |= c;
                    }
                }
                _ => {}
            }
        }
        changed.then_some(work)
    }

    /// Query side — `detokenize_query` parity: each `&`-separated
    /// parameter's decoded value is scanned for the rules' token_re;
    /// resolved values are re-encoded and the rebuilt args string rides
    /// the verdict's `req-args` — the module applies it at verdict
    /// time verbatim, so a resolved `&`/`=`/`#`/space must not reach
    /// the wire unescaped (SPEC §6). Params without tokens pass
    /// through byte-verbatim. Some(new_args) only when a token
    /// actually resolved.
    pub async fn detokenize_query(&self, backend_id: Option<i64>, args: &str) -> Option<String> {
        if args.is_empty() || self.query_rules.is_empty() {
            return None;
        }
        // ACL parity — the old emit gated the Lua action on
        // `query -m sub <token_prefix>`; short-circuit before any
        // decode/regex work.
        let rules: Vec<&CompiledRule> = self
            .query_rules
            .iter()
            .filter(|r| {
                r.backend_matches(backend_id)
                    && r.rule
                        .token_prefix
                        .as_deref()
                        .is_some_and(|p| !p.is_empty() && args.contains(p))
            })
            .collect();
        if rules.is_empty() {
            return None;
        }

        let mut out = String::with_capacity(args.len());
        let mut changed = false;
        for (i, param) in args.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            let (name, value, had_eq) = match param.split_once('=') {
                Some((n, v)) => (n, v, true),
                None => ("", param, false),
            };
            let mut work = percent_decode(value).into_bytes();
            let mut hit = false;
            for rule in &rules {
                let Some(token_re) = &rule.token_re else {
                    continue;
                };
                if work.len() > rule.rule.max_body_size {
                    continue;
                }
                match rule.rule.token_mode.as_deref().unwrap_or("tokenize") {
                    "tokenize" => {
                        let prefix = rule
                            .rule
                            .token_prefix
                            .as_deref()
                            .filter(|p| !p.is_empty())
                            .unwrap_or("TOK_");
                        let (new, c) = self.detokenize(token_re, prefix, &work).await;
                        work = new;
                        hit |= c;
                    }
                    "encrypt" => {
                        if let Some(key) =
                            rule.rule.encrypt_key_env.as_deref().and_then(get_aes_key)
                        {
                            let (new, c) = decrypt_tokens(token_re, &work, &key, &rule.rule);
                            work = new;
                            hit |= c;
                        }
                    }
                    _ => {}
                }
            }
            if hit {
                changed = true;
                out.push_str(name);
                if had_eq {
                    out.push('=');
                }
                out.push_str(&encode_query_component(
                    std::str::from_utf8(&work).unwrap_or_default(),
                ));
            } else {
                out.push_str(param);
            }
        }
        changed.then_some(out)
    }

    // -- mask ------------------------------------------------------------

    async fn apply_mask(&self, rule: &CompiledRule, body: &[u8]) -> Vec<u8> {
        let Some(re) = &rule.find_re else {
            return body.to_vec();
        };
        match rule.rule.token_mode.as_deref().unwrap_or("tokenize") {
            "tokenize" => {
                let ttl = rule.rule.token_ttl.unwrap_or(3600);
                self.tokenize_mask(
                    re,
                    body,
                    rule.rule.token_prefix.as_deref().unwrap_or("TOK_"),
                    ttl,
                )
                .await
            }
            "encrypt" => {
                let env_var = rule.rule.encrypt_key_env.as_deref().unwrap_or("");
                match get_aes_key(env_var) {
                    Some(key) => encrypt_mask(
                        re,
                        body,
                        rule.rule.token_prefix.as_deref().unwrap_or("ENC_"),
                        &key,
                    ),
                    None => {
                        warn!(
                            "transform '{}': encrypt key '{}' unset or <32B — body unmasked",
                            rule.rule.name, env_var
                        );
                        body.to_vec()
                    }
                }
            }
            _ => body.to_vec(),
        }
    }

    /// tokenize_mask parity — token→original in Valkey; Valkey down →
    /// AES-GCM fail-to-encrypt under the same prefix; neither → pass
    /// through unmasked with a warn-once.
    async fn tokenize_mask(&self, re: &Regex, body: &[u8], prefix: &str, ttl: u64) -> Vec<u8> {
        let Ok(body_str) = std::str::from_utf8(body) else {
            return body.to_vec();
        };
        let fallback_key = self.fallback_key();
        let mut result = String::with_capacity(body_str.len());
        let mut last_end = 0;
        for m in re.find_iter(body_str) {
            let original = &body_str[m.start()..m.end()];
            let token = format!("{}{}", prefix, random_token());
            let key = format!("resp_transform:token:{}", token);
            if self.valkey_set(&key, original, ttl).await {
                self.cache_put(token.clone(), original.to_string());
                result.push_str(&body_str[last_end..m.start()]);
                result.push_str(&token);
                last_end = m.end();
            } else if let Some(ref fkey) = fallback_key {
                if let Some(enc) = aes_encrypt(fkey, original.as_bytes()) {
                    result.push_str(&body_str[last_end..m.start()]);
                    result.push_str(&format!("{}{}", prefix, enc));
                    last_end = m.end();
                }
            } else {
                static LOGGED_NO_KEY: AtomicBool = AtomicBool::new(false);
                if !LOGGED_NO_KEY.swap(true, Ordering::Relaxed) {
                    warn!(
                        "resp_transform: Valkey unreachable and no fallback key — \
                           sensitive data passing through UNMASKED (set {})",
                        self.fallback_key_env
                            .as_deref()
                            .unwrap_or(DEFAULT_FALLBACK_KEY_ENV)
                    );
                }
            }
        }
        result.push_str(&body_str[last_end..]);
        result.into_bytes()
    }

    /// detokenize parity — cache → Valkey GET → AES fallback.
    /// Returns (body, changed).
    async fn detokenize(&self, token_re: &Regex, prefix: &str, body: &[u8]) -> (Vec<u8>, bool) {
        let Ok(body_str) = std::str::from_utf8(body) else {
            return (body.to_vec(), false);
        };
        let fallback_key = self.fallback_key();
        let mut result = String::with_capacity(body_str.len());
        let mut last_end = 0;
        let mut changed = false;
        for m in token_re.find_iter(body_str) {
            let token = &body_str[m.start()..m.end()];
            let resolved = if let Some(orig) = self.cache_get(token) {
                Some(orig)
            } else if let Some(orig) = self
                .valkey_get(&format!("resp_transform:token:{}", token))
                .await
            {
                self.cache_put(token.to_string(), orig.clone());
                Some(orig)
            } else {
                fallback_key
                    .as_ref()
                    .and_then(|k| {
                        let b64 = token.strip_prefix(prefix).unwrap_or(token);
                        aes_decrypt(k, b64)
                    })
                    .and_then(|pt| String::from_utf8(pt).ok())
            };
            if let Some(orig) = resolved {
                result.push_str(&body_str[last_end..m.start()]);
                result.push_str(&orig);
                last_end = m.end();
                changed = true;
            }
        }
        result.push_str(&body_str[last_end..]);
        (result.into_bytes(), changed)
    }

    // -- Valkey wrappers with health-transition logging -------------------

    async fn valkey_set(&self, key: &str, val: &str, ttl: u64) -> bool {
        let Some(valkey) = self.valkey.as_ref() else {
            return false;
        };
        let ok = valkey.set_ex(key, val, ttl).await;
        self.mark_health(ok);
        ok
    }

    async fn valkey_get(&self, key: &str) -> Option<String> {
        let valkey = self.valkey.as_ref()?;
        match valkey
            .command::<Option<String>>(redis::cmd("GET").arg(key))
            .await
        {
            Some(v) => {
                self.mark_health(true);
                v
            }
            None => {
                self.mark_health(false);
                None
            }
        }
    }

    fn mark_health(&self, ok: bool) {
        let prev = self.valkey_healthy.swap(ok, Ordering::Relaxed);
        if prev && !ok {
            warn!("resp_transform: Valkey unreachable — falling back to encrypt mode");
        } else if !prev && ok {
            info!("resp_transform: Valkey recovered");
        }
    }

    fn fallback_key(&self) -> Option<[u8; 32]> {
        self.fallback_key_env.as_deref().and_then(get_aes_key)
    }

    fn cache_get(&self, token: &str) -> Option<String> {
        let entry = self.cache.get(token)?;
        if entry.1 < Instant::now() {
            let token = token.to_string();
            drop(entry);
            self.cache.remove(&token);
            return None;
        }
        Some(entry.0.clone())
    }

    fn cache_put(&self, token: String, original: String) {
        if self.cache.len() >= CACHE_MAX_SIZE {
            self.cache.clear(); // best-effort cache, same as the original
        }
        self.cache
            .insert(token, (original, Instant::now() + CACHE_TTL));
    }
}

// ---------------------------------------------------------------------------
// Pure helpers — ported 1:1
// ---------------------------------------------------------------------------

pub(crate) fn get_aes_key(env_var: &str) -> Option<[u8; 32]> {
    let key_str = std::env::var(env_var).ok()?;
    let key_bytes = key_str.as_bytes();
    if key_bytes.len() < 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_bytes[..32]);
    Some(key)
}

pub(crate) fn aes_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Option<String> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).ok()?);
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::try_from(&nonce_bytes[..]).ok()?;
    let ciphertext = cipher.encrypt(&nonce, plaintext).ok()?;
    let mut combined = Vec::with_capacity(12 + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Some(B64.encode(&combined))
}

fn aes_decrypt(key: &[u8; 32], encoded: &str) -> Option<Vec<u8>> {
    let combined = B64.decode(encoded).ok()?;
    if combined.len() < 13 {
        return None;
    }
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).ok()?);
    cipher
        .decrypt(&Nonce::try_from(&combined[..12]).ok()?, &combined[12..])
        .ok()
}

const B62_CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// 16 random bytes → base62 (port of the original's token generator).
fn random_token() -> String {
    let mut n = [0u8; 16];
    rand::rng().fill_bytes(&mut n);
    let mut n = n.to_vec();
    let mut out = String::new();
    while !n.is_empty() && n.iter().any(|&b| b != 0) {
        let mut rem: u32 = 0;
        let mut new_n = Vec::new();
        for &byte in &n {
            let val = rem * 256 + byte as u32;
            let q = val / 62;
            rem = val % 62;
            if q > 0 || !new_n.is_empty() {
                new_n.push(q as u8);
            }
        }
        out.insert(0, B62_CHARS[rem as usize] as char);
        n = new_n;
    }
    if out.is_empty() {
        out.push('0');
    }
    out
}

/// Decode `%XX` escapes and `+`→space in one query component. Invalid
/// escapes pass through literally — a malformed value still gets its
/// token scan (resolution decides), never a hard failure.
fn percent_decode(s: &str) -> String {
    if !s.contains('%') && !s.contains('+') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let hex = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode a query component for the `req-args` wire form —
/// everything outside RFC 3986 unreserved gets `%XX` (a resolved value
/// carrying `&`, `=` or space must not split the rebuilt query).
fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => {
                out.push('%');
                out.push(
                    char::from_digit((b >> 4) as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
                out.push(
                    char::from_digit((b & 0xf) as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
            }
        }
    }
    out
}

fn decrypt_tokens(
    token_re: &Regex,
    body: &[u8],
    key: &[u8; 32],
    rule: &TransformCfg,
) -> (Vec<u8>, bool) {
    let Ok(body_str) = std::str::from_utf8(body) else {
        return (body.to_vec(), false);
    };
    let prefix = rule.token_prefix.as_deref().unwrap_or("ENC_");
    let mut result = String::with_capacity(body_str.len());
    let mut last_end = 0;
    let mut changed = false;
    for m in token_re.find_iter(body_str) {
        let token_full = &body_str[m.start()..m.end()];
        if let Some(encoded) = token_full.strip_prefix(prefix) {
            if let Some(pt) = aes_decrypt(key, encoded) {
                if let Ok(pt_str) = std::str::from_utf8(&pt) {
                    result.push_str(&body_str[last_end..m.start()]);
                    result.push_str(pt_str);
                    last_end = m.end();
                    changed = true;
                }
            }
        }
    }
    result.push_str(&body_str[last_end..]);
    (result.into_bytes(), changed)
}

fn encrypt_mask(re: &Regex, body: &[u8], prefix: &str, key: &[u8; 32]) -> Vec<u8> {
    let Ok(body_str) = std::str::from_utf8(body) else {
        return body.to_vec();
    };
    let mut result = String::with_capacity(body_str.len());
    let mut last_end = 0;
    for m in re.find_iter(body_str) {
        if let Some(enc) = aes_encrypt(key, &body_str.as_bytes()[m.start()..m.end()]) {
            result.push_str(&body_str[last_end..m.start()]);
            result.push_str(&format!("{}{}", prefix, enc));
            last_end = m.end();
        }
    }
    result.push_str(&body_str[last_end..]);
    result.into_bytes()
}

fn convert_backrefs(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            if let Some(&next) = chars.peek() {
                if next.is_ascii_digit() {
                    chars.next();
                    let mut num = String::new();
                    num.push(next);
                    while let Some(&d) = chars.peek() {
                        if d.is_ascii_digit() {
                            num.push(d);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    result.push_str(&format!("${{{}}}", num));
                    continue;
                }
            }
            result.push('$');
        } else {
            result.push(c);
        }
    }
    result
}

fn inject_at_anchor(re: &Regex, inject_str: &str, position: &str, body: &[u8]) -> Vec<u8> {
    let Ok(body_str) = std::str::from_utf8(body) else {
        return body.to_vec();
    };
    match re.find(body_str) {
        Some(m) => {
            let (start, end) = (m.start(), m.end());
            let mut result = Vec::with_capacity(body.len() + inject_str.len());
            match position {
                "before" => {
                    result.extend_from_slice(&body[..start]);
                    result.extend_from_slice(inject_str.as_bytes());
                    result.extend_from_slice(&body[start..]);
                }
                "after" => {
                    result.extend_from_slice(&body[..end]);
                    result.extend_from_slice(inject_str.as_bytes());
                    result.extend_from_slice(&body[end..]);
                }
                "replace" => {
                    result.extend_from_slice(&body[..start]);
                    result.extend_from_slice(inject_str.as_bytes());
                    result.extend_from_slice(&body[end..]);
                }
                _ => return body.to_vec(),
            }
            result
        }
        None => body.to_vec(),
    }
}

enum Decoder<'a> {
    Gzip(flate2::read::GzDecoder<&'a [u8]>),
    Deflate(flate2::read::ZlibDecoder<&'a [u8]>),
    Brotli(Box<brotli::Decompressor<&'a [u8]>>),
    Zstd(zstd::stream::read::Decoder<'a, std::io::BufReader<&'a [u8]>>),
}

impl Read for Decoder<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Decoder::Gzip(d) => d.read(buf),
            Decoder::Deflate(d) => d.read(buf),
            Decoder::Brotli(d) => d.read(buf),
            Decoder::Zstd(d) => d.read(buf),
        }
    }
}

/// Historical `x-` aliases → canonical encoder names.
fn canonical_encoding(encoding: &str) -> String {
    let raw = encoding
        .trim()
        .split(',')
        .next()
        .unwrap_or(encoding)
        .trim()
        .to_ascii_lowercase();
    match raw.as_str() {
        "x-gzip" => "gzip".into(),
        "x-deflate" => "deflate".into(),
        "x-brotli" => "br".into(),
        _ => raw,
    }
}

fn decompress_response(encoding: &str, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    let enc = canonical_encoding(encoding);
    let mut decoder = match enc.as_str() {
        "gzip" => Decoder::Gzip(flate2::read::GzDecoder::new(body)),
        "deflate" => Decoder::Deflate(flate2::read::ZlibDecoder::new(body)),
        "br" | "brotli" => Decoder::Brotli(Box::new(brotli::Decompressor::new(body, 4096))),
        "zstd" => Decoder::Zstd(zstd::stream::read::Decoder::new(body).ok()?),
        _ => return None,
    };
    read_limited(&mut decoder, limit)
}

fn recompress_response(encoding: &str, body: &[u8]) -> Option<Vec<u8>> {
    match canonical_encoding(encoding).as_str() {
        "gzip" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(body).ok()?;
            e.finish().ok()
        }
        "deflate" => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(body).ok()?;
            e.finish().ok()
        }
        "br" | "brotli" => {
            let mut w = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
            w.write_all(body).ok()?;
            Some(w.into_inner())
        }
        "zstd" => {
            let mut e = zstd::stream::Encoder::new(Vec::new(), 3).ok()?;
            e.write_all(body).ok()?;
            e.finish().ok()
        }
        _ => None,
    }
}

fn read_limited<R: Read>(reader: &mut R, limit: usize) -> Option<Vec<u8>> {
    let mut result = Vec::with_capacity(8192);
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                result.extend_from_slice(&buf[..n]);
                if result.len() > limit {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    Some(result)
}

/// Response-side header lookup — on `http-response` streams `headers`
/// holds the response headers (`req-headers` the request's).
fn resp_header(req: &Request, name: &str) -> String {
    crate::modules::response_header(req, name)
        .unwrap_or_default()
        .into_owned()
}

/// Headers the engine removes from the origin's response when the verdict
/// replaces its body, and that are still true of a transformed one. The rest
/// of what it removes described the old bytes: length, validators, digests
/// and ranges. `true`: the value is a list, so repeated headers can be joined.
const KEPT_HEADERS: [(&str, bool); 14] = [
    ("content-type", false),
    ("content-encoding", true),
    ("content-language", true),
    ("content-location", false),
    ("content-disposition", false),
    ("cache-control", true),
    ("expires", false),
    ("pragma", true),
    ("vary", true),
    ("link", true),
    ("location", false),
    ("refresh", false),
    ("www-authenticate", true),
    ("proxy-authenticate", true),
];

/// The origin's headers to send with a transformed body (`res-hdr-set`).
/// Without them a compressed body reaches the browser unmarked.
pub fn kept_headers(req: &Request) -> Vec<(String, String)> {
    let mut kept = Vec::new();
    for (name, list) in KEPT_HEADERS {
        // The engine keeps one header of a name: repeated lists are joined,
        // of anything else the last one counts.
        let value = match req.headers.get(name) {
            Some(values) if list && values.len() > 1 => values.join(", "),
            _ => resp_header(req, name),
        };
        if !value.is_empty() {
            kept.push((name.to_string(), value));
        }
    }
    // Cookies cannot be joined. The engine keeps one per cookie name (before
    // nginx-xngin 5adbd34 only the last of all).
    if let Some(cookies) = req.headers.get("set-cookie") {
        kept.extend(cookies.iter().map(|c| ("set-cookie".to_string(), c.to_string())));
    }
    kept
}

/// backend_id from the location's `xngin_var backend_id`.
pub fn backend_id(req: &Request) -> Option<i64> {
    if let Some(xngin_rs::Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k == "backend_id" {
                if let xngin_rs::Value::Str(s) = v {
                    return s.parse().ok();
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(ty: &str) -> TransformCfg {
        TransformCfg {
            id: 1,
            name: "t".into(),
            enabled: true,
            priority: 0,
            transform_type: ty.into(),
            ..Default::default()
        }
    }

    #[test]
    fn replace_backrefs() {
        let mut r = rule("replace");
        r.find_regex = Some(r"(foo)=(\d+)".into());
        r.replace_string = Some("$2-$1".into());
        let t = Transforms {
            rules: vec![CompiledRule::compile(r).unwrap()],
            query_rules: vec![],
            valkey: None,
            fallback_key_env: None,
            cache: DashMap::new(),
            valkey_healthy: AtomicBool::new(true),
        };
        let _ = &t;
        let body = b"foo=42";
        let re = Regex::new("(foo)=(\\d+)").unwrap();
        let out = re.replace_all(
            std::str::from_utf8(body).unwrap(),
            convert_backrefs("$2-$1").as_str(),
        );
        assert_eq!(out, "42-foo");
    }

    #[test]
    fn inject_positions() {
        let re = Regex::new("</body>").unwrap();
        let body = b"<html>x</body></html>".to_vec();
        assert_eq!(
            inject_at_anchor(&re, "S", "before", &body),
            b"<html>xS</body></html>".to_vec()
        );
        assert_eq!(
            inject_at_anchor(&re, "S", "after", &body),
            b"<html>x</body>S</html>".to_vec()
        );
        assert_eq!(
            inject_at_anchor(&re, "S", "replace", &body),
            b"<html>xS</html>".to_vec()
        );
        assert_eq!(inject_at_anchor(&re, "S", "bogus", &body), body);
    }

    #[test]
    fn aes_roundtrip() {
        let key = [7u8; 32];
        let enc = aes_encrypt(&key, b"sensitive").unwrap();
        assert_eq!(aes_decrypt(&key, &enc), Some(b"sensitive".to_vec()));
        // garbage b64 / wrong key → None (token ambiguity resolution)
        assert_eq!(aes_decrypt(&key, "!!!"), None);
        assert_eq!(aes_decrypt(&[9u8; 32], &enc), None);
    }

    /// The engine sends Content-Type and Content-Length as their own
    /// NOTIFY fields, never in `headers` (SPEC §4.5).
    #[tokio::test]
    async fn response_filters_read_wire_content_fields() {
        use xngin_rs::Value;
        let mut r = rule("replace");
        r.content_types = vec!["text/html".into()];
        r.max_body_size = 100;
        r.find_regex = Some("secret".into());
        r.replace_string = Some("public".into());
        let cfg = RespTransformCfg {
            enabled: true,
            rules: vec![r],
            ..Default::default()
        };
        let t = Transforms::load(&cfg, None);
        let response = |ct: &str, len: u64| {
            let mut req = Request {
                msg: "http-response".into(),
                ..Default::default()
            };
            req.fields
                .insert("content-type".into(), Value::Str(ct.to_string().into()));
            req.fields
                .insert("content-length".into(), Value::Uint(len));
            req
        };

        let html = response("Text/HTML; charset=utf-8", 8);
        assert_eq!(
            t.transform_response(None, &html, 200, b"a secret").await,
            Some(b"a public".to_vec())
        );
        let json = response("application/json", 8);
        assert_eq!(t.transform_response(None, &json, 200, b"a secret").await, None);
        // Declared length over every matching rule's max: left alone.
        let large = response("text/html", 101);
        assert_eq!(t.transform_response(None, &large, 200, b"a secret").await, None);
    }

    #[tokio::test]
    async fn detokenize_leaves_unknown_tokens() {
        let t = Transforms {
            rules: vec![],
            query_rules: vec![],
            valkey: None, // unconfigured → misses
            fallback_key_env: None,
            cache: DashMap::new(),
            valkey_healthy: AtomicBool::new(true),
        };
        let re = Regex::new(r"TOK_\S{8,512}").unwrap();
        let (out, changed) = t
            .detokenize(&re, "TOK_", b"see TOK_deadbeef12345 end")
            .await;
        assert!(!changed);
        assert_eq!(out, b"see TOK_deadbeef12345 end".to_vec());
    }

    fn query_transforms() -> Transforms {
        let mut r = rule("mask");
        r.max_body_size = 1_048_576;
        r.detokenize_query = true;
        r.token_prefix = Some("SSN_".into());
        r.token_mode = Some("tokenize".into());
        Transforms::load(
            &RespTransformCfg {
                enabled: true,
                rules: vec![r],
                ..Default::default()
            },
            None,
        )
    }

    #[tokio::test]
    async fn detokenize_query_resolves_and_preserves_siblings() {
        let t = query_transforms();
        t.cache_put("SSN_abc123XYZ".into(), "123-45-6789".into());
        let out = t
            .detokenize_query(None, "a=1&ssn=SSN_abc123XYZ&b=2")
            .await
            .unwrap();
        assert_eq!(out, "a=1&ssn=123-45-6789&b=2");
    }

    #[tokio::test]
    async fn detokenize_query_encodes_resolved_value() {
        let t = query_transforms();
        t.cache_put("SSN_deadbeef42".into(), "a&b=c d".into());
        let out = t
            .detokenize_query(None, "ssn=SSN_deadbeef42")
            .await
            .unwrap();
        // an unescaped resolved `&`/`=`/space would split the wire
        // query — req-args is applied verbatim by the module.
        assert_eq!(out, "ssn=a%26b%3Dc%20d");
    }

    #[tokio::test]
    async fn detokenize_query_decodes_wire_token() {
        let t = query_transforms();
        // the wire form may percent-encode the token itself
        t.cache_put("SSN_abc123XYZ".into(), "o".into());
        let out = t
            .detokenize_query(None, "ssn=SSN_%61bc123XYZ")
            .await
            .unwrap();
        assert_eq!(out, "ssn=o");
    }

    #[tokio::test]
    async fn detokenize_query_gates_and_misses() {
        let t = query_transforms();
        // no token prefix anywhere → ACL-parity short-circuit
        assert!(t.detokenize_query(None, "a=1&b=2").await.is_none());
        // prefix present but token unknown → no rewrite
        assert!(t
            .detokenize_query(None, "ssn=SSN_unknown123")
            .await
            .is_none());
        // empty args
        assert!(t.detokenize_query(None, "").await.is_none());
    }

    #[test]
    fn query_codec_edges() {
        assert_eq!(percent_decode("a+b%20c"), "a b c");
        assert_eq!(percent_decode("100%"), "100%"); // dangling escape kept
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(encode_query_component("a&b=c d"), "a%26b%3Dc%20d");
        assert_eq!(encode_query_component("plain-._~"), "plain-._~");
    }

    #[test]
    fn gzip_roundtrip() {
        let body = b"hello transform".to_vec();
        let enc = recompress_response("gzip", &body).unwrap();
        assert_eq!(decompress_response("gzip", &enc, 1 << 20).unwrap(), body);
    }

    #[tokio::test]
    async fn detokenize_aes_fallback_strips_prefix_and_preserves_json_delimiters() {
        let env_var = "TEST_POLICY_AGENT_FALLBACK_KEY_1";
        let key_str = "0123456789abcdef0123456789abcdef";
        std::env::set_var(env_var, key_str);
        let key = get_aes_key(env_var).unwrap();
        let enc = aes_encrypt(&key, b"alice@example.com").unwrap();
        let rule = TransformCfg {
            name: "mask-email".into(),
            enabled: true,
            transform_type: "mask".into(),
            token_mode: Some("tokenize".into()),
            token_prefix: Some("TOK_".into()),
            max_body_size: 1 << 20,
            ..Default::default()
        };
        let compiled = CompiledRule::compile(rule).unwrap();
        let t = Transforms {
            rules: vec![compiled],
            query_rules: vec![],
            valkey: None,
            fallback_key_env: Some(env_var.into()),
            cache: DashMap::new(),
            valkey_healthy: AtomicBool::new(true),
        };
        let body = format!(r#"{{"email":"TOK_{enc}"}}"#);
        let out = t.detokenize_request(None, body.as_bytes()).await.unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"{"email":"alice@example.com"}"#
        );
        std::env::remove_var(env_var);
    }
}
