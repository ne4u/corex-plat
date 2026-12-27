//! Response transforms — `haproxy-resp-transform` port.
//!
//! Per-backend rules that rewrite/inject/mask response bodies, plus the
//! request-side mask detokenizer:
//!   - **replace** — regex find/replace with `$1` backrefs
//!   - **inject**  — string before/after/replace the first regex anchor
//!   - **mask**    — PII detectors / user regex (`masking`), by `token_mode`:
//!       - `hide`:     `***`
//!       - `partial`:  stars with a hint, such as `**** 1234`
//!       - `tokenize`: token→original in Valkey (`resp_transform:token:*`,
//!         SET EX ttl) + local TTL cache; Valkey-down → like `encrypt`
//!       - `encrypt`:  prefix + base64(nonce ‖ AES-GCM(plain))
//!
//!     What cannot be stored or encrypted is hidden: a value that a rule
//!     finds never goes out as it is.
//!   - request side resolves tokens back via cache → Valkey → AES
//!     and the result rides the verdict's `req-body`.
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

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use dashmap::DashMap;
use rand::Rng;
use regex::bytes::Regex;
use tracing::{info, warn};
use xngin_rs::Request;

use crate::config::{RespTransformCfg, TransformCfg};
use crate::modules::heavy::beside;
use crate::modules::masking::{Finder, HIDDEN};
use crate::modules::state::ValkeyClient;

/// Survives a URL and a form as it is.
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
const CACHE_MAX_SIZE: usize = 10_000;
const CACHE_TTL: Duration = Duration::from_secs(300); // 5 min
const DEFAULT_FALLBACK_KEY_ENV: &str = "RESP_TRANSFORM_KEY";

type AesKey = [u8; 32];

pub struct Transforms {
    rules: Vec<CompiledRule>,
    valkey: Option<std::sync::Arc<ValkeyClient>>,
    /// For tokens while Valkey is down; the first one encrypts.
    fallback_keys: Vec<AesKey>,
    cache: DashMap<String, (String, Instant)>,
    valkey_healthy: AtomicBool,
    /// Shows what a rule does: its tokens lead nowhere.
    preview: bool,
}

struct CompiledRule {
    rule: TransformCfg,
    /// replace / inject
    find_re: Option<Regex>,
    mask: Option<Mask>,
}

struct Mask {
    finder: Finder,
    output: Output,
}

/// What visitors get instead of a value.
enum Output {
    Hidden,
    Hint,
    Token(Tokens),
}

/// Tokens that stand for a value until the visitor sends them back.
struct Tokens {
    prefix: String,
    /// How a token looks in a request.
    re: Regex,
    ttl: u64,
    /// Encrypts with the first of these instead of asking Valkey.
    encrypt: Option<Vec<AesKey>>,
}

impl Mask {
    fn compile(rule: &TransformCfg, bundle_key: Option<AesKey>) -> Result<Self, String> {
        let finder = match (rule.mask_mode.as_deref(), &rule.find_regex) {
            (Some("detector"), _) => rule
                .detector
                .as_deref()
                .and_then(Finder::detector)
                .ok_or_else(|| format!("unknown detector {:?}", rule.detector))?,
            (_, Some(pattern)) => Finder::custom(pattern).map_err(|e| e.to_string())?,
            _ => return Err("nothing to look for".into()),
        };
        let mode = rule.token_mode.as_deref().unwrap_or("tokenize");
        let output = match mode {
            "hide" => Output::Hidden,
            "partial" => Output::Hint,
            _ => {
                let encrypt = mode == "encrypt";
                let prefix = match rule.token_prefix.as_deref() {
                    Some(p) if !p.is_empty() => p,
                    _ if encrypt => "ENC_",
                    _ => "TOK_",
                };
                Output::Token(Tokens {
                    prefix: prefix.to_string(),
                    re: Regex::new(&format!("{}[A-Za-z0-9+/=_-]{{8,}}", regex::escape(prefix)))
                        .map_err(|e| e.to_string())?,
                    ttl: rule.token_ttl.unwrap_or(3600),
                    encrypt: encrypt.then(|| keys(rule.encrypt_key_env.as_deref(), bundle_key)),
                })
            }
        };
        Ok(Self { finder, output })
    }

    fn tokens(&self) -> Option<&Tokens> {
        match &self.output {
            Output::Token(tokens) => Some(tokens),
            _ => None,
        }
    }
}

/// The key of an environment variable, if it has one, and that of the bundle.
fn keys(env_var: Option<&str>, bundle_key: Option<AesKey>) -> Vec<AesKey> {
    env_var.and_then(get_aes_key).into_iter().chain(bundle_key).collect()
}

/// Where a token is, and with that how its value has to be written.
#[derive(Clone, Copy)]
enum Place {
    Text,
    Json,
    /// A value of a query string or a form.
    Param,
}

impl Place {
    fn write(self, value: &str) -> String {
        match self {
            Self::Text => value.to_string(),
            Self::Json => {
                let quoted = serde_json::Value::from(value).to_string();
                quoted[1..quoted.len() - 1].to_string()
            }
            Self::Param => encode_query_component(value),
        }
    }
}

impl CompiledRule {
    fn compile(rule: TransformCfg, bundle_key: Option<AesKey>) -> Result<Self, String> {
        let is_mask = rule.transform_type == "mask";
        let mask = if is_mask { Some(Mask::compile(&rule, bundle_key)?) } else { None };
        let find_re = match &rule.find_regex {
            Some(pattern) if !is_mask => Some(Regex::new(pattern).map_err(|e| e.to_string())?),
            _ => None,
        };
        Ok(Self { rule, find_re, mask })
    }

    fn tokens(&self) -> Option<&Tokens> {
        self.mask.as_ref()?.tokens()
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

impl Transforms {
    pub fn load(cfg: &RespTransformCfg, shared: Option<std::sync::Arc<ValkeyClient>>) -> Self {
        let bundle_key = cfg.mask_key.as_deref().and_then(aes_key);
        let mut rules: Vec<CompiledRule> = Vec::new();
        if cfg.enabled {
            let mut src: Vec<&TransformCfg> = cfg.rules.iter().filter(|r| r.enabled).collect();
            src.sort_by_key(|r| r.priority);
            for r in src {
                match CompiledRule::compile(r.clone(), bundle_key) {
                    Ok(rule) => rules.push(rule),
                    Err(e) => warn!("transform '{}' does nothing: {e}", r.name),
                }
            }
        }
        let env_var = cfg.fallback_key_env.as_deref().unwrap_or(DEFAULT_FALLBACK_KEY_ENV);
        Self {
            rules,
            valkey: shared
                .or_else(|| ValkeyClient::from_legacy_url(cfg.valkey_url.as_deref().unwrap_or(""))),
            fallback_keys: keys(Some(env_var), bundle_key),
            cache: DashMap::new(),
            valkey_healthy: AtomicBool::new(true),
            preview: false,
        }
    }

    /// What one rule makes of `body`, or why the rule does not work.
    pub async fn preview(rule: TransformCfg, content_type: &str, body: &[u8]) -> Result<Vec<u8>, String> {
        // Encrypted values only have to look like some. With a key that is in
        // use, whoever sees the preview could make tokens that count.
        let rule = TransformCfg { encrypt_key_env: None, ..rule };
        let rule = CompiledRule::compile(rule, Some([0; 32]))?;
        let transforms = Self { preview: true, ..Self::load(&RespTransformCfg::default(), None) };
        Ok(transforms.apply(&rule, content_type, body).await)
    }

    /// Any rules with tokens → the request-detok stage may apply.
    pub fn has_token_rules(&self) -> bool {
        self.rules.iter().any(|r| r.tokens().is_some())
    }

    pub fn has_query_rules(&self) -> bool {
        self.rules.iter().any(|r| r.rule.detokenize_query && r.tokens().is_some())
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
                // An error can quote what a visitor sent, too.
                ((200..300).contains(&status) || r.mask.is_some())
                    && r.backend_matches(backend_id)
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
        // Older pages have another encoding than UTF-8. All else that is not
        // UTF-8 is a picture, an archive or the like.
        if !is_text(&ct) && beside(work.len(), || std::str::from_utf8(&work).is_err()) {
            return None;
        }
        let decompressed = work.clone();

        for rule in matching {
            if work.len() > rule.rule.max_body_size {
                continue;
            }
            work = self.apply(rule, &ct, &work).await;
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

    async fn apply(&self, rule: &CompiledRule, content_type: &str, body: &[u8]) -> Vec<u8> {
        if let Some(mask) = &rule.mask {
            return self.mask(mask, content_type.contains("json"), body).await;
        }
        let Some(re) = &rule.find_re else {
            return body.to_vec();
        };
        match (rule.rule.transform_type.as_str(), &rule.rule.inject_string, &rule.rule.inject_position) {
            ("replace", _, _) => {
                let Some(text) = &rule.rule.replace_string else {
                    return body.to_vec();
                };
                let text = convert_backrefs(text);
                beside(body.len(), || re.replace_all(body, text.as_bytes()).into_owned())
            }
            ("inject", Some(text), Some(position)) => {
                beside(body.len(), || inject_at_anchor(re, text, position, body))
            }
            _ => body.to_vec(),
        }
    }

    /// Request side — `transform_request_body` parity: the tokens of every
    /// mask rule are resolved. Some(new_body) only when one was.
    pub async fn detokenize_request(
        &self,
        backend_id: Option<i64>,
        content_type: &str,
        body: &[u8],
    ) -> Option<Vec<u8>> {
        let rules: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| r.backend_matches(backend_id) && body.len() <= r.rule.max_body_size)
            .filter(|r| r.tokens().is_some_and(|t| memchr::memmem::find(body, t.prefix.as_bytes()).is_some()))
            .collect();
        if rules.is_empty() {
            return None;
        }
        let ct = content_type.trim_start().to_ascii_lowercase();
        if ct.starts_with("application/x-www-form-urlencoded") {
            let form = std::str::from_utf8(body).ok()?;
            return self.resolve_params(&rules, form).await.map(String::into_bytes);
        }
        let place = if ct.contains("json") { Place::Json } else { Place::Text };
        self.resolve_all(&rules, place, body).await
    }

    /// Query side — `detokenize_query` parity: the rebuilt args string rides
    /// the verdict's `req-args` — the module applies it at verdict
    /// time verbatim, so a resolved `&`/`=`/`#`/space must not reach
    /// the wire unescaped (SPEC §6). Some(new_args) only when a token
    /// actually resolved.
    pub async fn detokenize_query(&self, backend_id: Option<i64>, args: &str) -> Option<String> {
        // ACL parity — the old emit gated the Lua action on
        // `query -m sub <token_prefix>`; short-circuit before any
        // decode/regex work.
        let rules: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| {
                r.rule.detokenize_query
                    && r.backend_matches(backend_id)
                    && r.tokens().is_some_and(|t| args.contains(&t.prefix))
            })
            .collect();
        if rules.is_empty() {
            return None;
        }
        self.resolve_params(&rules, args).await
    }

    /// Each `&`-separated parameter's decoded value is searched for tokens.
    /// Params without tokens pass through byte-verbatim.
    async fn resolve_params(&self, rules: &[&CompiledRule], args: &str) -> Option<String> {
        let mut out = String::with_capacity(args.len());
        let mut changed = false;
        for (i, param) in args.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            let (name, value) = match param.split_once('=') {
                Some((n, v)) => (Some(n), v),
                None => (None, param),
            };
            let decoded = percent_decode(value);
            match self.resolve_all(rules, Place::Text, decoded.as_bytes()).await {
                Some(new) => {
                    changed = true;
                    if let Some(name) = name {
                        out.push_str(name);
                        out.push('=');
                    }
                    out.push_str(&Place::Param.write(&String::from_utf8_lossy(&new)));
                }
                None => out.push_str(param),
            }
        }
        changed.then_some(out)
    }

    /// `text` with the values of the tokens that `rules` made. `None`: there
    /// was none.
    async fn resolve_all(&self, rules: &[&CompiledRule], place: Place, text: &[u8]) -> Option<Vec<u8>> {
        let mut work: Option<Vec<u8>> = None;
        for tokens in rules.iter().filter_map(|r| r.tokens()) {
            let text = work.as_deref().unwrap_or(text);
            let mut out = Vec::new();
            let mut done = 0;
            for m in tokens.re.find_iter(text) {
                let Ok(token) = std::str::from_utf8(m.as_bytes()) else { continue };
                if let Some((value, len)) = self.resolve(tokens, token).await {
                    out.extend_from_slice(&text[done..m.start()]);
                    out.extend_from_slice(place.write(&value).as_bytes());
                    done = m.start() + len;
                }
            }
            if done > 0 {
                out.extend_from_slice(&text[done..]);
                work = Some(out);
            }
        }
        work
    }

    /// The value of the token that `text` starts with, and the token's
    /// length: what follows, as in `/users/TOK_x/edit`, can look like a part.
    async fn resolve(&self, tokens: &Tokens, text: &str) -> Option<(String, usize)> {
        let start = tokens.prefix.len();
        let encoded = &text[start..];
        let keys = match &tokens.encrypt {
            Some(keys) => keys,
            None => {
                let len = start + encoded.bytes().take_while(u8::is_ascii_alphanumeric).count();
                let token = &text[..len];
                if let Some(value) = self.cache_get(token) {
                    return Some((value, len));
                }
                if let Some(value) = self.valkey_get(&format!("resp_transform:token:{token}")).await {
                    self.cache_put(token.to_string(), value.clone());
                    return Some((value, len));
                }
                &self.fallback_keys
            }
        };
        let short = encoded.find(['+', '/', '=']).unwrap_or(encoded.len());
        [encoded.len(), short].into_iter().find_map(|len| {
            let plain = keys.iter().find_map(|key| aes_decrypt(key, &encoded[..len]))?;
            Some((String::from_utf8(plain).ok()?, start + len))
        })
    }

    // -- mask ------------------------------------------------------------

    async fn mask(&self, mask: &Mask, json: bool, body: &[u8]) -> Vec<u8> {
        let found = beside(body.len(), || mask.finder.find_all(body, json));
        if found.is_empty() {
            return body.to_vec();
        }
        let values: Vec<Option<String>> = found
            .iter()
            .map(|f| {
                let text = std::str::from_utf8(&body[f.range.clone()]).ok()?;
                let plain = || serde_json::from_str(&format!("\"{text}\"")).ok();
                Some(f.escaped.then(plain).flatten().unwrap_or_else(|| text.to_string()))
            })
            .collect();
        let shown = match &mask.output {
            Output::Hidden => HashMap::new(),
            Output::Hint => values
                .iter()
                .flatten()
                .map(|v| (v.as_str(), mask.finder.hint(v)))
                .collect(),
            Output::Token(tokens) => self.tokens_for(tokens, &values).await,
        };
        let mut out = Vec::with_capacity(body.len());
        let mut done = 0;
        for (f, value) in found.iter().zip(&values) {
            let text = value.as_ref().and_then(|v| shown.get(v.as_str())).map_or(HIDDEN, String::as_str);
            out.extend_from_slice(&body[done..f.range.start]);
            if f.quote {
                out.push(b'"');
            }
            // A hint can keep a character that JSON escapes.
            let place = if f.escaped || f.quote { Place::Json } else { Place::Text };
            out.extend_from_slice(place.write(text).as_bytes());
            if f.quote {
                out.push(b'"');
            }
            done = f.range.end;
        }
        out.extend_from_slice(&body[done..]);
        out
    }

    /// One token for each value, however often it is on the page. A value
    /// without one could be neither stored nor encrypted.
    async fn tokens_for<'a>(&self, tokens: &Tokens, values: &'a [Option<String>]) -> HashMap<&'a str, String> {
        let mut all: HashMap<&str, String> = HashMap::new();
        for value in values.iter().flatten() {
            all.entry(value).or_insert_with(|| format!("{}{}", tokens.prefix, random_token()));
        }
        if tokens.encrypt.is_none() && self.store(&all, tokens.ttl).await {
            return all;
        }
        let key = tokens.encrypt.as_ref().unwrap_or(&self.fallback_keys).first();
        if key.is_none() {
            static LOGGED: AtomicBool = AtomicBool::new(false);
            if !LOGGED.swap(true, Ordering::Relaxed) {
                warn!("resp_transform: no key to encrypt with — values are hidden instead");
            }
        }
        all.retain(|value, token| {
            let encrypted = key.and_then(|key| aes_encrypt(key, value.as_bytes()));
            encrypted.map(|e| *token = format!("{}{e}", tokens.prefix)).is_some()
        });
        all
    }

    /// Keeps what the tokens stand for, all in one round trip.
    async fn store(&self, tokens: &HashMap<&str, String>, ttl: u64) -> bool {
        if self.preview {
            return true;
        }
        let Some(valkey) = &self.valkey else {
            return false;
        };
        let mut cmds = redis::pipe();
        for (value, token) in tokens {
            cmds.cmd("SET").arg(format!("resp_transform:token:{token}")).arg(value).arg("EX").arg(ttl.max(1)).ignore();
        }
        let ok = valkey.pipeline::<()>(&cmds).await.is_some();
        self.mark_health(ok);
        if ok {
            for (value, token) in tokens {
                self.cache_put(token.clone(), value.to_string());
            }
        }
        ok
    }

    // -- Valkey wrappers with health-transition logging -------------------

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

pub(crate) fn get_aes_key(env_var: &str) -> Option<AesKey> {
    aes_key(&std::env::var(env_var).ok()?)
}

fn aes_key(text: &str) -> Option<AesKey> {
    text.as_bytes().get(..32)?.try_into().ok()
}

pub(crate) fn aes_encrypt(key: &AesKey, plaintext: &[u8]) -> Option<String> {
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

fn aes_decrypt(key: &AesKey, encoded: &str) -> Option<Vec<u8>> {
    // Tokens from before were in the other alphabet.
    let encoded = encoded.trim_end_matches('=').replace('+', "-").replace('/', "_");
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

fn is_text(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or_default();
    kind.starts_with("text/") || ["json", "xml", "javascript"].iter().any(|text| kind.contains(text))
}

fn convert_backrefs(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            if let Some(&next) = chars.peek() {
                if next == '$' {
                    // One that stands for itself.
                    chars.next();
                    result.push_str("$$");
                    continue;
                }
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
    match re.find(body) {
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

    fn load(rules: Vec<TransformCfg>, mask_key: Option<&str>) -> Transforms {
        let cfg = RespTransformCfg {
            enabled: true,
            rules,
            mask_key: mask_key.map(Into::into),
            fallback_key_env: Some("TEST_POLICY_AGENT_NO_SUCH_KEY".into()),
            ..Default::default()
        };
        Transforms::load(&cfg, None)
    }

    fn mask(detector: &str, mode: &str) -> TransformCfg {
        TransformCfg {
            mask_mode: Some("detector".into()),
            detector: Some(detector.into()),
            token_mode: Some(mode.into()),
            max_body_size: 1 << 20,
            ..rule("mask")
        }
    }

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    async fn out(t: &Transforms, content_type: &str, status: u16, body: &[u8]) -> Option<String> {
        use xngin_rs::Value;
        let mut req = Request { msg: "http-response".into(), ..Default::default() };
        req.fields.insert("content-type".into(), Value::Str(content_type.to_string().into()));
        let new = t.transform_response(None, &req, status, body).await?;
        Some(String::from_utf8_lossy(&new).into_owned())
    }

    #[tokio::test]
    async fn replace_backrefs() {
        let r = TransformCfg {
            find_regex: Some(r"(foo)=(\d+)".into()),
            replace_string: Some("$2-$1".into()),
            max_body_size: 100,
            ..rule("replace")
        };
        let t = load(vec![r], None);
        assert_eq!(out(&t, "text/html", 200, b"foo=42").await.unwrap(), "42-foo");
        // A page in another encoding is a page, too.
        let new = t.apply(&t.rules[0], "text/html", b"M\xfcller foo=1").await;
        assert_eq!(new, b"M\xfcller 1-foo");
        assert_eq!(out(&t, "text/html", 404, b"foo=42").await, None);
        // A picture or a PDF is not text, whatever its bytes look like.
        assert_eq!(out(&t, "application/pdf", 200, b"\xff foo=42").await, None);
        assert_eq!(convert_backrefs("$$5 $1 $x $"), "$$5 ${1} $x $");
    }

    #[tokio::test]
    async fn masks_that_need_no_key() {
        let page = b"<p>jane@example.com</p>";
        let hide = load(vec![mask("email", "hide")], None);
        assert_eq!(out(&hide, "text/html", 200, page).await.unwrap(), "<p>***</p>");
        let hint = load(vec![mask("email", "partial")], None);
        assert_eq!(out(&hint, "text/html", 200, page).await.unwrap(), "<p>j***@example.com</p>");
        // An error can quote the address.
        assert_eq!(out(&hint, "text/html", 422, page).await.unwrap(), "<p>j***@example.com</p>");
        assert_eq!(out(&hint, "text/html", 200, b"M\xfcller a.b@example.com").await.unwrap(), "M\u{fffd}ller a***@example.com");
        assert_eq!(out(&hint, "text/html", 200, b"nobody").await, None);
        assert!(!hint.has_token_rules());
    }

    #[tokio::test]
    async fn json_stays_json() {
        let body = br#"{"card":4111111111111111,"text":"4111 1111 1111 1111","ts":1735228800000}"#;
        let t = load(vec![mask("credit_card", "partial")], None);
        let new = out(&t, "application/json", 200, body).await.unwrap();
        assert_eq!(new, r#"{"card":"************1111","text":"**** **** **** 1111","ts":1735228800000}"#);
        serde_json::from_str::<serde_json::Value>(&new).unwrap();
        // The hint of an escaped value is escaped again.
        let r = TransformCfg { mask_mode: Some("regex".into()), find_regex: Some(r#"x\\"\w+"#.into()), ..mask("", "partial") };
        let new = out(&load(vec![r], None), "application/json", 200, br#"{"a":"x\"secret99"}"#).await.unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&new).unwrap()["a"], "*\"****et99");
    }

    #[tokio::test]
    async fn only_json_gets_json_escapes() {
        let custom = |re: &str| TransformCfg {
            mask_mode: Some("regex".into()),
            find_regex: Some(re.into()),
            ..mask("", "partial")
        };
        let t = load(vec![custom(r#"name="\w+""#)], None);
        assert_eq!(out(&t, "text/html", 200, br#"<a name="secret99">"#).await.unwrap(), r#"<a ****="****et99">"#);
        let t = load(vec![custom(r"\\home\\\w+")], None);
        assert_eq!(out(&t, "text/plain", 200, br"in \home\jane99.").await.unwrap(), r"in \****\**ne99.");
    }

    #[tokio::test]
    async fn no_value_gets_out_without_valkey_or_key() {
        for mode in ["tokenize", "encrypt"] {
            let t = load(vec![mask("email", mode)], None);
            assert_eq!(out(&t, "text/html", 200, b"<p>jane@example.com</p>").await.unwrap(), "<p>***</p>", "{mode}");
        }
    }

    #[tokio::test]
    async fn encrypted_values_come_back() {
        for mode in ["tokenize", "encrypt"] {
            let t = load(vec![mask("email", mode)], Some(KEY));
            let email = "jane.doe+shop@example.com";
            let page = out(&t, "text/plain", 200, format!("{email} {email}").as_bytes()).await.unwrap();
            let (token, again) = page.split_once(' ').unwrap();
            assert_eq!(token, again, "one token for one value");
            assert!(!page.contains("jane"));
            // Nothing in it that a form or an address would change.
            assert_eq!(encode_query_component(token), token);

            let back = |ct: &'static str, body: String| {
                let t = &t;
                async move { t.detokenize_request(None, ct, body.as_bytes()).await.map(|b| String::from_utf8(b).unwrap()) }
            };
            assert_eq!(
                back("application/x-www-form-urlencoded", format!("a=1&m={token}&b=%20")).await.unwrap(),
                "a=1&m=jane.doe%2Bshop%40example.com&b=%20"
            );
            assert_eq!(
                back("application/json", format!(r#"{{"m":"/u/{token}/edit"}}"#)).await.unwrap(),
                format!(r#"{{"m":"/u/{email}/edit"}}"#)
            );
            assert_eq!(back("application/json", r#"{"m":"none"}"#.into()).await, None);
        }
    }

    #[tokio::test]
    async fn values_are_escaped_where_they_go() {
        let t = load(vec![mask("email", "encrypt")], Some(KEY));
        let token = format!("ENC_{}", aes_encrypt(&aes_key(KEY).unwrap(), b"a\"b\nc").unwrap());
        let json = t.detokenize_request(None, "application/json", format!(r#"["{token}"]"#).as_bytes()).await.unwrap();
        assert_eq!(serde_json::from_slice::<Vec<String>>(&json).unwrap(), ["a\"b\nc"]);
        // Tokens from before the change of the alphabet.
        let old = token.replace('-', "+").replace('_', "/").replacen("ENC/", "ENC_", 1) + "==";
        let text = t.detokenize_request(None, "text/plain", old.as_bytes()).await.unwrap();
        assert_eq!(text, b"a\"b\nc");
    }

    #[tokio::test]
    async fn previews() {
        let run = |r: TransformCfg| async move {
            Transforms::preview(r, "text/html", b"mail jane@example.com").await.map(|b| String::from_utf8(b).unwrap())
        };
        assert_eq!(run(mask("email", "partial")).await.unwrap(), "mail j***@example.com");
        assert!(run(mask("email", "tokenize")).await.unwrap().starts_with("mail TOK_"));
        assert!(run(mask("email", "encrypt")).await.unwrap().starts_with("mail ENC_"));
        // Not with a key that is in use.
        const KEY: &str = "TEST_POLICY_AGENT_PREVIEW_KEY";
        std::env::set_var(KEY, "0123456789abcdef0123456789abcdef");
        let named = TransformCfg { encrypt_key_env: Some(KEY.into()), ..mask("email", "encrypt") };
        let text = run(named).await.unwrap();
        let token = text.strip_prefix("mail ENC_").unwrap();
        assert_eq!(aes_decrypt(&get_aes_key(KEY).unwrap(), token), None);
        assert_eq!(aes_decrypt(&[0; 32], token).unwrap(), b"jane@example.com");
        std::env::remove_var(KEY);
        let bad = TransformCfg { find_regex: Some("(?=x)".into()), ..rule("replace") };
        assert!(run(bad).await.unwrap_err().contains("look-around"));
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
        let t = load(vec![mask("email", "tokenize")], None);
        let body = b"see TOK_deadbeef12345 end";
        assert_eq!(t.detokenize_request(None, "text/plain", body).await, None);
        assert_eq!(t.detokenize_request(None, "application/x-www-form-urlencoded", body).await, None);
    }

    fn query_transforms() -> Transforms {
        let r = TransformCfg {
            detokenize_query: true,
            token_prefix: Some("SSN_".into()),
            ..mask("ssn", "tokenize")
        };
        load(vec![r], None)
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
    async fn the_key_of_the_variable_comes_first() {
        let env_var = "TEST_POLICY_AGENT_FALLBACK_KEY_1";
        std::env::set_var(env_var, "abcdef0123456789abcdef0123456789");
        let own = get_aes_key(env_var).unwrap();
        let t = load(vec![TransformCfg { encrypt_key_env: Some(env_var.into()), ..mask("email", "encrypt") }], Some(KEY));
        std::env::remove_var(env_var);
        let token = out(&t, "text/plain", 200, b"alice@example.com").await.unwrap();
        assert_eq!(aes_decrypt(&own, &token["ENC_".len()..]).unwrap(), b"alice@example.com");
        // What the other key made still resolves.
        let other = format!("ENC_{}", aes_encrypt(&aes_key(KEY).unwrap(), b"bob").unwrap());
        assert_eq!(t.detokenize_request(None, "", other.as_bytes()).await.unwrap(), b"bob");
    }
}
