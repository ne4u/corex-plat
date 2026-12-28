//! CAPTCHA — captcha_ctx.lua port.
//!
//! Two Valkey-backed primitives:
//!   cap:_cv:<token>  — GET; value is the client-binding hash
//!     sha256("{ip}\n{ua}\n{ja4}")[:32] hex. Match → solved user,
//!     challenge rules bypass (`http-request allow` parity — the whole
//!     remaining pipeline is skipped, WAF included).
//!   cap:cid:<token>  — `SET <ctx> EX 120 NX`; ctx JSON
//!     {"i","t","n","r","u"} (+ "m":"pow" for invisible PoW challenges);
//!     the redirect URL carries only ?cid=<token>
//!     (open-redirect hardening: the destination never leaves the server).
//!
//! A failed store yields an empty cid; the challenge page then renders
//! its "Challenge Expired" state — preserving the old failure semantics.

use sha2::{Digest, Sha256};
use tracing::warn;
use xngin_rs::{Request, Verdict};

use crate::config::CaptchaCfg;
use crate::modules::state::ValkeyClient;
use std::sync::Arc;

const CID_TTL_SECS: u64 = 120;

pub struct Captcha {
    challenge_url: String,
    valkey: Option<Arc<ValkeyClient>>,
    /// binding excludes JA4 when the engine-side fingerprint is off.
    ja4_enabled: bool,
}

impl Captcha {
    pub fn load(cfg: &CaptchaCfg, ja4_enabled: bool, shared: Option<Arc<ValkeyClient>>) -> Self {
        Self {
            challenge_url: cfg.challenge_path.clone(),
            valkey: shared
                .or_else(|| ValkeyClient::from_legacy_url(cfg.valkey_url.as_deref().unwrap_or(""))),
            ja4_enabled,
        }
    }

    /// False when no Valkey is configured — challenge actions then still
    /// redirect (cid empty → "Challenge Expired"), matching the Lua
    /// failure path.
    pub fn configured(&self) -> bool {
        self.valkey.is_some()
    }

    /// `captcha_validate_cookie` parity: `_cv` cookie → GET cap:_cv:<t>
    /// → compare stored binding hash vs live sha256(ip\nua\nja4)[:32].
    pub async fn cv_valid(&self, req: &Request) -> bool {
        let Some(token) = cookie(req, "_cv") else {
            return false;
        };
        if token.is_empty() || !self.configured() {
            return false;
        }
        let Some(stored) = self.get(&format!("cap:_cv:{token}")).await else {
            return false;
        };
        stored == self.binding_hash(req)
    }

    /// captcha_validate_cookie's hash — sha256("{ip}\n{ua}\n{ja4}")[:32]
    /// lowercase hex. JA4 empty when the fingerprint module is off
    /// (both sides used "" in that case — Python parity).
    fn binding_hash(&self, req: &Request) -> String {
        let ip = crate::modules::rules::src_ip(req)
            .map(|a| a.to_string())
            .unwrap_or_default();
        let ip = ip.as_str();
        let ua = header_last(req, "user-agent");
        let ja4 = if self.ja4_enabled {
            req.get("ja4").unwrap_or("")
        } else {
            ""
        };
        let input = format!("{ip}\n{ua}\n{ja4}");
        let digest = Sha256::digest(input.as_bytes());
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()[..32]
            .to_string()
    }

    /// `captcha_store_ctx` parity — returns the opaque token ("" on
    /// Valkey failure, like the Lua's txn.captcha_cid_token fallback).
    pub async fn store_ctx(
        &self,
        rule_id: i64,
        rule_type: &str,
        rule_name: &str,
        request_id: &str,
        redirect_url: &str,
        mode: ChallengeMode,
    ) -> String {
        let ctx = ctx_json(rule_id, rule_type, rule_name, request_id, redirect_url, mode);
        let token = random_token();
        let key = format!("cap:cid:{token}");
        let ok = match self.valkey.as_ref() {
            Some(v) => v.set_ex_nx(&key, &ctx, CID_TTL_SECS).await,
            None => false,
        };
        if ok {
            token
        } else {
            warn!("captcha: context store failed — issuing empty cid");
            String::new()
        }
    }

    /// Full challenge flow for a matched rule: solved users get an
    /// allow (pipeline bypass); everyone else gets the cid redirect.
    /// `redirect_to` is the stored `u` — scheme://host/pathq of the
    /// original request. Boxed, as few requests are challenged and the
    /// others should not carry the state for it.
    pub async fn challenge_verdict(
        &self,
        req: &Request,
        rule_id: i64,
        rule_type: &str,
        rule_name: &str,
        url_override: Option<&str>,
    ) -> Challenge {
        self.challenge_verdict_mode(req, rule_id, rule_type, rule_name, url_override, ChallengeMode::Captcha).await
    }

    /// `challenge_verdict` with an explicit page mode; pow stores `"m":"pow"`
    /// in the cid context and the backend renders the invisible PoW page.
    /// Solving either mode mints the same `_cv`, so the exemption is shared.
    pub async fn challenge_verdict_mode(
        &self,
        req: &Request,
        rule_id: i64,
        rule_type: &str,
        rule_name: &str,
        url_override: Option<&str>,
        mode: ChallengeMode,
    ) -> Challenge {
        Box::pin(self.challenge(req, rule_id, rule_type, rule_name, url_override, mode)).await
    }

    async fn challenge(
        &self,
        req: &Request,
        rule_id: i64,
        rule_type: &str,
        rule_name: &str,
        url_override: Option<&str>,
        mode: ChallengeMode,
    ) -> Challenge {
        // A listener that only redirects to HTTPS does not serve the page. The
        // one that the visitor is sent to asks for it.
        if crate::modules::rules::redirected(req) == Some("https") || self.cv_valid(req).await {
            // captcha_cookie_valid → http-request allow parity.
            return Challenge::Solved;
        }
        let redirect_to = return_url(req);
        let request_id = req.get("request-id").unwrap_or("");
        let cid = self
            .store_ctx(rule_id, rule_type, rule_name, request_id, &redirect_to, mode)
            .await;
        // redirect_url override — `rule.redirect_url or CHALLENGE_URL` parity.
        let base = url_override
            .filter(|u| !u.is_empty())
            .unwrap_or(&self.challenge_url);
        let mut v = Verdict {
            action: "redirect".into(),
            status: Some(302),
            location: Some(format!("{base}?cid={cid}")),
            ..Default::default()
        };
        v.vars.push(("challenge".into(), "1".into()));
        v.vars.push(("challenge_source".into(), rule_type.to_string().into()));
        if !rule_name.is_empty() {
            v.vars
                .push(("challenge_source_id".into(), rule_name.to_string().into()));
        }
        Challenge::Verdict(Box::new(v))
    }

    async fn get(&self, key: &str) -> Option<String> {
        self.valkey.as_ref()?.get(key).await
    }
}

pub enum Challenge {
    /// `_cv` cookie validated, or nothing to solve here: this rule is settled.
    Solved,
    /// 302 redirect to the challenge page (carries ?cid=<token>).
    Verdict(Box<Verdict>),
}

/// Which page the backend renders for a cid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChallengeMode {
    /// The configured CAPTCHA provider's widget.
    #[default]
    Captcha,
    /// Invisible proof-of-work (Cap solved headless, auto-submitted).
    Pow,
}

impl ChallengeMode {
    /// Security-rule `action_params.mode`; anything but "pow" is captcha.
    pub fn from_param(v: Option<&str>) -> Self {
        match v {
            Some("pow") => Self::Pow,
            _ => Self::Captcha,
        }
    }
}

/// cid context JSON — captcha mode keeps the original five keys exactly.
fn ctx_json(
    rule_id: i64,
    rule_type: &str,
    rule_name: &str,
    request_id: &str,
    redirect_url: &str,
    mode: ChallengeMode,
) -> String {
    let mut ctx = serde_json::json!({
        "i": rule_id, "t": rule_type, "n": rule_name,
        "r": request_id, "u": redirect_url,
    });
    if mode == ChallengeMode::Pow {
        ctx["m"] = "pow".into();
    }
    ctx.to_string()
}

/// 16 random bytes → 32 lowercase hex chars (/dev/urandom via getrandom
/// semantics — std has no CSPRNG; read the file like the Lua did).
fn random_token() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_err()
    {
        // same non-crypto fallback shape as the Lua math.random path.
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ((seed >> (i % 8 * 8)) as u8) ^ (i as u8).wrapping_mul(31);
        }
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn cookie(req: &Request, name: &str) -> Option<String> {
    let raw = header_last(req, "cookie");
    raw.split(';').map(str::trim).find_map(|c| {
        c.split_once('=')
            .and_then(|(k, v)| (k == name).then(|| v.to_string()))
    })
}

/// The page that a visitor goes back to after the challenge.
fn return_url(req: &Request) -> String {
    let https = crate::modules::rules::visitor_scheme(req) == Some("https");
    format!(
        "{}://{}{}",
        if https { "https" } else { "http" },
        req.get("host").unwrap_or(""),
        req.get("uri").unwrap_or("/")
    )
}

fn header_last<'r>(req: &'r Request, name: &str) -> &'r str {
    crate::modules::rules::header_last(req, name).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctx_json_adds_mode_only_for_pow() {
        let captcha: serde_json::Value =
            serde_json::from_str(&ctx_json(7, "security", "r", "rid", "https://h/p", ChallengeMode::Captcha)).unwrap();
        assert_eq!(captcha.as_object().unwrap().len(), 5);
        assert!(captcha.get("m").is_none());
        let pow: serde_json::Value =
            serde_json::from_str(&ctx_json(7, "security", "r", "rid", "https://h/p", ChallengeMode::Pow)).unwrap();
        assert_eq!(pow["m"], "pow");
        assert_eq!(pow["i"], 7);
    }

    #[test]
    fn visitors_go_back_to_the_scheme_that_they_see() {
        use xngin_rs::Value;
        for (connection, visitor, expected) in [
            // A load balancer ended TLS, or connects with TLS of its own.
            ("http", Some("https"), "https"),
            ("https", Some("http"), "http"),
            // An angie.conf from before the variable.
            ("https", None, "https"),
            ("http", Some(""), "http"),
        ] {
            let mut fields = vec![
                ("scheme", Value::Str(connection.into())),
                ("host", Value::Str("site.test".into())),
                ("uri", Value::Str("/a?b=1".into())),
            ];
            if let Some(scheme) = visitor {
                fields.push((
                    "vars",
                    Value::Kvl(vec![("visitor_scheme".into(), Value::Str(scheme.into()))]),
                ));
            }
            let req = Request {
                msg: "http-request".into(),
                fields: fields.into_iter().collect(),
                headers: Default::default(),
                body: Vec::new(),
                async_mode: false,
                full_body: false,
                body_truncated: false,
                headers_truncated: false,
            };
            assert_eq!(return_url(&req), format!("{expected}://site.test/a?b=1"), "{visitor:?}");
        }
    }

    #[test]
    fn mode_from_param() {
        assert_eq!(ChallengeMode::from_param(Some("pow")), ChallengeMode::Pow);
        assert_eq!(ChallengeMode::from_param(Some("captcha")), ChallengeMode::Captcha);
        assert_eq!(ChallengeMode::from_param(Some("POW")), ChallengeMode::Captcha);
        assert_eq!(ChallengeMode::from_param(None), ChallengeMode::Captcha);
    }
}
