//! PolicyAgent — the unified decision pipeline behind one XNAP socket.
//!
//! Ordering mirrors the HAProxy request pipeline it replaces:
//!   bans (stick-table equivalents) → rate limits → security rules
//!   → api-armor → WAF (coraza profile) → risk score → allow
//! Skip actions set the same stage gates today's txn.sec.* vars did.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tracing::debug;
use xngin_rs::{AgentHandler, Request, Verdict};

use crate::config::PolicyBundle;
use crate::modules::armor::{Armor, ArmorData};
use crate::modules::captcha::{Captcha, Challenge};
use std::sync::Mutex;

use xngin_rs::server::ControlSender;

use crate::modules::bans::BanTables;
use crate::modules::events::{Action as EvAction, EventLog};
use crate::modules::geoip::GeoIp;
use crate::modules::lists::Lists;
use crate::modules::page_protect::PageProtect;
use crate::modules::ratelimit::{RateDecision, RateLimiter};
use crate::modules::rules::{RuleEngine, RuleHit};
use crate::modules::transforms::{self, Transforms};
use crate::modules::waf::Waf;

/// HAProxy `http-request tarpit` held the request for `timeout tarpit`
/// (falling back to the generated 5s `timeout connect`) before denying.
/// XNAP verdicts carry no delay field, but handle() is async per stream:
/// sleeping holds only this request open while other streams continue.
const TARPIT_DELAY: Duration = Duration::from_secs(5);

async fn tarpit_delay_if(action: &str) {
    if action == "tarpit" {
        tokio::time::sleep(TARPIT_DELAY).await;
    }
}

pub struct PolicyAgent {
    bundle: RwLock<Arc<RuntimeBundle>>,
    pub events: EventLog,
    pub bans: BanTables,
    pub limits: RateLimiter,
    /// Live CONTROL channels — one per engine conn (several workers).
    /// Bans in the engine's shared zone need one successful push; extra
    /// sends are idempotent, dead senders get pruned on send.
    pushers: Mutex<Vec<ControlSender>>,
    /// Active-check state — agent-owned so reloads don't flap servers.
    pub(crate) health: Arc<crate::modules::prober::HealthRegistry>,
}

/// Everything derived from one PolicyBundle — swapped atomically on
/// reload so in-flight requests finish on a consistent snapshot.
pub(crate) struct RuntimeBundle {
    pub(crate) raw: Arc<PolicyBundle>,
    pub(crate) waf: Waf,
    pub(crate) lists: Lists,
    pub(crate) geoip: GeoIp,
    pub(crate) armor: Armor,
    pub(crate) captcha: Captcha,
    pub(crate) transforms: Transforms,
    pub(crate) page_protect: PageProtect,
    pub(crate) prober_handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl PolicyAgent {
    pub fn new(bundle: PolicyBundle, events_path: Option<&str>) -> anyhow::Result<Self> {
        let health = Arc::new(crate::modules::prober::HealthRegistry::default());
        let rt = Arc::new(RuntimeBundle {
            waf: Waf::load(&bundle)?,
            lists: Lists::load(&bundle),
            geoip: GeoIp::load(&bundle.geoip_dbs),
            armor: Armor::load(&bundle.api_armor),
            captcha: Captcha::load(&bundle.captcha, bundle.captcha.ja4_enabled),
            transforms: Transforms::load(&bundle.resp_transform),
            page_protect: PageProtect::load(bundle.page_protect.clone()),
            prober_handles: Mutex::new(crate::modules::prober::spawn(
                &bundle.health_checks,
                health.clone(),
            )),
            raw: Arc::new(bundle),
        });
        Ok(Self {
            bundle: RwLock::new(rt),
            events: EventLog::open(events_path),
            bans: BanTables::default(),
            limits: RateLimiter::default(),
            pushers: Mutex::new(Vec::new()),
            health,
        })
    }

    /// Push a CONTROL ban to every live engine conn — prunes senders
    /// whose conns died (shared ban zone makes double-pushes harmless).
    fn push_control(&self, op: &str, fields: &[(&str, xngin_rs::Value)]) {
        self.pushers
            .lock()
            .unwrap()
            .retain(|s| s.send(op, fields));
    }

    /// Agent-side + engine-side ban (CONTROL ban-ip/ban-ja4).
    pub fn ban_ip(&self, ip: std::net::IpAddr, ttl: Duration) {
        self.bans.ban_ip(ip, ttl);
        self.push_control(
            "ban-ip",
            &[
                ("ip", xngin_rs::Value::Str(ip.to_string())),
                ("ttl", xngin_rs::Value::Uint(ttl.as_secs().min(86400))),
            ],
        );
    }

    pub fn ban_ja4(&self, fp: &str, ttl: Duration) {
        self.bans.ban_ja4(fp, ttl);
        self.push_control(
            "ban-ja4",
            &[
                ("ja4", xngin_rs::Value::Str(fp.to_string())),
                ("ttl", xngin_rs::Value::Uint(ttl.as_secs().min(86400))),
            ],
        );
    }

    /// Current bundle snapshot — the debug API reads agent state through
    /// the same Arc in-flight requests use.
    pub(crate) fn snapshot(&self) -> Arc<RuntimeBundle> {
        self.bundle.read().unwrap().clone()
    }

    /// Swap in a new bundle (SIGHUP / apply) — old snapshot stays alive
    /// until in-flight requests drop it.
    pub fn reload(&self, bundle: PolicyBundle) -> anyhow::Result<()> {
        let rt = Arc::new(RuntimeBundle {
            waf: Waf::load(&bundle)?,
            lists: Lists::load(&bundle),
            geoip: GeoIp::load(&bundle.geoip_dbs),
            armor: Armor::load(&bundle.api_armor),
            captcha: Captcha::load(&bundle.captcha, bundle.captcha.ja4_enabled),
            transforms: Transforms::load(&bundle.resp_transform),
            page_protect: PageProtect::load(bundle.page_protect.clone()),
            prober_handles: Mutex::new(crate::modules::prober::spawn(
                &bundle.health_checks,
                self.health.clone(),
            )),
            raw: Arc::new(bundle),
        });
        let old = std::mem::replace(&mut *self.bundle.write().unwrap(), rt);
        for h in old.prober_handles.lock().unwrap().iter() {
            h.abort(); // JoinHandle drop detaches — explicit abort required
        }
        self.events.reopen();
        Ok(())
    }

    fn listener_id(req: &Request) -> Option<i64> {
        var_of(req, "listener_id")?.parse().ok()
    }

    /// Resolve a rate-limit tracking key — `_rate_key_track_expr`
    /// parity. Unknown keys fall back to src like the old emit did.
    /// On `http-response` streams, header keys read `req-headers`
    /// (the request headers), not the response headers.
    fn rate_key(cfg: &crate::config::RateLimitCfg, req: &Request, rt: &RuntimeBundle) -> String {
        match cfg.rate_key.as_str() {
            "user_id" => req_header(req, cfg.rate_header.as_deref().unwrap_or("X-User-ID"))
                .unwrap_or_default(),
            "header" | "api_key" => req_header(req, cfg.rate_header.as_deref().unwrap_or("X-API-Key"))
                .unwrap_or_default(),
            "path" => req
                .get("uri")
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .to_string(),
            "asn" => req
                .get_ip("src-ip")
                .and_then(|ip| rt.geoip.asn_number(&ip))
                .map(|a| a.to_string())
                .unwrap_or_else(|| crate::modules::rules::src_ip(req).map(|a| a.to_string()).unwrap_or_default()),
            "ja4" => req.get("ja4").unwrap_or("").to_string(),
            // graphql_operation + unknowns: src fallback (graphql op
            // extraction lands with the api-armor stage).
            _ => crate::modules::rules::src_ip(req).map(|a| a.to_string()).unwrap_or_default(),
        }
    }

    /// Same resolution for a `WafRateCfg` (rate_key + rate_header).
    fn waf_rate_key(key: &str, header: Option<&str>, req: &Request, rt: &RuntimeBundle) -> String {
        match key {
            "user_id" => req_header(req, header.unwrap_or("X-User-ID")).unwrap_or_default(),
            "header" | "api_key" => req_header(req, header.unwrap_or("X-API-Key")).unwrap_or_default(),
            "path" => req
                .get("uri")
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .to_string(),
            "asn" => req
                .get_ip("src-ip")
                .and_then(|ip| rt.geoip.asn_number(&ip))
                .map(|a| a.to_string())
                .unwrap_or_else(|| crate::modules::rules::src_ip(req).map(|a| a.to_string()).unwrap_or_default()),
            "ja4" => req.get("ja4").unwrap_or("").to_string(),
            _ => crate::modules::rules::src_ip(req).map(|a| a.to_string()).unwrap_or_default(),
        }
    }
}

#[async_trait]
impl AgentHandler for PolicyAgent {
    /// Engine conn came up (AGENT_HELLO flushed) — register the CONTROL
    /// channel and replay the live ban table so a restarted worker
    /// relearns it (CONTROL pushes are engine-local state).
    fn on_connect(&self, ctl: &ControlSender) {
        let (ips, ja4s) = self.bans.active_entries();
        for (ip, ttl) in &ips {
            ctl.ban_ip(&ip.to_string(), *ttl);
        }
        for (fp, ttl) in &ja4s {
            ctl.ban_ja4(fp, *ttl);
        }
        self.pushers.lock().unwrap().push(ctl.clone());
    }

    /// Fast denies at NOTIFY time — the engine stops streaming the body
    /// as soon as this returns a verdict. WAF phase-1 (protocol/header
    /// rules) can also answer here, cutting phase-2 body inspection short.
    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        let uid = self.events.uids.for_request(req);
        if req.body_truncated {
            return Some(tag_edge(Verdict::deny(403, "policy: body truncated"), &uid));
        }
        if let Some(ip) = req.get_ip("src-ip") {
            if self.bans.is_banned_ip(&ip) {
                return Some(tag_edge(Verdict::deny(403, "policy: banned ip"), &uid));
            }
        }
        if let Some(fp) = req.get("ja4") {
            if !fp.is_empty() && self.bans.is_banned_ja4(fp) {
                return Some(tag_edge(Verdict::deny(403, "policy: banned ja4"), &uid));
            }
        }
        self.bundle.read().unwrap().waf.early(req).map(|v| tag_edge(v, &uid))
    }

    async fn handle(&self, req: &Request) -> Verdict {
        // Minted once per request-id — the same uid rides every verdict
        // ($xngin_unique_id → JSON log) and every event line, so the
        // Vector decode fields join access logs to WAF events.
        let uid = self.events.uids.for_request(req);
        // Response streams run a different pipeline: no request-stage
        // modules, just response-phase rules, WAF phases 3+4, then
        // response transforms on the held body.
        if req.msg == "http-response" {
            let mut v = self.handle_response(req).await;
            crate::modules::error_pages::apply(
                &self.bundle.read().unwrap().raw.error_pages,
                req,
                &mut v,
                &uid,
            );
            return tag_edge(v, &uid);
        }

        let mut v = self.decide_request(req).await;
        // Mask detokenization rides `req-body`/`req-args` on allows
        // only — a deny never reaches upstream. WAF scanned the
        // pre-detok values, same as the SPOE-vs-filter ordering in
        // the old stack.
        if v.action == "allow" {
            let rt = self.bundle.read().unwrap().clone();
            if !v.body_stream && !req.body.is_empty() && rt.transforms.has_mask_rules() {
                if let Some(b) = rt
                    .transforms
                    .detokenize_request(transforms::backend_id(req), &req.body)
                    .await
                {
                    v.req_body = Some(b);
                }
            }
            // detokenize_query — the rebuilt args ride `req-args`
            // (HAProxy `http-request set-query %[var(txn.detok_query)]`
            // parity); the module applies it at verdict time.
            if let Some((_, args)) = req.get("uri").and_then(|u| u.split_once('?')) {
                if let Some(a) = rt
                    .transforms
                    .detokenize_query(transforms::backend_id(req), args)
                    .await
                {
                    v.req_args = Some(a);
                }
            }
        }
        // errorfile parity — a deny of status N renders the listener's
        // N-page (or the "*" global page) into the verdict body.
        crate::modules::error_pages::apply(
            &self.bundle.read().unwrap().raw.error_pages,
            req,
            &mut v,
            &uid,
        );
        tag_edge(v, &uid)
    }


}

/// `$xngin_unique_id` rides every verdict so the JSON log's `unique_id`
/// field populates (the Vector remap splits it back out). Non-allow
/// verdicts get marked edge-generated so the `status_source` field
/// distinguishes policy denies/redirects from upstream statuses
/// (HAProxy `txn.status_source` "haproxy" parity).
fn tag_edge(mut v: Verdict, uid: &str) -> Verdict {
    v.vars.push(("unique_id".into(), uid.into()));
    if v.action != "allow" && !v.vars.iter().any(|(k, _)| k == "status_source") {
        v.vars.push(("status_source".into(), "edge".into()));
    }
    v
}

impl PolicyAgent {
    async fn decide_request(&self, req: &Request) -> Verdict {

        let rt = self.bundle.read().unwrap().clone();
        let bundle = &rt.raw;
        let listener = Self::listener_id(req);
        let mut skip_ratelimit = false;
        let mut skip_waf = false;

        // 1. ban tables (early_verdict may have caught this already on
        //    the fast path — re-check so handle() is self-contained).
        if let Some(ip) = req.get_ip("src-ip") {
            if self.bans.is_banned_ip(&ip) {
                self.events.record(req, "bans", EvAction::Deny(403), json!({"msg": "banned ip"}));
                return Verdict::deny(403, "policy: banned ip");
            }
        }

        // 1.1 Page Protect early intercepts — old emit order was block
        //    deny → is_pp_hasher → is_csp_report → is_beacon_path, all
        //    ending in allow (nginx owns the 204/script responses; the
        //    hasher silently bypasses every security stage).
        if let Some(vars) = rt.page_protect.on_request(req) {
            let mut v = Verdict::allow();
            v.vars.extend(vars);
            return v;
        }

        // 1.2 cxid generation + beacon-trust lookup — `uuid` ran per
        //    request before use_backend, so every later verdict (deny
        //    included) carries `$xngin_cxid`.
        let beacon_trusted = rt.page_protect.is_trusted(req);
        let mut pp_vars = Vec::new();
        rt.page_protect.annotate(req, &mut pp_vars);

        // 1.5 API Armor — the listener-scoped parse ran BEFORE security
        //    rules in the old emit: its fields resolve for rule
        //    expressions, and its denies (schema 400 / auth 401 /
        //        anomaly 403) fire before rule evaluation.
        let listener_opted = var_of(req, "api_armor").is_some_and(|v| v == "1" || v == "true");
        let mut claim_headers: Vec<(String, String)> = Vec::new();
        let armor_data: Option<ArmorData> = if rt.armor.gated(req, listener_opted) {
            if rt.armor.body_oversize(req) {
                self.events.record(req, "armor", EvAction::Deny(413), json!({"msg": "body over api_armor_max_body_bytes"}));
                let mut v = Verdict::deny(413, "policy: request body too large");
                // Oversized body — not parsed, so the fp logs query params only.
                v.vars.push(("req_fp".into(), crate::modules::armor::fingerprint::compute(req, false).partial));
                return v;
            }
            let data = rt.armor.analyze(req, listener);
            // profiling.log emit before deny checks (write_profiling_log
            // ran inside the parse action regardless of ACL outcome).
            rt.armor.write_profiling_line(req, &data, listener);
            // req_fp → `$xngin_req_fp` on the early deny verdicts below —
            // the ones that return before attach_risk exists.
            if !data.schema_valid {
                self.events.record(req, "armor", EvAction::Deny(400),
                    json!({"msg": format!("schema: {}", data.schema_errors)}));
                let mut v = Verdict::deny(400, "policy: api schema validation failed");
                v.vars.push(("req_fp".into(), data.fp.partial.clone()));
                return v;
            }
            if data.policy_matched && !data.auth_valid {
                match data.on_failure.as_str() {
                    "challenge" => {
                        self.events.record(req, "armor", EvAction::Challenge,
                            json!({"msg": format!("auth: {}", data.auth_error)}));
                        match rt
                            .captcha
                            .challenge_verdict(req, data.policy_id, "api_armor_auth",
                                &data.policy_name, None)
                            .await
                        {
                            Challenge::Solved => {
                                let mut v = Verdict::allow();
                                v.vars.push(("policy_agent".into(), "1".into()));
                                v.vars.push(("req_fp".into(), data.fp.partial.clone()));
                                return v;
                            }
                            Challenge::Verdict(mut v) => {
                                v.vars.push(("req_fp".into(), data.fp.partial.clone()));
                                return v;
                            }
                        }
                    }
                    "log_only" => {} // vars only — backend/rules see auth_valid=false
                    _ => {
                        self.events.record(req, "armor", EvAction::Deny(401),
                            json!({"msg": format!("auth: {}", data.auth_error)}));
                        let mut v = Verdict::deny(401, &format!("policy: auth failed — {}", data.auth_error));
                        v.vars.push(("req_fp".into(), data.fp.partial.clone()));
                        return v;
                    }
                }
            }
            if data.profile_anomaly {
                self.events.record(req, "armor", EvAction::Deny(403), json!({"msg": "profile anomaly"}));
                let mut v = Verdict::deny(403, "policy: api profile anomaly");
                v.vars.push(("req_fp".into(), data.fp.partial.clone()));
                return v;
            }
            // jwt_claim_headers — claims → upstream request headers.
            if data.policy_matched {
                if let Some(p) = rt.raw.api_armor.auth_policies.iter().find(|p| {
                    p.enabled && listener.is_some_and(|lid| p.listener_ids.contains(&lid))
                }) {
                    for ch in &p.jwt_claim_headers {
                        let claim = ch.get("claim").and_then(|v| v.as_str()).unwrap_or("");
                        let hdr = ch.get("header").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(v) = data.claims.get(claim) {
                            if !hdr.is_empty() {
                                claim_headers.push((
                                    hdr.to_string(),
                                    v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()),
                                ));
                            }
                        }
                    }
                }
            }
            Some(data)
        } else if rt.raw.api_armor.req_fp_enabled || rt.raw.api_armor.enabled {
            // req_fp parity — fingerprint subfields populate for rules
            // even without the api_armor gate (independent feature flag).
            // is_req_fp_body_oversize parity: bodies over the cap skip
            // param extraction; enforce_max_body upgrades that to a 413.
            use crate::modules::armor::fingerprint as fp;
            let cfg = &rt.raw.req_fp;
            let body_len = req
                .get("body-len")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(req.body.len() as u64);
            let oversize = cfg.max_body_bytes > 0 && body_len > cfg.max_body_bytes;
            if oversize && cfg.enforce_max_body && fp::is_fp_body(req) {
                self.events.record(req, "req_fp", EvAction::Deny(413), json!({"msg": "body over req_fp_max_body_bytes"}));
                let mut v = Verdict::deny(413, "policy: request body too large");
                v.vars.push(("req_fp".into(), fp::compute(req, false).partial));
                return v;
            }
            Some(ArmorData::fp_only(fp::compute(req, cfg.parse_body && !oversize)))
        } else {
            None
        };

        // 1.6 risk scoring — HAProxy order: geo/req_fp/armor → risk →
        //    security rules (rules can reference risk.*; risk rules
        //    read armor-derived fields).
        let mut ctx = crate::modules::rules::RuleCtx {
            lists: &rt.lists,
            geoip: &rt.geoip,
            armor: armor_data.as_ref(),
            risk: None,
            beacon_trusted,
        };
        let risk_outcome = if rt.raw.risk.enabled {
            Some(crate::modules::risk::compute(req, &ctx, &rt.raw.risk, listener))
        } else {
            None
        };
        ctx.risk = risk_outcome.as_ref();
        // txn.risk.* were visible to the log line even on denies — every
        // post-risk verdict carries them; cxid rides along from 1.2.
        let attach_risk = |mut v: Verdict| {
            v.vars.extend(pp_vars.iter().cloned());
            if beacon_trusted {
                v.vars.push(("beacon_trusted".into(), "1".into()));
            }
            if let Some(r) = &risk_outcome {
                v.vars.extend(r.verdict_vars(&rt.raw.risk));
            }
            // req_fp → `$xngin_req_fp` log field. Emitted at request
            // phase — the fingerprint carries no response data, so the
            // response-phase recompute was dropped with it.
            if let Some(a) = &armor_data {
                v.vars.push(("req_fp".into(), a.fp.partial.clone()));
            }
            // Echo routing vars back so the engine's `$xngin_listener_name`
            // / `$xngin_backend_id` log fields resolve (request-side
            // `xngin_var` values only travel agent-ward).
            for k in ["listener_name", "listener_id", "backend_id"] {
                if let Some(val) = var_of(req, k) {
                    v.vars.push((k.into(), val.into()));
                }
            }
            v
        };

        // 2. security rules (first-match-wins, priority order) — emitted
        //    before rate limits today, so skip_* flags gate stage 3.
        match RuleEngine::evaluate(&bundle.security_rules, listener, req, &ctx) {
            Some((rule, hit)) => {
                let record = |module: &str, action: EvAction, detail: serde_json::Value| {
                    if rule.log {
                        self.events.record(req, module, action, detail);
                    }
                };
                // no_log suppresses the entire engine-side request line —
                // carried to the log pipeline as a verdict var.
                let with_no_log = |mut v: Verdict| {
                    if rule.no_log {
                        v.vars.push(("no_log".into(), "1".into()));
                    }
                    v
                };
                match hit {
                    RuleHit::Block(status, name) => {
                        record("rules", EvAction::Deny(status), json!({"msg": name}));
                        let mut v = Verdict::deny(status as i32, &format!("policy: rule {name}"));
                        v.vars.push(("rule".into(), name));
                        return attach_risk(with_no_log(v));
                    }
                    RuleHit::Redirect(url, code) => {
                        record("rules", EvAction::Redirect, json!({"msg": url.clone()}));
                        return attach_risk(with_no_log(Verdict {
                            action: "redirect".into(),
                            status: Some(code as i32),
                            location: Some(url),
                            ..Default::default()
                        }));
                    }
                    RuleHit::CustomResponse(status, ct, body) => {
                        record("rules", EvAction::Deny(status), json!({"msg": "custom response"}));
                        return attach_risk(with_no_log(Verdict {
                            action: "deny".into(),
                            status: Some(status as i32),
                            content_type: Some(ct),
                            body: Some(body.into_bytes()),
                            ..Default::default()
                        }));
                    }
                    RuleHit::Challenge => {
                        record("rules", EvAction::Challenge, json!({"msg": "challenge"}));
                        // rule.redirect_url backs both redirect+challenge.
                        let url_override = rule
                            .action_params
                            .get("url")
                            .and_then(|v| v.as_str());
                        match rt
                            .captcha
                            .challenge_verdict(req, rule.id, "security", &rule.name, url_override)
                            .await
                        {
                            Challenge::Solved => {
                                return attach_risk(with_no_log(Verdict::allow()));
                            }
                            Challenge::Verdict(v) => {
                                return attach_risk(with_no_log(v));
                            }
                        }
                    }
                    RuleHit::Allow => {
                        record("rules", EvAction::Allow, json!({"msg": "allow"}));
                        return attach_risk(with_no_log(Verdict::allow()));
                    }
                    RuleHit::Skip { ratelimit, waf, all } => {
                        if all {
                            record("rules", EvAction::Allow, json!({"msg": "skip_all"}));
                            return attach_risk(with_no_log(Verdict::allow()));
                        }
                        skip_ratelimit |= ratelimit;
                        skip_waf |= waf;
                    }
                }
            }
            None => {}
        }

        // 3. rate limits — sliding-window parity for stick-table
        //    counters. Deny checks run in priority order; `allow`
        //    exempts from ALL remaining limits (breaks the loop).
        if !skip_ratelimit {
            'rl: for cfg in &bundle.rate_limits {
                if !rl_in_scope(cfg, listener, req) {
                    continue;
                }
                let key = Self::rate_key(cfg, req, &rt);
                // Post-trip ban check (sc_get_gpc0(2) gt 0 parity).
                if self.bans.is_banned_key(&format!("rlb:{key}")) {
                    let status = cfg.response_code.unwrap_or(429);
                    if cfg.log {
                        self.events.record(req, "ratelimit", EvAction::Deny(status),
                            json!({"msg": format!("rate limit '{}' ban", cfg.name)}));
                    }
                    let mut v = Verdict::deny(status as i32, &format!("policy: rate limit {}", cfg.name));
                    if cfg.no_log {
                        v.vars.push(("no_log".into(), "1".into()));
                    }
                    tarpit_delay_if(&cfg.action).await;
                    return attach_risk(v);
                }

                match cfg.limit_type {
                    crate::config::LimitType::Basic | crate::config::LimitType::Advanced => {
                        if cfg.limit_type == crate::config::LimitType::Advanced {
                            if let Some(ast) = &cfg.expression_ast {
                                if !crate::modules::rules::eval_ast(ast, req, &ctx, false) {
                                    continue;
                                }
                            }
                        }
                        match self.limits.check(
                            &cfg.name,
                            &key,
                            cfg.window_secs,
                            cfg.events.saturating_add(cfg.burst),
                        ) {
                            RateDecision::Pass => continue,
                            RateDecision::Trip { retry_after_secs } => {
                                match cfg.action.as_str() {
                                    "allow" => break 'rl, // exemption — skip remaining limits
                                    "log" => {
                                        self.events.record(req, "ratelimit", EvAction::Allow,
                                            json!({"msg": format!("rate limit '{}' tripped (log)", cfg.name)}));
                                        continue;
                                    }
                                    "challenge" => {
                                        if cfg.log {
                                            self.events.record(req, "ratelimit", EvAction::Challenge,
                                                json!({"msg": format!("rate limit '{}' challenge", cfg.name)}));
                                        }
                                        match rt
                                            .captcha
                                            .challenge_verdict(req, cfg.id, "rate_limit", &cfg.name, None)
                                            .await
                                        {
                                            Challenge::Solved => return attach_risk(Verdict::allow()),
                                            Challenge::Verdict(mut v) => {
                                                if cfg.no_log {
                                                    v.vars.push(("no_log".into(), "1".into()));
                                                }
                                                if cfg.duration_secs > 0 {
                                                    self.bans.ban_key(format!("rlb:{key}"),
                                                        Duration::from_secs(cfg.duration_secs));
                                                }
                                                return attach_risk(v);
                                            }
                                        }
                                    }
                                    _ => {
                                        // block | tarpit — both deny and apply
                                        // the post-trip ban; tarpit first holds
                                        // this stream open for TARPIT_DELAY.
                                        let status = cfg.response_code.unwrap_or(429);
                                        if cfg.duration_secs > 0 || cfg.action == "tarpit" {
                                            self.bans.ban_key(format!("rlb:{key}"),
                                                Duration::from_secs(cfg.duration_secs.max(1)));
                                        }
                                        if cfg.log {
                                            self.events.record(req, "ratelimit",
                                                EvAction::Deny(status),
                                                json!({"msg": format!("rate limit '{}' tripped", cfg.name)}));
                                        }
                                        let mut v = Verdict::deny(status as i32,
                                            &format!("policy: rate limit {}", cfg.name));
                                        v.vars.push(("rate_limit_window".into(), cfg.window_secs.to_string()));
                                        v.vars.push(("rate_limit_duration".into(), retry_after_secs.to_string()));
                                        if cfg.no_log {
                                            v.vars.push(("no_log".into(), "1".into()));
                                        }
                                        tarpit_delay_if(&cfg.action).await;
                                        return attach_risk(v);
                                    }
                                }
                            }
                        }
                    }
                    crate::config::LimitType::ResponseCode => {
                        // Counter is fed on http-response; deny here
                        // when the window rate already exceeds.
                        if let Some(retry) = self.limits.is_tripped(
                            crate::modules::ratelimit::Ns::RespCode,
                            &cfg.name, &key, cfg.window_secs,
                            cfg.events.saturating_add(cfg.burst),
                        ) {
                            let status = cfg.response_code.unwrap_or(429);
                            if cfg.duration_secs > 0 {
                                self.bans.ban_key(format!("rlb:{key}"),
                                    Duration::from_secs(cfg.duration_secs));
                            }
                            if cfg.log {
                                self.events.record(req, "ratelimit", EvAction::Deny(status),
                                    json!({"msg": format!("response-code rate limit '{}' tripped", cfg.name)}));
                            }
                            let mut v = Verdict::deny(status as i32,
                                &format!("policy: rate limit {}", cfg.name));
                            v.vars.push(("rate_limit_window".into(), cfg.window_secs.to_string()));
                            v.vars.push(("rate_limit_duration".into(), retry.to_string()));
                            if cfg.no_log {
                                v.vars.push(("no_log".into(), "1".into()));
                            }
                            tarpit_delay_if(&cfg.action).await;
                            return attach_risk(v);
                        }
                    }
                    crate::config::LimitType::Waf => {
                        // Checked post-WAF (see check_waf_rate_limits) —
                        // the counter is fed by WAF denies and the deny
                        // line only ran inside the !skip_waf block.
                    }
                }
            }
        }

        // 4. API Armor — phase 2 (reused crates, schema/profile lookup).

        // 5. WAF — per-listener profile via waf_profile var. An allow
        //    verdict still carries score/rules vars we forward to the
        //    engine's log line ($xngin_waf_* parity). WAF-deny outcomes
        //    feed the `waf`-type rate-limit and profile rate counters
        //    (sc-inc-gpc0/gpc1-on-coraza.action=deny parity).
        if !skip_waf {
            let v = rt.waf.evaluate(req);
            if v.action != "allow" {
                let rules = v
                    .vars
                    .iter()
                    .find(|(k, _)| k == "waf_rules")
                    .map(|(_, r)| r.clone())
                    .unwrap_or_default();
                self.events.record(
                    req,
                    "waf",
                    EvAction::Deny(v.status.unwrap_or(403) as u16),
                    json!({"msg": v.reason.clone().unwrap_or_else(|| "waf intervention".into()),
                           "rule_id": rules.split(',').next().unwrap_or(""),
                           "matched_rules": rules}),
                );
                self.count_waf_deny(req, &rt, listener);
                return attach_risk(v);
            }
            // WAF allowed — but a waf-type rate limit may still deny
            // (its counter only trips on past denies).
            if let Some(v) = self.check_waf_rate_limits(req, &rt, listener).await {
                return attach_risk(v);
            }
            // Carry WAF vars/score through on allow — the final verdict
            // below merges them so $xngin_waf_rules/score stay visible.
            let mut out = v;
            out.vars.push(("policy_agent".into(), "1".into()));
            out.set_headers.extend(claim_headers);
            debug!("allow: {}", req.get("uri").unwrap_or(""));
            return attach_risk(out);
        }

        // 6. risk scoring → surfaced as a var (risk_score.lua parity).
        //    phase 2: port risk_rules_data.lua evaluation.
        let mut v = Verdict::allow();
        v.vars.push(("policy_agent".into(), "1".into()));
        v.set_headers.extend(claim_headers);
        debug!("allow: {}", req.get("uri").unwrap_or(""));
        attach_risk(v)
    }
    /// Feed `waf`-type rate-limit and per-profile WafRule-rate counters
    /// on a WAF deny (sc-inc-gpc0/gpc1 `if coraza.action=deny` parity).
    fn count_waf_deny(&self, req: &Request, rt: &RuntimeBundle, listener: Option<i64>) {
        for cfg in &rt.raw.rate_limits {
            if cfg.limit_type != crate::config::LimitType::Waf || !rl_in_scope(cfg, listener, req) {
                continue;
            }
            let key = Self::rate_key(cfg, req, rt);
            self.limits
                .hit(crate::modules::ratelimit::Ns::WafEvents, &cfg.name, &key, cfg.waf_window_secs);
        }
        // Per-profile WafRule rate limit (gpc1 parity) — counter lives
        // under the profile name the engine selected.
        if let Some(profile) = var_of(req, "waf_profile").map(str::to_string).or_else(|| rt.waf.default_profile()) {
            if let Some(wr) = rt
                .raw
                .waf_profiles
                .get(&profile)
                .and_then(|p| p.rate_limit.as_ref())
            {
                let key = Self::waf_rate_key(&wr.key, wr.header.as_deref(), req, rt);
                self.limits.hit(
                    crate::modules::ratelimit::Ns::WafEvents,
                    &format!("profile:{profile}"),
                    &key,
                    wr.window_secs,
                );
            }
        }
    }

    /// Post-WAF deny checks: `waf` rate limits + the profile's
    /// WafRule rate. Fires on WAF-allowed requests too — the old
    /// `deny if { sc_gpc0_rate gt threshold }` line ran unconditionally
    /// inside the !skip_waf block.
    async fn check_waf_rate_limits(&self, req: &Request, rt: &RuntimeBundle, listener: Option<i64>) -> Option<Verdict> {
        for cfg in &rt.raw.rate_limits {
            if cfg.limit_type != crate::config::LimitType::Waf || !rl_in_scope(cfg, listener, req) {
                continue;
            }
            let key = Self::rate_key(cfg, req, rt);
            if self
                .limits
                .is_tripped(
                    crate::modules::ratelimit::Ns::WafEvents,
                    &cfg.name, &key, cfg.waf_window_secs, cfg.waf_event_threshold,
                )
                .is_some()
            {
                if cfg.waf_block_secs > 0 {
                    self.bans
                        .ban_key(format!("rlb:{key}"), Duration::from_secs(cfg.waf_block_secs));
                }
                if cfg.log {
                    self.events.record(req, "ratelimit", EvAction::Deny(403),
                        json!({"msg": format!("waf-event rate limit '{}' tripped", cfg.name)}));
                }
                let mut v = Verdict::deny(403, &format!("policy: waf rate limit {}", cfg.name));
                if cfg.no_log {
                    v.vars.push(("no_log".into(), "1".into()));
                }
                tarpit_delay_if(&cfg.action).await;
                return Some(v);
            }
        }
        // Profile-level WafRule rate (deny_status 429 when
        // rate_action=block, else 403 — the old emit's quirk).
        if let Some(profile) = var_of(req, "waf_profile").map(str::to_string).or_else(|| rt.waf.default_profile()) {
            if let Some(wr) = rt
                .raw
                .waf_profiles
                .get(&profile)
                .and_then(|p| p.rate_limit.as_ref())
            {
                let key = Self::waf_rate_key(&wr.key, wr.header.as_deref(), req, rt);
                if self
                    .limits
                    .is_tripped(
                        crate::modules::ratelimit::Ns::WafEvents,
                        &format!("profile:{profile}"),
                        &key,
                        wr.window_secs,
                        wr.events,
                    )
                    .is_some()
                {
                    if wr.duration_secs > 0 {
                        self.bans
                            .ban_key(format!("rlb:{key}"), Duration::from_secs(wr.duration_secs));
                    }
                    if wr.action == "challenge" {
                        match rt
                            .captcha
                            .challenge_verdict(req, 0, "waf_rate", &profile, None)
                            .await
                        {
                            Challenge::Solved => return Some(Verdict::allow()),
                            Challenge::Verdict(v) => return Some(v),
                        }
                    }
                    let status: i32 = if wr.action == "block" { 429 } else { 403 };
                    self.events.record(req, "ratelimit", EvAction::Deny(status as u16),
                        json!({"msg": format!("waf rule rate limit '{profile}' tripped")}));
                    return Some(Verdict::deny(status, &format!("policy: waf rule rate {profile}")));
                }
            }
        }
        None
    }

    /// `http-response` pipeline — response-phase rules, then WAF
    /// phases 3+4 (CRS RESPONSE-9xx). An intervention discards the
    /// held response at the edge.
    async fn handle_response(&self, req: &Request) -> Verdict {
        let rt = self.bundle.read().unwrap().clone();
        let bundle = &rt.raw;
        let listener = Self::listener_id(req);

        // Feed response_code rate-limit counters — http-after-response
        // sc-inc-gpc0(3) parity: count matching upstream statuses so
        // the request-time deny check trips on later requests.
        let status: Option<u32> = req.get("status").and_then(|s| s.parse().ok());
        if let Some(status) = status {
            for cfg in &bundle.rate_limits {
                if cfg.limit_type != crate::config::LimitType::ResponseCode
                    || !rl_in_scope(cfg, listener, req)
                {
                    continue;
                }
                if status == u32::from(cfg.match_status_code.unwrap_or(404)) {
                    let key = Self::rate_key(cfg, req, &rt);
                    self.limits.hit(
                        crate::modules::ratelimit::Ns::RespCode,
                        &cfg.name, &key, cfg.window_secs,
                    );
                }
            }
        }

        // Response-phase security rules (http.response.* fields).
        let ctx = crate::modules::rules::RuleCtx {
            lists: &rt.lists,
            geoip: &rt.geoip,
            armor: None, // armor is request-phase (fingerprint-on-response gap: docs/parity.md)
            risk: None,
            beacon_trusted: rt.page_protect.is_trusted(req),
        };
        if let Some((rule, hit)) =
            RuleEngine::evaluate_response(&bundle.security_rules, listener, req, &ctx)
        {
            let record = |action: EvAction, detail: serde_json::Value| {
                if rule.log {
                    self.events.record(req, "rules", action, detail);
                }
            };
            match hit {
                RuleHit::Block(status, name) => {
                    record(EvAction::Deny(status), json!({"msg": name}));
                    return Verdict::deny(status as i32, &format!("policy: rule {name}"));
                }
                RuleHit::Redirect(url, code) => {
                    record(EvAction::Redirect, json!({"msg": url.clone()}));
                    return Verdict {
                        action: "redirect".into(),
                        status: Some(code as i32),
                        location: Some(url),
                        ..Default::default()
                    };
                }
                RuleHit::Allow => return Verdict::allow(),
                _ => {} // skip/challenge/custom-response are request-phase only
            }
        }

        let mut v = rt.waf.evaluate(req);
        if v.action != "allow" {
            let rules = v
                .vars
                .iter()
                .find(|(k, _)| k == "waf_rules")
                .map(|(_, r)| r.clone())
                .unwrap_or_default();
            self.events.record(
                req,
                "waf",
                EvAction::Deny(v.status.unwrap_or(403) as u16),
                json!({"msg": v.reason.clone().unwrap_or_else(|| "waf response intervention".into()),
                       "rule_id": rules.split(',').next().unwrap_or(""),
                       "matched_rules": rules}),
            );
            return v;
        }

        // CSP headers — `x-set-csp*` parity (per-backend + sampling).
        rt.page_protect.on_response(req, &mut v);
        // Response transforms — filter ordering parity (cache →
        // transform → compression): the transformed body goes out as
        // res_body, content-encoding preserved via de/recompress.
        if v.action == "allow" && !v.body_stream && !req.body.is_empty() && !req.body_truncated {
            if let Some(status) = req.get("status").and_then(|s| s.parse::<u16>().ok()) {
                if let Some(b) = rt
                    .transforms
                    .transform_response(transforms::backend_id(req), req, status, &req.body)
                    .await
                {
                    v.res_body = Some(b);
                }
            }
        }
        v
    }
}

/// Is this rate limit in scope for the request? Listener membership
/// (listener_ids or the single listener_id FK), `path_pattern` with
/// path_beg semantics, `method` exact match — the scope conditions the
/// old emit appended to each RL's deny line.
fn rl_in_scope(cfg: &crate::config::RateLimitCfg, listener: Option<i64>, req: &Request) -> bool {
    if !cfg.enabled {
        return false;
    }
    if !cfg.listener_ids.is_empty() {
        if !listener.is_some_and(|id| cfg.listener_ids.contains(&id)) {
            return false;
        }
    } else if let Some(lid) = cfg.listener_id {
        if listener != Some(lid) {
            return false;
        }
    }
    if let Some(pat) = &cfg.path_pattern {
        let path = req.get("uri").unwrap_or("").split('?').next().unwrap_or("");
        if !path.starts_with(pat.as_str()) {
            return false;
        }
    }
    if let Some(m) = &cfg.method {
        if !req.get("method").is_some_and(|rm| rm.eq_ignore_ascii_case(m)) {
            return false;
        }
    }
    true
}

/// vars KVL accessor — identical to crs_waf's var_of.
fn var_of<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    if let Some(xngin_rs::Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k.as_str() == name {
                if let xngin_rs::Value::Str(s) = v {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// Header lookup that stays correct on `http-response` NOTIFYs —
/// `req.headers` there are RESPONSE headers; request headers live in
/// the `req-headers` KVL (same source waf.rs's tx_request uses).
fn req_header(req: &Request, name: &str) -> Option<String> {
    if req.msg == "http-response" {
        if let Some(xngin_rs::Value::Kvl(pairs)) = req.fields.get("req-headers") {
            for (k, v) in pairs {
                if k.eq_ignore_ascii_case(name) {
                    if let xngin_rs::Value::Str(s) = v {
                        return Some(s.clone());
                    }
                }
            }
        }
        None
    } else {
        req.headers.get(&name.to_lowercase()).and_then(|v| v.last()).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PolicyBundle, RateLimitCfg};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use xngin_rs::Value;

    fn rate_limited_agent(action: &str) -> Arc<PolicyAgent> {
        let mut bundle = PolicyBundle::default();
        let mut cfg = RateLimitCfg::default();
        cfg.enabled = true;
        cfg.name = format!("rl-{action}");
        // events=0 trips on the first counted request.
        cfg.events = 0;
        cfg.window_secs = 60;
        cfg.action = action.into();
        cfg.duration_secs = 60;
        bundle.rate_limits.push(cfg);
        Arc::new(PolicyAgent::new(bundle, None).expect("agent"))
    }

    fn http_request() -> Request {
        let mut fields = HashMap::new();
        fields.insert(
            "src-ip".into(),
            Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        );
        fields.insert("method".into(), Value::Str("GET".into()));
        fields.insert("uri".into(), Value::Str("/".into()));
        fields.insert("host".into(), Value::Str("example.test".into()));
        Request {
            msg: "http-request".into(),
            fields,
            ..Default::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tarpit_trip_holds_the_stream_before_denying() {
        let agent = rate_limited_agent("tarpit");
        let req = http_request();
        let task = tokio::spawn(async move { agent.handle(&req).await });

        tokio::time::advance(TARPIT_DELAY - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "tarpit denied before the hold elapsed");

        tokio::time::advance(Duration::from_millis(1)).await;
        let verdict = task.await.expect("verdict task");
        assert_eq!(verdict.action, "deny");
        assert_eq!(verdict.status, Some(429));
    }

    #[tokio::test(start_paused = true)]
    async fn tarpit_ban_hits_are_also_held() {
        let agent = rate_limited_agent("tarpit");
        agent
            .bans
            .ban_key("rlb:192.0.2.1".to_string(), Duration::from_secs(60));
        let req = http_request();
        let task = tokio::spawn(async move { agent.handle(&req).await });

        tokio::time::advance(TARPIT_DELAY - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "post-trip ban denied before the hold elapsed");

        tokio::time::advance(Duration::from_millis(1)).await;
        let verdict = task.await.expect("verdict task");
        assert_eq!(verdict.action, "deny");
        assert_eq!(verdict.status, Some(429));
    }

    #[tokio::test(start_paused = true)]
    async fn block_trip_is_not_delayed() {
        let agent = rate_limited_agent("block");
        let req = http_request();
        let task = tokio::spawn(async move { agent.handle(&req).await });

        tokio::task::yield_now().await;
        assert!(task.is_finished(), "plain block inherited the tarpit hold");
        let verdict = task.await.expect("verdict task");
        assert_eq!(verdict.action, "deny");
        assert_eq!(verdict.status, Some(429));
    }
}
