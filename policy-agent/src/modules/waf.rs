//! WAF — zentinel-modsec profiles keyed by name, selected per request via
//! the `waf_profile` var in the NOTIFY `vars` KVL (backend emits one
//! `xngin_var waf_profile` per server block; profile names match
//! `waf_directives.waf_profile_for_listener` — "listener_<id>" / "default").
//!
//! Transaction flow is the crs_waf example's: phases 1+2 on
//! `http-request` streams, 3+4 on `http-response`, response bodies
//! decoded under a cap, truncation fail-closed. Engines are deduplicated
//! by sha256(directives) / conf_path so identical CRS trees share one
//! `Arc<ModSecurity>` across listeners (and across reloads when reused).

use std::collections::HashMap;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tracing::{info, warn};
use xngin_rs::{Request, Value, Verdict};
use zentinel_modsec::{Intervention, ModSecurity, Transaction};

use crate::config::PolicyBundle;

pub struct Waf {
    engines: HashMap<String, Arc<ModSecurity>>,
    /// sha256 of directives/conf key per profile name — enables Arc reuse
    /// across reloads when content is unchanged.
    content_hashes: HashMap<String, [u8; 32]>,
    default_profile: Option<String>,
    /// Decoded-size bound for coded response bodies (XNAP v2 carries wire
    /// bytes; decoded plaintext is unbounded without this).
    pub max_decoded: usize,
}

const DEFAULT_MAX_DECODED: usize = 1 << 20;

/// Hash directive text plus the contents of any `Include` targets so a
/// remote signature refresh that rewrites the same path invalidates the
/// cached `Arc<ModSecurity>` even when the directive string is unchanged.
fn profile_content_hash(directives: Option<&str>, conf_path: Option<&str>) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    match (directives, conf_path) {
        (Some(d), _) => {
            hasher.update(d.as_bytes());
            hash_include_targets(&mut hasher, d);
            Some(hasher.finalize().into())
        }
        (None, Some(p)) => {
            hasher.update(format!("file:{p}").as_bytes());
            hash_path_contents(&mut hasher, p);
            if let Ok(text) = std::fs::read_to_string(p) {
                hash_include_targets(&mut hasher, &text);
            }
            Some(hasher.finalize().into())
        }
        (None, None) => None,
    }
}

fn hash_path_contents(hasher: &mut Sha256, path: &str) {
    match std::fs::read(path) {
        Ok(bytes) => hasher.update(&bytes),
        Err(_) => hasher.update(path.as_bytes()),
    }
}

fn hash_include_targets(hasher: &mut Sha256, directives: &str) {
    for line in directives.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("Include ")
            .or_else(|| trimmed.strip_prefix("Include\t"))
        else {
            continue;
        };
        let path = rest.trim().trim_matches('"').trim_matches('\'');
        if path.is_empty() {
            continue;
        }
        if path.contains('*') || path.contains('?') || path.contains('[') {
            if let Ok(paths) = glob_includes(path) {
                for p in paths {
                    hash_path_contents(hasher, &p);
                }
            } else {
                hasher.update(path.as_bytes());
            }
        } else {
            hash_path_contents(hasher, path);
        }
    }
}

fn glob_includes(pattern: &str) -> Result<Vec<String>, ()> {
    // Minimal glob: expand a single trailing `*.conf` / `*` segment without
    // pulling in an extra crate. Other patterns fall back to the pattern string.
    let (dir, file_pat) = match pattern.rsplit_once('/') {
        Some((d, f)) => (d, f),
        None => (".", pattern),
    };
    let entries = std::fs::read_dir(dir).map_err(|_| ())?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if glob_match(file_pat, &name) {
            out.push(entry.path().to_string_lossy().into_owned());
        }
    }
    out.sort();
    Ok(out)
}

fn glob_match(pat: &str, name: &str) -> bool {
    match pat.split_once('*') {
        None => pat == name,
        Some((pre, rest)) => {
            if let Some((mid, suf)) = rest.split_once('*') {
                // Only one `*` is supported cleanly; extra stars require
                // prefix/suffix match with the middle ignored.
                name.starts_with(pre)
                    && name.ends_with(suf)
                    && name.len() >= pre.len() + mid.len() + suf.len()
                    && name[pre.len()..name.len() - suf.len()].contains(mid)
            } else if rest.is_empty() {
                name.starts_with(pre)
            } else {
                name.starts_with(pre) && name.ends_with(rest) && name.len() >= pre.len() + rest.len()
            }
        }
    }
}

impl Waf {
    /// Build engines from the bundle. Unknown/absent profiles are fine —
    /// engine_for fails closed per request, which is the safe side for a
    /// WAF that can't find its rules.
    pub fn load(bundle: &PolicyBundle) -> anyhow::Result<Self> {
        Self::load_reusing(bundle, None)
    }

    /// Profiles with a compiled engine.
    pub fn profile_count(&self) -> usize {
        self.engines.len()
    }

    /// Like [`load`], but reuses unchanged `Arc<ModSecurity>` instances
    /// from `previous` when the directive/conf content hash matches.
    pub fn load_reusing(
        bundle: &PolicyBundle,
        previous: Option<&Waf>,
    ) -> anyhow::Result<Self> {
        Self::build(bundle, previous, &mut Vec::new())
    }

    /// Like [`load`], but a profile the runtime would drop (no source,
    /// unreadable file, rules that fail to compile) is an error. For
    /// `--check-config`; the runtime loader keeps skipping such profiles.
    pub fn load_strict(bundle: &PolicyBundle) -> anyhow::Result<Self> {
        let mut problems = Vec::new();
        let waf = Self::build(bundle, None, &mut problems)?;
        if !problems.is_empty() {
            problems.sort();
            anyhow::bail!("waf: {}", problems.join("; "));
        }
        Ok(waf)
    }

    fn build(
        bundle: &PolicyBundle,
        previous: Option<&Waf>,
        problems: &mut Vec<String>,
    ) -> anyhow::Result<Self> {
        let mut prev_by_hash: HashMap<[u8; 32], Arc<ModSecurity>> = HashMap::new();
        if let Some(prev) = previous {
            for (name, eng) in &prev.engines {
                if let Some(h) = prev.content_hashes.get(name) {
                    prev_by_hash.entry(*h).or_insert_with(|| Arc::clone(eng));
                }
            }
        }

        let mut by_hash: HashMap<[u8; 32], Arc<ModSecurity>> = HashMap::new();
        let mut engines = HashMap::new();
        let mut hashes = HashMap::new();
        for (name, prof) in &bundle.waf_profiles {
            let Some(hash) =
                profile_content_hash(prof.directives.as_deref(), prof.conf_path.as_deref())
            else {
                warn!("waf profile '{name}': no directives or conf_path");
                problems.push(format!("profile '{name}': no directives or conf_path"));
                continue;
            };

            let engine = if let Some(shared) = by_hash.get(&hash) {
                Arc::clone(shared)
            } else if let Some(shared) = prev_by_hash.get(&hash) {
                info!("waf profile '{name}': reusing compiled engine (hash match)");
                let shared = Arc::clone(shared);
                by_hash.insert(hash, Arc::clone(&shared));
                shared
            } else {
                let compiled = match (&prof.directives, &prof.conf_path) {
                    (Some(d), _) => ModSecurity::from_string(d),
                    (None, Some(p)) => ModSecurity::from_file(p),
                    (None, None) => unreachable!("hash requires source"),
                };
                match compiled {
                    Ok(m) => {
                        info!("waf profile '{name}': {} rules", m.rule_count());
                        let shared = Arc::new(m);
                        by_hash.insert(hash, Arc::clone(&shared));
                        shared
                    }
                    Err(e) => {
                        warn!("waf profile '{name}' failed to load: {e}");
                        problems.push(format!("profile '{name}' failed to load: {e}"));
                        continue;
                    }
                }
            };
            hashes.insert(name.clone(), hash);
            engines.insert(name.clone(), engine);
        }
        Ok(Self {
            engines,
            content_hashes: hashes,
            default_profile: bundle.waf_default_profile.clone(),
            max_decoded: DEFAULT_MAX_DECODED,
        })
    }

    /// Bundle-level default profile name (used when the NOTIFY carries
    /// no `waf_profile` var — and by the WAF-rate counters).
    pub fn default_profile(&self) -> Option<String> {
        self.default_profile.clone()
    }

    fn engine_for<'a>(&'a self, req: &Request) -> Result<(String, &'a ModSecurity), String> {
        let name = req_var(req, "waf_profile")
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| self.default_profile.clone())
            .ok_or_else(|| "no waf_profile var and no default profile".to_string())?;
        match self.engines.get(&name) {
            Some(m) => Ok((name, m.as_ref())),
            None => Err(format!("unknown waf profile '{name}'")),
        }
    }

    /// Populate a transaction's request context: addresses, URI, method,
    /// protocol and request headers — everything phase-1 rules see.
    /// Header pairs come from the request `headers` KVL on
    /// `http-request` and from `req-headers` on `http-response`.
    fn tx_request(
        &self,
        engine: &ModSecurity,
        req: &Request,
        response_stream: bool,
    ) -> zentinel_modsec::Result<Transaction> {
        let mut tx = engine.new_transaction();
        if let Some(ip) = req.get_ip("src-ip") {
            tx.set_client_addr(&ip.to_string(), u16_of(req, "src-port"));
        }
        if let Some(ip) = req.get_ip("dst-ip") {
            tx.set_server_addr(&ip.to_string(), u16_of(req, "dst-port"));
        }
        if let Some(host) = req.get("host") {
            if !host.is_empty() {
                tx.set_server_name(host);
            }
        }
        tx.process_uri(
            req.get("uri").unwrap_or("/"),
            req.get("method").unwrap_or("GET"),
            &protocol(req),
        )?;
        if response_stream {
            if let Some(Value::Kvl(pairs)) = req.fields.get("req-headers") {
                for (k, v) in pairs {
                    if let Value::Str(s) = v {
                        tx.add_request_header(k, s)?;
                    }
                }
            }
        } else {
            for (k, vs) in &req.headers {
                for v in vs {
                    tx.add_request_header(k, v)?;
                }
            }
        }
        Ok(tx)
    }

    /// Turn a modsec intervention into a verdict. XNAP has no
    /// connection-drop action, so `drop_connection` collapses to deny.
    fn deny_of(&self, itv: &Intervention, tx: &Transaction, profile: &str) -> Verdict {
        let mut v = if let Some(url) = &itv.url {
            let mut v = Verdict {
                action: "redirect".into(),
                location: Some(url.clone()),
                ..Default::default()
            };
            v.status = Some(if itv.status == 0 { 302 } else { itv.status as i32 });
            v
        } else {
            let reason = itv
                .log
                .clone()
                .unwrap_or_else(|| format!("waf: rules {}", itv.rule_ids.join(",")));
            let status = if itv.status == 0 { 403 } else { itv.status as i32 };
            Verdict::deny(status, &reason)
        };
        v.score = Some(tx.anomaly_score() as i64);
        v.vars.push(("waf_profile".into(), profile.into()));
        v.vars.push(("waf_action".into(), "deny".into()));
        v.vars.push(("waf_rules".into(), itv.rule_ids.join(",")));
        v.vars.push(("waf_anomaly_score".into(), tx.anomaly_score().to_string()));
        if let Some(first) = itv.rule_ids.first() {
            v.vars.push(("waf_rule_id".into(), first.to_string()));
        }
        v
    }

    /// Allow verdict annotated with score and any rules that matched
    /// under DetectionOnly.
    fn allow_of(&self, tx: &Transaction, profile: &str) -> Verdict {
        let mut v = Verdict::allow();
        v.score = Some(tx.anomaly_score() as i64);
        v.vars.push(("waf_profile".into(), profile.into()));
        v.vars.push(("waf_action".into(), "pass".into()));
        v.vars.push(("waf_anomaly_score".into(), tx.anomaly_score().to_string()));
        if !tx.matched_rules().is_empty() {
            v.vars.push(("waf_rules".into(), tx.matched_rules().join(",")));
            v.vars.push(("waf_rule_id".into(), tx.matched_rules()[0].to_string()));
        }
        v
    }

    /// Phase-1 only — called from `early_verdict` on `http-request`
    /// NOTIFY: protocol-enforcement/header denials cut the body upload
    /// short instead of streaming the whole thing to `handle` first.
    pub fn early(&self, req: &Request) -> Option<Verdict> {
        if req.msg != "http-request" {
            return None;
        }
        if req.body_truncated {
            return Some(Verdict::deny(403, "waf: request body truncated"));
        }
        if self.engines.is_empty() {
            return None; // no WAF configured at all — skip the stage
        }
        let (profile, engine) = self.engine_for(req).ok()?;
        let mut tx = self.tx_request(engine, req, false).ok()?;
        if tx.process_request_headers().is_err() {
            return None;
        }
        tx.intervention().map(|i| self.deny_of(i, &tx, &profile))
    }

    /// http-request: phases 1+2. `process_request_body` runs even with
    /// no body — CRS ARGS/query rules are phase:2 and only evaluate
    /// there.
    fn handle_request(&self, engine: &ModSecurity, req: &Request, profile: &str) -> Verdict {
        let mut tx = match self.tx_request(engine, req, false) {
            Ok(t) => t,
            Err(e) => return Verdict::deny(500, &format!("waf: {e}")),
        };
        if tx.process_request_headers().is_err() {
            return Verdict::deny(500, "waf: header phase error");
        }
        if let Some(i) = tx.intervention() {
            return self.deny_of(i, &tx, profile);
        }
        if req.body_truncated {
            // phase-2 rules can't be fully evaluated on a truncated
            // body — deny fail-closed instead of scoring a prefix
            return Verdict::deny(403, "waf: request body truncated");
        }
        if !req.body.is_empty() {
            let _ = tx.append_request_body(&req.body);
        }
        if tx.process_request_body().is_err() {
            return Verdict::deny(500, "waf: body phase error");
        }
        match tx.intervention() {
            Some(i) => self.deny_of(i, &tx, profile),
            None => self.allow_of(&tx, profile),
        }
    }

    /// http-response (`xngin_response on`): rebuild request context
    /// from `req-headers`, then run response phases 3+4 — CRS
    /// RESPONSE-9xx data-leak rules live there. An intervention
    /// discards the held response and denies.
    fn handle_response(&self, engine: &ModSecurity, req: &Request, profile: &str) -> Verdict {
        let mut tx = match self.tx_request(engine, req, true) {
            Ok(t) => t,
            Err(e) => return Verdict::deny(500, &format!("waf: {e}")),
        };
        if tx.process_request_headers().is_err() || tx.process_request_body().is_err() {
            return Verdict::deny(500, "waf: request replay error");
        }
        let status: u16 = match req.fields.get("status") {
            Some(Value::Uint(n)) => (*n).min(u16::MAX as u64) as u16,
            Some(Value::Int(n)) if *n >= 0 => (*n).min(u16::MAX as i64) as u16,
            Some(Value::Str(s)) => s.parse().unwrap_or(200),
            _ => 200,
        };
        let proto = format!("HTTP/{}", req.get("http-version").unwrap_or("1.1"));
        tx.set_response_status(status, &proto);
        for (k, vs) in &req.headers {
            for v in vs {
                if tx.add_response_header(k, v).is_err() {
                    return Verdict::deny(500, "waf: response header error");
                }
            }
        }
        if tx.process_response_headers().is_err() {
            return Verdict::deny(500, "waf: response phase error");
        }
        if let Some(i) = tx.intervention() {
            return self.deny_of(i, &tx, profile);
        }
        let mut capped = false;
        if !req.body.is_empty() {
            // XNAP v2: body holds the wire bytes — decode per
            // content-encoding. A body that decodes past max_decoded is
            // inspected up to the cap (as SecResponseBodyLimitAction
            // ProcessPartial) and marked waf_decode=capped. Undecodable
            // bodies fail closed.
            match req.decoded_prefix(self.max_decoded) {
                Ok((plain, truncated)) => {
                    let _ = tx.append_response_body(&plain);
                    capped = truncated;
                }
                Err(e) => {
                    return Verdict::deny(403, &format!("waf: {e}"));
                }
            }
        }
        if tx.process_response_body().is_err() {
            return Verdict::deny(500, "waf: response body phase error");
        }
        let mut v = match tx.intervention() {
            Some(i) => self.deny_of(i, &tx, profile),
            None => self.allow_of(&tx, profile),
        };
        if capped {
            v.vars.push(("waf_decode".into(), "capped".into()));
        }
        v
    }

    /// Pipeline entry — request phases on `http-request`, response
    /// phases on `http-response`.
    pub fn evaluate(&self, req: &Request) -> Verdict {
        if self.engines.is_empty() {
            return Verdict::allow(); // WAF not configured — stage skipped
        }
        let (profile, engine) = match self.engine_for(req) {
            Ok(v) => v,
            Err(e) => return Verdict::deny(500, &format!("waf: {e}")),
        };
        if req.msg == "http-response" {
            self.handle_response(engine, req, &profile)
        } else {
            self.handle_request(engine, req, &profile)
        }
    }
}

/// Read a var out of the NOTIFY `vars` KVL (config-bound, not
/// client-controlled — same semantics as crs_waf's var_of).
fn req_var<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    if let Some(Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k == name {
                if let Value::Str(s) = v {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn u16_of(req: &Request, name: &str) -> u16 {
    match req.fields.get(name) {
        Some(Value::Uint(u)) => *u as u16,
        Some(Value::Int(i)) => *i as u16,
        _ => 0,
    }
}

/// `http-version` is "1.0"/"1.1"/"2"; modsec wants a protocol string.
fn protocol(req: &Request) -> String {
    match req.get("http-version") {
        Some(v) if v.starts_with("HTTP/") => v.to_string(),
        Some(v) => format!("HTTP/{v}"),
        None => "HTTP/1.1".into(),
    }
}
