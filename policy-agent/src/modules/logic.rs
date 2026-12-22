//! Business-logic rules: is this caller allowed to ask for this object?
//!
//! `claim_match` compares the object identifier in a request (path, query,
//! form or cookie) with a claim of the caller's verified JWT, which stops
//! broken object-level authorization (`/users/1002` sent by user 1001)
//! wherever the token says who owns the object.
//!
//! The stage runs after API Armor and agent governance and before risk
//! and security rules, so an `allow` rule cannot skip it. A `challenge`
//! rule proves the caller is human, not that the object is theirs: any
//! solved CAPTCHA passes it. It needs no API Armor gate of its own, but
//! without an auth policy covering the request there is no verified claim
//! to compare with.
//!
//! Rules fail closed on what they cannot read: a truncated body or an
//! encoding that parsers disagree on is a violation on a protected
//! endpoint, not a miss, and an ambiguous path is checked in every reading.
//! The sender picks the encoding, so a condition that cannot be read counts
//! as met: otherwise an odd multipart part would switch the rule off.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Map, Value as Json};
use xngin_rs::Request;

use crate::config::{BusinessLogicCfg, LogicParamCfg, LogicRuleCfg};
use crate::modules::armor::pathutil::{loose_path_segments, path_segments};
use crate::modules::armor::{effective_methods, request_backend_id};
use crate::modules::params::{self, Form, Pairs, ParamName};
use crate::modules::rules::{PreparedAst, RuleCtx};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Log,
    Challenge,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The identifier is not the caller's.
    Mismatch,
    /// No verified token, or the token lacks the claim.
    MissingClaim,
    /// A body or header block that could not be read in full.
    Unreadable,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mismatch => "mismatch",
            Self::MissingClaim => "missing_claim",
            Self::Unreadable => "unreadable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Path,
    Query,
    Form,
    /// Query, form or cookie: PHP's `$_REQUEST` holds all three unless
    /// `request_order` says otherwise, and the cookie wins.
    Param,
    Cookie,
}

impl Source {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "path" => Self::Path,
            "query" => Self::Query,
            "form" => Self::Form,
            "param" => Self::Param,
            "cookie" => Self::Cookie,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Form => "form",
            Self::Param => "param",
            Self::Cookie => "cookie",
        }
    }
}

#[derive(Debug)]
struct Param {
    source: Source,
    label: String,
    name: ParamName,
    value: String,
}

impl Param {
    fn load(cfg: &LogicParamCfg) -> anyhow::Result<Self> {
        let source = Source::parse(&cfg.source)
            .ok_or_else(|| anyhow::anyhow!("unknown parameter source '{}'", cfg.source))?;
        anyhow::ensure!(!cfg.name.is_empty(), "a parameter has no name");
        Ok(Self {
            source,
            label: cfg.name.clone(),
            name: ParamName::new(&cfg.name),
            value: cfg.value.clone(),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Seg {
    Lit(String),
    Param(String),
}

/// A path template. `:name` is one segment, a final `*` is any rest.
#[derive(Debug)]
struct Template {
    segs: Vec<Seg>,
    rest: bool,
    /// Ends in a script (`/invoice.php`): what follows is PATH_INFO.
    script: bool,
}

/// Servers run these with anything after them passed as PATH_INFO.
fn is_script(seg: &str) -> bool {
    let Some((_, ext)) = seg.rsplit_once('.') else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "php" | "phtml" | "asp" | "aspx" | "ashx" | "jsp" | "cfm" | "cgi" | "pl"
    ) || ext
        .strip_prefix("php")
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()))
}

/// `/` and `/index.php` are one resource, and so are `/users/1` and
/// `/index.php/users/1`.
fn is_index(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    (lower.starts_with("index.") || lower.starts_with("default."))
        && (is_script(&lower) || matches!(lower.as_str(), "index.html" | "index.htm"))
}

impl Template {
    fn compile(path: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(path.starts_with('/'), "path must start with '/'");
        let mut segs = Vec::new();
        let mut rest = false;
        let mut script = false;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            anyhow::ensure!(!rest, "'*' is only allowed as the last path segment");
            script = false;
            if seg == "*" {
                rest = true;
            } else if let Some(name) = seg.strip_prefix(':') {
                anyhow::ensure!(!name.is_empty(), "a path parameter has no name");
                segs.push(Seg::Param(name.to_ascii_lowercase()));
            } else {
                script = is_script(seg);
                if !is_index(seg) {
                    segs.push(Seg::Lit(seg.to_ascii_lowercase()));
                }
            }
        }
        Ok(Self { segs, rest, script })
    }

    /// The path's parameters when `path` is this endpoint.
    fn capture(&self, path: &[String]) -> Option<Pairs> {
        if let Some(found) = self.capture_exact(path) {
            return Some(found);
        }
        let end = path.iter().position(|s| is_script(s))? + 1;
        (self.script && end < path.len())
            .then(|| self.capture_exact(&path[..end]))
            .flatten()
    }

    fn capture_exact(&self, path: &[String]) -> Option<Pairs> {
        let mut out = Vec::new();
        let mut segs = path.iter().filter(|s| !is_index(s));
        for want in &self.segs {
            let got = segs.next()?;
            match want {
                Seg::Lit(l) if got.eq_ignore_ascii_case(l) => {}
                Seg::Lit(_) => return None,
                Seg::Param(name) => out.push((name.clone(), got.clone())),
            }
        }
        (self.rest || segs.next().is_none()).then_some(out)
    }

    fn has_param(&self, name: &str) -> bool {
        self.segs
            .iter()
            .any(|s| matches!(s, Seg::Param(p) if p.eq_ignore_ascii_case(name)))
    }
}

pub struct LogicRule {
    pub id: i64,
    pub name: String,
    pub action: Action,
    pub status: u16,
    pub claim: String,
    listener_ids: Vec<i64>,
    backend_ids: Vec<i64>,
    methods: Vec<String>,
    path: Template,
    conditions: Vec<Param>,
    object_refs: Vec<Param>,
    missing_is_violation: bool,
    ignore_case: bool,
    allowed_values: Vec<String>,
    exempt: Option<PreparedAst>,
}

impl LogicRule {
    fn load(cfg: &LogicRuleCfg) -> anyhow::Result<Self> {
        let path = Template::compile(&cfg.path)?;
        let load = |list: &[LogicParamCfg]| list.iter().map(Param::load).collect::<Result<Vec<_>, _>>();
        let conditions = load(&cfg.conditions)?;
        let object_refs = load(&cfg.object_refs)?;
        anyhow::ensure!(!cfg.claim.is_empty(), "no claim to compare with");
        anyhow::ensure!(!object_refs.is_empty(), "no object identifier");
        for p in object_refs.iter().chain(&conditions) {
            anyhow::ensure!(
                p.source != Source::Path || path.has_param(&p.label),
                "the path has no parameter ':{}'",
                p.label
            );
        }
        let action = match cfg.action.as_str() {
            "log" => Action::Log,
            "challenge" => Action::Challenge,
            "block" => Action::Block,
            other => anyhow::bail!("unknown action '{other}'"),
        };
        // The control plane cannot check a pattern exactly as `regex` does.
        // Refusing it here would hold back the whole bundle, so the rule
        // runs without its exemption instead.
        let exempt = cfg.exempt_ast.as_ref().filter(|ast| !ast.is_null()).and_then(|ast| {
            PreparedAst::compile(ast)
                .map_err(|e| tracing::error!("business-logic rule '{}': exemption not applied: {e}", cfg.name))
                .ok()
        });
        Ok(Self {
            id: cfg.id,
            name: cfg.name.clone(),
            action,
            status: cfg.status_code,
            claim: cfg.claim.clone(),
            listener_ids: cfg.listener_ids.clone(),
            backend_ids: cfg.backend_ids.clone(),
            methods: cfg.methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
            path,
            conditions,
            object_refs,
            missing_is_violation: cfg.missing_claim != "ignore",
            ignore_case: cfg.ignore_case,
            allowed_values: cfg.allowed_values.clone(),
            exempt,
        })
    }

    fn in_scope(&self, listener: Option<i64>, backend: Option<i64>) -> bool {
        let ok = |ids: &[i64], id: Option<i64>| ids.is_empty() || id.is_some_and(|i| ids.contains(&i));
        ok(&self.listener_ids, listener) && ok(&self.backend_ids, backend)
    }

    /// HEAD is GET without a body. OPTIONS (CORS preflight, which carries
    /// no credentials) counts only when the rule names it.
    fn method_matches(&self, methods: &[String]) -> bool {
        methods.iter().any(|m| {
            if self.methods.is_empty() {
                return m != "OPTIONS";
            }
            self.methods.contains(m) || (m == "HEAD" && self.methods.iter().any(|w| w == "GET"))
        })
    }

    fn same(&self, a: &str, b: &str) -> bool {
        a == b || (self.ignore_case && a.to_lowercase() == b.to_lowercase())
    }

    fn check(&self, view: &View<'_>, ctx: &RuleCtx<'_>) -> Option<Finding> {
        let captures = view.path_matches(&self.path)?;
        for cond in &self.conditions {
            let found = view.values(cond, &captures);
            if !found.partial && !found.values.iter().any(|v| v.eq_ignore_ascii_case(&cond.value)) {
                return None;
            }
        }
        if self.exempt.as_ref().is_some_and(|e| e.eval(view.req, ctx, false)) {
            return None;
        }
        let finding = |reason, object: Option<(&Param, String)>| {
            let (source, object) = match object {
                Some((p, v)) => (format!("{}:{}", p.source.as_str(), p.label), v),
                None => Default::default(),
            };
            Some(Finding { reason, source, object })
        };

        let owned = ctx.armor.map(|a| claim_values(&a.claims, &self.claim)).unwrap_or_default();
        if owned.is_empty() && !self.missing_is_violation {
            return None;
        }
        let mut partial = false;
        for p in &self.object_refs {
            let found = view.values(p, &captures);
            partial |= found.partial;
            for v in found.values {
                if v.is_empty() || self.allowed_values.iter().any(|a| self.same(a, &v)) {
                    continue;
                }
                if owned.is_empty() {
                    return finding(Reason::MissingClaim, Some((p, v)));
                }
                if !owned.iter().any(|o| self.same(o, &v)) {
                    return finding(Reason::Mismatch, Some((p, v)));
                }
            }
        }
        if partial {
            return finding(Reason::Unreadable, None);
        }
        None
    }
}

struct Finding {
    reason: Reason,
    source: String,
    object: String,
}

/// One broken rule.
pub struct Hit<'a> {
    pub rule: &'a LogicRule,
    pub reason: Reason,
    /// `query:id`; empty when no value could be read.
    pub source: String,
    pub object: String,
}

#[derive(Default)]
pub struct Logic {
    rules: Vec<LogicRule>,
}

impl Logic {
    pub fn load(cfg: &BusinessLogicCfg) -> anyhow::Result<Self> {
        let mut rules = Vec::new();
        for r in cfg.rules.iter().filter(|r| r.enabled) {
            if r.rule_type != "claim_match" {
                tracing::warn!("business-logic rule '{}': unknown type '{}', skipped", r.name, r.rule_type);
                continue;
            }
            rules.push(
                LogicRule::load(r)
                    .map_err(|e| anyhow::anyhow!("business-logic rule '{}' (id {}): {e}", r.name, r.id))?,
            );
        }
        Ok(Self { rules })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Every rule this request breaks, in rule order.
    pub fn evaluate(&self, req: &Request, listener: Option<i64>, ctx: &RuleCtx<'_>) -> Vec<Hit<'_>> {
        if self.rules.is_empty() {
            return Vec::new();
        }
        let view = View::new(req);
        let backend = request_backend_id(req);
        self.rules
            .iter()
            .filter(|r| r.in_scope(listener, backend) && r.method_matches(&view.methods))
            .filter_map(|rule| {
                let f = rule.check(&view, ctx)?;
                Some(Hit {
                    rule,
                    reason: f.reason,
                    source: f.source,
                    object: f.object,
                })
            })
            .collect()
    }
}

struct Found {
    values: Vec<String>,
    partial: bool,
}

/// The request's parts, each parsed at most once and only when a rule asks.
struct View<'r> {
    req: &'r Request,
    methods: Vec<String>,
    /// One reading, or every plausible one when escapes make it ambiguous.
    paths: Vec<Vec<String>>,
    query: OnceCell<Pairs>,
    form: OnceCell<Form>,
    cookies: OnceCell<Pairs>,
}

impl<'r> View<'r> {
    fn new(req: &'r Request) -> Self {
        let uri = req.get("uri").unwrap_or("/");
        Self {
            req,
            methods: effective_methods(req),
            paths: path_segments(uri)
                .map(|p| vec![p])
                .unwrap_or_else(|_| loose_path_segments(uri).into()),
            query: OnceCell::new(),
            form: OnceCell::new(),
            cookies: OnceCell::new(),
        }
    }

    /// Path parameters of every reading that is this endpoint.
    fn path_matches(&self, t: &Template) -> Option<Pairs> {
        let mut found: Option<Pairs> = None;
        for captured in self.paths.iter().filter_map(|p| t.capture(p)) {
            found.get_or_insert_default().extend(captured);
        }
        found
    }

    fn values(&self, p: &Param, captures: &Pairs) -> Found {
        let pick = |pairs: &Pairs| -> Vec<String> {
            pairs
                .iter()
                .filter(|(k, _)| p.name.matches(k))
                .map(|(_, v)| v.clone())
                .collect()
        };
        let query = || pick(self.query.get_or_init(|| params::query(self.req)));
        let form = || self.form.get_or_init(|| params::form(self.req));
        let cookies = || pick(self.cookies.get_or_init(|| params::cookies(self.req)));
        match p.source {
            Source::Path => Found {
                values: pick(captures),
                partial: false,
            },
            Source::Query => Found {
                values: query(),
                partial: false,
            },
            Source::Form => Found {
                values: pick(&form().fields),
                partial: form().partial,
            },
            Source::Param => {
                let mut values = query();
                values.extend(pick(&form().fields));
                values.extend(cookies());
                Found {
                    values,
                    partial: form().partial || self.req.headers_truncated,
                }
            }
            Source::Cookie => Found {
                values: cookies(),
                partial: self.req.headers_truncated,
            },
        }
    }
}

/// Values of a claim: the exact name first (namespaced claims are URLs
/// with dots), then a dotted path into objects. A list grants each entry.
fn claim_values(claims: &Map<String, Json>, name: &str) -> Vec<String> {
    let found = claims.get(name).or_else(|| {
        let mut parts = name.split('.');
        let first = claims.get(parts.next()?)?;
        parts.try_fold(first, |v, key| v.get(key))
    });
    let scalar = |v: &Json| match v {
        Json::String(s) if !s.is_empty() => Some(s.clone()),
        Json::Number(n) => Some(n.to_string()),
        _ => None,
    };
    match found {
        Some(Json::Array(items)) => items.iter().filter_map(scalar).collect(),
        Some(v) => scalar(v).into_iter().collect(),
        None => Vec::new(),
    }
}

/// Repeats of one log-only finding within this window are counted, not
/// written: a rule in log mode sees every request of a busy endpoint.
const REPEAT_WINDOW: Duration = Duration::from_secs(60);
const REPEAT_MAX: usize = 20_000;

/// Agent-owned, so a bundle reload does not restart the windows.
#[derive(Default)]
pub struct Repeats {
    hasher: RandomState,
    seen: Mutex<HashMap<u64, (Instant, u64)>>,
}

impl Repeats {
    /// `Some(n)` when the finding should be written, with the number of
    /// repeats left out since it last was.
    pub fn admit(&self, who: &str, hit: &Hit<'_>) -> Option<u64> {
        self.admit_at(
            self.hasher
                .hash_one((hit.rule.id, hit.reason.as_str(), who, &hit.source, &hit.object)),
            Instant::now(),
        )
    }

    fn admit_at(&self, key: u64, now: Instant) -> Option<u64> {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((since, skipped)) = seen.get_mut(&key) {
            if now.duration_since(*since) < REPEAT_WINDOW {
                *skipped += 1;
                return None;
            }
            let n = *skipped;
            (*since, *skipped) = (now, 0);
            return Some(n);
        }
        if seen.len() >= REPEAT_MAX {
            seen.retain(|_, (since, _)| now.duration_since(*since) < REPEAT_WINDOW);
            if seen.len() >= REPEAT_MAX {
                // Too many distinct findings to track: write them all.
                return Some(0);
            }
        }
        seen.insert(key, (now, 0));
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::armor::{fingerprint, ArmorData};
    use crate::modules::geoip::GeoIp;
    use crate::modules::lists::Lists;
    use serde_json::json;
    use xngin_rs::Value;

    fn rule(over: Json) -> LogicRuleCfg {
        let mut base = json!({
            "id": 7, "name": "own", "enabled": true, "path": "/users/:id", "action": "block",
            "object_refs": [{"source": "path", "name": "id"}], "claim": "sub",
        });
        base.as_object_mut().unwrap().extend(over.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    }

    fn load(rules: Vec<LogicRuleCfg>) -> anyhow::Result<Logic> {
        Logic::load(&BusinessLogicCfg { rules })
    }

    fn get(uri: &str) -> Request {
        let mut r = Request::default();
        r.fields.insert("method".into(), Value::Str("GET".into()));
        r.fields.insert("uri".into(), Value::Str(uri.into()));
        r
    }

    fn post(uri: &str, ct: &str, body: &str) -> Request {
        let mut r = get(uri);
        r.fields.insert("method".into(), Value::Str("POST".into()));
        r.fields.insert("body-len".into(), Value::Uint(body.len() as u64));
        r.headers.insert("content-type".into(), vec![ct.into()]);
        r.body = body.as_bytes().to_vec();
        r
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    /// Reason and object of the first broken rule for a caller with `claims`.
    fn run_on(logic: &Logic, req: &Request, claims: Json) -> Option<(Reason, String, Action)> {
        let (lists, geoip) = (Lists::load(&Default::default()), GeoIp::load(&Default::default()));
        let mut armor = ArmorData::fp_only(fingerprint::compute(req, false));
        armor.claims = claims.as_object().unwrap().clone();
        let ctx = RuleCtx {
            lists: &lists,
            geoip: &geoip,
            armor: Some(&armor),
            risk: None,
            beacon_trusted: false,
            crowdsec: None,
            bot: None,
            gov: None,
        };
        let hits = logic.evaluate(req, Some(1), &ctx);
        hits.into_iter().next().map(|h| (h.reason, h.object, h.rule.action))
    }

    fn run(over: Json, req: &Request, claims: Json) -> Option<(Reason, String)> {
        run_on(&load(vec![rule(over)]).unwrap(), req, claims).map(|(r, o, _)| (r, o))
    }

    fn mismatch(object: &str) -> Option<(Reason, String)> {
        Some((Reason::Mismatch, object.into()))
    }

    #[test]
    fn path_identifier_must_be_the_callers() {
        let me = || json!({"sub": "aB3"});
        assert_eq!(run(json!({}), &get("/users/aB3"), me()), None);
        assert_eq!(run(json!({}), &get("/Users/%61B3/?x=1"), me()), None);
        // Letter case is part of the identifier.
        assert_eq!(run(json!({}), &get("/users/ab3"), me()), mismatch("ab3"));
        assert_eq!(run(json!({"ignore_case": true}), &get("/users/ab3"), me()), None);
        // Other endpoints are not this rule's business.
        for other in ["/users", "/users/1/orders", "/accounts/1"] {
            assert_eq!(run(json!({}), &get(other), me()), None, "{other}");
        }
        let rest = json!({"path": "/tenants/:id/*"});
        assert_eq!(run(rest.clone(), &get("/tenants/aB3/files/a%2Fb"), me()), None);
        assert_eq!(run(rest.clone(), &get("/tenants/other/files/x"), me()), mismatch("other"));
        assert_eq!(run(rest, &get("/tenants/other"), me()), mismatch("other"));
    }

    #[test]
    fn escaped_separators_do_not_hide_an_identifier() {
        let me = || json!({"sub": "1001"});
        for uri in [
            "/users/1001/../1002",
            "/users/1001%2F..%2F1002",
            "/users/1001%5c..%5c1002",
            "/x%5cy%2F..%2Fusers%2F1002",
            "/x%2Fy%5c..%5cusers%5c1002",
            "/users//./1002;v=1",
            "/users/1002%00.jpg",
            "/users/%2e%2e/users/1002",
        ] {
            assert!(run(json!({}), &get(uri), me()).is_some(), "{uri}");
        }
    }

    #[test]
    fn php_script_paths_cover_path_info_and_the_index() {
        let q = |path: &str| json!({"path": path, "object_refs": [{"source": "query", "name": "id"}]});
        let me = || json!({"sub": "1"});
        for uri in ["/invoice.php?id=2", "/Invoice.PHP?id=2", "/invoice.php/x/y?id=2"] {
            assert_eq!(run(q("/invoice.php"), &get(uri), me()), mismatch("2"), "{uri}");
        }
        for uri in ["/?id=2", "/index.php?id=2", "/index.php/a?id=2"] {
            assert_eq!(run(q("/index.php"), &get(uri), me()), mismatch("2"), "{uri}");
        }
        assert_eq!(run(json!({}), &get("/index.php/users/2"), me()), mismatch("2"));
        // PATH_INFO belongs to scripts, not to every path.
        assert_eq!(run(q("/invoice"), &get("/invoice/x?id=2"), me()), None);
        assert_eq!(run(q("/invoice.php"), &get("/other.php/invoice.php?id=2"), me()), None);
    }

    #[test]
    fn every_value_of_a_parameter_is_checked() {
        let me = || json!({"sub": "1"});
        let over = json!({"path": "/invoice.php", "object_refs": [{"source": "param", "name": "user_id"}]});
        for uri in [
            "/invoice.php?user_id=1&user_id=2",
            "/invoice.php?user_id=2&user_id=1",
            "/invoice.php?user_id=1&user.id=2",
            "/invoice.php?user_id=1&USER_ID=2",
            "/invoice.php?user_id=1&user_id[]=2",
            "/invoice.php?user_id=1&x=;user_id=2",
        ] {
            assert_eq!(run(over.clone(), &get(uri), me()), mismatch("2"), "{uri}");
        }
        // $_REQUEST: the body wins over the query string.
        let uri = "/invoice.php?user_id=1";
        assert_eq!(run(over.clone(), &post(uri, FORM, "user_id=2"), me()), mismatch("2"));
        assert_eq!(run(over.clone(), &post(uri, "application/json", r#"{"user_id":2}"#), me()), mismatch("2"));
        let multi = "--b\r\nContent-Disposition: form-data; name=\"user_id\"\r\n\r\n2\r\n--b--\r\n";
        assert_eq!(run(over.clone(), &post(uri, "multipart/form-data; boundary=b", multi), me()), mismatch("2"));
        // and the cookie over both, unless php.ini leaves cookies out.
        let mut both = get(uri);
        both.headers.insert("cookie".into(), vec!["user_id=2".into()]);
        assert_eq!(run(over.clone(), &both, me()), mismatch("2"));
        both.headers.insert("cookie".into(), vec!["user_id=1; id=2".into()]);
        assert_eq!(run(over.clone(), &both, me()), None);
        both.headers_truncated = true;
        assert_eq!(run(over.clone(), &both, me()), Some((Reason::Unreadable, String::new())));
        // Absent or empty: the caller asked for no particular object.
        assert_eq!(run(over.clone(), &get("/invoice.php"), me()), None);
        assert_eq!(run(over, &get("/invoice.php?user_id="), me()), None);
    }

    #[test]
    fn cookie_identifiers_and_cut_headers() {
        let over = json!({"path": "/account.php", "object_refs": [{"source": "cookie", "name": "uid"}]});
        let mut r = get("/account.php");
        r.headers.insert("cookie".into(), vec!["a=b; uid=1".into(), "uid=2".into()]);
        assert_eq!(run(over.clone(), &r, json!({"sub": "1"})), mismatch("2"));
        r.headers.insert("cookie".into(), vec!["uid=1".into()]);
        assert_eq!(run(over.clone(), &r, json!({"sub": "1"})), None);
        r.headers_truncated = true;
        assert_eq!(run(over, &r, json!({"sub": "1"})), Some((Reason::Unreadable, String::new())));
    }

    #[test]
    fn conditions_select_a_front_controller_page() {
        let logic = load(vec![rule(json!({
            "path": "/index.php",
            "conditions": [{"source": "param", "name": "page", "value": "invoice"}],
            "object_refs": [{"source": "param", "name": "id"}],
        }))])
        .unwrap();
        let me = || json!({"sub": "1"});
        let hit = |r: &Request| run_on(&logic, r, me()).map(|(r, _, a)| (r, a));
        assert_eq!(hit(&get("/index.php?page=home&id=2")), None);
        assert_eq!(hit(&get("/index.php?page=Invoice&id=2")), Some((Reason::Mismatch, Action::Block)));
        assert_eq!(hit(&get("/index.php?page=home&page=invoice&id=2")), Some((Reason::Mismatch, Action::Block)));
        // The page is known, the identifiers are not all: enforced.
        let mut cut = post("/index.php?page=invoice", FORM, "id=1");
        cut.body_truncated = true;
        assert_eq!(hit(&cut), Some((Reason::Unreadable, Action::Block)));
        // PHP reads this `page` as a plain field. Not being able to tell
        // must not turn the rule off.
        let multi = "multipart/form-data; boundary=b";
        let page = "--b\r\nContent-Disposition: form-data; name=\"page\"; filename*=UTF-8''x\r\n\r\ninvoice\r\n--b--\r\n";
        assert_eq!(hit(&post("/index.php?id=2", multi, page)), Some((Reason::Mismatch, Action::Block)));
        assert_eq!(hit(&post("/index.php?page=home", multi, page)), Some((Reason::Unreadable, Action::Block)));
        // An ordinary upload elsewhere on the same script is left alone.
        let upload = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a;b.txt\"\r\n\r\nx\r\n--b--\r\n";
        assert_eq!(hit(&post("/index.php?page=upload&id=2", multi, upload)), None);
    }

    #[test]
    fn missing_claims_follow_the_rule() {
        let missing = Some((Reason::MissingClaim, "5".to_string()));
        assert_eq!(run(json!({}), &get("/users/5"), json!({})), missing);
        assert_eq!(run(json!({}), &get("/users/5"), json!({"sub": ""})), missing);
        assert_eq!(run(json!({"missing_claim": "ignore"}), &get("/users/5"), json!({})), None);
        let allow = json!({"allowed_values": ["me"]});
        assert_eq!(run(allow.clone(), &get("/users/me"), json!({})), None);
        assert_eq!(run(allow, &get("/users/you"), json!({"sub": "x"})), mismatch("you"));
    }

    #[test]
    fn claims_may_be_numbers_lists_or_nested() {
        for (claim, claims) in [
            ("uid", json!({"uid": 5})),
            ("tenants", json!({"tenants": ["4", 5]})),
            ("app.user.id", json!({"app": {"user": {"id": "5"}}})),
            ("https://acme.example/uid", json!({"https://acme.example/uid": "5"})),
        ] {
            assert_eq!(run(json!({"claim": claim}), &get("/users/5"), claims.clone()), None, "{claim}");
            assert_eq!(run(json!({"claim": claim}), &get("/users/6"), claims), mismatch("6"), "{claim}");
        }
    }

    #[test]
    fn methods_and_scope() {
        let me = || json!({"sub": "1"});
        let with = |m: &str, extra: Option<(&str, &str)>| {
            let mut r = get("/users/2");
            r.fields.insert("method".into(), Value::Str(m.into()));
            if let Some((k, v)) = extra {
                r.headers.insert(k.into(), vec![v.into()]);
            }
            r
        };
        // A preflight carries no token; it must not count as a violation.
        assert_eq!(run(json!({}), &with("OPTIONS", None), json!({})), None);
        let only_get = json!({"methods": ["get"]});
        assert!(run(only_get.clone(), &with("GET", None), me()).is_some());
        assert!(run(only_get.clone(), &with("HEAD", None), me()).is_some());
        assert!(run(only_get, &with("POST", None), me()).is_none());
        let only_delete = json!({"methods": ["DELETE"]});
        assert!(run(only_delete, &with("POST", Some(("x-http-method-override", "delete"))), me()).is_some());
        assert!(run(json!({"listener_ids": [1]}), &get("/users/2"), me()).is_some());
        assert!(run(json!({"listener_ids": [2]}), &get("/users/2"), me()).is_none());
        // An unknown backend does not match a backend-scoped rule.
        assert!(run(json!({"backend_ids": [3]}), &get("/users/2"), me()).is_none());
        let mut routed = get("/users/2");
        routed.fields.insert("vars".into(), Value::Kvl(vec![("backend_id".into(), Value::Str("3".into()))]));
        assert!(run(json!({"backend_ids": [3]}), &routed, me()).is_some());
    }

    #[test]
    fn exemption_expression_skips_the_rule() {
        let ast = json!({"type": "compare", "field": "auth.claim.aud", "op": "=", "value": "staff"});
        let over = json!({"exempt_ast": ast});
        assert_eq!(run(over.clone(), &get("/users/2"), json!({"sub": "1", "aud": "staff"})), None);
        assert_eq!(run(over, &get("/users/2"), json!({"sub": "1", "aud": "web"})), mismatch("2"));
        // One the engine cannot compile costs the exemption, not the bundle.
        for bad in [
            json!({"type": "nope"}),
            json!({"type": "compare", "field": "http.request.uri.path", "op": "~", "value": "(?=/users)"}),
        ] {
            assert_eq!(run(json!({"exempt_ast": bad}), &get("/users/2"), json!({"sub": "1"})), mismatch("2"));
        }
    }

    #[test]
    fn bad_rules_are_refused_and_unknown_types_skipped() {
        for bad in [
            json!({"path": "users/:id"}),
            json!({"path": "/users/*/x"}),
            json!({"claim": ""}),
            json!({"object_refs": []}),
            json!({"object_refs": [{"source": "path", "name": "other"}]}),
            json!({"object_refs": [{"source": "body", "name": "id"}]}),
            json!({"action": "drop"}),
        ] {
            assert!(load(vec![rule(bad.clone())]).is_err(), "{bad}");
        }
        assert!(load(vec![rule(json!({"rule_type": "sequence"}))]).unwrap().is_empty());
        assert!(load(vec![rule(json!({"enabled": false, "claim": ""}))]).unwrap().is_empty());
        assert_eq!(load(vec![rule(json!({}))]).unwrap().len(), 1);
    }

    #[test]
    fn repeats_are_counted_not_written() {
        let r = Repeats::default();
        let t0 = Instant::now();
        assert_eq!(r.admit_at(1, t0), Some(0));
        assert_eq!(r.admit_at(1, t0 + Duration::from_secs(1)), None);
        assert_eq!(r.admit_at(2, t0 + Duration::from_secs(1)), Some(0));
        assert_eq!(r.admit_at(1, t0 + Duration::from_secs(59)), None);
        assert_eq!(r.admit_at(1, t0 + Duration::from_secs(60)), Some(2));
        assert_eq!(r.admit_at(1, t0 + Duration::from_secs(61)), None);
    }
}
