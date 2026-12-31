//! Security rules — Rust port of the expression evaluator whose Python
//! original lives in shared/expression_core.py (`evaluate`) fed by
//! backend/app/services/security_rules.py's field map.
//!
//! The AST is the same JSON the backend derives on save:
//!   {"type":"compare","field":...,"op":...,"value":...}
//!   {"type":"in_list","field":...,"list_type":...,"list_name":...,"negated":bool}
//!   {"type":"in_literals","field":...,"values":[...],"negated":bool}
//!   {"type":"exists","field":...,"negated":bool}
//!   {"type":"bool_field","field":...,"negated":bool}
//!   {"type":"literal","value":bool}
//!   {"type":"and"|"or","children":[...]} / {"type":"not","child":...}
//!
//! Evaluation mirrors evaluate_leaf, including its negated-on-missing
//! semantics: an unresolvable field makes `!=`-style ops true and `=`-style
//! ops false. What a client can send more than once (query parameters,
//! headers, cookies) is compared value by value: `=`-style ops are true if
//! one of them matches, `!=`-style ops if none does. Else a harmless value
//! beside the harmful one would hide it from the rule.
//!
//! Rule phase is derived from the AST like the backend's translate():
//! any leaf touching an http.response.* field makes the whole rule run
//! on `http-response` streams.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;
use regex::Regex;
use serde_json::Value as Json;
use xngin_rs::{Request, Text, Value, Verdict};

use crate::config::{RuleAction, SecurityRuleCfg};
use crate::modules::geoip::GeoIp;
use crate::modules::lists::Lists;
use crate::modules::risk::RiskField;

/// Outcome of evaluating one rule's AST against a request.
pub enum RuleHit {
    /// First-match-wins terminal actions.
    Block(u16, String),
    Redirect(String, u16),
    CustomResponse(u16, String, String), // status, content-type, body
    Challenge,
    /// Ends the checks: no later rule, rate limit or WAF.
    Allow,
    /// No later rule, and not the stages that are named here.
    Skip { ratelimit: bool, waf: bool, all: bool },
    /// Only recorded: the next rules are still evaluated. Never returned by
    /// the evaluation, which hands it to its `logged`.
    Log,
}

/// Lookup services the evaluator needs (lists + geoip live on the
/// runtime bundle, swapped atomically on reload; `armor` is the
/// per-request API Armor extraction when the feature is enabled).
pub struct RuleCtx<'a> {
    pub lists: &'a Lists,
    pub geoip: &'a GeoIp,
    pub armor: Option<&'a crate::modules::armor::ArmorData>,
    /// populated between armor and rules (HAProxy order: geo → armor →
    /// risk → security rules).
    pub risk: Option<&'a crate::modules::risk::RiskOutcome<'a>>,
    /// `table_http_req_cnt(beacon_trust_table) gt 0` — sliding TTL,
    /// computed by the page_protect stage before rules.
    pub beacon_trusted: bool,
    /// CrowdSec LAPI/CTI signal — annotated before risk/security rules.
    pub crowdsec: Option<&'a crate::modules::crowdsec::CrowdsecHit>,
    /// Verified-bot claim + verification result; `None` when the request
    /// claimed no enabled bot.
    pub bot: Option<&'a crate::modules::verified_bots::BotOutcome>,
    /// Agent-governance fields (`principal.*`, `target.*`, `budget.*`);
    /// `None` outside governed targets (fields read as unset).
    pub gov: Option<&'a crate::modules::governance::GovFields>,
    /// `bola.*` and `sequence.*`, set by the business-logic stage.
    pub logic: crate::modules::logic::LogicFields,
}

/// Resolved field value — typed to match the Python evaluator's
/// int/bool/string comparisons. Text is borrowed from the request where it
/// can be: most rules look at a field and do not match.
#[derive(Debug, Clone, PartialEq)]
enum Val<'r> {
    S(Cow<'r, str>),
    /// Reads as its text.
    Ip(IpAddr),
    I(i64),
    B(bool),
}

impl<'r> Val<'r> {
    fn text(s: &'r (impl AsRef<str> + ?Sized)) -> Self {
        Val::S(Cow::Borrowed(s.as_ref()))
    }

    fn truthy(&self) -> bool {
        match self {
            Val::B(b) => *b,
            Val::S(s) => !s.is_empty(),
            Val::Ip(_) => true,
            Val::I(i) => *i != 0,
        }
    }

    fn as_str(&self) -> Cow<'_, str> {
        match self {
            Val::S(s) => Cow::Borrowed(s),
            Val::Ip(ip) => Cow::Owned(ip.to_string()),
            Val::I(i) => Cow::Owned(i.to_string()),
            Val::B(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Val::I(i) => Some(*i),
            Val::S(s) => s.parse().ok(),
            Val::Ip(_) => None,
            Val::B(b) => Some(*b as i64),
        }
    }

    /// Against a whole number. Text can hold a fraction, as coordinates do.
    fn cmp_int(&self, n: i64) -> Option<Ordering> {
        if let Some(i) = self.as_int() {
            return Some(i.cmp(&n));
        }
        match self {
            Val::S(s) => s.parse::<f64>().ok().filter(|f| f.is_finite())?.partial_cmp(&(n as f64)),
            _ => None,
        }
    }

    fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Val::Ip(ip) => Some(*ip),
            Val::S(s) => s.parse().ok(),
            Val::I(_) | Val::B(_) => None,
        }
    }
}

/// A field of an expression. Its name is looked up when the rules load, not
/// for every request.
#[derive(Clone)]
struct Field {
    /// What `read` goes by: the key of a bracket field, else the name.
    arg: Box<str>,
    read: Reader,
    /// Holds a list of words, as `principal.scopes` does.
    list: bool,
}

#[derive(Clone, Copy)]
enum Reader {
    One(Read),
    /// What can be there more than once.
    Each(ReadEach),
}

type Read = for<'f, 'r> fn(&'f str, &'r Request, &'r RuleCtx<'r>, bool) -> Option<Val<'r>>;
/// Hands over one value after the other, until one gets a `true`.
type ReadEach = for<'f, 'r> fn(&'f str, &'r Request, bool, &mut dyn FnMut(&Val<'_>) -> bool) -> bool;

impl Field {
    fn new(name: &str) -> Self {
        // Bracket fields first: base["key"] — mirrors resolve_field_value.
        let (arg, read) = match bracket(name) {
            Some((base, key)) => bracket_reader(base, key),
            None => match name {
                "http.request.user_agent" => ("user-agent".into(), Reader::Each(each_req_header)),
                "http.request.referer" => ("referer".into(), Reader::Each(each_req_header)),
                _ => (name.into(), Reader::One(reader(name))),
            },
        };
        Field { arg, read, list: corex_identity::principal::is_list_field(name) }
    }

    /// Whether `found` holds for a value of the field; not if it has none.
    fn any(
        &self,
        req: &Request,
        ctx: &RuleCtx<'_>,
        response: bool,
        mut found: impl FnMut(&Val<'_>) -> bool,
    ) -> bool {
        match self.read {
            Reader::One(read) => read(&self.arg, req, ctx, response).is_some_and(|v| found(&v)),
            Reader::Each(each) => each(&self.arg, req, response, &mut found),
        }
    }

    /// Something that is sent exists even if it is empty: `?debug`, `X-Test:`.
    /// Any other field says with an empty text, 0 or false that it is unset.
    fn exists(&self, req: &Request, ctx: &RuleCtx<'_>, response: bool) -> bool {
        let sent = matches!(self.read, Reader::Each(_));
        self.any(req, ctx, response, |v| sent || v.truthy())
    }
}

/// How a value has to be written to be found in `field`. What is the same
/// value in another spelling (`Example.com`, `us`, `AS13335`) would else never
/// match, and nobody would be told.
fn spelled_for(field: &str, value: &str) -> String {
    match field {
        "http.host" | "http.request.scheme" => value.to_ascii_lowercase(),
        "http.request.method" | "ip.geoip.country" | "ip.geoip.continent" => value.to_ascii_uppercase(),
        "ip.geoip.asnum" => {
            let number = value.get(2..).filter(|_| value[..2].eq_ignore_ascii_case("as"));
            number.unwrap_or(value).to_string()
        }
        _ => value.to_string(),
    }
}

/// The networks that `values` name, if `field` is an address.
fn as_nets(field: &str, values: &[String]) -> Option<Vec<IpNet>> {
    (field == "ip.src").then(|| values.iter().filter_map(|v| parse_net(v)).collect())
}

/// An address is a network of one.
fn parse_net(text: &str) -> Option<IpNet> {
    let text = text.trim();
    text.parse().ok().or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from))
}

/// Whether `expected` can only be meant for the path as the client wrote it:
/// the path that rules see has no escapes, empty segments or dot segments.
pub(crate) fn wants_raw_path(regex: bool, expected: &str) -> bool {
    let parts: &[&str] = match regex {
        true => &["\\.\\.", "\\.{2", "%", "//"],
        false => &["..", "%", "//", "/./"],
    };
    parts.iter().any(|part| expected.contains(part))
}

/// Bundle-load compiled view of security rules: AST with embedded regex/CIDR,
/// request/response split, and per-listener evaluation order.
#[derive(Default)]
pub struct Rules {
    request: RulePhaseSet,
    response: RulePhaseSet,
}

#[derive(Default)]
struct RulePhaseSet {
    rules: Vec<CompiledSecurityRule>,
    order: HashMap<Option<i64>, InScope>,
}

/// The rules of one listener.
#[derive(Default)]
struct InScope {
    /// Where they are in [`RulePhaseSet::rules`], in order.
    rules: Vec<usize>,
    /// One of them reads `ip.beacon_trusted`.
    beacon_trusted: bool,
    /// One of them reads a `bot.*` field.
    bot: bool,
}

struct CompiledSecurityRule {
    cfg: SecurityRuleCfg,
    ast: CompiledAst,
}

#[derive(Clone)]
enum CompiledAst {
    And(Vec<CompiledAst>),
    Or(Vec<CompiledAst>),
    Not(Box<CompiledAst>),
    Leaf(CompiledLeaf),
}

#[derive(Clone)]
enum CompiledLeaf {
    Literal(bool),
    BoolField {
        field: Field,
        negated: bool,
    },
    Exists {
        field: Field,
        negated: bool,
    },
    Compare {
        field: Field,
        op: CompareOp,
        expected: CompareExpected,
        negated: bool,
    },
    InLiterals {
        field: Field,
        values: Vec<String>,
        negated: bool,
    },
    InNets {
        field: Field,
        nets: Vec<IpNet>,
        negated: bool,
    },
    InList {
        field: Field,
        list_type: Box<str>,
        list_name: Box<str>,
        /// Patterns for the path: some want it as the client wrote it.
        path_patterns: bool,
        negated: bool,
    },
}

#[derive(Clone, Copy)]
enum CompareOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    Regex,
    NotRegex,
    Contains,
    StartsWith,
    EndsWith,
    InNet,
    Invalid,
}

#[derive(Clone)]
enum CompareExpected {
    Bool(bool),
    Int(i64),
    Str(String),
    Regex(Regex),
    IpNet(IpNet),
    Invalid,
}

impl Rules {
    pub fn load(rules: &[SecurityRuleCfg]) -> anyhow::Result<Self> {
        let mut request_rules = Vec::new();
        let mut response_rules = Vec::new();
        let mut sorted: Vec<&SecurityRuleCfg> = rules.iter().filter(|r| r.enabled).collect();
        sorted.sort_by_key(|r| r.priority);
        for rule in sorted {
            let is_response = ast_is_response(&rule.expression_ast);
            let ast = compile_ast(&rule.expression_ast).map_err(|err| {
                anyhow::anyhow!(
                    "invalid expression in security rule '{}' (id {}): {}",
                    rule.name,
                    rule.id,
                    err
                )
            })?;
            let compiled = CompiledSecurityRule {
                cfg: rule.clone(),
                ast,
            };
            if is_response {
                response_rules.push(compiled);
            } else {
                request_rules.push(compiled);
            }
        }
        Ok(Self {
            request: RulePhaseSet::build(request_rules),
            response: RulePhaseSet::build(response_rules),
        })
    }
}

impl RulePhaseSet {
    fn build(rules: Vec<CompiledSecurityRule>) -> Self {
        let mut listener_ids: HashMap<i64, ()> = HashMap::new();
        for r in &rules {
            for &id in &r.cfg.listener_ids {
                listener_ids.insert(id, ());
            }
        }
        let mut order = HashMap::new();
        order.insert(None, Self::indices_for(&rules, None));
        for &id in listener_ids.keys() {
            order.insert(Some(id), Self::indices_for(&rules, Some(id)));
        }
        Self { rules, order }
    }

    fn indices_for(rules: &[CompiledSecurityRule], listener: Option<i64>) -> InScope {
        let mut global = Vec::new();
        let mut scoped = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            if !in_scope(&r.cfg, listener) {
                continue;
            }
            if r.cfg.listener_ids.is_empty() {
                global.push(i);
            } else {
                scoped.push(i);
            }
        }
        let order = merge_priority_indices(rules, global, scoped);
        let reads = |pred: &dyn Fn(&str) -> bool| {
            order.iter().any(|i| ast_any_field(&rules[*i].cfg.expression_ast, pred))
        };
        InScope {
            beacon_trusted: reads(&|f| f == "ip.beacon_trusted"),
            bot: reads(&|f| f.starts_with("bot.")),
            rules: order,
        }
    }

    fn in_scope(&self, listener: Option<i64>) -> Option<&InScope> {
        // Listeners without scoped rules still receive the global order
        // (empty listener_ids). Falling back to None avoids skipping
        // global block/allow rules on unindexed listeners.
        self.order.get(&listener).or_else(|| self.order.get(&None))
    }

    /// The first rule that matches, and what it does. One that only logs is
    /// handed to `logged`, and does not end the search.
    fn evaluate(
        &self,
        listener: Option<i64>,
        req: &Request,
        ctx: &RuleCtx<'_>,
        response: bool,
        logged: &mut dyn FnMut(&SecurityRuleCfg),
    ) -> Option<(&SecurityRuleCfg, RuleHit)> {
        let rules = self.in_scope(listener)?.rules.iter().map(|i| &self.rules[*i]);
        for rule in rules.filter(|r| eval_compiled(&r.ast, req, ctx, response)) {
            match hit_of(&rule.cfg) {
                RuleHit::Log => logged(&rule.cfg),
                hit => return Some((&rule.cfg, hit)),
            }
        }
        None
    }
}

fn merge_priority_indices(
    rules: &[CompiledSecurityRule],
    global: Vec<usize>,
    scoped: Vec<usize>,
) -> Vec<usize> {
    let mut out = Vec::with_capacity(global.len() + scoped.len());
    let mut gi = 0;
    let mut si = 0;
    while gi < global.len() && si < scoped.len() {
        let gp = rules[global[gi]].cfg.priority;
        let sp = rules[scoped[si]].cfg.priority;
        if gp <= sp {
            out.push(global[gi]);
            gi += 1;
        } else {
            out.push(scoped[si]);
            si += 1;
        }
    }
    out.extend_from_slice(&global[gi..]);
    out.extend_from_slice(&scoped[si..]);
    out
}

#[derive(Default)]
pub struct RuleEngine;

impl RuleEngine {
    /// Evaluate using a precompiled [`Rules`] snapshot (preferred hot path).
    pub fn evaluate_compiled<'a>(
        compiled: &'a Rules,
        listener_id: Option<i64>,
        req: &Request,
        ctx: &RuleCtx<'_>,
        logged: &mut dyn FnMut(&SecurityRuleCfg),
    ) -> Option<(&'a SecurityRuleCfg, RuleHit)> {
        compiled.request.evaluate(listener_id, req, ctx, false, logged)
    }

    /// Response-phase rules — evaluated on `http-response` streams.
    /// True when any enabled response-phase rule in scope references
    /// ``ip.beacon_trusted`` (avoids cold Valkey trust lookups otherwise).
    pub fn response_rules_need_beacon_trusted(compiled: &Rules, listener_id: Option<i64>) -> bool {
        compiled.response.in_scope(listener_id).is_some_and(|s| s.beacon_trusted)
    }

    /// Response-phase rules that read `bot.*` — bot verification is
    /// re-read from the caches only when one is in scope.
    pub fn response_rules_need_bot(compiled: &Rules, listener_id: Option<i64>) -> bool {
        compiled.response.in_scope(listener_id).is_some_and(|s| s.bot)
    }

    pub fn evaluate_response_compiled<'a>(
        compiled: &'a Rules,
        listener_id: Option<i64>,
        req: &Request,
        ctx: &RuleCtx<'_>,
        logged: &mut dyn FnMut(&SecurityRuleCfg),
    ) -> Option<(&'a SecurityRuleCfg, RuleHit)> {
        compiled.response.evaluate(listener_id, req, ctx, true, logged)
    }
}

fn in_scope(rule: &SecurityRuleCfg, listener_id: Option<i64>) -> bool {
    rule.listener_ids.is_empty()
        || listener_id.is_some_and(|id| rule.listener_ids.contains(&id))
}

fn hit_of(rule: &SecurityRuleCfg) -> RuleHit {
    match rule.action {
        RuleAction::Block => RuleHit::Block(rule.status, rule.name.clone()),
        RuleAction::Allow => RuleHit::Allow,
        RuleAction::Redirect => {
            let url = rule
                .action_params
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("/")
                .to_string();
            let code = rule
                .action_params
                .get("code")
                .and_then(|v| v.as_u64())
                .unwrap_or(302) as u16;
            RuleHit::Redirect(url, code)
        }
        RuleAction::CustomResponse => RuleHit::CustomResponse(
            rule.status,
            rule.action_params
                .get("content_type")
                .and_then(|v| v.as_str())
                .unwrap_or("text/html")
                .into(),
            rule.action_params
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
        ),
        RuleAction::Challenge => RuleHit::Challenge,
        RuleAction::SkipRules => RuleHit::Skip { ratelimit: false, waf: false, all: false },
        RuleAction::SkipRulesRatelimit => {
            RuleHit::Skip { ratelimit: true, waf: false, all: false }
        }
        RuleAction::SkipRulesWaf => RuleHit::Skip { ratelimit: false, waf: true, all: false },
        RuleAction::SkipAll => RuleHit::Skip { ratelimit: true, waf: true, all: true },
        RuleAction::Log => RuleHit::Log,
    }
}

/// A rule runs at response phase when any leaf resolves to a
/// response-time field — same derivation as the backend's translate().
pub fn ast_is_response(ast: &Json) -> bool {
    let t = ast.get("type").and_then(Json::as_str).unwrap_or("");
    match t {
        "and" | "or" => ast
            .get("children")
            .and_then(Json::as_array)
            .is_some_and(|c| c.iter().any(ast_is_response)),
        "not" => ast.get("child").is_some_and(ast_is_response),
        _ => ast
            .get("field")
            .and_then(Json::as_str)
            .is_some_and(|f| f.starts_with("http.response.")),
    }
}

fn ast_any_field(ast: &Json, pred: &dyn Fn(&str) -> bool) -> bool {
    let t = ast.get("type").and_then(Json::as_str).unwrap_or("");
    match t {
        "and" | "or" => ast
            .get("children")
            .and_then(Json::as_array)
            .is_some_and(|c| c.iter().any(|n| ast_any_field(n, pred))),
        "not" => ast.get("child").is_some_and(|c| ast_any_field(c, pred)),
        _ => ast.get("field").and_then(Json::as_str).is_some_and(pred),
    }
}

/// True when any leaf references ``ip.beacon_trusted``.
pub fn ast_mentions_beacon(ast: &Json) -> bool {
    let t = ast.get("type").and_then(Json::as_str).unwrap_or("");
    match t {
        "and" | "or" => ast
            .get("children")
            .and_then(Json::as_array)
            .is_some_and(|c| c.iter().any(ast_mentions_beacon)),
        "not" => ast.get("child").is_some_and(ast_mentions_beacon),
        _ => ast
            .get("field")
            .and_then(Json::as_str)
            .is_some_and(|f| f == "ip.beacon_trusted"),
    }
}

// ------------------------------------------------------------------
// AST evaluation (evaluate / evaluate_leaf parity)
// ------------------------------------------------------------------

pub(crate) struct PreparedAst(CompiledAst);

impl PreparedAst {
    pub(crate) fn compile(node: &Json) -> Result<Self, String> {
        compile_ast(node).map(Self)
    }

    pub(crate) fn eval(&self, req: &Request, ctx: &RuleCtx<'_>, response: bool) -> bool {
        eval_compiled(&self.0, req, ctx, response)
    }
}

struct CompileOut {
    ast: CompiledAst,
    errors: Vec<String>,
}

fn compile_invalid(error: String) -> CompileOut {
    CompileOut {
        ast: CompiledAst::Leaf(CompiledLeaf::Literal(false)),
        errors: vec![error],
    }
}

fn compile_ast(node: &Json) -> Result<CompiledAst, String> {
    let out = compile_ast_complete(node);
    if out.errors.is_empty() {
        Ok(out.ast)
    } else {
        Err(out.errors.join("; "))
    }
}

fn compile_ast_complete(node: &Json) -> CompileOut {
    let t = node.get("type").and_then(Json::as_str).unwrap_or("");
    match t {
        "and" | "or" => {
            let Some(children) = node.get("children").and_then(Json::as_array) else {
                return compile_invalid(format!("'{t}' node is missing a children array"));
            };
            let mut out = Vec::with_capacity(children.len());
            let mut errors = Vec::new();
            for (idx, child_node) in children.iter().enumerate() {
                let child = compile_ast_complete(child_node);
                errors.extend(
                    child
                        .errors
                        .into_iter()
                        .map(|err| format!("children[{idx}]: {err}")),
                );
                out.push(child.ast);
            }
            let ast = if t == "and" {
                CompiledAst::And(out)
            } else {
                CompiledAst::Or(out)
            };
            CompileOut { ast, errors }
        }
        "not" => {
            let Some(child_node) = node.get("child") else {
                return compile_invalid("'not' node is missing a child".into());
            };
            let child = compile_ast_complete(child_node);
            let errors = child
                .errors
                .into_iter()
                .map(|err| format!("child: {err}"))
                .collect();
            CompileOut {
                ast: CompiledAst::Not(Box::new(child.ast)),
                errors,
            }
        }
        _ => {
            let (leaf, errors) = compile_leaf(node);
            CompileOut {
                ast: CompiledAst::Leaf(leaf),
                errors,
            }
        }
    }
}

/// The field that a leaf looks at. Asked for yes or no, the scheme stands for
/// HTTPS: every request has one, so "not empty" would always be a yes.
fn leaf_field(node: &Json) -> &str {
    let field = node.get("field").and_then(Json::as_str).unwrap_or("");
    let yes_or_no = node.get("type").and_then(Json::as_str) == Some("bool_field")
        || node.get("value").is_some_and(Json::is_boolean);
    if yes_or_no && field == "http.request.scheme" {
        return "http.request.tls";
    }
    field
}

fn compile_leaf(node: &Json) -> (CompiledLeaf, Vec<String>) {
    let t = node.get("type").and_then(Json::as_str).unwrap_or("");
    let negated = node.get("negated").and_then(Json::as_bool).unwrap_or(false);
    let field = leaf_field(node);
    match t {
        "literal" => (
            CompiledLeaf::Literal(node.get("value").and_then(Json::as_bool).unwrap_or(false)),
            Vec::new(),
        ),
        "bool_field" => (
            CompiledLeaf::BoolField {
                field: Field::new(field),
                negated,
            },
            Vec::new(),
        ),
        "exists" => (
            CompiledLeaf::Exists {
                field: Field::new(field),
                negated,
            },
            Vec::new(),
        ),
        "compare" => {
            let op_text = node.get("op").and_then(Json::as_str).unwrap_or("");
            let parsed_op = parse_compare_op(op_text);
            let op = parsed_op.unwrap_or(CompareOp::Invalid);
            let regex = matches!(op, CompareOp::Regex | CompareOp::NotRegex);
            let value = match node.get("value") {
                Some(Json::String(s)) if !regex => Json::String(spelled_for(field, s)),
                v => v.cloned().unwrap_or(Json::Null),
            };
            if let (CompareOp::Eq | CompareOp::Ne, Json::String(s)) = (op, &value) {
                if let Some(nets) = as_nets(field, std::slice::from_ref(s)) {
                    let negated = negated != matches!(op, CompareOp::Ne);
                    return (CompiledLeaf::InNets { field: Field::new(field), nets, negated }, Vec::new());
                }
            }
            let raw = field == "http.request.uri.path"
                && value.as_str().is_some_and(|v| wants_raw_path(regex, v));
            let field = if raw { RAW_PATH } else { field };
            let (expected, mut errors) = compile_expected(op, value);
            if parsed_op.is_none() {
                errors.insert(
                    0,
                    format!("compare field '{field}' has unknown operator '{op_text}'"),
                );
            }
            (
                CompiledLeaf::Compare {
                    field: Field::new(field),
                    op,
                    expected,
                    negated,
                },
                errors,
            )
        }
        "in_literals" => {
            let values: Vec<String> = node
                .get("values")
                .and_then(Json::as_array)
                .map(|vs| {
                    vs.iter()
                        .filter_map(|v| match v {
                            Json::String(s) => Some(spelled_for(field, s)),
                            Json::Number(n) => Some(n.to_string()),
                            Json::Bool(b) => Some(b.to_string()),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(nets) = as_nets(field, &values) {
                return (CompiledLeaf::InNets { field: Field::new(field), nets, negated }, Vec::new());
            }
            (
                CompiledLeaf::InLiterals {
                    field: Field::new(field),
                    values,
                    negated,
                },
                Vec::new(),
            )
        }
        "in_list" => (
            CompiledLeaf::InList {
                field: Field::new(field),
                list_type: node
                    .get("list_type")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .into(),
                list_name: node
                    .get("list_name")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .into(),
                path_patterns: field == "http.request.uri.path"
                    && node.get("list_type").and_then(Json::as_str) == Some("pattern"),
                negated,
            },
            Vec::new(),
        ),
        _ => (
            CompiledLeaf::Literal(false),
            vec![format!("unknown expression node type '{t}'")],
        ),
    }
}

fn parse_compare_op(op: &str) -> Option<CompareOp> {
    Some(match op {
        "=" => CompareOp::Eq,
        "!=" => CompareOp::Ne,
        ">" => CompareOp::Gt,
        "<" => CompareOp::Lt,
        ">=" => CompareOp::Ge,
        "<=" => CompareOp::Le,
        "~" => CompareOp::Regex,
        "!~" => CompareOp::NotRegex,
        "contains" => CompareOp::Contains,
        "starts_with" => CompareOp::StartsWith,
        "ends_with" => CompareOp::EndsWith,
        "in_net" => CompareOp::InNet,
        _ => return None,
    })
}

#[cfg(not(test))]
fn regex_new(pattern: &str) -> Result<Regex, regex::Error> {
    Regex::new(pattern)
}

#[cfg(test)]
fn regex_new(pattern: &str) -> Result<Regex, regex::Error> {
    regex_probe::note_construction(pattern);
    Regex::new(pattern)
}

#[cfg(test)]
mod regex_probe {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    type RegexCompileCounts = Mutex<HashMap<String, usize>>;

    fn counts() -> &'static RegexCompileCounts {
        static COUNTS: OnceLock<RegexCompileCounts> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(super) fn note_construction(pattern: &str) {
        let mut counts = counts().lock().unwrap();
        *counts.entry(pattern.to_string()).or_default() += 1;
    }

    pub(super) fn count_for(pattern: &str) -> usize {
        counts()
            .lock()
            .unwrap()
            .get(pattern)
            .copied()
            .unwrap_or_default()
    }
}

#[cfg(test)]
pub(crate) fn regex_compile_count_for(pattern: &str) -> usize {
    regex_probe::count_for(pattern)
}

fn compile_expected(op: CompareOp, expected: Json) -> (CompareExpected, Vec<String>) {
    if matches!(op, CompareOp::Invalid) {
        return (CompareExpected::Invalid, Vec::new());
    }
    match expected {
        Json::Bool(b) => {
            let errors = if matches!(op, CompareOp::InNet) {
                vec!["in_net expects a CIDR string, got boolean".to_string()]
            } else {
                Vec::new()
            };
            (CompareExpected::Bool(b), errors)
        }
        Json::Number(n) => {
            let mut errors = Vec::new();
            if matches!(op, CompareOp::InNet) {
                errors.push("in_net expects a CIDR string, got number".to_string());
            }
            if let Some(i) = n.as_i64() {
                (CompareExpected::Int(i), errors)
            } else {
                (CompareExpected::Invalid, errors)
            }
        }
        other => {
            let e = other.as_str().unwrap_or_default();
            match op {
                CompareOp::Regex | CompareOp::NotRegex => match regex_new(e) {
                    Ok(re) => (CompareExpected::Regex(re), Vec::new()),
                    Err(err) => (
                        CompareExpected::Invalid,
                        vec![format!("invalid regex pattern '{e}': {err}")],
                    ),
                },
                CompareOp::InNet => match e.parse::<IpNet>() {
                    Ok(net) => (CompareExpected::IpNet(net), Vec::new()),
                    Err(err) => (
                        CompareExpected::Invalid,
                        vec![format!("invalid CIDR '{e}': {err}")],
                    ),
                },
                CompareOp::Eq
                | CompareOp::Ne
                | CompareOp::Gt
                | CompareOp::Lt
                | CompareOp::Ge
                | CompareOp::Le
                | CompareOp::Contains
                | CompareOp::StartsWith
                | CompareOp::EndsWith => (CompareExpected::Str(e.to_string()), Vec::new()),
                CompareOp::Invalid => unreachable!(),
            }
        }
    }
}

fn eval_compiled(node: &CompiledAst, req: &Request, ctx: &RuleCtx<'_>, response: bool) -> bool {
    match node {
        CompiledAst::And(children) => children
            .iter()
            .all(|c| eval_compiled(c, req, ctx, response)),
        CompiledAst::Or(children) => children
            .iter()
            .any(|c| eval_compiled(c, req, ctx, response)),
        CompiledAst::Not(child) => !eval_compiled(child, req, ctx, response),
        CompiledAst::Leaf(leaf) => eval_compiled_leaf(leaf, req, ctx, response),
    }
}

fn eval_compiled_leaf(leaf: &CompiledLeaf, req: &Request, ctx: &RuleCtx<'_>, response: bool) -> bool {
    match leaf {
        CompiledLeaf::Literal(v) => *v,
        CompiledLeaf::BoolField { field, negated } => {
            field.any(req, ctx, response, |v| v.truthy()) != *negated
        }
        CompiledLeaf::Exists { field, negated } => field.exists(req, ctx, response) != *negated,
        CompiledLeaf::Compare {
            field,
            op,
            expected,
            negated,
        } => {
            let holds = |v: &Val<'_>| match (op, expected) {
                (CompareOp::Contains, CompareExpected::Str(e)) if field.list => {
                    v.as_str().split_whitespace().any(|t| t == e)
                }
                _ => compare_compiled(v, *op, expected).unwrap_or(false),
            };
            let result = match op {
                CompareOp::Ne | CompareOp::NotRegex => !field.any(req, ctx, response, |v| !holds(v)),
                _ => field.any(req, ctx, response, holds),
            };
            result != *negated
        }
        CompiledLeaf::InLiterals {
            field,
            values,
            negated,
        } => {
            let hit = field.any(req, ctx, response, |v| {
                let actual = v.as_str();
                if field.list {
                    actual.split_whitespace().any(|t| values.iter().any(|v| v == t))
                } else {
                    values.iter().any(|v| **v == *actual)
                }
            });
            hit != *negated
        }
        CompiledLeaf::InNets { field, nets, negated } => {
            let inside = |ip: IpAddr| nets.iter().any(|n| n.contains(&ip));
            field.any(req, ctx, response, |v| v.as_ip().is_some_and(inside)) != *negated
        }
        CompiledLeaf::InList {
            field,
            list_type,
            list_name,
            path_patterns,
            negated,
        } => {
            let hit = field.any(req, ctx, response, |v| in_list(list_type, list_name, v, req, ctx))
                || (*path_patterns
                    && uri_path(req).is_some_and(|raw| ctx.lists.raw_path_pattern_in(list_name, raw)));
            hit != *negated
        }
    }
}

fn compare_compiled(actual: &Val, op: CompareOp, expected: &CompareExpected) -> Option<bool> {
    match (op, expected) {
        (CompareOp::Eq, CompareExpected::Bool(b)) => Some(actual.truthy() == *b),
        (CompareOp::Ne, CompareExpected::Bool(b)) => Some(actual.truthy() != *b),
        (CompareOp::Eq, CompareExpected::Int(e)) => Some(actual.cmp_int(*e)?.is_eq()),
        (CompareOp::Ne, CompareExpected::Int(e)) => Some(actual.cmp_int(*e)?.is_ne()),
        (CompareOp::Gt, CompareExpected::Int(e)) => Some(actual.cmp_int(*e)?.is_gt()),
        (CompareOp::Lt, CompareExpected::Int(e)) => Some(actual.cmp_int(*e)?.is_lt()),
        (CompareOp::Ge, CompareExpected::Int(e)) => Some(actual.cmp_int(*e)?.is_ge()),
        (CompareOp::Le, CompareExpected::Int(e)) => Some(actual.cmp_int(*e)?.is_le()),
        (CompareOp::Eq, CompareExpected::Str(e)) => Some(actual.as_str() == *e),
        (CompareOp::Ne, CompareExpected::Str(e)) => Some(actual.as_str() != *e),
        (CompareOp::Regex, CompareExpected::Regex(re)) => Some(re.is_match(&actual.as_str())),
        (CompareOp::NotRegex, CompareExpected::Regex(re)) => Some(!re.is_match(&actual.as_str())),
        (CompareOp::Contains, CompareExpected::Str(e)) => Some(actual.as_str().contains(e)),
        (CompareOp::StartsWith, CompareExpected::Str(e)) => Some(actual.as_str().starts_with(e)),
        (CompareOp::EndsWith, CompareExpected::Str(e)) => Some(actual.as_str().ends_with(e)),
        (CompareOp::InNet, CompareExpected::IpNet(net)) => Some(net.contains(&actual.as_ip()?)),
        _ => None,
    }
}

fn in_list(list_type: &str, list_name: &str, actual: &Val, req: &Request, ctx: &RuleCtx<'_>) -> bool {
    if let "network" | "ip" = list_type {
        let ip = actual.as_ip().or_else(|| req.get_ip("src-ip"));
        return ip.is_some_and(|ip| ctx.lists.ip_in(list_name, &ip));
    }
    let s = actual.as_str();
    match list_type {
        "asn" => s
            .trim_start_matches("AS")
            .parse::<u32>()
            .ok()
            .is_some_and(|n| ctx.lists.asn_in(list_name, n)),
        "geo" | "country" => ctx.lists.geo_in(list_name, &s),
        // JA4 lists ship their JA4T rows as a separate `ja4t` kind under
        // the same name, so `http.request.ja4t in $ja4:x` checks both.
        "ja4" => ctx.lists.ja4_in(list_name, &s) || ctx.lists.ja4t_in(list_name, &s),
        "ja4t" => ctx.lists.ja4t_in(list_name, &s),
        "pattern" => ctx.lists.pattern_in(list_name, &s),
        _ => false,
    }
}

// ------------------------------------------------------------------
// Field resolution — the _FIELD_MAP/_BOOL_FIELDS/_BRACKET_FIELDS table,
// expressed over NOTIFY fields + agent-side lookups.
// ------------------------------------------------------------------

fn bracket_reader(base: &str, key: &str) -> (Box<str>, Reader) {
    // Header names are lower-case on the wire.
    let lower = || key.to_ascii_lowercase().into();
    match base {
        "http.request.headers" => (lower(), Reader::Each(each_req_header)),
        "http.request.cookies" => (key.into(), Reader::Each(each_cookie)),
        "http.request.uri.query" => (key.into(), Reader::Each(each_query_param)),
        "http.response.headers" => (lower(), Reader::Each(each_response_header)),
        // API Armor JWT claims — auth.claim_sub/iss/aud var parity.
        "auth.claim" => (key.into(), Reader::One(|key, _, ctx, _| claim(ctx, key))),
        _ => (key.into(), Reader::One(|_, _, _, _| None)),
    }
}

/// `http.request.uri.path` as the client wrote it, for [`wants_raw_path`].
const RAW_PATH: &str = "http.request.uri.path (raw)";

/// How to read a field that has no key.
fn reader(field: &str) -> Read {
    match field {
        "http.request.method" => |_, req, _, _| req.get("method").map(Val::text),
        "http.request.uri.path" => |_, req, _, _| normal_path(req).map(Val::S),
        RAW_PATH => |_, req, _, _| uri_path(req).map(Val::text),
        "http.request.uri" => |_, req, _, _| req.get("uri").map(Val::text),
        "http.request.full_uri" => |_, req, _, response| {
            Some(Val::S(Cow::Owned(format!(
                "{}://{}{}",
                sent(req, "scheme", "scheme").unwrap_or("http"),
                request_host(req, response).unwrap_or_default(),
                req.get("uri").unwrap_or("/")
            ))))
        },
        "http.request.uri.query" => |_, req, _, _| uri_query(req).map(Val::text),
        "http.host" => |_, req, _, response| request_host(req, response).map(Val::S),
        "http.request.version" => |_, req, _, _| req.get("http-version").map(Val::text),
        "http.request.version_numeric" => |_, req, _, _| {
            let mut it = req.get("http-version")?.split('.');
            let maj: i64 = it.next().and_then(|m| m.parse().ok()).unwrap_or(1);
            Some(Val::I(maj * 10 + it.next().and_then(|m| m.parse().ok()).unwrap_or(0)))
        },

        // TLS
        "http.request.tls" => |_, req, _, _| Some(Val::B(tls_on(req))),
        "http.request.scheme" => |_, req, _, _| sent(req, "scheme", "scheme").map(Val::text),
        "http.request.tls.cipher" => |_, req, _, _| var_of(req, "ssl_cipher").map(Val::text),
        "http.request.tls.version" => |_, req, _, _| sent(req, "tls-version", "tls_version").map(Val::text),
        "http.request.alpn" => |_, req, _, _| sent(req, "alpn", "alpn").map(Val::text),
        "http.request.ja4" => |_, req, _, _| req.get("ja4").map(Val::text),
        "http.request.ja4t" => |_, req, _, _| sent(req, "ja4t", "ja4t").map(Val::text),
        "http.request.ja4h" => |_, req, _, _| sent(req, "ja4h", "ja4h").map(Val::text),
        "http.request.h2fp" => |_, req, _, _| sent(req, "h2-fp", "h2fp").map(Val::text),
        "http.request.h3fp" => |_, req, _, _| sent(req, "h3-fp", "h3fp").map(Val::text),

        // Connection metadata derivable without the risk module
        "http.request.hour" => |_, _, _, _| Some(Val::I(chrono_free_hour())),
        "http.request.uri_length" => |_, req, _, _| req.get("uri").map(|u| Val::I(u.len() as i64)),
        "http.request.user_agent_length" => |_, req, _, response| {
            req_header_last(req, "user-agent", response).map(|s| Val::I(s.len() as i64))
        },
        // risk_capture parity: param_keys is one initial char per param
        // ("nil" sentinel → 0); no fingerprint → 0, not a query recount.
        "http.request.param_count" => |_, _, ctx, _| {
            Some(Val::I(match ctx.armor.map(|a| a.fp.param_keys()) {
                None | Some("nil") => 0,
                Some(keys) => keys.len() as i64,
            }))
        },
        // risk_capture chain: h2→1; conn close→0; conn keep-alive→1;
        // HTTP/1.1→1; else 0.
        "http.request.keep_alive" => |_, req, _, response| {
            let ver = req.get("http-version").unwrap_or("1.1");
            let conn = lowercase(req_header_last(req, "connection", response).unwrap_or_default());
            Some(Val::B(
                ver.contains('2')
                    || (!conn.contains("close")
                        && (conn.contains("keep-alive") || ver == "1.1")),
            ))
        },
        "http.request.geo_lang_mismatch" => |_, req, ctx, response| geo_lang_mismatch(req, ctx, response).map(Val::B),
        // risk_capture: geoip tz → approx UTC offset → client-local hour
        // outside 6..=23 → '1'; unknown tz → '0'.
        "http.request.geoip.timezone_mismatch" => |_, req, ctx, _| {
            let tz = src_ip(req).and_then(|ip| ctx.geoip.time_zone(&ip));
            Some(Val::B(match tz.as_deref().and_then(tz_offset) {
                Some(off) => {
                    let client_hour = ((chrono_free_hour() + off as i64) % 24 + 24) % 24;
                    !(6..=23).contains(&client_hour)
                }
                None => false,
            }))
        },

        // IP / GeoIP — agent-side MMDB lookups (geoip2 module parity)
        "ip.src" => |_, req, _, _| src_ip(req).map(Val::Ip),
        "ip.geoip.country" => |_, req, ctx, _| geo(ctx.geoip.country_code(&src_ip(req)?)),
        "ip.geoip.asnum" => |_, req, ctx, _| {
            geo(ctx.geoip.asn_number(&src_ip(req)?).map(|n| n.to_string()))
        },
        "ip.geoip.continent" => |_, req, ctx, _| geo(ctx.geoip.continent_code(&src_ip(req)?)),
        "ip.geoip.city" => |_, req, ctx, _| geo(ctx.geoip.city_name(&src_ip(req)?)),
        "ip.geoip.region" => |_, req, ctx, _| geo(ctx.geoip.region_code(&src_ip(req)?)),
        "ip.geoip.postal_code" => |_, req, ctx, _| geo(ctx.geoip.postal_code(&src_ip(req)?)),
        "ip.geoip.timezone" => |_, req, ctx, _| geo(ctx.geoip.time_zone(&src_ip(req)?)),
        "ip.geoip.latitude" => |_, req, ctx, _| geo(ctx.geoip.latitude(&src_ip(req)?)),
        "ip.geoip.longitude" => |_, req, ctx, _| geo(ctx.geoip.longitude(&src_ip(req)?)),
        // Page Protect beacon table — the ACL was always emitted so
        // risk rules referencing it match (false) rather than missing.
        "ip.beacon_trusted" => |_, _, ctx, _| Some(Val::B(ctx.beacon_trusted)),
        "crowdsec.matched" => |_, _, ctx, _| Some(Val::B(ctx.crowdsec.is_some_and(|c| c.matched()))),
        "crowdsec.decision" => |_, _, ctx, _| {
            Some(Val::text(ctx.crowdsec.map(|c| c.decision()).unwrap_or_default()))
        },
        "crowdsec.scenario" => |_, _, ctx, _| {
            Some(Val::text(ctx.crowdsec.map(|c| c.scenario()).unwrap_or_default()))
        },
        "crowdsec.origin" => |_, _, ctx, _| {
            Some(Val::text(ctx.crowdsec.map(|c| c.origin()).unwrap_or_default()))
        },
        "crowdsec.score" => |_, _, ctx, _| Some(Val::I(ctx.crowdsec.map(|c| c.score).unwrap_or(0))),
        "crowdsec.score_source" => |_, _, ctx, _| {
            Some(Val::text(ctx.crowdsec.map_or("none", |c| c.score_source)))
        },
        "bola.flagged" => |_, _, ctx, _| Some(Val::B(ctx.logic.flagged)),
        "bola.distinct_objects" => |_, _, ctx, _| Some(Val::I(ctx.logic.distinct_objects as i64)),
        "sequence.violated" => |_, _, ctx, _| Some(Val::B(ctx.logic.out_of_order)),
        "bot.matched" => |_, _, ctx, _| Some(Val::B(ctx.bot.is_some())),
        "bot.verified" => |_, _, ctx, _| Some(Val::B(ctx.bot.is_some_and(|b| b.verified()))),
        "bot.verification_pending" => |_, _, ctx, _| Some(Val::B(ctx.bot.is_some_and(|b| b.pending))),
        "bot.slug" => |_, _, ctx, _| Some(Val::text(ctx.bot.map_or("", |b| &b.slug))),
        "bot.name" => |_, _, ctx, _| Some(Val::text(ctx.bot.map_or("", |b| &b.name))),
        "bot.category" => |_, _, ctx, _| Some(Val::text(ctx.bot.map_or("", |b| &b.category))),
        "bot.key_id" => |_, _, ctx, _| {
            Some(Val::text(ctx.bot.and_then(|b| b.key_id.as_deref()).unwrap_or_default()))
        },
        "bot.verification_method" => |_, _, ctx, _| {
            Some(Val::text(ctx.bot.map(|b| b.method_str()).unwrap_or_default()))
        },

        _ if field.starts_with("principal.")
            || field.starts_with("target.")
            || field.starts_with("budget.") =>
        {
            if crate::modules::governance::integer_field(field) {
                |field, _, ctx, _| ctx.gov?.get(field)?.parse().ok().map(Val::I)
            } else {
                |field, _, ctx, _| ctx.gov?.get(field).map(Val::text)
            }
        }

        // risk.<slug>.<what> + default aliases — populated by the risk
        // stage between armor and rules (missing → unset-var semantics).
        _ if field.starts_with("risk.") => |field, _, ctx, _| {
            let rest = &field["risk.".len()..];
            let (slug, what) = rest.rsplit_once('.').unwrap_or(("default", rest));
            match ctx.risk?.field(slug, what)? {
                RiskField::Number(n) => Some(Val::I(n)),
                // An empty string is a meaningful value (no hits), so
                // `!= ""` comparisons behave like the populated var did.
                RiskField::Names(v) => Some(v.parse().map(Val::I).unwrap_or(Val::text(v))),
            }
        },

        // req_fp fingerprint subfields (req_fp_capture parity) — read
        // the precomputed fingerprint on ctx.armor, there whenever a
        // fingerprint exists (fp_only mode included; req_fp was an
        // independent module), unlike gql/auth fields that only exist when
        // api_armor actually ran. `cipher_count` / `ext_count` decode from
        // the JA4_a block (t13d1516h2 → 15/16).
        "http.request.fingerprint.content_type" => |_, _, ctx, _| Some(Val::text(ctx.armor?.fp.ctype())),
        "http.request.fingerprint.param_keys" => |_, _, ctx, _| Some(Val::text(ctx.armor?.fp.param_keys())),
        "http.request.fingerprint.param_types" => |_, _, ctx, _| Some(Val::text(ctx.armor?.fp.param_types())),
        "http.request.fingerprint.param_lens" => |_, _, ctx, _| Some(Val::text(ctx.armor?.fp.param_lens())),
        "http.request.fingerprint.path_depth" => |_, _, ctx, _| {
            Some(Val::I(ctx.armor?.fp.path_depth().parse().unwrap_or(0)))
        },
        "http.request.fingerprint.header_count" => |_, _, ctx, _| {
            Some(Val::I(ctx.armor?.fp.hdr_count().parse().unwrap_or(0)))
        },
        "http.request.fingerprint.header_list" => |_, _, ctx, _| Some(Val::text(ctx.armor?.fp.hdr_list())),
        "http.request.fingerprint.auth_type" => |_, _, ctx, _| Some(Val::text(ctx.armor?.fp.auth_type())),
        "http.request.fingerprint.body_depth" => |_, _, ctx, _| Some(Val::I(ctx.armor?.fp.body_depth as i64)),
        "http.request.fingerprint.cipher_count" => |_, req, _, _| ja4_counts(req).map(|(c, _)| Val::I(c)),
        "http.request.fingerprint.ext_count" => |_, req, _, _| ja4_counts(req).map(|(_, e)| Val::I(e)),
        "http.request.fingerprint" => |_, _, ctx, _| Some(Val::text(ctx.armor?.fp.partial())),

        // GraphQL (api_body_parse parity — non-graphql traffic reports
        // empty+valid so `graphql.valid = false` doesn't match it).
        "graphql.operation" => |_, _, ctx, _| {
            Some(Val::text(armored(ctx)?.gql.as_ref().map_or("", |g| &g.operation)))
        },
        "graphql.depth" => |_, _, ctx, _| {
            Some(Val::I(armored(ctx)?.gql.as_ref().map_or(0, |g| g.depth as i64)))
        },
        "graphql.complexity" => |_, _, ctx, _| {
            Some(Val::I(armored(ctx)?.gql.as_ref().map_or(0, |g| g.complexity as i64)))
        },
        "graphql.field_count" => |_, _, ctx, _| {
            Some(Val::I(armored(ctx)?.gql.as_ref().map_or(0, |g| g.field_count as i64)))
        },
        "graphql.alias_count" => |_, _, ctx, _| {
            Some(Val::I(armored(ctx)?.gql.as_ref().map_or(0, |g| g.alias_count as i64)))
        },
        "graphql.fragment_count" => |_, _, ctx, _| {
            Some(Val::I(armored(ctx)?.gql.as_ref().map_or(0, |g| g.fragment_count as i64)))
        },
        "graphql.query_hash" => |_, _, ctx, _| {
            Some(Val::text(armored(ctx)?.gql.as_ref().map_or("", |g| &g.query_hash)))
        },
        "graphql.valid" => |_, _, ctx, _| {
            Some(Val::B(armored(ctx)?.gql.as_ref().is_none_or(|g| g.valid)))
        },

        // Schema + auth + profile (api_schema_valid/auth_* var parity —
        // defaults are TRUE; only a checked failure flips them).
        "api.schema_valid" => |_, _, ctx, _| Some(Val::B(armored(ctx)?.schema_valid)),
        "api.schema_errors" => |_, _, ctx, _| Some(Val::text(&armored(ctx)?.schema_errors)),
        "api.profile_anomaly" => |_, _, ctx, _| Some(Val::B(armored(ctx)?.profile_anomaly)),
        "auth.valid" => |_, _, ctx, _| Some(Val::B(armored(ctx)?.auth_valid)),
        "auth.type" => |_, _, ctx, _| Some(Val::text(&armored(ctx)?.auth_kind)),
        "auth.error" => |_, _, ctx, _| Some(Val::text(&armored(ctx)?.auth_error)),
        "auth.claim.sub" => |_, _, ctx, _| claim(ctx, "sub"),
        "auth.claim.iss" => |_, _, ctx, _| claim(ctx, "iss"),
        "auth.claim.aud" => |_, _, ctx, _| claim(ctx, "aud"),

        // Response-phase fields
        "http.response.status_code" => |_, req, _, response| {
            let status = response.then(|| crate::modules::request_u64(req, "status"))??;
            i64::try_from(status).ok().map(Val::I)
        },

        // risk.* — computed by the risk module (Phase 2 tail); rules
        // referencing it get missing-field semantics until then.
        _ => |_, _, _, _| None,
    }
}

/// The API Armor results — only there when api_armor actually ran on this
/// request (`armored` flag), so non-armored traffic reports missing like
/// the old var-unset semantics.
fn armored<'r>(ctx: &'r RuleCtx<'r>) -> Option<&'r crate::modules::armor::ArmorData> {
    ctx.armor.filter(|a| a.armored)
}

fn claim<'r>(ctx: &'r RuleCtx<'r>, key: &str) -> Option<Val<'r>> {
    let v = ctx.armor?.claims.get(key)?;
    Some(match v.as_str() {
        Some(s) => Val::text(s),
        None => Val::S(Cow::Owned(v.to_string())),
    })
}

fn geo<'r>(found: Option<String>) -> Option<Val<'r>> {
    found.map(|v| Val::S(Cow::Owned(v)))
}

/// `s.to_lowercase()`, without a copy when it already is.
fn lowercase(s: &str) -> Cow<'_, str> {
    if s.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.to_lowercase())
    }
}

/// JA4_a block → (cipher_count, ext_count). Format `t13d1516h2`:
/// proto char, 2-digit version, d/i SNI flag, 2-digit cipher count,
/// 2-digit ext count, rest = truncated hash. risk_fp parity.
fn ja4_counts(req: &Request) -> Option<(i64, i64)> {
    let ja4 = req.get("ja4")?;
    let a = ja4.split('_').next().unwrap_or("");
    if a.len() < 8 {
        return None;
    }
    let ciphers: i64 = a[4..6].parse().ok()?;
    let exts: i64 = a[6..8].parse().ok()?;
    Some((ciphers, exts))
}

fn bracket(field: &str) -> Option<(&str, &str)> {
    let start = field.find('[')?;
    if !field.ends_with(']') {
        return None;
    }
    let key = field[start + 1..field.len() - 1].trim_matches('"');
    Some((&field[..start], key))
}

pub(crate) fn header_last<'r>(req: &'r Request, name: &str) -> Option<&'r str> {
    // req.hdr(name) returns the LAST occurrence — same semantics here.
    let values = if name.bytes().any(|b| b.is_ascii_uppercase()) {
        req.headers.get(&name.to_ascii_lowercase())
    } else {
        req.headers.get(name)
    };
    values?.last().map(Text::as_str)
}

/// The host that the request is for, as `$host` has it: in lower case, without
/// port and final dot. Angie does not send it with a response.
pub(crate) fn request_host(req: &Request, response: bool) -> Option<Cow<'_, str>> {
    if let Some(host) = req.get("host").filter(|h| !h.is_empty()) {
        return Some(host.into());
    }
    let host = req_header_last(req, "host", response)?;
    let name = match host.rfind(':') {
        Some(colon) if !host[colon..].contains(']') => &host[..colon],
        _ => host,
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    Some(if name.bytes().any(|b| b.is_ascii_uppercase()) { name.to_ascii_lowercase().into() } else { name.into() })
}

/// Read a request header, handling `http-response` streams where `req.headers`
/// holds response headers and original request headers live in `req-headers`.
fn req_header_last<'r>(req: &'r Request, name: &str, response: bool) -> Option<&'r str> {
    if !response {
        return header_last(req, name);
    }
    if let Some(Value::Kvl(pairs)) = req.fields.get("req-headers") {
        let mut last = None;
        for (k, v) in pairs {
            if k.eq_ignore_ascii_case(name) {
                if let Value::Str(s) = v {
                    last = Some(s.as_str());
                }
            }
        }
        return last;
    }
    None
}

pub(crate) fn uri_path(req: &Request) -> Option<&str> {
    req.get("uri")?.split('?').next()
}

pub(crate) fn uri_query(req: &Request) -> Option<&str> {
    req.get("uri")?.split_once('?').map(|(_, q)| q)
}

/// The path as Angie reads it to find the location: without escapes, empty
/// segments and dot segments. Applications read it like that as well, so a rule
/// for `/admin` has to see `//admin`, `/%61dmin` and `/x/../admin` as that.
pub(crate) fn normal_path(req: &Request) -> Option<Cow<'_, str>> {
    uri_path(req).map(normalize_path)
}

fn normalize_path(raw: &str) -> Cow<'_, str> {
    let raw = raw.split('#').next().unwrap_or("");
    if !raw.contains('%') && !raw.contains("//") && !raw.contains("/.") {
        return Cow::Borrowed(raw);
    }
    // A `+` is one in a path.
    let path = if raw.contains('%') { percent_decode(raw, false) } else { raw.to_string() };
    let mut parts: Vec<&str> = Vec::new();
    let mut open = false; // ends in a slash
    for part in path.split('/') {
        open = matches!(part, "" | "." | "..");
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut out = String::with_capacity(path.len());
    for part in &parts {
        out.push('/');
        out.push_str(part);
    }
    if open || out.is_empty() {
        out.push('/');
    }
    Cow::Owned(out)
}

fn each_query_param(key: &str, req: &Request, _: bool, found: &mut dyn FnMut(&Val<'_>) -> bool) -> bool {
    let pairs = uri_query(req).into_iter().flat_map(|q| q.split('&'));
    pairs.map(|pair| pair.split_once('=').unwrap_or((pair, ""))).any(|(k, v)| {
        !k.is_empty()
            && (if k.contains(['%', '+']) { url_decode(k) == key } else { *k == *key })
            && found(&Val::S(url_decode(v).into()))
    })
}

/// The request's headers of this name; a response brings them in `req-headers`.
fn req_headers<'r>(req: &'r Request, name: &'r str, response: bool) -> impl Iterator<Item = &'r str> {
    let own = if response { None } else { req.headers.get(name) };
    let carried = match req.fields.get("req-headers") {
        Some(Value::Kvl(pairs)) if response => pairs.as_slice(),
        _ => &[],
    };
    let carried = carried.iter().filter_map(move |(k, v)| match v {
        Value::Str(s) if k.eq_ignore_ascii_case(name) => Some(s.as_str()),
        _ => None,
    });
    own.into_iter().flatten().map(Text::as_str).chain(carried)
}

fn each_req_header(name: &str, req: &Request, response: bool, found: &mut dyn FnMut(&Val<'_>) -> bool) -> bool {
    req_headers(req, name, response).any(|v| found(&Val::text(v)))
}

fn each_response_header(name: &str, req: &Request, response: bool, found: &mut dyn FnMut(&Val<'_>) -> bool) -> bool {
    if !response {
        return false;
    }
    match req.headers.get(name) {
        Some(values) if !values.is_empty() => values.iter().any(|v| found(&Val::text(v))),
        _ => crate::modules::response_header(req, name).is_some_and(|v| found(&Val::S(v))),
    }
}

fn each_cookie(key: &str, req: &Request, response: bool, found: &mut dyn FnMut(&Val<'_>) -> bool) -> bool {
    req_headers(req, "cookie", response)
        .flat_map(|h| h.split(';'))
        .filter_map(|part| part.split_once('='))
        .any(|(k, v)| k.trim() == key && found(&Val::text(v.trim())))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn url_decode(s: &str) -> String {
    percent_decode(s, true)
}

fn percent_decode(s: &str, plus_is_space: bool) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(b[i + 1]), hex_nibble(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(if plus_is_space && b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn tls_on(req: &Request) -> bool {
    matches!(req.fields.get("tls"), Some(Value::Bool(true)))
        || sent(req, "scheme", "scheme") == Some("https")
}

/// A field of the request. Angie does not send all of them again with the
/// response: the generated config then has the value in a variable, on
/// listeners with a response rule that reads it.
fn sent<'r>(req: &'r Request, field: &str, var: &str) -> Option<&'r str> {
    req.get(field).or_else(|| var_of(req, var).filter(|v| !v.is_empty()))
}

/// http or https, as the visitor sees it: a load balancer in front of Angie may
/// have ended TLS. For signatures and links only, since Angie believes any
/// proxy in a trusted network. Rules go by the connection.
pub(crate) fn visitor_scheme(req: &Request) -> Option<&str> {
    var_of(req, "visitor_scheme")
        .filter(|scheme| !scheme.is_empty())
        .or_else(|| req.get("scheme"))
}

/// Set if Angie answers with a redirect of its own whoever is not stopped here,
/// so that no application gets the request: "https" on a listener that sends
/// everything to HTTPS, "rule" for a redirect (`_checked_redirect_body` in
/// backend/app/services/angie.py).
pub(crate) fn redirected(req: &Request) -> Option<&str> {
    var_of(req, "redirect").filter(|kind| !kind.is_empty())
}

pub(crate) fn src_ip(req: &Request) -> Option<std::net::IpAddr> {
    req.get_ip("src-ip").or_else(|| req.get("src-ip")?.parse().ok())
}

/// geo_lang_mismatch parity: first accept-language country token vs the
/// GeoIP country of the client IP.
/// risk_capture parity: '1' when geoip country is known AND the
/// (lowercased) Accept-Language header doesn't contain it — including
/// the country-known + header-absent case. Unknown/no geoip → '0'.
fn geo_lang_mismatch(req: &Request, ctx: &RuleCtx<'_>, response: bool) -> Option<bool> {
    let ip = src_ip(req)?;
    let country = ctx
        .geoip
        .country_code(&ip)
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    if country.is_empty() {
        return Some(false);
    }
    let alang = lowercase(req_header_last(req, "accept-language", response).unwrap_or_default());
    Some(alang.is_empty() || !alang.contains(&country))
}

/// Local hour (0-23) — risk_fp.req_hour parity. UTC to keep the value
/// identical across agent and engine containers (both run TZ=UTC).
/// risk_capture's TZ_OFFSETS parity — approximate UTC offsets for the
/// geoip timezones seen most often; unknown → None → no mismatch.
fn tz_offset(tz: &str) -> Option<i32> {
    Some(match tz {
        "Asia/Tokyo" => 9,
        "Asia/Shanghai" | "Asia/Singapore" | "Asia/Seoul" | "Asia/Hong_Kong" => 8,
        "Asia/Kolkata" => 5,
        "Asia/Dubai" => 4,
        "Europe/London" | "UTC" => 0,
        "Europe/Paris" | "Africa/Lagos" | "Europe/Berlin" | "Europe/Madrid"
        | "Europe/Amsterdam" | "Europe/Istanbul" => 1,
        "Europe/Moscow" => 3,
        "America/New_York" => -5,
        "America/Chicago" | "America/Mexico_City" => -6,
        "America/Denver" => -7,
        "America/Los_Angeles" | "America/Vancouver" => -8,
        "America/Sao_Paulo" => -3,
        "Africa/Johannesburg" => 2,
        "America/Toronto" => -5,
        "Australia/Sydney" => 10,
        "Pacific/Auckland" => 12,
        _ => return None,
    })
}

fn chrono_free_hour() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ((secs % 86400) / 3600) as i64
}

/// Read a var out of the NOTIFY `vars` KVL.
pub(crate) fn var_of<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    if let Some(Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k.as_str() == name {
                if let Value::Str(s) = v {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// Unused-verdict helper kept for the response-transform stage.
#[allow(dead_code)]
fn _verdict_headers(v: &mut Verdict, set: &[(String, String)]) {
    v.res_set_headers.extend(set.iter().cloned());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::Ipv4Addr;

    fn req(fields: &[(&str, Value)], headers: &[(&str, &str)]) -> Request {
        Request {
            msg: "http-request".into(),
            fields: fields.iter().cloned().map(|(k, v)| (k.to_string(), v)).collect(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), vec![v.to_string().into()]))
                .collect(),
            body: Vec::new(),
            async_mode: false,
            full_body: false,
            body_truncated: false,
            headers_truncated: false,
        }
    }

    fn ctx() -> (Lists, GeoIp) {
        (Lists::load(&Default::default()), GeoIp::load(&Default::default()))
    }

    fn eval_prepared(node: &Json, req: &Request, ctx: &RuleCtx<'_>, response: bool) -> bool {
        PreparedAst(compile_ast_complete(node).ast).eval(req, ctx, response)
    }

    /// Shared parity fixture with `shared/expression_core.py` and the MCP
    /// gateway's evaluator (`crates/corex-identity/tests/fixtures`).
    #[test]
    fn governance_expression_fixtures() {
        use crate::modules::governance::GovFields;

        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../crates/corex-identity/tests/fixtures/expr_governance.json");
        let doc: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let (lists, geo) = ctx();
        let r = req(&[], &[]);
        let mut ran = 0;
        for case in doc["cases"].as_array().unwrap() {
            let planes = case.get("planes").and_then(Json::as_array);
            if planes.is_some_and(|p| !p.iter().any(|v| v == "http")) {
                continue;
            }
            let name = case["name"].as_str().unwrap();
            let fields = doc["contexts"][case["context"].as_str().unwrap()].as_object().unwrap();
            let gov = GovFields::from_pairs(fields.iter().map(|(k, v)| {
                (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))
            }));
            let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: Some(&gov), logic: Default::default() };
            let want = case["expect"].as_bool().unwrap();
            assert_eq!(eval_prepared(&case["ast"], &r, &c, false), want, "compiled: {name}");
            ran += 1;
        }
        assert!(ran >= 30, "only {ran} http cases ran");
    }

    #[test]
    fn compare_ops() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let r = req(
            &[
                ("method", Value::Str("POST".into())),
                ("uri", Value::Str("/api/users?x=1".into())),
                ("host", Value::Str("ex.com".into())),
            ],
            &[("user-agent", "curl/8")],
        );
        let t = |node| eval_prepared(&node, &r, &c, false);
        assert!(t(json!({"type":"compare","field":"http.request.method","op":"=","value":"POST"})));
        assert!(!t(json!({"type":"compare","field":"http.request.method","op":"=","value":"GET"})));
        assert!(t(json!({"type":"compare","field":"http.request.uri.path","op":"starts_with","value":"/api"})));
        assert!(t(json!({"type":"compare","field":"http.request.uri.query","op":"=","value":"x=1"})));
        assert!(t(json!({"type":"compare","field":"http.request.uri.query[\"x\"]","op":"=","value":"1"})));
        assert!(t(json!({"type":"compare","field":"http.request.user_agent","op":"~","value":"curl/.*"})));
        assert!(t(json!({"type":"bool_field","field":"http.request.method"})));
        assert!(t(json!({"type":"exists","field":"http.request.headers[\"user-agent\"]"})));
    }

    #[test]
    fn a_scheme_without_a_comparison_asks_for_https() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let field = "http.request.scheme";
        for (scheme, https) in [("https", true), ("http", false)] {
            let r = req(&[("scheme", Value::Str(scheme.into()))], &[]);
            for (node, expected) in [
                (json!({"type":"bool_field","field":field}), https),
                (json!({"type":"bool_field","field":field,"negated":true}), !https),
                (json!({"type":"compare","field":field,"op":"=","value":true}), https),
                (json!({"type":"compare","field":field,"op":"=","value":false}), !https),
                (json!({"type":"compare","field":field,"op":"!=","value":true}), !https),
                (json!({"type":"compare","field":field,"op":"=","value":"https"}), https),
                (json!({"type":"compare","field":field,"op":"=","value":"http"}), !https),
                (json!({"type":"compare","field":field,"op":"!=","value":"https"}), !https),
                (json!({"type":"compare","field":field,"op":"=","value":"HTTPS"}), https),
                (json!({"type":"compare","field":field,"op":"!=","value":"HTTP"}), https),
                (json!({"type":"compare","field":field,"op":"!=","value":"Https"}), !https),
                (json!({"type":"exists","field":field}), true),
            ] {
                assert_eq!(eval_prepared(&node, &r, &c, false), expected, "{scheme}: {node}");
            }
        }
    }

    #[test]
    fn missing_field_negation_semantics() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let r = req(&[], &[]);
        let t = |node| eval_prepared(&node, &r, &c, false);
        // Python evaluate_leaf: missing field + `!=` → true, `=` → false.
        assert!(t(json!({"type":"compare","field":"http.request.ja4","op":"!=","value":"x"})));
        assert!(!t(json!({"type":"compare","field":"http.request.ja4","op":"=","value":"x"})));
        // negated flag flips both.
        assert!(t(json!({"type":"compare","field":"http.request.ja4","op":"=","value":"x","negated":true})));
        assert!(!t(json!({"type":"exists","field":"http.request.ja4"})));
        assert!(t(json!({"type":"exists","field":"http.request.ja4","negated":true})));
        for f in ["http.request.ja4h", "http.request.ja4t", "http.request.h2fp", "http.request.h3fp"] {
            assert!(!t(json!({"type":"exists","field":f})));
            assert!(t(json!({"type":"compare","field":f,"op":"!=","value":"x"})));
        }
    }

    /// Seeded UA vs pseudo-header-order risk rules — same ASTs and cases the
    /// backend asserts in test_pseudo_order_rules.py.
    #[test]
    fn pseudo_order_golden_parity() {
        let golden: Json =
            serde_json::from_str(include_str!("../../../shared/pseudo-order-golden.json")).unwrap();
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let rules = golden["rules"].as_object().unwrap();
        for case in golden["cases"].as_array().unwrap() {
            let mut fields = Vec::new();
            for (key, notify) in [("h2fp", "h2-fp"), ("h3fp", "h3-fp")] {
                let v = case[key].as_str().unwrap();
                if !v.is_empty() {
                    fields.push((notify, Value::Str(v.to_string().into())));
                }
            }
            let r = req(&fields, &[("user-agent", case["user_agent"].as_str().unwrap())]);
            let mut hits: Vec<&str> = rules
                .iter()
                .filter(|(_, ast)| eval_prepared(ast, &r, &c, false))
                .map(|(name, _)| name.as_str())
                .collect();
            hits.sort_unstable();
            let mut want: Vec<&str> =
                case["matches"].as_array().unwrap().iter().map(|m| m.as_str().unwrap()).collect();
            want.sort_unstable();
            assert_eq!(hits, want, "case {}", case["name"]);
        }
    }

    #[test]
    fn xngin_fingerprint_fields_read_notify_keys() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let r = req(
            &[
                ("ja4h", Value::Str("ge11cn04enus_abc".into())),
                ("ja4t", Value::Str("64240_2-4-8-1-3_1460_7".into())),
                ("h2-fp", Value::Str("1:65536;4:6291456|15663105|0|m,a,s,p".into())),
                ("h3-fp", Value::Str("1:65536|4|0,2,3|0:0:0:1:2:3:0:0|m,s,p,a|all".into())),
            ],
            &[],
        );
        let t = |node| eval_prepared(&node, &r, &c, false);
        assert!(t(json!({"type":"compare","field":"http.request.ja4h","op":"starts_with","value":"ge11"})));
        assert!(t(json!({"type":"compare","field":"http.request.ja4t","op":"=","value":"64240_2-4-8-1-3_1460_7"})));
        assert!(t(json!({"type":"compare","field":"http.request.h2fp","op":"~","value":"\\|m,a,s,p$"})));
        assert!(t(json!({"type":"compare","field":"http.request.h3fp","op":"~","value":"\\|m,s,p,a\\|[^|]*$"})));
        assert!(!t(json!({"type":"compare","field":"http.request.h3fp","op":"~","value":"\\|m,a,s,p\\|[^|]*$"})));
    }

    #[test]
    fn bool_and_int_expected() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let r = req(&[
            ("scheme", Value::Str("https".into())),
            ("tls", Value::Bool(true)),
            ("http-version", Value::Str("1.1".into())),
        ], &[]);
        let t = |node| eval_prepared(&node, &r, &c, false);
        assert!(t(json!({"type":"compare","field":"http.request.tls","op":"=","value":true})));
        assert!(t(json!({"type":"compare","field":"http.request.version_numeric","op":"<","value":30})));
        assert!(t(json!({"type":"compare","field":"ip.geoip.country","op":"!=","value":"US"})));
    }

    #[test]
    fn composite_nodes() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let r = req(&[("method", Value::Str("GET".into()))], &[]);
        let t = |node| eval_prepared(&node, &r, &c, false);
        assert!(t(json!({"type":"and","children":[
            {"type":"compare","field":"http.request.method","op":"=","value":"GET"},
            {"type":"literal","value":true}]})));
        assert!(t(json!({"type":"not","child":{"type":"literal","value":false}})));
        assert!(!t(json!({"type":"or","children":[
            {"type":"literal","value":false},
            {"type":"compare","field":"http.request.method","op":"=","value":"PUT"}]})));
    }

    #[test]
    fn response_phase_detection() {
        assert!(ast_is_response(&json!({"type":"compare","field":"http.response.status_code","op":"=","value":404})));
        assert!(!ast_is_response(&json!({"type":"compare","field":"http.request.method","op":"=","value":"GET"})));
        assert!(ast_is_response(&json!({"type":"and","children":[
            {"type":"literal","value":true},
            {"type":"compare","field":"http.response.headers[\"x\"]","op":"=","value":"y"}]})));
        // the fingerprint is request-phase only — no response fields
        assert!(!ast_is_response(&json!({"type":"compare","field":"http.request.fingerprint","op":"=","value":"x"})));
    }

    #[test]
    fn in_list_asn_and_ja4() {
        let bundle: crate::config::PolicyBundle = serde_json::from_value(json!({"lists": {
            "asn:cloud": {"kind": "asn", "name": "cloud", "entries": ["AS16509", "AS15169"]},
            "ja4:bad": {"kind": "ja4", "name": "bad", "entries": ["t13d190900_9dc949149365_97f8aa674fd9"]},
            "ja4t:bad": {"kind": "ja4t", "name": "bad", "entries": ["64240_2-4-8-1-3_1460_7"]},
            "network:cloud": {"kind": "network", "name": "cloud", "entries": ["3.5.140.0/22"]},
            "pattern:h2": {"kind": "pattern", "name": "h2", "entries": ["(?<=x)bad", "^1:65536;"]},
        }}))
        .unwrap();
        let lists = Lists::load(&bundle);
        let geo = GeoIp::load(&Default::default());
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let r = req(
            &[
                ("ja4", Value::Str("t13d190900_9dc949149365_97f8aa674fd9".into())),
                ("ja4t", Value::Str("64240_2-4-8-1-3_1460_7".into())),
                ("src-ip", Value::Ipv4(Ipv4Addr::new(3, 5, 141, 7))),
                ("h2-fp", Value::Str("1:65536;2:0;4:6291456|15663105|0|m,a,s,p".into())),
            ],
            &[],
        );
        // JA4T rows of a `$ja4:` list ship as the `ja4t` kind under the same name.
        assert!(in_list("ja4", "bad", &Val::S("64240_2-4-8-1-3_1460_7".into()), &r, &c));
        assert!(in_list("asn", "cloud", &Val::I(16509), &r, &c));
        assert!(in_list("asn", "cloud", &Val::S("AS15169".into()), &r, &c));
        assert!(!in_list("asn", "cloud", &Val::I(14061), &r, &c));
        assert!(!in_list("asn", "missing", &Val::I(16509), &r, &c));
        assert!(in_list("network", "cloud", &Val::S("3.5.141.7".into()), &r, &c));
        let t = |node| eval_prepared(&node, &r, &c, false);
        assert!(t(json!({"type":"in_list","field":"http.request.ja4","list_type":"ja4","list_name":"bad"})));
        assert!(!t(json!({"type":"in_list","field":"http.request.ja4","list_type":"ja4","list_name":"bad","negated":true})));
        assert!(t(json!({"type":"in_list","field":"ip.src","list_type":"network","list_name":"cloud"})));
        // An entry Rust's regex can't compile drops itself; the rest still match.
        assert!(in_list("pattern", "h2", &Val::S("1:65536;2:0".into()), &r, &c));
        assert!(!in_list("pattern", "h2", &Val::S("2:0;1:65536;".into()), &r, &c));
        assert!(t(json!({"type":"in_list","field":"http.request.h2fp","list_type":"pattern","list_name":"h2"})));
        assert!(!t(json!({"type":"in_list","field":"http.request.h2fp","list_type":"pattern","list_name":"h2","negated":true})));
    }

    #[test]
    fn in_net_and_src() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let r = req(&[("src-ip", Value::Ipv4(Ipv4Addr::new(10, 1, 2, 3)))], &[]);
        let t = |node| eval_prepared(&node, &r, &c, false);
        assert!(t(json!({"type":"compare","field":"ip.src","op":"in_net","value":"10.0.0.0/8"})));
        assert!(!t(json!({"type":"compare","field":"ip.src","op":"in_net","value":"192.168.0.0/16"})));
        assert!(t(json!({"type":"compare","field":"ip.src","op":"=","value":"10.1.2.3"})));
    }

    #[test]
    fn bot_fields_resolve_from_outcome() {
        use crate::modules::verified_bots::{BotOutcome, VerifyMethod};
        let (lists, geo) = ctx();
        let r = req(&[], &[]);
        let none = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        assert!(!eval_prepared(&json!({"type":"bool_field","field":"bot.matched"}), &r, &none, false));
        assert!(!eval_prepared(&json!({"type":"bool_field","field":"bot.verified"}), &r, &none, false));
        let spoof = BotOutcome { slug: "googlebot".into(), name: "Googlebot".into(), category: "search".into(), method: None, pending: false, key_id: None, signature_agent: None };
        let c = RuleCtx { bot: Some(&spoof), ..none };
        let failed = json!({"type":"and","children":[
            {"type":"bool_field","field":"bot.matched"},
            {"type":"not","child":{"type":"bool_field","field":"bot.verified"}},
            {"type":"not","child":{"type":"bool_field","field":"bot.verification_pending"}}]});
        assert!(eval_prepared(&failed, &r, &c, false));
        let pending = BotOutcome { pending: true, ..spoof.clone() };
        let p = RuleCtx { bot: Some(&pending), ..c };
        assert!(!eval_prepared(&failed, &r, &p, false));
        assert!(eval_prepared(&json!({"type":"bool_field","field":"bot.verification_pending"}), &r, &p, false));
        let real = BotOutcome { method: Some(VerifyMethod::Rdns), ..spoof.clone() };
        let c = RuleCtx { bot: Some(&real), ..c };
        assert!(eval_prepared(&json!({"type":"bool_field","field":"bot.verified"}), &r, &c, false));
        assert!(eval_prepared(&json!({"type":"compare","field":"bot.verification_method","op":"=","value":"rdns"}), &r, &c, false));
        assert!(eval_prepared(&json!({"type":"compare","field":"bot.slug","op":"=","value":"googlebot"}), &r, &c, false));
        assert!(eval_prepared(&json!({"type":"compare","field":"bot.category","op":"=","value":"search"}), &r, &c, false));
    }

    #[test]
    fn rule_first_match_and_scope() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let r = req(&[("method", Value::Str("POST".into()))], &[]);
        let rules = vec![
            SecurityRuleCfg {
                name: "scoped-out".into(),
                enabled: true,
                listener_ids: vec![99],
                expression_ast: json!({"type":"literal","value":true}),
                ..Default::default()
            },
            SecurityRuleCfg {
                name: "match".into(),
                enabled: true,
                priority: 5,
                expression_ast: json!({"type":"compare","field":"http.request.method","op":"=","value":"POST"}),
                action: RuleAction::Block,
                status: 451,
                ..Default::default()
            },
        ];
        let compiled = Rules::load(&rules).unwrap();
        let (rule, hit) = RuleEngine::evaluate_compiled(&compiled, Some(1), &r, &c, &mut |_| {}).unwrap();
        assert_eq!(rule.name, "match");
        assert!(matches!(hit, RuleHit::Block(451, _)));
        // response-phase rule is skipped at request time
        let resp_rules = vec![SecurityRuleCfg {
            name: "resp".into(),
            enabled: true,
            expression_ast: json!({"type":"compare","field":"http.response.status_code","op":"=","value":404}),
            ..Default::default()
        }];
        let compiled_resp = Rules::load(&resp_rules).unwrap();
        assert!(RuleEngine::evaluate_compiled(&compiled_resp, Some(1), &r, &c, &mut |_| {}).is_none());
    }

    #[test]
    fn response_status_code_reads_wire_uint() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        // UINT32 on the wire; strings stay accepted for older producers.
        for status in [Value::Uint(404), Value::Str("404".into())] {
            let r = req(&[("status", status.clone())], &[]);
            for (op, value, want) in [("=", 404, true), ("=", 200, false), (">=", 400, true), ("<", 400, false)] {
                let ast = json!({"type":"compare","field":"http.response.status_code","op":op,"value":value});
                assert_eq!(eval_prepared(&ast, &r, &c, true), want, "compiled: {status:?} {op} {value}");
            }
        }
    }

    #[test]
    fn case_insensitive_headers_response_req_headers_and_skip_rules() {
        let r = req(
            &[
                ("uri", Value::Str("/test?k=%é".into())),
                ("src-ip", Value::Str("1.2.3.4".into())),
                ("http-version", Value::Str("2".into())),
            ],
            &[("x-custom", "val")],
        );
        let (lists, geo) = ctx();
        let c = RuleCtx {
            lists: &lists,
            geoip: &geo,
            armor: None,
            risk: None,
            beacon_trusted: false,
            crowdsec: None,
            bot: None,
            gov: None,
            logic: Default::default(),
        };

        // Case-insensitive header lookup
        let ast_hdr = json!({"type":"compare","field":"http.request.headers[\"X-Custom\"]","op":"=","value":"val"});
        assert!(eval_prepared(&ast_hdr, &r, &c, false));

        // http.request.version_numeric for HTTP/2 is 20, not 21
        let ast_ver = json!({"type":"compare","field":"http.request.version_numeric","op":"=","value":20});
        assert!(eval_prepared(&ast_ver, &r, &c, false));

        // Bool != comparison
        let ast_bool = json!({"type":"compare","field":"http.request.tls","op":"!=","value":true});
        assert!(eval_prepared(&ast_bool, &r, &c, false));

        // url_decode does not panic on multi-byte UTF-8 after '%'
        let ast_q = json!({"type":"compare","field":"http.request.uri.query[\"k\"]","op":"=","value":"%é"});
        assert!(eval_prepared(&ast_q, &r, &c, false));

        // On http-response streams, http.request.headers reads req-headers, not response headers
        let mut resp_req = req(
            &[
                ("uri", Value::Str("/test".into())),
                ("src-ip", Value::Str("1.2.3.4".into())),
                (
                    "req-headers",
                    Value::Kvl(vec![("X-Req-Only".into(), Value::Str("orig".into()))]),
                ),
            ],
            &[("x-resp", "yes")],
        );
        resp_req.msg = "http-response".into();
        let ast_req_on_resp = json!({"type":"compare","field":"http.request.headers[\"X-Req-Only\"]","op":"=","value":"orig"});
        assert!(eval_prepared(&ast_req_on_resp, &resp_req, &c, true));

        // SkipRules sets all=false (only skips remaining rules, not ratelimit/waf)
        let skip_rule = SecurityRuleCfg {
            name: "skip-rules".into(),
            enabled: true,
            action: RuleAction::SkipRules,
            expression_ast: json!({"type":"literal","value":true}),
            ..Default::default()
        };
        let compiled_skip = Rules::load(&[skip_rule]).unwrap();
        let (_, hit) = RuleEngine::evaluate_compiled(&compiled_skip, None, &r, &c, &mut |_| {}).unwrap();
        assert!(matches!(hit, RuleHit::Skip { ratelimit: false, waf: false, all: false }));
    }

    #[test]
    fn response_headers_read_wire_content_fields() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        // Own NOTIFY fields on the wire, never in `headers` (SPEC §4.5).
        let r = req(
            &[
                ("content-type", Value::Str("text/html; charset=utf-8".into())),
                ("content-length", Value::Uint(512)),
            ],
            &[("server", "nginx")],
        );
        for (name, op, value, want) in [
            ("Content-Type", "starts_with", "text/html", true),
            ("content-type", "!=", "text/html; charset=utf-8", false),
            ("content-length", "=", "512", true),
            ("server", "=", "nginx", true),
            ("x-absent", "=", "nginx", false),
        ] {
            let ast = json!({"type":"compare","field":format!("http.response.headers[\"{name}\"]"),"op":op,"value":value});
            assert_eq!(eval_prepared(&ast, &r, &c, true), want, "compiled: {name} {op} {value}");
        }
    }

    #[test]
    fn what_an_expression_that_is_not_valid_evaluates_to() {
        let (lists, geo) = ctx();
        let c = RuleCtx {
            lists: &lists,
            geoip: &geo,
            armor: None,
            risk: None,
            beacon_trusted: false,
            crowdsec: None,
            bot: None,
            gov: None,
            logic: Default::default(),
        };
        let r = req(
            &[
                ("method", Value::Str("GET".into())),
                ("http-version", Value::Str("1.1".into())),
            ],
            &[],
        );
        let cases = vec![
            (json!({"type":"compare","field":"http.request.method","op":"~","value":"(?=GET)"}), false),
            (json!({"type":"compare","field":"http.request.ja4","op":"!~","value":"(?=x)"}), true),
            (json!({"type":"compare","field":"http.request.ja4","op":"unknown","value":"x","negated":true}), true),
            (json!({"type":"compare","field":"http.request.method","op":"~","value":true}), false),
            (json!({"type":"compare","field":"http.request.version_numeric","op":">","value":1.5}), false),
            (json!({"type":"compare","field":"src-ip","op":"in_net","value":true}), false),
            (json!({"type":"not","child":{"type":"compare","field":"http.request.method","op":"~","value":"(?=GET)"}}), true),
            (json!({"type":"mystery","negated":true}), false),
            (json!({"type":"and"}), false),
            (json!({"type":"or","children":null}), false),
            (json!({"type":"not"}), false),
        ];
        for (node, want) in cases {
            assert_eq!(eval_prepared(&node, &r, &c, false), want, "{node}");
        }
        assert!(compile_ast(
            &json!({"type":"compare","field":"http.request.method","op":"~","value":"(?=GET)"})
        )
        .is_err());
        assert!(compile_ast(
            &json!({"type":"compare","field":"src-ip","op":"in_net","value":true})
        )
        .is_err());
    }

    #[test]
    fn wrong_type_compare_values_are_incomparable_instead_of_matching_all() {
        let (lists, geo) = ctx();
        let c = RuleCtx {
            lists: &lists,
            geoip: &geo,
            armor: None,
            risk: None,
            beacon_trusted: false,
            crowdsec: None,
            bot: None,
            gov: None,
            logic: Default::default(),
        };
        let r = req(&[("method", Value::Str("GET".into()))], &[]);
        for node in [
            json!({"type":"compare","field":"http.request.method","op":"~","value":true}),
            json!({"type":"compare","field":"http.request.method","op":"~","value":1}),
            json!({"type":"compare","field":"http.request.method","op":"contains","value":1}),
        ] {
            assert!(compile_ast(&node).is_ok(), "{node}");
            assert!(!eval_prepared(&node, &r, &c, false), "{node}");
            let mut negated = node.clone();
            negated["negated"] = Json::Bool(true);
            assert!(eval_prepared(&negated, &r, &c, false), "{negated}");
        }

        let rule = SecurityRuleCfg {
            name: "wrong-type-deny".into(),
            enabled: true,
            expression_ast: json!({
                "type":"compare",
                "field":"http.request.method",
                "op":"contains",
                "value":1,
            }),
            ..Default::default()
        };
        let compiled = Rules::load(&[rule]).unwrap();
        assert!(RuleEngine::evaluate_compiled(&compiled, None, &r, &c, &mut |_| {}).is_none());
    }

    /// Evaluates `(field, op, value)`, or a whole node, for one request.
    fn holds(r: &Request, response: bool, ast: Json) -> bool {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        eval_prepared(&ast, r, &c, response)
    }

    fn cmp(field: &str, op: &str, value: impl Into<Json>) -> Json {
        json!({"type":"compare","field":field,"op":op,"value":value.into()})
    }

    fn uri(uri: &str) -> Request {
        req(&[("uri", Value::Str(uri.to_string().into()))], &[])
    }

    #[test]
    fn the_path_is_the_one_that_applications_read() {
        for (raw, want) in [
            ("/admin", "/admin"),
            ("/admin/?a=/../b", "/admin/"),
            ("//admin", "/admin"),
            ("/./admin", "/admin"),
            ("/%61dmin", "/admin"),
            ("/x/../admin", "/admin"),
            ("/x/%2e%2e/admin", "/admin"),
            ("/x%2f..%2Fadmin", "/admin"),
            ("/../../admin//", "/admin/"),
            ("/a/b/..", "/a/"),
            ("/a/.", "/a/"),
            ("/..", "/"),
            ("/", "/"),
            ("/.env", "/.env"),
            ("/a..b/...", "/a..b/..."),
            ("/a+b%20c", "/a+b c"),
            ("/50%", "/50%"),
            ("/a#/../b", "/a"),
            ("", ""),
        ] {
            assert_eq!(normalize_path(raw.split('?').next().unwrap()), want, "{raw}");
        }
        let path = "http.request.uri.path";
        for evasion in ["//admin/x", "/./admin/x", "/%61dmin/x", "/x/../admin/x", "/x/%2e%2e/admin/x"] {
            let r = uri(evasion);
            assert!(holds(&r, false, cmp(path, "starts_with", "/admin")), "{evasion}");
            assert!(holds(&r, false, cmp(path, "~", "^/admin(/|$)")), "{evasion}");
            assert!(!holds(&r, false, cmp(path, "!=", "/admin/x")), "{evasion}");
        }
        // Nor can a rule that lets something pass be borrowed.
        assert!(!holds(&uri("/public/../admin"), false, cmp(path, "starts_with", "/public/")));
        // A rule about the spelling itself still sees it.
        let sneaky = uri("/x/%2e%2e//etc/../passwd");
        for (op, value) in [("contains", ".."), ("contains", "%2e"), ("contains", "//"), ("~", r"\.\./"), ("~", "(?i)%2e")] {
            assert!(holds(&sneaky, false, cmp(path, op, value)), "{op} {value}");
            assert!(!holds(&uri("/x/etc.passwd"), false, cmp(path, op, value)), "{op} {value}");
        }
    }

    #[test]
    fn every_value_of_a_repeated_field_is_checked() {
        let mut r = uri("/?cmd=ok&cmd=evil&debug&empty=");
        r.headers.insert("x-tag".into(), vec!["ok".into(), "evil".into(), "ok".into()]);
        r.headers.insert("x-empty".into(), vec!["".into()]);
        r.headers.insert("user-agent".into(), vec!["sqlmap".into(), "Mozilla".into()]);
        r.headers.insert("cookie".into(), vec!["role=user; role=evil".into(), "role=user".into()]);
        for field in [
            r#"http.request.uri.query["cmd"]"#,
            r#"http.request.headers["X-Tag"]"#,
            r#"http.request.cookies["role"]"#,
        ] {
            assert!(holds(&r, false, cmp(field, "=", "evil")), "{field}");
            assert!(holds(&r, false, cmp(field, "~", "^ev")), "{field}");
            assert!(holds(&r, false, json!({"type":"in_literals","field":field,"values":["evil"]})), "{field}");
            assert!(!holds(&r, false, json!({"type":"in_literals","field":field,"values":["evil"],"negated":true})), "{field}");
            // "Is not" holds if none of them is.
            assert!(!holds(&r, false, cmp(field, "!=", "evil")), "{field}");
            assert!(!holds(&r, false, cmp(field, "!~", "^ev")), "{field}");
            assert!(holds(&r, false, cmp(field, "!=", "absent")), "{field}");
        }
        assert!(holds(&r, false, cmp("http.request.user_agent", "contains", "sqlmap")));

        // What is sent without a value was sent.
        let exists = |field: &str| json!({"type":"exists","field":field});
        for (field, want) in [
            (r#"http.request.uri.query["debug"]"#, true),
            (r#"http.request.uri.query["empty"]"#, true),
            (r#"http.request.uri.query["other"]"#, false),
            (r#"http.request.headers["x-empty"]"#, true),
            (r#"http.request.headers["x-other"]"#, false),
            ("crowdsec.scenario", false),
            ("bot.slug", false),
        ] {
            assert_eq!(holds(&r, false, exists(field)), want, "{field}");
        }

        // The same request, as its response brings it back.
        let pair = |k: &str, v: &str| (k.to_string().into(), Value::Str(v.to_string().into()));
        let sent = vec![pair("X-Tag", "evil"), pair("X-Tag", "ok"), pair("Cookie", "role=evil"), pair("Cookie", "role=user")];
        for (sent, host) in [
            ("Shop.Example", "shop.example"),
            ("shop.example:8443", "shop.example"),
            ("shop.example.", "shop.example"),
            ("[2001:DB8::1]:8443", "[2001:db8::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
        ] {
            let resp = req(&[("req-headers", Value::Kvl(vec![pair("Host", sent)])), ("uri", Value::Str("/a".into()))], &[]);
            assert!(holds(&resp, true, cmp("http.host", "=", host)), "{sent}");
            assert!(holds(&resp, true, cmp("http.request.full_uri", "=", format!("http://{host}/a").as_str())), "{sent}");
        }
        let vars = |scheme: &str, alpn: &str| Value::Kvl(vec![pair("scheme", scheme), pair("alpn", alpn)]);
        let resp = req(&[("vars", vars("https", "h2")), ("uri", Value::Str("/a".into()))], &[]);
        for (ast, want) in [
            (cmp("http.request.scheme", "=", "https"), true),
            (json!({"type":"bool_field","field":"http.request.tls"}), true),
            (json!({"type":"bool_field","field":"http.request.scheme"}), true),
            (json!({"type":"compare","field":"http.request.scheme","op":"=","value":false}), false),
            (cmp("http.request.full_uri", "starts_with", "https://"), true),
            (cmp("http.request.alpn", "=", "h2"), true),
            (exists("http.request.ja4h"), false),
        ] {
            assert_eq!(holds(&resp, true, ast.clone()), want, "{ast}");
        }
        let resp = req(&[("vars", vars("http", ""))], &[]);
        assert!(!holds(&resp, true, json!({"type":"bool_field","field":"http.request.tls"})));
        assert!(!holds(&resp, true, json!({"type":"bool_field","field":"http.request.scheme"})));
        assert!(!holds(&resp, true, exists("http.request.alpn")));

        // Not the header of the same name that the response has.
        let mut resp = req(&[("req-headers", Value::Kvl(vec![pair("Connection", "close")]))], &[]);
        resp.headers.insert("connection".into(), vec!["keep-alive".into()]);
        assert!(!holds(&resp, true, json!({"type":"bool_field","field":"http.request.keep_alive"})));

        let mut resp = req(&[("req-headers", Value::Kvl(sent))], &[]);
        resp.headers.insert("x-leak".into(), vec!["secret".into(), "no".into()]);
        assert!(holds(&resp, true, cmp(r#"http.request.headers["x-tag"]"#, "=", "evil")));
        assert!(holds(&resp, true, cmp(r#"http.request.cookies["role"]"#, "=", "evil")));
        assert!(holds(&resp, true, cmp(r#"http.response.headers["X-Leak"]"#, "=", "secret")));
        assert!(!holds(&resp, false, cmp(r#"http.response.headers["X-Leak"]"#, "=", "secret")));
    }

    #[test]
    fn addresses_are_compared_as_networks() {
        let src = |ip: &str| req(&[("src-ip", Value::Str(ip.to_string().into()))], &[]);
        let listed = |values: Json| json!({"type":"in_literals","field":"ip.src","values":values});
        let nets = listed(json!(["10.0.0.0/8", "192.0.2.7", "2001:DB8::/32"]));
        for (ip, want) in [("10.1.2.3", true), ("192.0.2.7", true), ("192.0.2.8", false), ("2001:db8::1", true), ("2001:db9::1", false)] {
            assert_eq!(holds(&src(ip), false, nets.clone()), want, "{ip}");
            let mut not = nets.clone();
            not["negated"] = true.into();
            assert_eq!(holds(&src(ip), false, not), !want, "{ip}");
        }
        assert!(holds(&src("10.1.2.3"), false, cmp("ip.src", "=", "10.0.0.0/8")));
        assert!(!holds(&src("10.1.2.3"), false, cmp("ip.src", "!=", "10.0.0.0/8")));
        assert!(holds(&src("11.1.2.3"), false, cmp("ip.src", "!=", "10.0.0.0/8")));
        assert!(holds(&src("2001:db8::1"), false, cmp("ip.src", "=", "2001:0DB8:0::1")));
        assert!(holds(&src("10.1.2.3"), false, cmp("ip.src", "starts_with", "10.1.")));
        // Without an address there is nothing to be in or out of.
        assert!(!holds(&uri("/"), false, nets));
        assert!(holds(&uri("/"), false, cmp("ip.src", "!=", "10.0.0.0/8")));
    }

    #[test]
    fn values_match_in_the_spelling_that_people_use() {
        assert_eq!(spelled_for("ip.geoip.asnum", "AS13335"), "13335");
        assert_eq!(spelled_for("ip.geoip.asnum", "as13335"), "13335");
        assert_eq!(spelled_for("ip.geoip.asnum", "13335"), "13335");
        assert_eq!(spelled_for("ip.geoip.asnum", "é1"), "é1");
        assert_eq!(spelled_for("ip.geoip.country", "us"), "US");
        let r = req(&[("host", Value::Str("example.com".into())), ("method", Value::Str("POST".into()))], &[]);
        assert!(holds(&r, false, cmp("http.host", "=", "Example.COM")));
        assert!(holds(&r, false, cmp("http.host", "ends_with", ".COM")));
        assert!(holds(&r, false, json!({"type":"in_literals","field":"http.request.method","values":["post"]})));
        // Coordinates are text with a fraction.
        let there = |v: &str| Val::S(v.to_string().into()).cmp_int(37);
        assert_eq!(there("37.7749"), Some(Ordering::Greater));
        assert_eq!(there("-122.4"), Some(Ordering::Less));
        assert_eq!(there("37"), Some(Ordering::Equal));
        assert_eq!((there("inf"), there("x"), there("")), (None, None, None));
    }

    #[test]
    fn patterns_of_a_list_match_the_path_and_its_spelling() {
        let bundle: crate::config::PolicyBundle = serde_json::from_value(json!({"lists": {
            "bad": {"kind": "pattern", "entries": ["^/admin", r"\.\./", "%00", "^/x/"]},
        }}))
        .unwrap();
        let (lists, geo) = (Lists::load(&bundle), GeoIp::load(&Default::default()));
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let ast = json!({"type":"in_list","field":"http.request.uri.path","list_type":"pattern","list_name":"bad"});
        for (path, want) in [
            ("//admin", true), ("/a/../b", true), ("/a%00", true), ("/a", false),
            // `^/x/` is about the path, which this is not.
            ("/x/%2e%2e/b", false),
        ] {
            assert_eq!(eval_prepared(&ast, &uri(path), &c, false), want, "{path}");
        }
    }

    #[test]
    fn a_rule_that_logs_does_not_end_the_search() {
        let (lists, geo) = ctx();
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let rules: Vec<SecurityRuleCfg> = serde_json::from_value(json!([
            {"name": "watch", "enabled": true, "priority": 0, "action": "log", "expression_ast": cmp("http.request.uri.path", "=", "/a")},
            {"name": "not this", "enabled": true, "priority": 1, "action": "log", "expression_ast": cmp("http.request.uri.path", "=", "/b")},
            {"name": "stop", "enabled": true, "priority": 2, "action": "block", "expression_ast": {"type":"literal","value":true}},
            {"name": "too late", "enabled": true, "priority": 3, "action": "log", "expression_ast": {"type":"literal","value":true}},
        ]))
        .unwrap();
        let mut logged = Vec::new();
        let rules = Rules::load(&rules).unwrap();
        let hit = RuleEngine::evaluate_compiled(&rules, None, &uri("/a"), &c, &mut |r| logged.push(r.name.clone()));
        assert_eq!(hit.unwrap().0.name, "stop");
        assert_eq!(logged, ["watch"]);
    }
}
