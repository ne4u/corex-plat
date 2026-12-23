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
//! Evaluation mirrors evaluate_leaf exactly, including its negated-on-
//! missing semantics: an unresolvable field makes `!=`-style ops true
//! and `=`-style ops false.
//!
//! Rule phase is derived from the AST like the backend's translate():
//! any leaf touching an http.response.* field makes the whole rule run
//! on `http-response` streams.

use std::collections::HashMap;

use ipnet::IpNet;
use regex::Regex;
use serde_json::Value as Json;
use xngin_rs::{Request, Value, Verdict};

use crate::config::{RuleAction, SecurityRuleCfg};
use crate::modules::geoip::GeoIp;
use crate::modules::lists::Lists;

/// Outcome of evaluating one rule's AST against a request.
pub enum RuleHit {
    /// First-match-wins terminal actions.
    Block(u16, String),
    Redirect(String, u16),
    CustomResponse(u16, String, String), // status, content-type, body
    Challenge,
    /// Rule matched with action allow — suppresses later rules.
    Allow,
    /// Skip flags — continue evaluating later rules but bypass stages.
    Skip { ratelimit: bool, waf: bool, all: bool },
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
    pub risk: Option<&'a crate::modules::risk::RiskOutcome>,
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
/// int/bool/string comparisons.
#[derive(Debug, Clone)]
enum Val {
    S(String),
    I(i64),
    B(bool),
}

impl Val {
    fn truthy(&self) -> bool {
        match self {
            Val::B(b) => *b,
            Val::S(s) => !s.is_empty(),
            Val::I(i) => *i != 0,
        }
    }
    fn as_str(&self) -> String {
        match self {
            Val::S(s) => s.clone(),
            Val::I(i) => i.to_string(),
            Val::B(b) => b.to_string(),
        }
    }
    fn as_int(&self) -> Option<i64> {
        match self {
            Val::I(i) => Some(*i),
            Val::S(s) => s.parse().ok(),
            Val::B(b) => Some(*b as i64),
        }
    }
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
    order: HashMap<Option<i64>, Vec<usize>>,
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
        field: Box<str>,
        negated: bool,
    },
    Exists {
        field: Box<str>,
        negated: bool,
    },
    Compare {
        field: Box<str>,
        op: CompareOp,
        expected: CompareExpected,
        negated: bool,
    },
    InLiterals {
        field: Box<str>,
        values: Vec<String>,
        negated: bool,
    },
    InList {
        field: Box<str>,
        list_type: Box<str>,
        list_name: Box<str>,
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

    fn indices_for(rules: &[CompiledSecurityRule], listener: Option<i64>) -> Vec<usize> {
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
        merge_priority_indices(rules, global, scoped)
    }

    fn indices(&self, listener: Option<i64>) -> &[usize] {
        // Listeners without scoped rules still receive the global order
        // (empty listener_ids). Falling back to None avoids skipping
        // global block/allow rules on unindexed listeners.
        self.order
            .get(&listener)
            .or_else(|| self.order.get(&None))
            .map(|v| v.as_slice())
            .unwrap_or(&[])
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
    ) -> Option<(&'a SecurityRuleCfg, RuleHit)> {
        for &idx in compiled.request.indices(listener_id) {
            let rule = &compiled.request.rules[idx];
            if !eval_compiled(&rule.ast, req, ctx, false) {
                continue;
            }
            return Some((&rule.cfg, hit_of(&rule.cfg)));
        }
        None
    }

    /// Response-phase rules — evaluated on `http-response` streams.
    /// True when any enabled response-phase rule in scope references
    /// ``ip.beacon_trusted`` (avoids cold Valkey trust lookups otherwise).
    pub fn response_rules_need_beacon_trusted(
        rules: &[SecurityRuleCfg],
        listener_id: Option<i64>,
    ) -> bool {
        rules.iter().any(|r| {
            r.enabled
                && in_scope(r, listener_id)
                && ast_is_response(&r.expression_ast)
                && ast_references_field(&r.expression_ast, "ip.beacon_trusted")
        })
    }

    /// Response-phase rules that read `bot.*` — bot verification is
    /// re-read from the caches only when one is in scope.
    pub fn response_rules_need_bot(rules: &[SecurityRuleCfg], listener_id: Option<i64>) -> bool {
        rules.iter().any(|r| {
            r.enabled
                && in_scope(r, listener_id)
                && ast_is_response(&r.expression_ast)
                && ast_any_field(&r.expression_ast, &|f| f.starts_with("bot."))
        })
    }

    pub fn evaluate_response_compiled<'a>(
        compiled: &'a Rules,
        listener_id: Option<i64>,
        req: &Request,
        ctx: &RuleCtx<'_>,
    ) -> Option<(&'a SecurityRuleCfg, RuleHit)> {
        for &idx in compiled.response.indices(listener_id) {
            let rule = &compiled.response.rules[idx];
            if !eval_compiled(&rule.ast, req, ctx, true) {
                continue;
            }
            return Some((&rule.cfg, hit_of(&rule.cfg)));
        }
        None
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

fn ast_references_field(ast: &Json, field: &str) -> bool {
    ast_any_field(ast, &|f| f == field)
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

fn compile_leaf(node: &Json) -> (CompiledLeaf, Vec<String>) {
    let t = node.get("type").and_then(Json::as_str).unwrap_or("");
    let negated = node.get("negated").and_then(Json::as_bool).unwrap_or(false);
    let field = node.get("field").and_then(Json::as_str).unwrap_or("");
    match t {
        "literal" => (
            CompiledLeaf::Literal(node.get("value").and_then(Json::as_bool).unwrap_or(false)),
            Vec::new(),
        ),
        "bool_field" => (
            CompiledLeaf::BoolField {
                field: field.into(),
                negated,
            },
            Vec::new(),
        ),
        "exists" => (
            CompiledLeaf::Exists {
                field: field.into(),
                negated,
            },
            Vec::new(),
        ),
        "compare" => {
            let op_text = node.get("op").and_then(Json::as_str).unwrap_or("");
            let parsed_op = parse_compare_op(op_text);
            let op = parsed_op.unwrap_or(CompareOp::Invalid);
            let (expected, mut errors) =
                compile_expected(op, node.get("value").cloned().unwrap_or(Json::Null));
            if parsed_op.is_none() {
                errors.insert(
                    0,
                    format!("compare field '{field}' has unknown operator '{op_text}'"),
                );
            }
            (
                CompiledLeaf::Compare {
                    field: field.into(),
                    op,
                    expected,
                    negated,
                },
                errors,
            )
        }
        "in_literals" => {
            let values = node
                .get("values")
                .and_then(Json::as_array)
                .map(|vs| {
                    vs.iter()
                        .filter_map(|v| match v {
                            Json::String(s) => Some(s.clone()),
                            Json::Number(n) => Some(n.to_string()),
                            Json::Bool(b) => Some(b.to_string()),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            (
                CompiledLeaf::InLiterals {
                    field: field.into(),
                    values,
                    negated,
                },
                Vec::new(),
            )
        }
        "in_list" => (
            CompiledLeaf::InList {
                field: field.into(),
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
            let result = resolve(field, req, ctx, response).is_some_and(|v| v.truthy());
            result != *negated
        }
        CompiledLeaf::Exists { field, negated } => {
            let result = resolve(field, req, ctx, response).is_some_and(|v| v.truthy());
            result != *negated
        }
        CompiledLeaf::Compare {
            field,
            op,
            expected,
            negated,
        } => {
            let actual = match resolve(field, req, ctx, response) {
                Some(v) => v,
                None => {
                    return matches!(op, CompareOp::Ne | CompareOp::NotRegex) != *negated
                }
            };
            if let (CompareOp::Contains, CompareExpected::Str(e), true) =
                (op, expected, corex_identity::principal::is_list_field(field))
            {
                return actual.as_str().split_whitespace().any(|t| t == e) != *negated;
            }
            let result = compare_compiled(&actual, *op, expected);
            match result {
                Some(r) => r != *negated,
                None => *negated,
            }
        }
        CompiledLeaf::InLiterals {
            field,
            values,
            negated,
        } => {
            let actual = match resolve(field, req, ctx, response) {
                Some(v) => v.as_str(),
                None => return *negated,
            };
            let hit = if corex_identity::principal::is_list_field(field) {
                actual.split_whitespace().any(|t| values.iter().any(|v| v == t))
            } else {
                values.contains(&actual)
            };
            hit != *negated
        }
        CompiledLeaf::InList {
            field,
            list_type,
            list_name,
            negated,
        } => {
            let actual = match resolve(field, req, ctx, response) {
                Some(v) => v,
                None => return *negated,
            };
            let hit = in_list(list_type, list_name, &actual, req, ctx);
            hit != *negated
        }
    }
}

fn compare_compiled(actual: &Val, op: CompareOp, expected: &CompareExpected) -> Option<bool> {
    match (op, expected) {
        (CompareOp::Eq, CompareExpected::Bool(b)) => Some(actual.truthy() == *b),
        (CompareOp::Ne, CompareExpected::Bool(b)) => Some(actual.truthy() != *b),
        (CompareOp::Eq, CompareExpected::Int(e)) => Some(actual.as_int()? == *e),
        (CompareOp::Ne, CompareExpected::Int(e)) => Some(actual.as_int()? != *e),
        (CompareOp::Gt, CompareExpected::Int(e)) => Some(actual.as_int()? > *e),
        (CompareOp::Lt, CompareExpected::Int(e)) => Some(actual.as_int()? < *e),
        (CompareOp::Ge, CompareExpected::Int(e)) => Some(actual.as_int()? >= *e),
        (CompareOp::Le, CompareExpected::Int(e)) => Some(actual.as_int()? <= *e),
        (CompareOp::Eq, CompareExpected::Str(e)) => Some(actual.as_str() == *e),
        (CompareOp::Ne, CompareExpected::Str(e)) => Some(actual.as_str() != *e),
        (CompareOp::Regex, CompareExpected::Regex(re)) => Some(re.is_match(&actual.as_str())),
        (CompareOp::NotRegex, CompareExpected::Regex(re)) => Some(!re.is_match(&actual.as_str())),
        (CompareOp::Contains, CompareExpected::Str(e)) => Some(actual.as_str().contains(e)),
        (CompareOp::StartsWith, CompareExpected::Str(e)) => Some(actual.as_str().starts_with(e)),
        (CompareOp::EndsWith, CompareExpected::Str(e)) => Some(actual.as_str().ends_with(e)),
        (CompareOp::InNet, CompareExpected::IpNet(net)) => {
            let ip: std::net::IpAddr = actual.as_str().parse().ok()?;
            Some(net.contains(&ip))
        }
        _ => None,
    }
}

#[cfg(test)]
fn eval(node: &Json, req: &Request, ctx: &RuleCtx<'_>, response: bool) -> bool {
    let t = node.get("type").and_then(Json::as_str).unwrap_or("");
    match t {
        "and" => node
            .get("children")
            .and_then(Json::as_array)
            .is_some_and(|c| c.iter().all(|n| eval(n, req, ctx, response))),
        "or" => node
            .get("children")
            .and_then(Json::as_array)
            .is_some_and(|c| c.iter().any(|n| eval(n, req, ctx, response))),
        "not" => node
            .get("child")
            .is_some_and(|c| !eval(c, req, ctx, response)),
        _ => eval_leaf(node, req, ctx, response),
    }
}

#[cfg(test)]
fn negated(node: &Json) -> bool {
    node.get("negated").and_then(Json::as_bool).unwrap_or(false)
}

#[cfg(test)]
fn op_neg_op(node: &Json) -> &str {
    node.get("op").and_then(Json::as_str).unwrap_or("")
}

#[cfg(test)]
fn eval_leaf(node: &Json, req: &Request, ctx: &RuleCtx<'_>, response: bool) -> bool {
    let t = node.get("type").and_then(Json::as_str).unwrap_or("");
    let neg = negated(node);
    let field = node.get("field").and_then(Json::as_str).unwrap_or("");

    match t {
        "literal" => node.get("value").and_then(Json::as_bool).unwrap_or(false),

        "bool_field" => {
            let result = resolve(field, req, ctx, response).is_some_and(|v| v.truthy());
            result != neg
        }

        "exists" => {
            let result = resolve(field, req, ctx, response).is_some_and(|v| v.truthy());
            result != neg
        }

        "compare" => {
            let actual = match resolve(field, req, ctx, response) {
                Some(v) => v,
                // Python evaluate_leaf parity: an unresolvable field is
                // "not equal" — `!=`/`!~` ops are true, all others false,
                // then the node's negated flag flips the outcome.
                None => return matches!(op_neg_op(node), "!=" | "!~") != neg,
            };
            let op = node.get("op").and_then(Json::as_str).unwrap_or("");
            let expected = node.get("value").cloned().unwrap_or(Json::Null);
            if let (true, "contains", Some(e)) = (
                corex_identity::principal::is_list_field(field),
                op,
                expected.as_str(),
            ) {
                return actual.as_str().split_whitespace().any(|t| t == e) != neg;
            }
            let result = compare(&actual, op, &expected);
            match result {
                Some(r) => r != neg,
                None => neg,
            }
        }

        "in_literals" => {
            let actual = match resolve(field, req, ctx, response) {
                Some(v) => v.as_str(),
                None => return neg,
            };
            let list = corex_identity::principal::is_list_field(field);
            let hit = node
                .get("values")
                .and_then(Json::as_array)
                .is_some_and(|vs| {
                    vs.iter().any(|v| {
                        if list {
                            actual.split_whitespace().any(|t| json_eq(t, v))
                        } else {
                            json_eq(&actual, v)
                        }
                    })
                });
            hit != neg
        }

        "in_list" => {
            let actual = match resolve(field, req, ctx, response) {
                Some(v) => v,
                None => return neg,
            };
            let list_type = node.get("list_type").and_then(Json::as_str).unwrap_or("");
            let list_name = node.get("list_name").and_then(Json::as_str).unwrap_or("");
            let hit = in_list(list_type, list_name, &actual, req, ctx);
            hit != neg
        }

        _ => false,
    }
}

#[cfg(test)]
fn json_eq(actual: &str, expected: &Json) -> bool {
    match expected {
        Json::String(s) => actual == s,
        Json::Number(n) => actual == n.to_string(),
        Json::Bool(b) => actual == b.to_string(),
        _ => false,
    }
}

/// Cached regex compilation for rule `~` / `!~` operators so patterns are
/// compiled once instead of per-request.
#[cfg(test)]
fn cached_regex(pattern: &str) -> Option<Regex> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<dashmap::DashMap<String, Option<Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(dashmap::DashMap::new);
    if let Some(entry) = cache.get(pattern) {
        return entry.clone();
    }
    let compiled = regex_new(pattern).ok();
    if cache.len() >= 2048 {
        cache.clear();
    }
    cache.insert(pattern.to_string(), compiled.clone());
    compiled
}

/// Cached CIDR parse for `in_net` so literals are not re-parsed per request.
#[cfg(test)]
fn cached_ipnet(cidr: &str) -> Option<ipnet::IpNet> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<dashmap::DashMap<String, Option<ipnet::IpNet>>> = OnceLock::new();
    let cache = CACHE.get_or_init(dashmap::DashMap::new);
    if let Some(entry) = cache.get(cidr) {
        return *entry;
    }
    let compiled = cidr.parse::<ipnet::IpNet>().ok();
    if cache.len() >= 2048 {
        cache.clear();
    }
    cache.insert(cidr.to_string(), compiled);
    compiled
}

/// Compare semantics from evaluate_leaf: bool/int/string dispatch on the
/// EXPECTED value's JSON type. `None` = incomparable (caller applies neg).
#[cfg(test)]
fn compare(actual: &Val, op: &str, expected: &Json) -> Option<bool> {
    match expected {
        Json::Bool(b) => match op {
            "=" => Some(actual.truthy() == *b),
            "!=" => Some(actual.truthy() != *b),
            _ => None,
        },
        Json::Number(n) => {
            let a = actual.as_int()?;
            let e = n.as_i64()?;
            Some(match op {
                "=" => a == e,
                "!=" => a != e,
                ">" => a > e,
                "<" => a < e,
                ">=" => a >= e,
                "<=" => a <= e,
                _ => return None,
            })
        }
        _ => {
            let a = actual.as_str();
            let e = expected.as_str().unwrap_or_default();
            Some(match op {
                "=" => a == e,
                "!=" => a != e,
                "~" => cached_regex(e)?.is_match(&a),
                "!~" => return cached_regex(e).map(|r| !r.is_match(&a)),
                "contains" => a.contains(e),
                "starts_with" => a.starts_with(e),
                "ends_with" => a.ends_with(e),
                // Network membership (haproxy `{ src <cidr> }` parity).
                "in_net" => {
                    let ip: std::net::IpAddr = a.parse().ok()?;
                    cached_ipnet(e)?.contains(&ip)
                }
                _ => return None,
            })
        }
    }
}

fn in_list(list_type: &str, list_name: &str, actual: &Val, req: &Request, ctx: &RuleCtx<'_>) -> bool {
    let s = actual.as_str();
    match list_type {
        "network" | "ip" => match s.parse::<std::net::IpAddr>() {
            Ok(ip) => ctx.lists.ip_in(list_name, &ip),
            Err(_) => req
                .get_ip("src-ip")
                .is_some_and(|ip| ctx.lists.ip_in(list_name, &ip)),
        },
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

fn resolve(field: &str, req: &Request, ctx: &RuleCtx<'_>, response: bool) -> Option<Val> {
    // Bracket fields first: base["key"] — mirrors resolve_field_value.
    if let Some((base, key)) = bracket(field) {
        return match base {
            "http.request.headers" => req_header_last(req, key, response).map(Val::S),
            "http.request.cookies" => cookie(req, key, response).map(Val::S),
            "http.request.uri.query" => query_param(req, key).map(Val::S),
            "http.response.headers" if response => {
                crate::modules::response_header(req, &key.to_ascii_lowercase())
                    .map(|v| Val::S(v.into_owned()))
            }
            // API Armor JWT claims — auth.claim_sub/iss/aud var parity.
            "auth.claim" => ctx.armor.and_then(|a| {
                a.claims.get(key).map(|v| {
                    Val::S(v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))
                })
            }),
            _ => None,
        };
    }

    match field {
        "http.request.method" => req.get("method").map(|s| Val::S(s.into())),
        "http.request.uri.path" => uri_path(req).map(Val::S),
        "http.request.uri" => req.get("uri").map(|s| Val::S(s.into())),
        "http.request.full_uri" => Some(Val::S(format!(
            "{}://{}{}",
            req.get("scheme").unwrap_or("http"),
            req.get("host").unwrap_or(""),
            req.get("uri").unwrap_or("/")
        ))),
        "http.request.uri.query" => uri_query(req).map(Val::S),
        "http.host" => req.get("host").map(|s| Val::S(s.into())),
        "http.request.user_agent" => req_header_last(req, "user-agent", response).map(Val::S),
        "http.request.referer" => req_header_last(req, "referer", response).map(Val::S),
        "http.request.version" => req.get("http-version").map(|s| Val::S(s.into())),
        "http.request.version_numeric" => req.get("http-version").map(|v| {
            let mut it = v.split('.');
            let maj: i64 = it.next().and_then(|m| m.parse().ok()).unwrap_or(1);
            Val::I(maj * 10 + it.next().and_then(|m| m.parse().ok()).unwrap_or(0))
        }),

        // TLS
        "http.request.tls" => Some(Val::B(tls_on(req))),
        "http.request.scheme" => req.get("scheme").map(|s| Val::S(s.into())),
        "http.request.tls.cipher" => var_of(req, "ssl_cipher").map(|s| Val::S(s.into())),
        "http.request.tls.version" => req.get("tls-version").map(|s| Val::S(s.into())),
        "http.request.alpn" => req.get("alpn").map(|s| Val::S(s.into())),
        "http.request.ja4" => req.get("ja4").map(|s| Val::S(s.into())),
        "http.request.ja4t" => req.get("ja4t").map(|s| Val::S(s.into())),
        "http.request.ja4h" => req.get("ja4h").map(|s| Val::S(s.into())),
        "http.request.h2fp" => req.get("h2-fp").map(|s| Val::S(s.into())),
        "http.request.h3fp" => req.get("h3-fp").map(|s| Val::S(s.into())),

        // Connection metadata derivable without the risk module
        "http.request.hour" => Some(Val::I(
            chrono_free_hour(),
        )),
        "http.request.uri_length" => req.get("uri").map(|u| Val::I(u.len() as i64)),
        "http.request.user_agent_length" => {
            req_header_last(req, "user-agent", response).map(|s| Val::I(s.len() as i64))
        }
        // risk_capture parity: param_keys is one initial char per param
        // ("nil" sentinel → 0); no fingerprint → 0, not a query recount.
        "http.request.param_count" => Some(Val::I(
            ctx.armor
                .map(|a| {
                    let s = a.fp.param_keys.as_str();
                    if s == "nil" { 0 } else { s.len() as i64 }
                })
                .unwrap_or(0),
        )),
        // risk_capture chain: h2→1; conn close→0; conn keep-alive→1;
        // HTTP/1.1→1; else 0.
        "http.request.keep_alive" => {
            let ver = req.get("http-version").unwrap_or("1.1");
            let conn = header_last(req, "connection")
                .unwrap_or_default()
                .to_lowercase();
            Some(Val::B(
                ver.contains('2')
                    || (!conn.contains("close")
                        && (conn.contains("keep-alive") || ver == "1.1")),
            ))
        }
        "http.request.geo_lang_mismatch" => geo_lang_mismatch(req, ctx).map(Val::B),
        // risk_capture: geoip tz → approx UTC offset → client-local hour
        // outside 6..=23 → '1'; unknown tz → '0'.
        "http.request.geoip.timezone_mismatch" => Some(Val::B({
            let tz = src_ip(req).and_then(|ip| ctx.geoip.time_zone(&ip));
            match tz.as_deref().and_then(tz_offset) {
                Some(off) => {
                    let client_hour = ((chrono_free_hour() + off as i64) % 24 + 24) % 24;
                    !(6..=23).contains(&client_hour)
                }
                None => false,
            }
        })),

        // IP / GeoIP — agent-side MMDB lookups (geoip2 module parity)
        "ip.src" => src_ip(req).map(|ip| Val::S(ip.to_string())),
        "ip.geoip.country" => src_ip(req).and_then(|ip| ctx.geoip.country_code(&ip)).map(Val::S),
        "ip.geoip.asnum" => src_ip(req)
            .and_then(|ip| ctx.geoip.asn_number(&ip))
            .map(|n| Val::S(n.to_string())),
        "ip.geoip.continent" => src_ip(req).and_then(|ip| ctx.geoip.continent_code(&ip)).map(Val::S),
        "ip.geoip.city" => src_ip(req).and_then(|ip| ctx.geoip.city_name(&ip)).map(Val::S),
        "ip.geoip.region" => src_ip(req).and_then(|ip| ctx.geoip.region_code(&ip)).map(Val::S),
        "ip.geoip.postal_code" => src_ip(req).and_then(|ip| ctx.geoip.postal_code(&ip)).map(Val::S),
        "ip.geoip.timezone" => src_ip(req).and_then(|ip| ctx.geoip.time_zone(&ip)).map(Val::S),
        "ip.geoip.latitude" => src_ip(req).and_then(|ip| ctx.geoip.latitude(&ip)).map(Val::S),
        "ip.geoip.longitude" => src_ip(req).and_then(|ip| ctx.geoip.longitude(&ip)).map(Val::S),
        // Page Protect beacon table — the ACL was always emitted so
        // risk rules referencing it match (false) rather than missing.
        "ip.beacon_trusted" => Some(Val::B(ctx.beacon_trusted)),
        "crowdsec.matched" => Some(Val::B(ctx.crowdsec.map(|c| c.matched).unwrap_or(false))),
        "crowdsec.decision" => Some(Val::S(
            ctx.crowdsec
                .map(|c| c.decision.clone())
                .unwrap_or_default(),
        )),
        "crowdsec.scenario" => Some(Val::S(
            ctx.crowdsec
                .map(|c| c.scenario.clone())
                .unwrap_or_default(),
        )),
        "crowdsec.origin" => Some(Val::S(
            ctx.crowdsec
                .map(|c| c.origin.clone())
                .unwrap_or_default(),
        )),
        "crowdsec.score" => Some(Val::I(ctx.crowdsec.map(|c| c.score).unwrap_or(0))),
        "crowdsec.score_source" => Some(Val::S(
            ctx.crowdsec
                .map(|c| c.score_source.clone())
                .unwrap_or_else(|| "none".into()),
        )),
        "bola.flagged" => Some(Val::B(ctx.logic.flagged)),
        "bola.distinct_objects" => Some(Val::I(ctx.logic.distinct_objects as i64)),
        "sequence.violated" => Some(Val::B(ctx.logic.out_of_order)),
        "bot.matched" => Some(Val::B(ctx.bot.is_some())),
        "bot.verified" => Some(Val::B(ctx.bot.is_some_and(|b| b.verified()))),
        "bot.verification_pending" => Some(Val::B(ctx.bot.is_some_and(|b| b.pending))),
        "bot.slug" => Some(Val::S(ctx.bot.map(|b| b.slug.clone()).unwrap_or_default())),
        "bot.name" => Some(Val::S(ctx.bot.map(|b| b.name.clone()).unwrap_or_default())),
        "bot.category" => Some(Val::S(
            ctx.bot.map(|b| b.category.clone()).unwrap_or_default(),
        )),
        "bot.key_id" => Some(Val::S(
            ctx.bot.and_then(|b| b.key_id.clone()).unwrap_or_default(),
        )),
        "bot.verification_method" => Some(Val::S(
            ctx.bot.map(|b| b.method_str().to_string()).unwrap_or_default(),
        )),

        _ if field.starts_with("principal.")
            || field.starts_with("target.")
            || field.starts_with("budget.") =>
        {
            let v = ctx.gov?.get(field)?;
            if crate::modules::governance::integer_field(field) {
                v.parse().ok().map(Val::I)
            } else {
                Some(Val::S(v.to_string()))
            }
        }

        // risk.<slug>.<what> + default aliases — populated by the risk
        // stage between armor and rules (missing → unset-var semantics).
        _ if field.starts_with("risk.") => ctx.risk.and_then(|r| {
            let rest = &field[5..];
            let (slug, what) = rest.rsplit_once('.').unwrap_or(("default", rest));
            let v = r.field(slug, what);
            if v.is_empty() && what == "rules_hit" {
                // empty string is a meaningful value (no hits) but the
                // field WAS set — return S("") so `!= ""` comparisons
                // behave like the populated var did.
                Some(Val::S(v))
            } else if v.is_empty() {
                None
            } else {
                Some(v.parse::<i64>().map(Val::I).unwrap_or(Val::S(v)))
            }
        }),

        // req_fp fingerprint subfields (req_fp_capture parity) — read
        // the precomputed fingerprint on ctx.armor. `cipher_count` /
        // `ext_count` decode from the JA4_a block (t13d1516h2 → 15/16).
        "http.request.fingerprint.content_type" => fp_field(ctx, |a| a.fp.ctype.clone()).map(Val::S),
        "http.request.fingerprint.param_keys" => fp_field(ctx, |a| a.fp.param_keys.clone()).map(Val::S),
        "http.request.fingerprint.param_types" => fp_field(ctx, |a| a.fp.param_types.clone()).map(Val::S),
        "http.request.fingerprint.param_lens" => fp_field(ctx, |a| a.fp.param_lens.clone()).map(Val::S),
        "http.request.fingerprint.path_depth" => {
            fp_field(ctx, |a| a.fp.path_depth.clone()).map(|s| Val::I(s.parse().unwrap_or(0)))
        }
        "http.request.fingerprint.header_count" => {
            fp_field(ctx, |a| a.fp.hdr_count.clone()).map(|s| Val::I(s.parse().unwrap_or(0)))
        }
        "http.request.fingerprint.header_list" => fp_field(ctx, |a| a.fp.hdr_list.clone()).map(Val::S),
        "http.request.fingerprint.auth_type" => fp_field(ctx, |a| a.fp.auth_type.clone()).map(Val::S),
        "http.request.fingerprint.body_depth" => {
            ctx.armor.map(|a| Val::I(a.fp.body_depth as i64))
        }
        "http.request.fingerprint.cipher_count" => {
            ja4_counts(req).map(|(c, _)| Val::I(c))
        }
        "http.request.fingerprint.ext_count" => ja4_counts(req).map(|(_, e)| Val::I(e)),
        "http.request.fingerprint" => {
            fp_field(ctx, |a| a.fp.partial.clone()).map(Val::S)
        }

        // GraphQL (api_body_parse parity — non-graphql traffic reports
        // empty+valid so `graphql.valid = false` doesn't match it).
        "graphql.operation" => armor_field(ctx, |a| {
            a.gql.as_ref().map(|g| g.operation.clone()).unwrap_or_default()
        }).map(Val::S),
        "graphql.depth" => armor_field(ctx, |a| a.gql.as_ref().map(|g| g.depth).unwrap_or(0).to_string())
            .map(|s| Val::I(s.parse().unwrap_or(0))),
        "graphql.complexity" => armor_field(ctx, |a| a.gql.as_ref().map(|g| g.complexity).unwrap_or(0).to_string())
            .map(|s| Val::I(s.parse().unwrap_or(0))),
        "graphql.field_count" => armor_field(ctx, |a| a.gql.as_ref().map(|g| g.field_count).unwrap_or(0).to_string())
            .map(|s| Val::I(s.parse().unwrap_or(0))),
        "graphql.alias_count" => armor_field(ctx, |a| a.gql.as_ref().map(|g| g.alias_count).unwrap_or(0).to_string())
            .map(|s| Val::I(s.parse().unwrap_or(0))),
        "graphql.fragment_count" => armor_field(ctx, |a| a.gql.as_ref().map(|g| g.fragment_count).unwrap_or(0).to_string())
            .map(|s| Val::I(s.parse().unwrap_or(0))),
        "graphql.query_hash" => armor_field(ctx, |a| {
            a.gql.as_ref().map(|g| g.query_hash.clone()).unwrap_or_default()
        }).map(Val::S),
        "graphql.valid" => armor_field(ctx, |a| {
            a.gql.as_ref().is_none_or(|g| g.valid).to_string()
        }).map(|s| Val::B(s == "true")),

        // Schema + auth + profile (api_schema_valid/auth_* var parity —
        // defaults are TRUE; only a checked failure flips them).
        "api.schema_valid" => armor_field(ctx, |a| a.schema_valid.to_string())
            .map(|s| Val::B(s == "true")),
        "api.schema_errors" => armor_field(ctx, |a| a.schema_errors.clone()).map(Val::S),
        "api.profile_anomaly" => armor_field(ctx, |a| a.profile_anomaly.to_string())
            .map(|s| Val::B(s == "true")),
        "auth.valid" => armor_field(ctx, |a| a.auth_valid.to_string())
            .map(|s| Val::B(s == "true")),
        "auth.type" => armor_field(ctx, |a| a.auth_kind.clone()).map(Val::S),
        "auth.error" => armor_field(ctx, |a| a.auth_error.clone()).map(Val::S),
        "auth.claim.sub" | "auth.claim.iss" | "auth.claim.aud" => ctx.armor.and_then(|a| {
            let key = field.rsplit('.').next()?;
            a.claims.get(key).map(|v| {
                Val::S(v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))
            })
        }),

        // Response-phase fields
        "http.response.status_code" if response => crate::modules::request_u64(req, "status")
            .and_then(|s| i64::try_from(s).ok())
            .map(Val::I),

        // risk.* — computed by the risk module (Phase 2 tail); rules
        // referencing it get missing-field semantics until then.
        _ => None,
    }
}

/// Armor-field accessor — only populated when api_armor actually ran
/// on this request (`armored` flag), so non-armored traffic reports
/// missing like the old var-unset semantics.
fn armor_field(
    ctx: &RuleCtx<'_>,
    f: impl FnOnce(&crate::modules::armor::ArmorData) -> String,
) -> Option<String> {
    ctx.armor.filter(|a| a.armored).map(f)
}

/// Fingerprint subfields — populated whenever a fingerprint exists
/// (fp_only mode included; req_fp was an independent module), unlike
/// gql/auth fields that only exist when api_armor actually ran.
fn fp_field(
    ctx: &RuleCtx<'_>,
    f: impl FnOnce(&crate::modules::armor::ArmorData) -> String,
) -> Option<String> {
    ctx.armor.map(f)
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

pub(crate) fn header_last(req: &Request, name: &str) -> Option<String> {
    // req.hdr(name) returns the LAST occurrence — same semantics here.
    let key = name.to_ascii_lowercase();
    req.headers.get(&key).and_then(|v| v.last()).cloned()
}

/// Read a request header, handling `http-response` streams where `req.headers`
/// holds response headers and original request headers live in `req-headers`.
fn req_header_last(req: &Request, name: &str, response: bool) -> Option<String> {
    if !response {
        return header_last(req, name);
    }
    if let Some(Value::Kvl(pairs)) = req.fields.get("req-headers") {
        let mut last = None;
        for (k, v) in pairs {
            if k.eq_ignore_ascii_case(name) {
                if let Value::Str(s) = v {
                    last = Some(s.clone());
                }
            }
        }
        return last;
    }
    None
}

pub(crate) fn uri_path(req: &Request) -> Option<String> {
    let uri = req.get("uri")?;
    Some(uri.split('?').next().unwrap_or(uri).to_string())
}

pub(crate) fn uri_query(req: &Request) -> Option<String> {
    let uri = req.get("uri")?;
    uri.split_once('?').map(|(_, q)| q.to_string())
}

fn query_params(req: &Request) -> Vec<(String, String)> {
    uri_query(req)
        .map(|q| {
            q.split('&')
                .filter_map(|pair| {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if k.is_empty() {
                        None
                    } else {
                        Some((url_decode(k), url_decode(v)))
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn query_param(req: &Request, key: &str) -> Option<String> {
    query_params(req)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

fn cookie(req: &Request, key: &str, response: bool) -> Option<String> {
    let parse = |h: &str| -> Option<String> {
        for part in h.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim().to_string());
                }
            }
        }
        None
    };
    if response {
        if let Some(Value::Kvl(pairs)) = req.fields.get("req-headers") {
            for (k, v) in pairs {
                if k.eq_ignore_ascii_case("cookie") {
                    if let Value::Str(s) = v {
                        if let Some(found) = parse(s) {
                            return Some(found);
                        }
                    }
                }
            }
        }
        return None;
    }
    for h in req.headers.get("cookie")? {
        if let Some(found) = parse(h) {
            return Some(found);
        }
    }
    None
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
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn tls_on(req: &Request) -> bool {
    matches!(req.fields.get("tls"), Some(Value::Bool(true)))
        || req.get("scheme") == Some("https")
}

pub(crate) fn src_ip(req: &Request) -> Option<std::net::IpAddr> {
    req.get_ip("src-ip").or_else(|| req.get("src-ip")?.parse().ok())
}

/// geo_lang_mismatch parity: first accept-language country token vs the
/// GeoIP country of the client IP.
/// risk_capture parity: '1' when geoip country is known AND the
/// (lowercased) Accept-Language header doesn't contain it — including
/// the country-known + header-absent case. Unknown/no geoip → '0'.
fn geo_lang_mismatch(req: &Request, ctx: &RuleCtx<'_>) -> Option<bool> {
    let ip = src_ip(req)?;
    let country = ctx
        .geoip
        .country_code(&ip)
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    if country.is_empty() {
        return Some(false);
    }
    let alang = header_last(req, "accept-language")
        .unwrap_or_default()
        .to_lowercase();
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
fn var_of<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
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
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    fn req(fields: &[(&str, Value)], headers: &[(&str, &str)]) -> Request {
        Request {
            msg: "http-request".into(),
            fields: fields.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
                .collect::<HashMap<_, _>>(),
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
            assert_eq!(eval(&case["ast"], &r, &c, false), want, "interpreted: {name}");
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
                    fields.push((notify, Value::Str(v.into())));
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
        let (rule, hit) = RuleEngine::evaluate_compiled(&compiled, Some(1), &r, &c).unwrap();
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
        assert!(RuleEngine::evaluate_compiled(&compiled_resp, Some(1), &r, &c).is_none());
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
                assert_eq!(eval(&ast, &r, &c, true), want, "interpreted: {status:?} {op} {value}");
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
        let (_, hit) = RuleEngine::evaluate_compiled(&compiled_skip, None, &r, &c).unwrap();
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
            assert_eq!(eval(&ast, &r, &c, true), want, "interpreted: {name} {op} {value}");
        }
    }

    #[test]
    fn prepared_eval_matches_raw_for_invalid_and_edge_case_expressions() {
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
            json!({"type":"compare","field":"http.request.method","op":"~","value":"(?=GET)"}),
            json!({"type":"compare","field":"http.request.ja4","op":"!~","value":"(?=x)"}),
            json!({"type":"compare","field":"http.request.ja4","op":"unknown","value":"x","negated":true}),
            json!({"type":"compare","field":"http.request.method","op":"~","value":true}),
            json!({"type":"compare","field":"http.request.version_numeric","op":">","value":1.5}),
            json!({"type":"compare","field":"src-ip","op":"in_net","value":true}),
            json!({"type":"not","child":{"type":"compare","field":"http.request.method","op":"~","value":"(?=GET)"}}),
            json!({"type":"mystery","negated":true}),
            json!({"type":"and"}),
            json!({"type":"or","children":null}),
            json!({"type":"not"}),
        ];
        for node in cases {
            assert_eq!(
                eval(&node, &r, &c, false),
                eval_prepared(&node, &r, &c, false),
                "{node}"
            );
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
        assert!(RuleEngine::evaluate_compiled(&compiled, None, &r, &c).is_none());
    }

}
