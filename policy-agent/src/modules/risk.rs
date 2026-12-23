//! Risk scoring — risk_score.lua port.
//!
//! `risk_capture`'s 10 derived fields are resolved lazily by the rules
//! evaluator (`http.request.keep_alive`, `http.request.hour`,
//! `http.request.geo_lang_mismatch`, `http.request.geoip.timezone_mismatch`,
//! `http.request.param_count`, `http.request.user_agent_length` arms in
//! rules.rs) — same inputs, no separate capture pass needed.
//!
//! `risk_compute` becomes `CompiledRisk::compute()`: each rule's expression_ast is
//! evaluated through the SAME engine security rules use (the old emit ran
//! `security_rules.translate` on risk expressions — one language), points
//! summed per ruleset, clamped [0,99], hit_density =
//! round(count/total_enabled*100).

use std::sync::Arc;

use xngin_rs::{Request, Text};

use crate::config::RiskCfg;
use crate::modules::rules::{PreparedAst, RuleCtx};
use crate::modules::{interned, number, Vars};

/// Per-request computed scores — read back by the rules evaluator as
/// `risk.score` / `risk.<slug>.*` fields and surfaced as verdict vars.
pub struct RiskOutcome<'r> {
    of: &'r CompiledRisk,
    /// One for each of `of.slugs`.
    sets: Vec<Tally>,
}

/// What the rules of one ruleset came to.
#[derive(Debug, Default, Clone)]
struct Tally {
    /// Their points, clamped to 0..=99.
    score: i64,
    /// Names of those that matched and are logged, comma-joined.
    hits: String,
    /// How many matched.
    count: i64,
    /// `count` of all that are enabled, in percent.
    density: i64,
}

/// What an expression reads of a [`Tally`].
#[derive(Debug, PartialEq)]
pub enum RiskField<'r> {
    Number(i64),
    Names(&'r str),
}

/// The names of the vars for a [`Tally`], in the order of its fields.
type Names = [&'static str; 4];

const DEFAULT: Names = ["risk.score", "risk.rules_hit", "risk.rules_hit_count", "risk.hit_density"];

/// Flat-name aliases — `$xngin_*` can't resolve dotted names (`.` is not
/// legal in nginx variables), so the log format reads these.
const FLAT: Names = ["risk_score", "risk_rules_hit", "risk_rules_hit_count", "risk_hit_density"];

impl RiskOutcome<'_> {
    fn set(&self, slug: &str) -> Option<&Tally> {
        self.sets.get(self.of.slugs.iter().position(|s| **s == *slug)?)
    }

    /// `risk.<slug>.<what>` — missing slug reports 0/"" (the Lua set the
    /// vars unconditionally once compute ran).
    pub fn field(&self, slug: &str, what: &str) -> Option<RiskField<'_>> {
        let set = self.set(slug);
        let number = |of: fn(&Tally) -> i64| Some(RiskField::Number(set.map_or(0, of)));
        match what {
            "score" => number(|t| t.score),
            "rules_hit" => Some(RiskField::Names(set.map_or("", |t| &t.hits))),
            "rules_hit_count" => number(|t| t.count),
            "hit_density" => number(|t| t.density),
            _ => None,
        }
    }

    /// Verdict vars — `txn.risk.*` parity (log-format fields +
    /// downstream rules). Emitted for every configured ruleset plus the
    /// default aliases.
    pub fn push_vars(&self, vars: &mut Vars) {
        vars.reserve(4 * (self.of.listed.len() + 2));
        let mut push = |names: &Names, [score, hits, count, density]: &[Text; 4]| {
            let values = [score, hits, count, density].map(Text::clone);
            vars.extend(names.map(Text::constant).into_iter().zip(values));
        };
        for (set, names) in &self.of.listed {
            push(names, &self.sets[*set].values());
        }
        let default = self.set("default").map_or_else(|| Tally::default().values(), Tally::values);
        push(&DEFAULT, &default);
        push(&FLAT, &default);
    }
}

impl Tally {
    fn values(&self) -> [Text; 4] {
        let hits = if self.hits.is_empty() { Text::default() } else { Arc::<str>::from(&*self.hits).into() };
        [number(self.score), hits, number(self.count), number(self.density)]
    }
}

/// Risk configuration with rule expressions compiled once at bundle load.
pub(crate) struct CompiledRisk {
    enabled: bool,
    /// The rulesets that are configured, then those only a rule names.
    slugs: Vec<Box<str>>,
    /// Each configured ruleset, as its place in `slugs`, and its vars.
    listed: Vec<(usize, Names)>,
    /// How many rules of each of `slugs` are enabled, on any listener.
    total_enabled: Vec<i64>,
    rules: Vec<CompiledRiskRule>,
}

struct CompiledRiskRule {
    expression: PreparedAst,
    /// Its place in [`CompiledRisk::slugs`].
    ruleset: usize,
    points: i64,
    /// Empty when a match is not to be logged.
    log_name: Box<str>,
    listener_ids: Vec<i64>,
}

impl CompiledRisk {
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn load(cfg: &RiskCfg) -> anyhow::Result<Self> {
        let mut slugs: Vec<Box<str>> = Vec::new();
        let mut place = |slug: &str| {
            slugs.iter().position(|s| **s == *slug).unwrap_or_else(|| {
                slugs.push(slug.into());
                slugs.len() - 1
            })
        };
        let listed: Vec<(usize, Names)> = cfg
            .rulesets
            .iter()
            .map(|slug| {
                let names = ["score", "rules_hit", "rules_hit_count", "hit_density"];
                (place(slug), names.map(|what| interned(format!("risk.{slug}.{what}"))))
            })
            .collect();

        // total_enabled counts enabled rules across the WHOLE table — the
        // Lua did `rule.enabled ~= false` with no listener scoping, so a
        // rule scoped elsewhere still dilutes hit_density here (parity).
        let mut enabled = Vec::new();
        let mut rules = Vec::with_capacity(cfg.rules.len());
        for rule in cfg.rules.iter().filter(|r| r.enabled) {
            let ruleset = place(&rule.ruleset);
            enabled.push(ruleset);
            if !cfg.enabled {
                continue;
            }
            let expression = PreparedAst::compile(&rule.expression_ast).map_err(|err| {
                anyhow::anyhow!(
                    "invalid expression in risk rule '{}' (id {}): {}",
                    rule.name,
                    rule.id,
                    err
                )
            })?;
            rules.push(CompiledRiskRule {
                expression,
                ruleset,
                points: rule.points,
                log_name: if rule.log { rule.name.as_str().into() } else { "".into() },
                listener_ids: rule.listener_ids.clone(),
            });
        }
        let total_enabled =
            (0..slugs.len()).map(|slug| enabled.iter().filter(|e| **e == slug).count() as i64).collect();
        Ok(Self { enabled: cfg.enabled, slugs, listed, total_enabled, rules })
    }

    /// Evaluate every listener-scoped enabled rule's AST, sum points per
    /// ruleset. `ctx` must carry armor + geoip (risk expressions reference
    /// fingerprint/geoip fields; `ctx.risk` stays None — rules can't
    /// reference their own score).
    pub(crate) fn compute(
        &self,
        req: &Request,
        ctx: &RuleCtx<'_>,
        listener: Option<i64>,
    ) -> RiskOutcome<'_> {
        let mut sets = vec![Tally::default(); self.slugs.len()];
        for rule in &self.rules {
            if !rule.in_scope(listener) || !rule.expression.eval(req, ctx, false) {
                continue;
            }
            let set = &mut sets[rule.ruleset];
            set.score += rule.points;
            set.count += 1;
            if !rule.log_name.is_empty() {
                if !set.hits.is_empty() {
                    set.hits.push(',');
                }
                set.hits.push_str(&rule.log_name);
            }
        }
        for set in &mut sets {
            set.score = set.score.clamp(0, 99);
        }
        for (at, _) in &self.listed {
            let (set, total) = (&mut sets[*at], self.total_enabled[*at]);
            if total > 0 {
                set.density = ((set.count as f64 / total as f64) * 100.0 + 0.5).floor() as i64;
            }
        }
        RiskOutcome { of: self, sets }
    }
}

impl CompiledRiskRule {
    fn in_scope(&self, listener: Option<i64>) -> bool {
        self.listener_ids.is_empty() || listener.is_some_and(|l| self.listener_ids.contains(&l))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RiskRuleCfg;
    use crate::modules::{geoip::GeoIp, lists::Lists};

    fn cfg() -> RiskCfg {
        RiskCfg {
            enabled: true,
            rulesets: vec!["default".into(), "api".into()],
            rules: vec![
                RiskRuleCfg {
                    id: 1, name: "h2".into(), ruleset: "default".into(),
                    points: 15, log: true, enabled: true, listener_ids: vec![],
                    expression_ast: serde_json::json!({
                        "type": "compare", "field": "http.request.version_numeric",
                        "op": ">=", "value": 20
                    }),
                },
                RiskRuleCfg {
                    id: 2, name: "api-plus".into(), ruleset: "api".into(),
                    points: 40, log: true, enabled: true, listener_ids: vec![],
                    expression_ast: serde_json::json!({
                        "type": "compare", "field": "http.request.method",
                        "op": "=", "value": "POST"
                    }),
                },
                RiskRuleCfg {
                    id: 3, name: "off".into(), ruleset: "default".into(),
                    points: 50, log: true, enabled: false, listener_ids: vec![],
                    expression_ast: serde_json::json!({
                        "type": "compare", "field": "http.request.method",
                        "op": "=", "value": "POST"
                    }),
                },
                RiskRuleCfg {
                    id: 4, name: "other-listener".into(), ruleset: "api".into(),
                    points: 99, log: true, enabled: true, listener_ids: vec![99],
                    expression_ast: serde_json::json!({
                        "type": "compare", "field": "http.request.method",
                        "op": "=", "value": "POST"
                    }),
                },
            ],
        }
    }

    fn req(method: &str) -> Request {
        let mut fields = xngin_rs::Map::new();
        fields.insert("method".into(), xngin_rs::Value::Str(method.to_string().into()));
        fields.insert("uri".into(), xngin_rs::Value::Str("/x?a=1".into()));
        fields.insert("http-version".into(), xngin_rs::Value::Str("2.0".into()));
        Request {
            msg: "http-request".into(),
            fields,
            ..Default::default()
        }
    }

    #[test]
    fn scores_clamp_and_scope() {
        let lists = Lists::load(&Default::default());
        let geo = GeoIp::load(&Default::default());
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false, crowdsec: None, bot: None, gov: None, logic: Default::default() };
        let cfg = cfg();
        let compiled = CompiledRisk::load(&cfg).unwrap();
        let out = compiled.compute(&req("POST"), &c, Some(1));
        // default: h2 (15) hit; the disabled rule neither evaluates nor
        // counts in total_enabled → density 100. api: api-plus 40 hit,
        // other-listener skipped by scope yet still enabled → 1/2 → 50.
        let field = |slug, what| out.field(slug, what).unwrap();
        assert_eq!(field("default", "score"), RiskField::Number(15));
        assert_eq!(field("api", "score"), RiskField::Number(40));
        assert_eq!(field("default", "rules_hit"), RiskField::Names("h2"));
        assert_eq!(field("api", "rules_hit_count"), RiskField::Number(1));
        assert_eq!(field("api", "hit_density"), RiskField::Number(50)); // 1 of 2 enabled api rules
        assert_eq!(field("default", "rules_hit_count"), RiskField::Number(1));
        assert_eq!(field("default", "hit_density"), RiskField::Number(100)); // 1 of 1 enabled
        assert_eq!(field("unknown", "score"), RiskField::Number(0));
        assert_eq!(out.field("default", "unknown"), None);

        let mut vars = Vars::new();
        out.push_vars(&mut vars);
        let vars: Vec<String> = vars.iter().map(|(k, v)| format!("{k}={v}")).collect();
        assert_eq!(
            vars.join(" "),
            "risk.default.score=15 risk.default.rules_hit=h2 \
             risk.default.rules_hit_count=1 risk.default.hit_density=100 \
             risk.api.score=40 risk.api.rules_hit=api-plus \
             risk.api.rules_hit_count=1 risk.api.hit_density=50 \
             risk.score=15 risk.rules_hit=h2 risk.rules_hit_count=1 risk.hit_density=100 \
             risk_score=15 risk_rules_hit=h2 risk_rules_hit_count=1 risk_hit_density=100"
        );
    }
}
