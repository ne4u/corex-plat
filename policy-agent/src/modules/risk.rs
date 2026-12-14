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

use std::collections::HashMap;

use xngin_rs::Request;

use crate::config::{RiskCfg, RiskRuleCfg};
use crate::modules::rules::{PreparedAst, RuleCtx};

/// Per-request computed scores — read back by the rules evaluator as
/// `risk.score` / `risk.<slug>.*` fields and surfaced as verdict vars.
#[derive(Debug, Default)]
pub struct RiskOutcome {
    /// slug → clamped score.
    pub scores: HashMap<String, i64>,
    /// slug → comma-joined logged rule names.
    pub hits: HashMap<String, String>,
    /// slug → matched rule count.
    pub counts: HashMap<String, i64>,
    /// slug → hit_density (count/total_enabled %).
    pub density: HashMap<String, i64>,
}

impl RiskOutcome {
    /// `risk.<slug>.<what>` — missing slug reports 0/"" (the Lua set the
    /// vars unconditionally once compute ran).
    pub fn field(&self, slug: &str, what: &str) -> String {
        match what {
            "score" => self.scores.get(slug).copied().unwrap_or(0).to_string(),
            "rules_hit" => self.hits.get(slug).cloned().unwrap_or_default(),
            "rules_hit_count" => self.counts.get(slug).copied().unwrap_or(0).to_string(),
            "hit_density" => self.density.get(slug).copied().unwrap_or(0).to_string(),
            _ => String::new(),
        }
    }

    /// Verdict vars — `txn.risk.*` parity (log-format fields +
    /// downstream rules). Emitted for every configured ruleset plus the
    /// default aliases.
    pub fn verdict_vars(&self, cfg: &RiskCfg) -> Vec<(String, String)> {
        let mut vars = Vec::new();
        for slug in &cfg.rulesets {
            for what in ["score", "rules_hit", "rules_hit_count", "hit_density"] {
                vars.push((format!("risk.{slug}.{what}"), self.field(slug, what)));
            }
        }
        for what in ["score", "rules_hit", "rules_hit_count", "hit_density"] {
            vars.push((format!("risk.{what}"), self.field("default", what)));
        }
        // Flat-name aliases — `$xngin_*` can't resolve dotted names
        // (`.` is not legal in nginx variables), so the log format
        // reads these.
        for (what, flat) in [
            ("score", "risk_score"),
            ("rules_hit", "risk_rules_hit"),
            ("rules_hit_count", "risk_rules_hit_count"),
            ("hit_density", "risk_hit_density"),
        ] {
            vars.push((flat.into(), self.field("default", what)));
        }
        vars
    }
}

/// Risk configuration with rule expressions compiled once at bundle load.
pub(crate) struct CompiledRisk {
    rulesets: Vec<String>,
    rules: Vec<CompiledRiskRule>,
    total_enabled: HashMap<String, i64>,
}

struct CompiledRiskRule {
    cfg: RiskRuleCfg,
    expression: PreparedAst,
}

impl CompiledRisk {
    pub(crate) fn load(cfg: &RiskCfg) -> Self {
        // total_enabled counts enabled rules across the WHOLE table — the
        // Lua did `rule.enabled ~= false` with no listener scoping, so a
        // rule scoped elsewhere still dilutes hit_density here (parity).
        let mut total_enabled: HashMap<String, i64> = HashMap::new();
        for slug in &cfg.rulesets {
            total_enabled.insert(slug.clone(), 0);
        }
        for rule in &cfg.rules {
            if rule.enabled {
                *total_enabled.entry(rule.ruleset.clone()).or_insert(0) += 1;
            }
        }
        let rules = cfg
            .rules
            .iter()
            .map(|rule| CompiledRiskRule {
                cfg: rule.clone(),
                expression: PreparedAst::compile(&rule.expression_ast),
            })
            .collect();
        Self {
            rulesets: cfg.rulesets.clone(),
            rules,
            total_enabled,
        }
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
    ) -> RiskOutcome {
        let mut out = RiskOutcome::default();
        for rule in &self.rules {
            if !matches(&rule.cfg, listener) {
                continue;
            }
            if !rule.expression.eval(req, ctx, false) {
                continue;
            }
            let slug = rule.cfg.ruleset.clone();
            *out.scores.entry(slug.clone()).or_insert(0) += rule.cfg.points;
            *out.counts.entry(slug.clone()).or_insert(0) += 1;
            if rule.cfg.log && !rule.cfg.name.is_empty() {
                let h = out.hits.entry(slug).or_default();
                if !h.is_empty() {
                    h.push(',');
                }
                h.push_str(&rule.cfg.name);
            }
        }

        for score in out.scores.values_mut() {
            *score = (*score).clamp(0, 99);
        }
        for slug in &self.rulesets {
            let count = out.counts.get(slug).copied().unwrap_or(0);
            let total = self.total_enabled.get(slug).copied().unwrap_or(0);
            let density = if total > 0 {
                ((count as f64 / total as f64) * 100.0 + 0.5).floor() as i64
            } else {
                0
            };
            out.density.insert(slug.clone(), density);
            out.scores.entry(slug.clone()).or_insert(0);
            out.counts.entry(slug.clone()).or_insert(0);
            out.hits.entry(slug.clone()).or_default();
        }
        out
    }
}

/// emit_risk_scoring phase-2 parity — the flag line was only emitted
/// for rules enabled AND listener-scoped.
fn matches(rule: &RiskRuleCfg, listener: Option<i64>) -> bool {
    if !rule.enabled {
        return false;
    }
    rule.listener_ids.is_empty() || listener.is_some_and(|l| rule.listener_ids.contains(&l))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::{geoip::GeoIp, lists::Lists};
    use std::collections::HashMap;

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
        let mut fields = HashMap::new();
        fields.insert("method".to_string(), xngin_rs::Value::Str(method.to_string()));
        fields.insert("uri".to_string(), xngin_rs::Value::Str("/x?a=1".to_string()));
        fields.insert("http-version".to_string(), xngin_rs::Value::Str("2.0".to_string()));
        Request {
            msg: "http-request".into(),
            fields,
            headers: HashMap::new(),
            ..Default::default()
        }
    }

    #[test]
    fn scores_clamp_and_scope() {
        let lists = Lists::load(&Default::default());
        let geo = GeoIp::load(&Default::default());
        let c = RuleCtx { lists: &lists, geoip: &geo, armor: None, risk: None, beacon_trusted: false };
        let cfg = cfg();
        let compiled = CompiledRisk::load(&cfg);
        let out = compiled.compute(&req("POST"), &c, Some(1));
        // default: h2 (15) hit; the disabled rule neither evaluates nor
        // counts in total_enabled → density 100. api: api-plus 40 hit,
        // other-listener skipped by scope yet still enabled → 1/2 → 50.
        assert_eq!(out.scores["default"], 15);
        assert_eq!(out.scores["api"], 40);
        assert_eq!(out.hits["default"], "h2");
        assert_eq!(out.counts["api"], 1);
        assert_eq!(out.density["api"], 50); // 1 of 2 enabled api rules
        assert_eq!(out.field("default", "rules_hit_count"), "1");
        assert_eq!(out.density["default"], 100); // 1 of 1 enabled
    }
}
