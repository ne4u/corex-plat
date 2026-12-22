//! Shared governance expression fixtures: the gateway evaluator must agree
//! with `shared/expression_core.py` and the policy agent's `rules.rs`.

use corex_scan::expression::{evaluate, parse_expression_with_bool_fields, EvalContext};
use serde_json::Value;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/corex-identity/tests/fixtures/expr_governance.json"
);

#[test]
fn governance_expression_fixtures() {
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    let bool_fields: Vec<&str> = doc["bool_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let mut ran = 0;
    for case in doc["cases"].as_array().unwrap() {
        if let Some(planes) = case.get("planes").and_then(Value::as_array) {
            if !planes.iter().any(|p| p == "mcp") {
                continue;
            }
        }
        let name = case["name"].as_str().unwrap();
        let expr =
            parse_expression_with_bool_fields(case["expression"].as_str().unwrap(), &bool_fields)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut ctx = EvalContext::new();
        ctx.fields = doc["contexts"][case["context"].as_str().unwrap()]
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(
            evaluate(&expr, &ctx),
            case["expect"].as_bool().unwrap(),
            "{name}"
        );
        ran += 1;
    }
    assert!(ran >= 30, "only {ran} mcp cases ran");
}
