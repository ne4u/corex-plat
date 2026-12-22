//! Shared fixtures: the same JSON files are run by the backend tests
//! (`backend/tests/test_agent_governance.py`) so the Rust and Python
//! sides cannot drift.

use corex_identity::delegation;
use corex_identity::principal::Principal;
use corex_identity::record::IdentityRecord;
use corex_identity::scope::{decide_scope, ScopeBinding, ScopeDecision, Target};
use corex_identity::util::canonical_json;
use corex_identity::GovernanceConfig;
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn scope_fixtures() {
    let f = load("scope_cases.json");
    let bindings: Vec<ScopeBinding> = serde_json::from_value(f["bindings"].clone()).unwrap();
    for case in f["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let principal = case["principal"].as_object().map(|p| Principal {
            team_id: p["team_id"].as_i64().unwrap(),
            scopes: serde_json::from_value(p["scopes"].clone()).unwrap(),
            ..Default::default()
        });
        let t = &case["target"];
        let s = |k: &str| t[k].as_str().unwrap_or("");
        let target = match s("kind") {
            "http" => Target::Http {
                backend_id: t["backend_id"].as_i64(),
                method: s("method"),
                path: s("path"),
            },
            "mcp_tool" => Target::McpTool {
                server: s("server"),
                tool: s("tool"),
            },
            "mcp_resource" => Target::McpResource {
                server: s("server"),
                uri: s("uri"),
            },
            "mcp_prompt" => Target::McpPrompt {
                server: s("server"),
                name: s("name"),
            },
            other => panic!("unknown target kind {other}"),
        };
        let got = match decide_scope(principal.as_ref(), &target, &bindings) {
            ScopeDecision::NoBinding => "none".to_string(),
            ScopeDecision::Allowed(m) => format!("allowed:{}", m.scope),
            ScopeDecision::ApprovalRequired(m) => format!("approval:{}", m.scope),
            ScopeDecision::Missing(s) => format!("missing:{s}"),
        };
        assert_eq!(got, case["expect"].as_str().unwrap(), "case: {name}");
    }
}

#[test]
fn delegation_fixtures() {
    let f = load("delegation_cases.json");
    let identities: Vec<IdentityRecord> = serde_json::from_value(f["identities"].clone()).unwrap();
    for case in f["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let expect = &case["expect"];
        let got = delegation::resolve(&case["claims"], &identities);
        if expect.get("error").is_some() {
            assert!(got.is_err(), "case {name} should fail");
            continue;
        }
        let r = got.unwrap_or_else(|e| panic!("case {name}: {e}"));
        assert_eq!(
            r.acting.id,
            expect["acting"].as_i64().unwrap(),
            "case {name}"
        );
        let chain: Vec<&str> = r.chain.iter().map(|a| a.sub.as_str()).collect();
        let want: Vec<&str> = expect["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(chain, want, "case {name}");
        let scopes: Vec<String> = serde_json::from_value(expect["scopes"].clone()).unwrap();
        assert_eq!(r.scopes, scopes, "case {name}");
    }
}

#[test]
fn canonical_json_fixtures() {
    let f = load("hash_cases.json");
    for case in f["canonical"].as_array().unwrap() {
        assert_eq!(
            canonical_json(&case["value"]),
            case["expect"].as_str().unwrap()
        );
    }
}

#[test]
fn governance_section_fixture_deserializes() {
    let g: GovernanceConfig = serde_json::from_value(load("governance_section.json")).unwrap();
    assert!(g.enabled);
    assert_eq!(g.identities[0].scopes, vec!["billing:*".to_string()]);
    assert_eq!(g.identities[0].max_delegation_depth, 1);
    assert!(g.identities[0].is_active());
    assert_eq!(g.issuer.as_ref().unwrap().keys().len(), 1);
    assert_eq!(g.bindings[0].methods, vec!["POST".to_string()]);
    assert_eq!(g.budgets[0].limit, 100_000);
    assert!(g.http_governed(None, Some(4)));
    assert_eq!(g.policies_for("http").len(), 1);
    assert_eq!(g.team_slug(1), "payments");
}
