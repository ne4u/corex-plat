//! Compiles every bundled CVE virtual-patch pack with the real WAF engine and
//! replays the pack's `tests.json` requests, in block mode and in the detect
//! mode the backend emits (`SecRuleUpdateActionById <id> "pass"`).
//!
//! Packs live in `backend/app/threat_intel/vpatch/<pack-id>/`.

use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde_json::Value;
use zentinel_modsec::ModSecurity;

fn packs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../backend/app/threat_intel/vpatch")
}

struct Pack {
    id: String,
    rules: String,
    rule_ids: Vec<String>,
    tests: Vec<Value>,
}

fn load_packs() -> Vec<Pack> {
    let id_re = Regex::new(r"\bid:(\d+)").unwrap();
    let mut dirs: Vec<PathBuf> = fs::read_dir(packs_dir())
        .expect("vpatch directory exists")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs.into_iter()
        .map(|dir| {
            let id = dir.file_name().unwrap().to_string_lossy().into_owned();
            let rules = fs::read_to_string(dir.join("rules.conf"))
                .unwrap_or_else(|e| panic!("{id}: rules.conf: {e}"));
            let tests: Vec<Value> = serde_json::from_str(
                &fs::read_to_string(dir.join("tests.json"))
                    .unwrap_or_else(|e| panic!("{id}: tests.json: {e}")),
            )
            .unwrap_or_else(|e| panic!("{id}: tests.json is not a JSON list: {e}"));
            let rule_ids = id_re
                .captures_iter(&rules)
                .map(|c| c[1].to_string())
                .collect();
            Pack {
                id,
                rules,
                rule_ids,
                tests,
            }
        })
        .collect()
}

fn directives(pack: &Pack, detect: bool) -> String {
    let mut out = String::from("SecRuleEngine On\nSecRequestBodyAccess On\n");
    out.push_str(&pack.rules);
    out.push('\n');
    if detect {
        for id in &pack.rule_ids {
            out.push_str(&format!("SecRuleUpdateActionById {id} \"pass\"\n"));
        }
    }
    out
}

struct Outcome {
    blocked: bool,
    matched: Vec<String>,
}

/// Mirrors `Waf::handle_request`: phase 1, then the body and phase 2.
fn replay(engine: &ModSecurity, case: &Value) -> Result<Outcome, String> {
    let method = case["method"].as_str().unwrap_or("GET");
    let uri = case["uri"].as_str().ok_or("test has no uri")?;
    let mut tx = engine.new_transaction();
    tx.set_client_addr("203.0.113.7", 40000);
    tx.process_uri(uri, method, "HTTP/1.1")
        .map_err(|e| format!("process_uri: {e}"))?;
    if let Some(headers) = case["headers"].as_object() {
        for (k, v) in headers {
            tx.add_request_header(k, v.as_str().unwrap_or_default())
                .map_err(|e| format!("header {k}: {e}"))?;
        }
    }
    tx.process_request_headers()
        .map_err(|e| format!("phase 1: {e}"))?;
    if tx.intervention().is_none() {
        let body = case["body"].as_str().unwrap_or_default();
        if !body.is_empty() {
            tx.append_request_body(body.as_bytes())
                .map_err(|e| format!("body: {e}"))?;
        }
        tx.process_request_body()
            .map_err(|e| format!("phase 2: {e}"))?;
    }
    Ok(Outcome {
        blocked: tx.intervention().is_some(),
        matched: tx.matched_rules().iter().map(|r| r.to_string()).collect(),
    })
}

#[test]
fn packs_exist() {
    let packs = load_packs();
    assert!(
        packs.len() >= 10,
        "expected the starter packs, found {}",
        packs.len()
    );
    for p in &packs {
        assert!(!p.rule_ids.is_empty(), "{}: no rule ids", p.id);
    }
}

#[test]
fn packs_compile_and_block_exploits() {
    let mut failures = Vec::new();
    for pack in load_packs() {
        let engine = match ModSecurity::from_string(&directives(&pack, false)) {
            Ok(m) => m,
            Err(e) => {
                failures.push(format!("{}: failed to compile: {e}", pack.id));
                continue;
            }
        };
        for case in &pack.tests {
            let name = case["name"].as_str().unwrap_or("?");
            let want_block = case["expect"].as_str() == Some("block");
            match replay(&engine, case) {
                Ok(o) if o.blocked != want_block => failures.push(format!(
                    "{} / {name}: expected {}, got {} (matched {:?})",
                    pack.id,
                    if want_block { "block" } else { "pass" },
                    if o.blocked { "block" } else { "pass" },
                    o.matched,
                )),
                Ok(o) if want_block && !o.matched.iter().any(|r| pack.rule_ids.contains(r)) => {
                    failures.push(format!(
                        "{} / {name}: blocked by {:?}, not by a pack rule",
                        pack.id, o.matched
                    ))
                }
                Ok(_) => {}
                Err(e) => failures.push(format!("{} / {name}: {e}", pack.id)),
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn detect_mode_logs_without_blocking() {
    let mut failures = Vec::new();
    for pack in load_packs() {
        let engine = ModSecurity::from_string(&directives(&pack, true)).unwrap_or_else(|e| {
            panic!("{}: detect-mode directives failed to compile: {e}", pack.id)
        });
        for case in &pack.tests {
            let name = case["name"].as_str().unwrap_or("?");
            let o = match replay(&engine, case) {
                Ok(o) => o,
                Err(e) => {
                    failures.push(format!("{} / {name}: {e}", pack.id));
                    continue;
                }
            };
            if o.blocked {
                failures.push(format!("{} / {name}: detect mode still blocked", pack.id));
            }
            let hit = o.matched.iter().any(|r| pack.rule_ids.contains(r));
            if case["expect"].as_str() == Some("block") && !hit {
                failures.push(format!(
                    "{} / {name}: detect mode did not record a pack rule (matched {:?})",
                    pack.id, o.matched
                ));
            }
            if case["expect"].as_str() == Some("pass") && hit {
                failures.push(format!(
                    "{} / {name}: pass case matched {:?}",
                    pack.id, o.matched
                ));
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn rule_ids_are_in_the_reserved_range_and_unique() {
    let mut seen = std::collections::HashMap::new();
    for pack in load_packs() {
        for id in &pack.rule_ids {
            let n: u64 = id.parse().unwrap();
            assert!(
                (9_800_000..=9_849_999).contains(&n),
                "{}: rule {n} outside the vpatch range",
                pack.id
            );
            if let Some(other) = seen.insert(n, pack.id.clone()) {
                panic!("rule {n} defined by both {other} and {}", pack.id);
            }
        }
    }
}
