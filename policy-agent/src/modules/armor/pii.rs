//! PII / secret detectors for API discovery.
//!
//! Same detector classes as `shared/dlp_core.py` (email, phone, ssn, card,
//! cloud/VCS keys and tokens) plus a sensitive-field-name heuristic for JSON.
//! Findings carry only the class, a location (`req.query.email`,
//! `resp.$.user.ssn`) and a count — matched values are never kept.
//!
//! Deviations from the DLP regexes, chosen to keep posture findings usable:
//! phone numbers need separators (a bare 10-digit run is far more often an
//! id or timestamp), cards need a passing Luhn check, and the loose `ip`
//! detector is not part of the posture set.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::{Regex, RegexSet};
use serde_json::Value as Json;

/// Per-string scan cap (chars) — bounds regex time on hostile payloads.
const MAX_STRING_SCAN: usize = 4096;
/// Max JSON nodes visited per document.
const MAX_NODES: usize = 4000;
/// Max distinct (class, location) pairs kept per endpoint per request.
const MAX_FINDINGS: usize = 32;
const MAX_LOC_LEN: usize = 128;
const MAX_DEPTH: usize = 12;

/// Card candidates (13–19 digits with optional space/dash grouping) only
/// count when they pass Luhn.
const CARD: &str = "card";

/// Detector classes and patterns. Word boundaries are ASCII (`(?-u:\b)`):
/// a Unicode `\b` makes the regex engine leave its DFA on any non-ASCII
/// string, which is most free text.
const PATTERNS: &[(&str, &str)] = &[
    (
        "email",
        r"(?-u:\b)[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?-u:\b)",
    ),
    (
        "phone",
        r"(?:\+?1[-.\s])?\(?[0-9]{3}\)?[-.\s][0-9]{3}[-.\s][0-9]{4}(?-u:\b)",
    ),
    ("ssn", r"(?-u:\b)[0-9]{3}-[0-9]{2}-[0-9]{4}(?-u:\b)"),
    ("aws_key", r"(?-u:\b)AKIA[0-9A-Z]{16}(?-u:\b)"),
    (
        "private_key",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
    ),
    ("github_token", r"(?-u:\b)gh[pousr]_[A-Za-z0-9]{36}(?-u:\b)"),
    ("slack_token", r"(?-u:\b)xox[baprs]-[A-Za-z0-9-]+(?-u:\b)"),
    (
        "jwt",
        r"(?-u:\b)eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
    ),
    (CARD, r"(?-u:\b)[0-9](?:[ -]?[0-9]){12,18}(?-u:\b)"),
];

/// The pattern of detector `class`, for scanners that compile their own
/// (`leak_watch`); a `card` match only counts when [`luhn_ok`].
pub fn detector_pattern(class: &str) -> Option<(&'static str, &'static str)> {
    PATTERNS.iter().find(|(c, _)| *c == class).copied()
}

/// Every detector class.
pub fn detector_classes() -> impl Iterator<Item = &'static str> {
    PATTERNS.iter().map(|(c, _)| *c)
}

/// Every pattern in one set, searched once per string; a pattern's own
/// regex runs only when the set says it matched, to count its hits.
struct Detectors {
    set: RegexSet,
    each: Vec<(&'static str, Regex)>,
}

static DETECTORS: LazyLock<Detectors> = LazyLock::new(|| Detectors {
    set: RegexSet::new(PATTERNS.iter().map(|(_, p)| p)).expect("pii detector set"),
    each: PATTERNS
        .iter()
        .map(|(class, p)| (*class, Regex::new(p).expect("pii detector regex")))
        .collect(),
});

/// Luhn mod-10 over the digits of `s` (non-digits ignored).
pub fn luhn_ok(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Reject "0000..." style runs.
    if digits.iter().all(|d| *d == digits[0]) {
        return false;
    }
    let mut sum = 0;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = *d;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// Field-name heuristic: JSON keys whose name says the value is sensitive.
/// Returns the class (`secret_field` / `pii_field`).
pub fn sensitive_field_class(key: &str) -> Option<&'static str> {
    let norm: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if norm.is_empty() {
        return None;
    }
    const SECRET: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "clientsecret",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "privatekey",
        "token",
        "cvv",
        "cvc",
    ];
    const PII: &[&str] = &[
        "ssn",
        "socialsecuritynumber",
        "creditcard",
        "cardnumber",
        "dateofbirth",
        "dob",
        "iban",
        "passportnumber",
        "taxid",
        "driverslicense",
    ];
    if SECRET.iter().any(|s| norm == *s || norm.ends_with(s)) {
        return Some("secret_field");
    }
    if PII.iter().any(|s| norm == *s || norm.ends_with(s)) {
        return Some("pii_field");
    }
    None
}

/// Accumulated findings for one request/response: (class, location) → count.
#[derive(Debug, Default, Clone)]
pub struct PiiAcc {
    pub map: HashMap<(String, String), u32>,
}

impl PiiAcc {
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn add(&mut self, class: &str, loc: &str, n: u32) {
        if n == 0 {
            return;
        }
        let loc = if loc.len() > MAX_LOC_LEN {
            loc.chars().take(MAX_LOC_LEN).collect::<String>()
        } else {
            loc.to_string()
        };
        let key = (class.to_string(), loc);
        if !self.map.contains_key(&key) && self.map.len() >= MAX_FINDINGS {
            return;
        }
        *self.map.entry(key).or_insert(0) += n;
    }

    /// Distinct classes seen (sorted), for tests and summaries.
    pub fn classes(&self) -> Vec<String> {
        let mut v: Vec<String> = self.map.keys().map(|(c, _)| c.clone()).collect();
        v.sort();
        v.dedup();
        v
    }
}

fn clip(s: &str) -> &str {
    if s.len() <= MAX_STRING_SCAN {
        return s;
    }
    let mut end = MAX_STRING_SCAN;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Scan one string value, recording hits at `loc`.
pub fn scan_text(text: &str, loc: &str, acc: &mut PiiAcc) {
    let text = clip(text);
    if text.len() < 5 {
        return;
    }
    for_each_class(text, |class, n| acc.add(class, loc, n));
}

/// Calls `f(class, count)` for each detector class found in `text`
/// (unclipped: callers bound the text).
pub fn for_each_class(text: &str, mut f: impl FnMut(&'static str, u32)) {
    let d = &*DETECTORS;
    if !d.set.is_match(text) {
        return;
    }
    for i in d.set.matches(text).iter() {
        let (class, re) = &d.each[i];
        let n = if *class == CARD {
            re.find_iter(text).filter(|m| luhn_ok(m.as_str())).count()
        } else {
            re.find_iter(text).count()
        };
        if n > 0 {
            f(class, n as u32);
        }
    }
}

/// Scan a URL query string; locations are `<prefix>.query.<param>`.
pub fn scan_query(query: &str, prefix: &str, acc: &mut PiiAcc) {
    for pair in query.split('&').take(64) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k);
        let val = percent_decode(v);
        let loc = format!("{prefix}.query.{}", key.chars().take(48).collect::<String>());
        if !val.is_empty() {
            if let Some(class) = sensitive_field_class(&key) {
                acc.add(class, &loc, 1);
            }
            scan_text(&val, &loc, acc);
        }
    }
}

/// Scan a parsed JSON document; locations look like `resp.$.user.ssn`
/// (array indices collapse to `[]`).
pub fn scan_json(value: &Json, prefix: &str, acc: &mut PiiAcc) {
    let mut budget = MAX_NODES;
    walk(value, &format!("{prefix}.$"), 0, &mut budget, acc);
}

fn walk(v: &Json, loc: &str, depth: usize, budget: &mut usize, acc: &mut PiiAcc) {
    if *budget == 0 || depth > MAX_DEPTH {
        return;
    }
    *budget -= 1;
    match v {
        Json::String(s) => scan_text(s, loc, acc),
        Json::Array(items) => {
            let child = format!("{loc}[]");
            for item in items.iter().take(64) {
                walk(item, &child, depth + 1, budget, acc);
            }
        }
        Json::Object(map) => {
            for (k, child) in map.iter().take(128) {
                let child_loc = format!("{loc}.{k}");
                let non_empty = match child {
                    Json::String(s) => !s.is_empty(),
                    Json::Number(_) => true,
                    _ => false,
                };
                if non_empty {
                    if let Some(class) = sensitive_field_class(k) {
                        acc.add(class, &child_loc, 1);
                    }
                }
                if let Json::Number(n) = child {
                    // Numeric card numbers (`"card": 4111111111111111`).
                    let s = n.to_string();
                    if luhn_ok(&s) {
                        acc.add("card", &child_loc, 1);
                    }
                } else {
                    walk(child, &child_loc, depth + 1, budget, acc);
                }
            }
        }
        _ => {}
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn classes(text: &str) -> Vec<String> {
        let mut acc = PiiAcc::default();
        scan_text(text, "t", &mut acc);
        acc.classes()
    }

    #[test]
    fn luhn_vectors() {
        assert!(luhn_ok("4111 1111 1111 1111"));
        assert!(luhn_ok("5500-0000-0000-0004"));
        assert!(luhn_ok("378282246310005"));
        assert!(!luhn_ok("4111 1111 1111 1112"));
        assert!(!luhn_ok("0000000000000000"));
        assert!(!luhn_ok("12345"));
    }

    #[test]
    fn detects_classes() {
        assert_eq!(classes("contact me at jane.doe@example.com"), ["email"]);
        assert_eq!(classes("call (555) 123-4567 now"), ["phone"]);
        assert_eq!(classes("ssn 123-45-6789"), ["ssn"]);
        assert_eq!(classes("card 4111 1111 1111 1111"), ["card"]);
        assert_eq!(classes("AKIAABCDEFGHIJKLMNOP"), ["aws_key"]);
        assert_eq!(classes("-----BEGIN RSA PRIVATE KEY-----"), ["private_key"]);
        assert_eq!(
            classes("ghp_abcdefghijklmnopqrstuvwxyzABCDEF0123"),
            ["github_token"]
        );
        assert_eq!(classes("xoxb-1234-abcd"), ["slack_token"]);
        assert_eq!(
            classes("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc"),
            ["jwt"]
        );
    }

    #[test]
    fn detects_in_non_ascii_text() {
        assert_eq!(classes("écrivez à jane.doe@example.com, merci"), ["email"]);
        assert_eq!(classes("номер карты 4111 1111 1111 1111"), ["card"]);
        let mut acc = PiiAcc::default();
        scan_text("ssn 123-45-6789 et 987-65-4321 — 4111 1111 1111 1112", "t", &mut acc);
        assert_eq!(acc.map.get(&("ssn".into(), "t".into())), Some(&2));
        assert!(acc.classes() == ["ssn"], "non-Luhn card not counted");
    }

    #[test]
    fn avoids_common_false_positives() {
        // Bare digit runs / timestamps / non-Luhn numbers are not PII.
        assert!(classes("1700000000123").is_empty());
        assert!(classes("order 1234567890 shipped").is_empty());
        assert!(classes("4111 1111 1111 1112").is_empty());
        assert!(classes("version 1.2.3-4").is_empty());
    }

    #[test]
    fn json_locations_never_contain_values() {
        let doc = json!({
            "user": {"email": "a@b.co", "ssn": "123-45-6789", "name": "x"},
            "items": [{"card": 4111111111111111u64}, {"note": "none"}],
            "password": "hunter2",
        });
        let mut acc = PiiAcc::default();
        scan_json(&doc, "resp", &mut acc);
        let keys: Vec<(String, String)> = {
            let mut k: Vec<_> = acc.map.keys().cloned().collect();
            k.sort();
            k
        };
        let locs: Vec<String> = keys.iter().map(|(c, l)| format!("{c}@{l}")).collect();
        assert!(locs.contains(&"email@resp.$.user.email".to_string()));
        assert!(locs.contains(&"ssn@resp.$.user.ssn".to_string()));
        assert!(locs.contains(&"pii_field@resp.$.user.ssn".to_string()));
        assert!(locs.contains(&"card@resp.$.items[].card".to_string()));
        assert!(locs.contains(&"secret_field@resp.$.password".to_string()));
        let dump = format!("{keys:?}");
        for secret in ["a@b.co", "123-45-6789", "hunter2", "4111111111111111"] {
            assert!(!dump.contains(secret), "value leaked: {secret}");
        }
    }

    #[test]
    fn query_scan_decodes_and_names_params() {
        let mut acc = PiiAcc::default();
        scan_query("email=jane%40example.com&page=2&api_key=abc123", "req", &mut acc);
        let mut got: Vec<String> = acc.map.keys().map(|(c, l)| format!("{c}@{l}")).collect();
        got.sort();
        assert_eq!(
            got,
            vec!["email@req.query.email", "secret_field@req.query.api_key"]
        );
    }

    #[test]
    fn sensitive_field_names() {
        assert_eq!(sensitive_field_class("access_token"), Some("secret_field"));
        assert_eq!(sensitive_field_class("Password"), Some("secret_field"));
        assert_eq!(sensitive_field_class("api-key"), Some("secret_field"));
        assert_eq!(sensitive_field_class("dateOfBirth"), Some("pii_field"));
        assert_eq!(sensitive_field_class("username"), None);
        assert_eq!(sensitive_field_class("tokens_remaining"), None);
    }

    #[test]
    fn bounded_findings_and_scan_size() {
        let mut acc = PiiAcc::default();
        for i in 0..200 {
            acc.add("email", &format!("loc{i}"), 1);
        }
        assert_eq!(acc.map.len(), MAX_FINDINGS);
        // Hostile megabyte string is clipped, not scanned whole.
        let big = "a".repeat(1_000_000) + " jane@example.com";
        let mut acc = PiiAcc::default();
        scan_text(&big, "x", &mut acc);
        assert!(acc.is_empty());
    }
}
