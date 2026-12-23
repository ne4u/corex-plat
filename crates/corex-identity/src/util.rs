//! Small helpers shared by the governance modules.

use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn sha256_hex(data: impl AsRef<[u8]>) -> String {
    let digest = Sha256::digest(data.as_ref());
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn now_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn now_secs_f64() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// RFC 3339 expiry check. An unparseable expiry is invalid configuration
/// data, not evidence that the identity is still valid, so it fails closed.
pub fn is_expired(expires_at: &str) -> bool {
    time::OffsetDateTime::parse(expires_at, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|dt| time::OffsetDateTime::now_utc() > dt)
        .unwrap_or(true)
}

/// Canonical JSON: object keys sorted recursively, no whitespace. Matches
/// `json.dumps(value, sort_keys=True, separators=(",", ":"))` in the backend
/// for the value shapes the governance code hashes (strings, numbers, bools,
/// arrays, objects).
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Glob match where `*` matches any run of characters (including `/`) and
/// `?` matches exactly one character. Case-sensitive.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Random URL-safe identifier with a millisecond time prefix so IDs sort by
/// creation time (ULID-like ordering without the Crockford alphabet).
pub fn new_id(prefix: &str) -> String {
    use rand::TryRng;
    let mut bytes = [0u8; 12];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .expect("system RNG failed");
    let ms = (now_secs_f64() * 1000.0) as u64;
    let mut s = format!("{prefix}{ms:012x}");
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Trace id of a W3C `traceparent` (`00-<32 hex>-<16 hex>-<2 hex>`); links
/// one agent call across the HTTP and MCP audit trails.
pub fn trace_id(traceparent: &str) -> Option<String> {
    let mut parts = traceparent.trim().split('-');
    let (version, trace, span, flags) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let hex = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let valid = hex(version, 2)
        && version != "ff"
        && hex(trace, 32)
        && trace.bytes().any(|b| b != b'0')
        && hex(span, 16)
        && hex(flags, 2)
        && (version != "00" || parts.next().is_none());
    valid.then(|| trace.to_string())
}

/// Walk a dotted path (`usage.total_tokens`, `_meta.usage.0.n`) into a JSON
/// value. Numeric segments index arrays.
pub fn json_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = value;
    for seg in path.split('.').filter(|s| !s.is_empty()) {
        cur = match cur {
            Value::Object(m) => m.get(seg)?,
            Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// An error about a config bundle, as it may be shown and logged. serde quotes a
/// string that it found in the wrong place. The bundle holds credentials, so
/// leave such strings out, and limit the length.
pub fn without_strings(error: &str) -> String {
    const START: &str = "string \"";
    let mut out = String::new();
    let mut rest = error;
    while let Some(at) = rest.find(START) {
        let (before, quoted) = rest.split_at(at + START.len());
        out.push_str(before);
        out.push_str("…\"");
        let mut escaped = false;
        let end = quoted.find(|c| {
            let closing = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            closing
        });
        rest = end.map_or("", |end| &quoted[end + 1..]);
    }
    out.push_str(rest);
    out.chars().take(1000).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn traceparent_trace_id() {
        let t = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        assert_eq!(
            trace_id(t).as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(
            trace_id(" 01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x").as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert!(trace_id("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none());
        assert!(trace_id("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").is_none());
        assert!(trace_id("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none());
        assert!(
            trace_id("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra").is_none()
        );
        assert!(trace_id("garbage").is_none());
    }

    #[test]
    fn canonical_json_sorts_keys() {
        let v = json!({"b": 1, "a": {"d": [1, {"z": true, "y": null}], "c": "x"}});
        assert_eq!(
            canonical_json(&v),
            r#"{"a":{"c":"x","d":[1,{"y":null,"z":true}]},"b":1}"#
        );
    }

    #[test]
    fn glob() {
        assert!(glob_match("*", "anything/at/all"));
        assert!(glob_match("delete_*", "delete_issue"));
        assert!(!glob_match("delete_*", "get_issue"));
        assert!(glob_match("/v1/*/items", "/v1/a/b/items"));
        assert!(glob_match("get_?", "get_x"));
        assert!(!glob_match("get_?", "get_xy"));
        assert!(glob_match("", ""));
        assert!(!glob_match("", "x"));
    }

    #[test]
    fn json_paths() {
        let v = json!({"usage": {"total_tokens": 42}, "list": [{"n": 1}]});
        assert_eq!(json_path(&v, "usage.total_tokens"), Some(&json!(42)));
        assert_eq!(json_path(&v, "list.0.n"), Some(&json!(1)));
        assert!(json_path(&v, "usage.missing").is_none());
    }

    #[test]
    fn ids_are_unique_and_prefixed() {
        let a = new_id("apr_");
        let b = new_id("apr_");
        assert!(a.starts_with("apr_"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 4 + 12 + 24);
    }

    #[test]
    fn strings_are_left_out() {
        for (error, shown) in [
            ("plain", "plain"),
            (
                r#"type: string "a", expected u32"#,
                r#"type: string "…", expected u32"#,
            ),
            (
                r#"string "a\\", x string "b\"c" y"#,
                r#"string "…", x string "…" y"#,
            ),
            (r#"string "never closed"#, r#"string "…""#),
        ] {
            assert_eq!(without_strings(error), shown);
        }
        assert_eq!(without_strings(&"é".repeat(2000)).chars().count(), 1000);
    }
}
