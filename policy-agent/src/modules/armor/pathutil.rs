//! Path and media-type canonicalization shared with
//! `backend/app/services/api_armor_paths.py`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Missing,
    Json,
    Graphql,
    Unsupported,
}

/// Path canonicalization failed (over-long, encoded slash, bad escape, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathError;

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid path")
    }
}

impl std::error::Error for PathError {}

/// Canonical path segments with their letter case kept: identifiers such
/// as `aB3` and `ab3` are different objects.
pub fn path_segments(raw: &str) -> Result<Vec<String>, PathError> {
    let path = raw.split(['?', '#']).next().unwrap_or("");
    if path.len() > 8192 {
        return Err(PathError);
    }
    let lowered = path.to_ascii_lowercase();
    if lowered.contains("%2f") || lowered.contains("%5c") || lowered.contains("%00") {
        return Err(PathError);
    }
    let path = percent_decode(path)?;
    if path.contains('\u{0000}') || path.contains('\\') {
        return Err(PathError);
    }
    Ok(resolve_segments(path.split('/')))
}

/// Drop `;` parameters and empty segments, resolve `.` and `..`.
fn resolve_segments<'a>(parts: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    for seg in parts {
        let seg = seg.split(';').next().unwrap_or("");
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
            continue;
        }
        segments.push(seg.to_string());
    }
    segments
}

/// Every way a server may read a path that [`path_segments`] rejected:
/// an escaped `/` or a `\` taken as a separator or kept in its segment,
/// and the path cut at an escaped NUL. A rule checks them all.
pub fn loose_path_segments(raw: &str) -> [Vec<String>; 4] {
    let path = raw.split(['?', '#']).next().unwrap_or("");
    let path = path.split("%00").next().unwrap_or("");
    let parts: Vec<String> = path.split('/').map(lossy_decode).collect();
    [(true, true), (true, false), (false, true), (false, false)].map(|(slash, back)| {
        resolve_segments(
            parts
                .iter()
                .flat_map(|p| p.split(move |c| (slash && c == '/') || (back && c == '\\'))),
        )
    })
}

/// Percent-decode, leaving malformed escapes as they are.
fn lossy_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let escape = (b[i] == b'%' && i + 2 < b.len())
            .then(|| Some((hex_val(b[i + 1])? << 4) | hex_val(b[i + 2])?))
            .flatten();
        out.push(escape.unwrap_or(b[i]));
        i += if escape.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn canonicalize_path(raw: &str) -> Result<String, PathError> {
    let segments = path_segments(raw)?;
    Ok(format!("/{}", segments.join("/").to_ascii_lowercase()))
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(path: &str) -> Result<String, PathError> {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathError);
            }
            let hi = hex_val(bytes[i + 1]).ok_or(PathError)?;
            let lo = hex_val(bytes[i + 2]).ok_or(PathError)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| PathError)
}

fn is_uuid(seg: &str) -> bool {
    let lens = [8, 4, 4, 4, 12];
    let parts: Vec<&str> = seg.split('-').collect();
    parts.len() == lens.len()
        && parts.iter().zip(lens.iter()).all(|(p, &l)| {
            p.len() == l && p.bytes().all(|c| c.is_ascii_hexdigit())
        })
}

fn is_objectid(seg: &str) -> bool {
    seg.len() == 24 && seg.bytes().all(|c| c.is_ascii_hexdigit())
}

pub fn learning_path(raw: &str) -> Result<String, PathError> {
    let path = canonicalize_path(raw)?;
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.bytes().all(|c| c.is_ascii_digit()) || is_uuid(seg) || is_objectid(seg) {
            parts.push(":id");
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

pub fn path_matches(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if pat.len() != segs.len() {
        return false;
    }
    pat.iter().zip(segs.iter()).all(|(p, v)| p.starts_with(':') || p == v)
}

pub fn canonical_media_type(header: &str) -> String {
    header
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

pub fn classify_media(header: &str) -> MediaKind {
    let ct = canonical_media_type(header);
    if ct.is_empty() {
        return MediaKind::Missing;
    }
    let Some((typ, sub)) = ct.split_once('/') else {
        return MediaKind::Unsupported;
    };
    if typ == "application" && (sub == "graphql" || sub.starts_with("graphql+")) {
        return MediaKind::Graphql;
    }
    if sub == "json" || sub.ends_with("+json") {
        return MediaKind::Json;
    }
    MediaKind::Unsupported
}

/// `json.dumps` of a list of strings, with Python's default separators.
pub fn python_json_string_list(keys: &[String]) -> String {
    let mut s = String::from("[");
    for (i, key) in keys.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push('"');
        push_escaped(&mut s, key);
        s.push('"');
    }
    s.push(']');
    s
}

/// Profiler `extract_dimension` GraphQL object, Python `json.dumps` key order.
pub fn python_json_graphql(operation: &str, depth: i32, query_hash: &str) -> String {
    let mut s = String::from("{\"operation\": \"");
    push_escaped(&mut s, operation);
    s.push_str("\", \"depth\": ");
    s.push_str(&depth.to_string());
    s.push_str(", \"query_hash\": \"");
    push_escaped(&mut s, query_hash);
    s.push_str("\"}");
    s
}

fn push_escaped(out: &mut String, value: &str) {
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

pub fn jwt_secret_env_ok(name: &str) -> bool {
    let rest = name.strip_prefix("API_ARMOR_JWT_").unwrap_or("");
    !rest.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

pub fn claim_header_allowed(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    const BLOCKED: &[&str] = &[
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "authorization",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "cookie",
        "set-cookie",
        "forwarded",
        "via",
        "content-encoding",
        "accept",
        "accept-encoding",
    ];
    if BLOCKED.contains(&lower.as_str()) {
        return false;
    }
    if lower.starts_with("x-forwarded-") || lower.starts_with("x-real-") || lower.starts_with(':') {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_paths_match_python_contract() {
        assert_eq!(canonicalize_path("/users/1/").unwrap(), "/users/1");
        assert_eq!(canonicalize_path("/users//1").unwrap(), "/users/1");
        assert_eq!(canonicalize_path("/users/./1").unwrap(), "/users/1");
        assert_eq!(canonicalize_path("/users/1/../2").unwrap(), "/users/2");
        assert_eq!(canonicalize_path("/Users/A").unwrap(), "/users/a");
        assert_eq!(canonicalize_path("/users/1;drop=1").unwrap(), "/users/1");
        assert_eq!(canonicalize_path("/users/%31").unwrap(), "/users/1");
        assert!(canonicalize_path("/a/%2F/b").is_err());
        assert!(canonicalize_path("/a/%2f/b").is_err());
        assert!(canonicalize_path("/a/%00").is_err());
        assert!(canonicalize_path("/%5Cetc").is_err());
        // '%' followed by a multibyte character must not panic on a char boundary.
        assert!(canonicalize_path("/%€").is_err());
        assert_eq!(path_segments("/Users/aB3;x/?q").unwrap(), ["Users", "aB3"]);
        assert_eq!(
            loose_path_segments("/a/1%2F2%5C3%00x"),
            [vec!["a", "1", "2", "3"], vec!["a", "1", "2\\3"], vec!["a", "1/2", "3"], vec!["a", "1/2\\3"]]
        );
        assert_eq!(loose_path_segments("/a/%zz%2f%")[0], ["a", "%zz", "%"]);
        assert_eq!(learning_path("/users/%31/").unwrap(), "/users/:id");
        assert_eq!(
            learning_path("/API/users/550e8400-e29b-41d4-a716-446655440000").unwrap(),
            "/api/users/:id"
        );
    }

    #[test]
    fn media_types_include_json_suffix() {
        assert_eq!(classify_media(""), MediaKind::Missing);
        assert_eq!(classify_media("application/json; charset=utf-8"), MediaKind::Json);
        assert_eq!(classify_media("application/vnd.api+json"), MediaKind::Json);
        assert_eq!(classify_media("application/merge-patch+json"), MediaKind::Json);
        assert_eq!(classify_media("application/graphql"), MediaKind::Graphql);
        assert_eq!(classify_media("text/plain"), MediaKind::Unsupported);
        assert_eq!(classify_media("multipart/form-data"), MediaKind::Unsupported);
    }

    #[test]
    fn python_json_list_uses_python_separators() {
        let keys = vec!["a".into(), "b".into()];
        assert_eq!(python_json_string_list(&keys), "[\"a\", \"b\"]");
    }

    #[test]
    fn jwt_env_allowlist() {
        assert!(jwt_secret_env_ok("API_ARMOR_JWT_MAIN"));
        assert!(!jwt_secret_env_ok("SECRET_KEY"));
        assert!(!jwt_secret_env_ok("API_ARMOR_JWT_"));
        assert!(!jwt_secret_env_ok("API_ARMOR_JWT_main"));
        assert!(!claim_header_allowed("X-Forwarded-For"));
        assert!(!claim_header_allowed("Host"));
        assert!(claim_header_allowed("X-User-Id"));
    }
}
