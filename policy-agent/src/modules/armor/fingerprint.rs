//! req_fp v2 fingerprint — byte-compatible port of `haproxy/req_fp`.
//!
//! The HAProxy Rust module parsed a raw header block; the NOTIFY `headers`
//! KVL already gives us lowercased name → values, so `parse_headers` adapts
//! — the rest is a verbatim port (base62, type detection, ctype/lang/cookie
//! initials, auth/referer classifiers, JSON body field extraction).
//!
//! Fields (request-phase only — the legacy status+body_bytes response
//! suffix appended by req_fp_response was dropped):
//!   {path_b62}_{method2}_{http_ver}_{path_depth}_{param_keys}_
//!   {param_types}_{param_lens}_{req_ctype}_{hdr_count}_{hdr_list}_
//!   {accept_lang}_{auth_type}_{cookie}_{cookie_fields}_{referer}

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use xngin_rs::Request;

const MAX_PARAMS: usize = 32;
const PATH_MAX: usize = 2048;
const B62_CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

static RE_DATETIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}").unwrap()
});
static RE_DT_TZ: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[Zz]$|[\+\-]\d{2}:?\d{2}$").unwrap());
static RE_DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").unwrap());
static RE_TIME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{2}:\d{2}:\d{2}").unwrap());
static RE_INT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?\d+$").unwrap());
static RE_FLOAT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?\d*\.\d+$").unwrap());

#[derive(Debug, Default)]
pub struct Fingerprint {
    /// The 15-field fingerprint (txn.req_fp parity).
    pub partial: String,
    pub ctype: String,
    pub param_keys: String,
    pub param_types: String,
    pub param_lens: String,
    /// zero-padded 2 digits ("%02d" parity)
    pub path_depth: String,
    pub hdr_count: String,
    pub hdr_list: String,
    pub auth_type: String,
    pub cookie: String,
    pub referer: String,
    pub body_depth: u32,
}

/// Compute the request-phase fingerprint. `headers` is the NOTIFY
/// lowercased name→values map; `body` is the captured request body
/// (may be empty — api_body/req_fp_body parity). `parse_body` is the
/// is_req_fp_body gate: false → body params stay nil, query params
/// still extract.
pub fn compute(req: &Request, parse_body: bool) -> Fingerprint {
    // Flatten to name→first-value like the Lua `req.hdrs` table did.
    // Borrowed — the map is lookup-only, no need to clone the headers.
    let hdrs: HashMap<&str, &str> = req
        .headers
        .iter()
        .filter_map(|(k, vs)| vs.first().map(|v| (k.as_str(), v.as_str())))
        .collect();

    let uri = req.get("uri").unwrap_or("/");
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (uri, ""),
    };
    let method = req.get("method").unwrap_or("ge");
    let ver = req.get("http-version").unwrap_or("1.1");

    let (hdr_count, hdr_list) = header_sig(&req.headers);
    let ctype = get_req_ctype(&hdrs);
    let atype = get_auth_type(&hdrs);
    let cookie_present = hdrs.get("cookie").is_some_and(|v| !v.is_empty());
    let cflag = if cookie_present { 'c' } else { 'n' };
    let referer = get_referer_flag(&hdrs);
    let pdepth = get_path_depth(path);

    // Body params (JSON/form) merge into the query params — api_body parity.
    let mut body_depth: u32 = 0;
    let mut all_params = parse_params(query);
    if parse_body && !req.body.is_empty() {
        match detect_body_ctype(&hdrs) {
            Some("json") => {
                if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&req.body) {
                    if parsed.is_object() {
                        let (body_params, bd) = extract_json_fields(&parsed);
                        body_depth = bd;
                        for p in body_params {
                            if all_params.len() < MAX_PARAMS {
                                all_params.push(p);
                            }
                        }
                        all_params.sort_by(|a, b| a.0.cmp(&b.0));
                    }
                }
            }
            Some("form") => {
                let body_str = String::from_utf8_lossy(&req.body);
                for p in parse_params(&body_str) {
                    if all_params.len() < MAX_PARAMS {
                        all_params.push(p);
                    }
                }
                all_params.sort_by(|a, b| a.0.cmp(&b.0));
            }
            _ => {} // graphql: param extraction skipped (graphql module analyzes)
        }
    }

    let (param_keys, param_types, param_lens) = if all_params.is_empty() {
        ("nil".to_string(), "nil".to_string(), "0".to_string())
    } else {
        let keys: String = all_params
            .iter()
            .map(|(name, _)| name.chars().next().unwrap_or(' '))
            .collect();
        let types: String = all_params.iter().map(|(_, v)| detect_type(v)).collect();
        let mut lens = String::new();
        for (i, (_, v)) in all_params.iter().enumerate() {
            if i > 0 {
                lens.push('-');
            }
            lens.push_str(&v.chars().count().to_string());
        }
        (keys, types, lens)
    };

    let accept_lang = get_accept_lang(&hdrs);
    let cookie_fields = get_cookie_fields(&hdrs);
    let path_depth = format!("{:02}", pdepth);
    let hdr_count_s = format!("{:02}", hdr_count);
    let partial = format!(
        "{}_{}_{}_{}_{}_{}_{}_{}_{}_{}_{}_{}_{}_{}_{}",
        base62_encode(path.as_bytes()),
        method.chars().take(2).map(|c| c.to_ascii_lowercase()).collect::<String>(),
        http_ver_code(ver),
        path_depth,
        param_keys,
        param_types,
        param_lens,
        ctype,
        hdr_count_s,
        hdr_list,
        accept_lang,
        atype,
        cflag,
        cookie_fields,
        referer,
    );

    Fingerprint {
        partial,
        ctype,
        param_keys,
        param_types,
        param_lens,
        path_depth,
        hdr_count: hdr_count_s,
        hdr_list,
        auth_type: atype.to_string(),
        cookie: cflag.to_string(),
        referer: referer.to_string(),
        body_depth,
    }
}

// ---- ports ------------------------------------------------------------

fn base62_encode(s: &[u8]) -> String {
    let bytes = if s.len() > PATH_MAX { &s[..PATH_MAX] } else { s };
    if bytes.is_empty() {
        return "0".to_string();
    }
    let head = bytes.len() % 4;
    let mut limbs: Vec<u32> = Vec::with_capacity(bytes.len() / 4 + 1);
    if head > 0 {
        limbs.push(bytes[..head].iter().fold(0u32, |acc, &b| (acc << 8) | b as u32));
    }
    for chunk in bytes[head..].as_chunks::<4>().0 {
        limbs.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    let mut out: Vec<u8> = Vec::with_capacity(limbs.len() * 6);
    let mut start = 0;
    while start < limbs.len() {
        let mut rem: u64 = 0;
        for limb in &mut limbs[start..] {
            let val = (rem << 32) | *limb as u64;
            *limb = (val / 62) as u32;
            rem = val % 62;
        }
        out.push(B62_CHARS[rem as usize]);
        while start < limbs.len() && limbs[start] == 0 {
            start += 1;
        }
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_else(|_| "0".to_string())
}

fn detect_type(v: &str) -> char {
    if v.is_empty() {
        return 'e';
    }
    let first = v.chars().next().unwrap();
    if first == '{' {
        return 'o';
    }
    if first == '[' {
        return 'l';
    }
    if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("false") {
        return 'b';
    }
    if RE_DATETIME.is_match(v) && RE_DT_TZ.is_match(v) {
        return 'z';
    }
    if RE_DATE.is_match(v) {
        return 'd';
    }
    if RE_TIME.is_match(v) {
        return 't';
    }
    if RE_INT.is_match(v) {
        return 'i';
    }
    if RE_FLOAT.is_match(v) {
        return 'f';
    }
    if v.chars().count() == 1 {
        return 'c';
    }
    's'
}

fn parse_params(qs: &str) -> Vec<(String, String)> {
    if qs.is_empty() {
        return Vec::new();
    }
    let mut params: Vec<(String, String)> = Vec::new();
    for pair in qs.split('&') {
        if params.len() >= MAX_PARAMS {
            break;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = url_decode(key);
        if !key.is_empty() {
            params.push((key, url_decode(value)));
        }
    }
    params.sort_by(|a, b| a.0.cmp(&b.0));
    params
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_decode(s: &str) -> String {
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

fn json_depth(val: &serde_json::Value, current: u32) -> u32 {
    match val {
        serde_json::Value::Object(map) => {
            let mut max_d = current;
            for (_, v) in map {
                max_d = max_d.max(json_depth(v, current + 1));
            }
            max_d
        }
        serde_json::Value::Array(arr) => {
            let mut max_d = current;
            for v in arr {
                max_d = max_d.max(json_depth(v, current + 1));
            }
            max_d
        }
        _ => current,
    }
}

fn json_val_str(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn extract_json_fields(obj: &serde_json::Value) -> (Vec<(String, String)>, u32) {
    let depth = json_depth(obj, 0);
    let map = match obj.as_object() {
        Some(m) => m,
        None => return (Vec::new(), depth),
    };
    let mut params: Vec<(String, String)> = Vec::new();
    for (key, val) in map {
        if params.len() < MAX_PARAMS {
            params.push((key.clone(), json_val_str(val)));
        }
    }
    params.sort_by(|a, b| a.0.cmp(&b.0));
    (params, depth)
}

fn http_ver_code(ver: &str) -> &str {
    match ver {
        "0.9" => "09",
        "1.0" => "10",
        "1.1" => "11",
        "2" | "2.0" => "20",
        "3" | "3.0" => "30",
        _ => "11",
    }
}

fn get_path_depth(path: &str) -> u32 {
    (path.matches('/').count() as u32).min(99)
}

/// (count, sorted-lowercased-initials) — parse_headers parity over the
/// NOTIFY header map. Initials come from header NAMES, sorted+deduped?
/// The Lua version pushed initials per header line (no dedup, sorted).
fn header_sig(headers: &HashMap<String, Vec<String>>) -> (usize, String) {
    if headers.is_empty() {
        return (0, "nil".to_string());
    }
    let mut chars: Vec<char> = Vec::new();
    let mut count = 0usize;
    for (name, values) in headers {
        // one initial per header line — the Lua counted each occurrence
        for _ in values {
            if let Some(c) = name.chars().next() {
                chars.push(c.to_ascii_lowercase());
            }
            count += 1;
        }
    }
    chars.sort();
    (count, chars.into_iter().collect())
}

fn get_req_ctype(hdrs: &HashMap<&str, &str>) -> String {
    let val = match hdrs.get("content-type") {
        Some(v) if !v.is_empty() => *v,
        _ => return "0000".to_string(),
    };
    let subtype = match val.find('/') {
        Some(idx) => &val[idx + 1..],
        None => val,
    };
    let subtype = match subtype.find(';') {
        Some(idx) => &subtype[..idx],
        None => subtype,
    };
    let mut out: String = subtype
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .take(4)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    while out.len() < 4 {
        out.push('0');
    }
    out
}

fn get_accept_lang(hdrs: &HashMap<&str, &str>) -> String {
    let val = match hdrs.get("accept-language") {
        Some(v) if !v.is_empty() => *v,
        _ => return "0000".to_string(),
    };
    let mut out = String::new();
    for c in val.chars() {
        if c == ',' || c == ';' {
            break;
        }
        if c.is_ascii_alphabetic() {
            out.push(c.to_ascii_lowercase());
            if out.len() == 4 {
                break;
            }
        }
    }
    while out.len() < 4 {
        out.push('0');
    }
    out
}

fn get_auth_type(hdrs: &HashMap<&str, &str>) -> char {
    let val = match hdrs.get("authorization") {
        Some(v) if !v.is_empty() => *v,
        _ => return 'n',
    };
    let starts = |p: &str| val.get(..p.len()).is_some_and(|s| s.eq_ignore_ascii_case(p));
    if starts("basic") {
        'b'
    } else if starts("bearer") {
        't'
    } else if starts("digest") {
        'd'
    } else {
        'o'
    }
}

fn host_no_port(h: &str) -> &str {
    match h.rfind(':') {
        Some(idx) => &h[..idx],
        None => h,
    }
}

fn get_referer_flag(hdrs: &HashMap<&str, &str>) -> char {
    let ref_val = match hdrs.get("referer") {
        Some(v) if !v.is_empty() => *v,
        _ => return 'n',
    };
    let host_val = match hdrs.get("host") {
        Some(v) if !v.is_empty() => *v,
        _ => return 'x',
    };
    let after_scheme = match ref_val.find("://") {
        Some(idx) => &ref_val[idx + 3..],
        None => return 'x',
    };
    let ref_host_raw = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => &after_scheme[..idx],
        None => after_scheme,
    };
    if ref_host_raw.is_empty() {
        return 'x';
    }
    if host_no_port(ref_host_raw).eq_ignore_ascii_case(host_no_port(host_val)) {
        's'
    } else {
        'x'
    }
}

fn get_cookie_fields(hdrs: &HashMap<&str, &str>) -> String {
    let cookie_val = match hdrs.get("cookie") {
        Some(v) if !v.is_empty() => *v,
        _ => return "nil".to_string(),
    };
    let mut chars: Vec<char> = Vec::new();
    for pair in cookie_val.split(';') {
        if chars.len() >= MAX_PARAMS {
            break;
        }
        // Only the first char of each cookie name is kept — a pair
        // starting with '=' (or empty) contributes nothing.
        if let Some(c) = pair.trim_start().chars().next() {
            if c != '=' {
                chars.push(c.to_ascii_lowercase());
            }
        }
    }
    if chars.is_empty() {
        return "nil".to_string();
    }
    chars.sort();
    chars.into_iter().collect()
}

/// is_req_fp_body parity — true when the content type is one the
/// fingerprint body parser handles (json/form; graphql belongs to
/// API Armor's own body parser).
pub fn is_fp_body(req: &Request) -> bool {
    let hdrs: HashMap<&str, &str> = req
        .headers
        .iter()
        .filter_map(|(k, vs)| vs.first().map(|v| (k.as_str(), v.as_str())))
        .collect();
    matches!(detect_body_ctype(&hdrs), Some("json") | Some("form"))
}

pub fn detect_body_ctype(hdrs: &HashMap<&str, &str>) -> Option<&'static str> {
    let ct = hdrs.get("content-type")?;
    let essence = ct.split(';').next()?.trim();
    let (typ, subtype) = essence.split_once('/')?;
    if !typ.trim().eq_ignore_ascii_case("application") {
        return None;
    }
    let subtype = subtype.trim().to_ascii_lowercase();
    if subtype == "json" || subtype.ends_with("+json") {
        return Some("json");
    }
    if subtype == "x-www-form-urlencoded" {
        return Some("form");
    }
    if subtype == "graphql" {
        return Some("graphql");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_depth_and_ver() {
        assert_eq!(get_path_depth("/"), 1);
        assert_eq!(get_path_depth("/api/v1/users"), 3);
        assert_eq!(get_path_depth("nopath"), 0);
        assert_eq!(http_ver_code("2.0"), "20");
        assert_eq!(http_ver_code("3.0"), "30");
    }

    #[test]
    fn base62_small() {
        assert_eq!(base62_encode(b""), "0");
        // 0x0000003D = 61 → "z"
        assert_eq!(base62_encode(&[0, 0, 0, 61]), "z");
        // 62 → "10"
        assert_eq!(base62_encode(&[0, 0, 0, 62]), "10");
    }

    #[test]
    fn type_codes() {
        assert_eq!(detect_type(""), 'e');
        assert_eq!(detect_type("{}"), 'o');
        assert_eq!(detect_type("[1]"), 'l');
        assert_eq!(detect_type("true"), 'b');
        assert_eq!(detect_type("2024-01-02T03:04:05Z"), 'z');
        assert_eq!(detect_type("2024-01-02"), 'd');
        assert_eq!(detect_type("03:04:05"), 't');
        assert_eq!(detect_type("-42"), 'i');
        assert_eq!(detect_type("3.14"), 'f');
        assert_eq!(detect_type("x"), 'c');
        assert_eq!(detect_type("hello"), 's');
    }

    fn req_with_body(ct: Option<&str>, body: &[u8]) -> Request {
        let mut r = Request::default();
        r.fields.insert("uri".into(), xngin_rs::Value::Str("/p".into()));
        if let Some(ct) = ct {
            r.headers.insert("content-type".into(), vec![ct.to_string()]);
        }
        r.body = body.to_vec();
        r
    }

    #[test]
    fn parse_body_off_skips_body_params() {
        let r = req_with_body(Some("application/json"), br#"{"user":"alice","id":42}"#);
        let fp = compute(&r, false);
        // is_req_fp_body_oversize parity — body params nil, not parsed.
        assert_eq!(fp.param_keys, "nil");
        assert_eq!(fp.param_types, "nil");
        assert_eq!(fp.param_lens, "0");
        assert_eq!(fp.body_depth, 0);
    }

    #[test]
    fn parse_body_on_extracts_body_params() {
        let r = req_with_body(Some("application/json"), br#"{"user":"alice","id":42}"#);
        let fp = compute(&r, true);
        // Sorted by param name: id, user → initials/types/lengths.
        assert_eq!(fp.param_keys, "iu");
        assert_eq!(fp.param_types, "is");
        assert_eq!(fp.param_lens, "2-5");
        assert_eq!(fp.body_depth, 1);
    }

    #[test]
    fn is_fp_body_content_type_gate() {
        // is_req_fp_body parity — json + form only, graphql belongs to
        // API Armor's own body parser.
        assert!(is_fp_body(&req_with_body(Some("application/json"), b"{}")));
        assert!(is_fp_body(&req_with_body(
            Some("application/vnd.api+json; charset=utf-8"),
            b"{}"
        )));
        assert!(is_fp_body(&req_with_body(
            Some("application/x-www-form-urlencoded"),
            b"a=1"
        )));
        assert!(!is_fp_body(&req_with_body(
            Some("application/graphql"),
            b"{q}"
        )));
        assert!(!is_fp_body(&req_with_body(Some("text/plain"), b"hi")));
        assert!(!is_fp_body(&req_with_body(
            Some("text/application/json"),
            b"{}"
        )));
        assert!(!is_fp_body(&req_with_body(None, b"")));
    }

    #[test]
    fn vendor_json_suffix_extracts_body_params() {
        let r = req_with_body(
            Some("application/vnd.api+json; charset=utf-8"),
            br#"{"user":"alice","id":42}"#,
        );
        let fp = compute(&r, true);
        assert_eq!(fp.param_keys, "iu");
        assert_eq!(fp.param_types, "is");
        assert_eq!(fp.param_lens, "2-5");
        assert_eq!(fp.body_depth, 1);
    }

    #[test]
    fn url_decode_handles_multibyte_utf8_after_percent() {
        // Regression: slicing &s[i+1..i+3] panicked when a multi-byte UTF-8 char followed '%'.
        assert_eq!(url_decode("a=%é"), "a=%é");
        assert_eq!(url_decode("%20%é%2F"), " %é/");
    }
}
