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

use std::borrow::Cow;
use std::fmt::Write;
use std::sync::{Arc, LazyLock};

use regex::Regex;
use serde_json::Value as Json;
use xngin_rs::{Map, Request, Text, Values};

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

/// The fields of a fingerprint, in its order.
#[derive(Clone, Copy)]
enum Part {
    Path,
    Method,
    Version,
    PathDepth,
    ParamKeys,
    ParamTypes,
    ParamLens,
    Ctype,
    HdrCount,
    HdrList,
    AcceptLang,
    AuthType,
    HasCookie,
    CookieNames,
    Referer,
}

const PARTS: usize = Part::Referer as usize + 1;

#[derive(Debug, Default)]
pub struct Fingerprint {
    /// Its fields, joined by `_`.
    text: Text,
    /// Where each of them ends.
    ends: [usize; PARTS],
    pub body_depth: u32,
}

impl Fingerprint {
    /// The 15-field fingerprint (txn.req_fp parity).
    pub fn partial(&self) -> &str {
        &self.text
    }

    /// The same for a verdict: a copy shares the text.
    pub fn var(&self) -> Text {
        self.text.clone()
    }

    fn part(&self, part: Part) -> &str {
        let at = part as usize;
        let start = if at == 0 { 0 } else { self.ends[at - 1] + 1 };
        self.text.get(start..self.ends[at]).unwrap_or_default()
    }

    pub fn ctype(&self) -> &str {
        self.part(Part::Ctype)
    }

    pub fn param_keys(&self) -> &str {
        self.part(Part::ParamKeys)
    }

    pub fn param_types(&self) -> &str {
        self.part(Part::ParamTypes)
    }

    pub fn param_lens(&self) -> &str {
        self.part(Part::ParamLens)
    }

    /// zero-padded 2 digits ("%02d" parity)
    pub fn path_depth(&self) -> &str {
        self.part(Part::PathDepth)
    }

    pub fn hdr_count(&self) -> &str {
        self.part(Part::HdrCount)
    }

    pub fn hdr_list(&self) -> &str {
        self.part(Part::HdrList)
    }

    pub fn auth_type(&self) -> &str {
        self.part(Part::AuthType)
    }
}

/// What a fingerprint takes from the request body (is_req_fp_body gate).
#[derive(Clone, Copy)]
pub enum Body<'j> {
    /// Nothing: body params stay nil, query params still extract.
    Skip,
    /// Its params, when it is JSON or a form.
    Parse,
    /// As `Parse`, of a body the caller has read as JSON already.
    Parsed(&'j Json),
}

/// Name and value; most are as they are in the request.
type Param<'r> = (Cow<'r, str>, Cow<'r, str>);

/// Compute the request-phase fingerprint of the headers (the first value of
/// each) and of the captured request body (may be empty —
/// api_body/req_fp_body parity).
pub fn compute(req: &Request, body: Body<'_>) -> Fingerprint {
    let uri = req.get("uri").unwrap_or("/");
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));

    // Body params (JSON/form) merge into the query params — api_body parity.
    let mut body_depth: u32 = 0;
    let mut params: Vec<Param> = Vec::new();
    parse_params(query, &mut params);
    sort(&mut params);
    let parsed;
    let form;
    if !matches!(body, Body::Skip) && !req.body.is_empty() {
        match detect_body_ctype(first(req, "content-type")) {
            Some("json") => {
                let json = match body {
                    Body::Parsed(json) => Some(json),
                    _ => {
                        parsed = serde_json::from_slice::<Json>(&req.body).ok();
                        parsed.as_ref()
                    }
                };
                if let Some(Json::Object(map)) = json {
                    body_depth = map.values().map(|v| json_depth(v, 1)).max().unwrap_or(0);
                    let mut fields: Vec<Param> = map
                        .iter()
                        .take(MAX_PARAMS)
                        .map(|(k, v)| (Cow::Borrowed(k.as_str()), json_val_str(v)))
                        .collect();
                    sort(&mut fields);
                    params.extend(fields);
                    params.truncate(MAX_PARAMS);
                    sort(&mut params);
                }
            }
            Some("form") => {
                form = String::from_utf8_lossy(&req.body);
                let mut fields = Vec::new();
                parse_params(&form, &mut fields);
                sort(&mut fields);
                params.extend(fields);
                params.truncate(MAX_PARAMS);
                sort(&mut params);
            }
            _ => {} // graphql: param extraction skipped (graphql module analyzes)
        }
    }

    // Three quarters more is what base62 takes at most.
    let mut out = String::with_capacity(128 + path.len().min(PATH_MAX) * 7 / 4);
    let mut ends = [0; PARTS];
    let mut done = |part: Part, out: &mut String| {
        ends[part as usize] = out.len();
        if (part as usize) + 1 < PARTS {
            out.push('_');
        }
    };
    push_base62(path.as_bytes(), &mut out);
    done(Part::Path, &mut out);
    out.extend(req.get("method").unwrap_or("ge").chars().take(2).map(|c| c.to_ascii_lowercase()));
    done(Part::Method, &mut out);
    out.push_str(http_ver_code(req.get("http-version").unwrap_or("1.1")));
    done(Part::Version, &mut out);
    let _ = write!(out, "{:02}", get_path_depth(path));
    done(Part::PathDepth, &mut out);
    if params.is_empty() {
        out.push_str("nil");
        done(Part::ParamKeys, &mut out);
        out.push_str("nil");
        done(Part::ParamTypes, &mut out);
        out.push('0');
    } else {
        out.extend(params.iter().map(|(name, _)| name.chars().next().unwrap_or(' ')));
        done(Part::ParamKeys, &mut out);
        out.extend(params.iter().map(|(_, v)| detect_type(v)));
        done(Part::ParamTypes, &mut out);
        for (i, (_, v)) in params.iter().enumerate() {
            let dash = if i > 0 { "-" } else { "" };
            let _ = write!(out, "{dash}{}", v.chars().count());
        }
    }
    done(Part::ParamLens, &mut out);
    push_req_ctype(first(req, "content-type"), &mut out);
    done(Part::Ctype, &mut out);
    let (count, initials) = header_sig(&req.headers);
    let _ = write!(out, "{count:02}");
    done(Part::HdrCount, &mut out);
    if req.headers.is_empty() {
        out.push_str("nil");
    } else {
        initials.write(&mut out);
    }
    done(Part::HdrList, &mut out);
    push_accept_lang(first(req, "accept-language"), &mut out);
    done(Part::AcceptLang, &mut out);
    out.push(get_auth_type(first(req, "authorization")));
    done(Part::AuthType, &mut out);
    let cookie = first(req, "cookie");
    out.push(if cookie.is_empty() { 'n' } else { 'c' });
    done(Part::HasCookie, &mut out);
    push_cookie_fields(cookie, &mut out);
    done(Part::CookieNames, &mut out);
    out.push(get_referer_flag(first(req, "referer"), first(req, "host")));
    done(Part::Referer, &mut out);

    Fingerprint { text: Arc::<str>::from(out).into(), ends, body_depth }
}

/// The first value of a header, as the Lua `req.hdrs` table had it; empty
/// when there is none.
fn first<'r>(req: &'r Request, name: &str) -> &'r str {
    req.headers.get(name).and_then(|v| v.first()).map_or("", Text::as_str)
}

fn sort(params: &mut [Param<'_>]) {
    params.sort_by(|a, b| a.0.cmp(&b.0));
}

// ---- ports ------------------------------------------------------------

/// The bytes as one big number, in digits of [`B62_CHARS`].
fn push_base62(s: &[u8], out: &mut String) {
    /// Five digits come of one division, as `STEP << 32` fits a u64.
    const STEP: u64 = 62u64.pow(5);
    /// Longer paths than this take room on the heap.
    const SHORT: usize = 128;
    let bytes = &s[..s.len().min(PATH_MAX)];
    let mut short = ([0u32; SHORT / 4 + 1], [0u8; SHORT * 7 / 4]);
    let mut long = (Vec::new(), Vec::new());
    let (limbs, digits) = if bytes.len() <= SHORT {
        (&mut short.0[..], &mut short.1[..])
    } else {
        long.0.resize(bytes.len() / 4 + 1, 0);
        long.1.resize(bytes.len() * 7 / 4, 0);
        (&mut long.0[..], &mut long.1[..])
    };
    let (head, chunks) = bytes.split_at(bytes.len() % 4);
    limbs[0] = head.iter().fold(0, |acc, &b| (acc << 8) | b as u32);
    let mut len = 1;
    for chunk in chunks.as_chunks::<4>().0 {
        limbs[len] = u32::from_be_bytes(*chunk);
        len += 1;
    }
    let mut limbs = &mut limbs[..len];
    let mut at = digits.len();
    loop {
        while let [0, rest @ ..] = limbs {
            limbs = rest;
        }
        let mut rem: u64 = 0;
        for limb in limbs.iter_mut() {
            let val = (rem << 32) | *limb as u64;
            *limb = (val / STEP) as u32;
            rem = val % STEP;
        }
        let last = limbs.iter().all(|l| *l == 0);
        for _ in 0..5 {
            at -= 1;
            digits[at] = B62_CHARS[(rem % 62) as usize];
            rem /= 62;
            if last && rem == 0 {
                out.push_str(std::str::from_utf8(&digits[at..]).unwrap_or("0"));
                return;
            }
        }
    }
}

fn detect_type(v: &str) -> char {
    match v.as_bytes() {
        [] => return 'e',
        [b'{', ..] => return 'o',
        [b'[', ..] => return 'l',
        _ => {}
    }
    if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("false") {
        return 'b';
    }
    if v.is_ascii() { ascii_type(v.as_bytes()) } else { unicode_type(v) }
}

/// What [`unicode_type`] says of plain ASCII, without its regexes: this
/// runs for every parameter of every request.
fn ascii_type(v: &[u8]) -> char {
    /// Whether they are alike, where `0` stands for any digit.
    fn like(v: &[u8], shape: &[u8]) -> bool {
        v.len() == shape.len()
            && v.iter().zip(shape).all(|(c, s)| c == s || (*s == b'0' && c.is_ascii_digit()))
    }
    let starts = |shape: &[u8]| v.get(..shape.len()).is_some_and(|v| like(v, shape));
    let ends = |shape: &[u8]| {
        v.len().checked_sub(shape.len()).is_some_and(|from| like(&v[from..], shape))
    };
    let zone = || {
        matches!(v, [.., b'Z' | b'z'])
            || [&b"+00:00"[..], b"-00:00", b"+0000", b"-0000"].iter().any(|shape| ends(shape))
    };
    if starts(b"0000-00-00T00:00:00") && zone() {
        return 'z';
    }
    if like(v, b"0000-00-00") {
        return 'd';
    }
    if starts(b"00:00:00") {
        return 't';
    }
    let number = v.strip_prefix(b"-").unwrap_or(v);
    let (whole, rest) = number.split_at(number.iter().take_while(|c| c.is_ascii_digit()).count());
    match rest {
        [] if !whole.is_empty() => 'i',
        [b'.', fraction @ ..] if !fraction.is_empty() && fraction.iter().all(u8::is_ascii_digit) => 'f',
        _ if v.len() == 1 => 'c',
        _ => 's',
    }
}

/// `\d` is any digit of any script here.
fn unicode_type(v: &str) -> char {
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

fn parse_params<'q>(qs: &'q str, params: &mut Vec<Param<'q>>) {
    if qs.is_empty() {
        return;
    }
    for pair in qs.split('&') {
        if params.len() >= MAX_PARAMS {
            break;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if !key.is_empty() {
            params.push((url_decode(key), url_decode(value)));
        }
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_decode(s: &str) -> Cow<'_, str> {
    if !s.contains(['%', '+']) {
        return Cow::Borrowed(s);
    }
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
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn json_depth(val: &Json, current: u32) -> u32 {
    match val {
        Json::Object(map) => {
            let mut max_d = current;
            for (_, v) in map {
                max_d = max_d.max(json_depth(v, current + 1));
            }
            max_d
        }
        Json::Array(arr) => {
            let mut max_d = current;
            for v in arr {
                max_d = max_d.max(json_depth(v, current + 1));
            }
            max_d
        }
        _ => current,
    }
}

fn json_val_str(val: &Json) -> Cow<'_, str> {
    match val {
        Json::String(s) => Cow::Borrowed(s),
        Json::Bool(true) => Cow::Borrowed("true"),
        Json::Bool(false) => Cow::Borrowed("false"),
        Json::Null => Cow::Borrowed("null"),
        other => Cow::Owned(other.to_string()),
    }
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

/// First letters, lower-cased and in order; one that comes twice is there
/// twice.
struct Initials {
    ascii: [u32; 128],
    /// Which of `ascii` there are.
    seen: u128,
    /// The others, which come after those.
    other: Vec<char>,
}

impl Initials {
    fn new() -> Self {
        Initials { ascii: [0; 128], seen: 0, other: Vec::new() }
    }

    fn add(&mut self, c: char, times: usize) {
        if c.is_ascii() {
            let c = c.to_ascii_lowercase() as usize;
            self.ascii[c] += times as u32;
            self.seen |= 1 << c;
        } else {
            self.other.extend(std::iter::repeat_n(c, times));
        }
    }

    fn is_empty(&self) -> bool {
        self.seen == 0 && self.other.is_empty()
    }

    fn write(mut self, out: &mut String) {
        while self.seen != 0 {
            let c = self.seen.trailing_zeros() as u8;
            self.seen &= self.seen - 1;
            out.extend(std::iter::repeat_n(c as char, self.ascii[c as usize] as usize));
        }
        self.other.sort_unstable();
        out.extend(self.other);
    }
}

/// How many header lines the request has, and the initials of their names.
/// The Lua version pushed one per header line (no dedup, sorted).
fn header_sig(headers: &Map<Values>) -> (usize, Initials) {
    let mut initials = Initials::new();
    let mut count = 0;
    for (name, values) in headers {
        count += values.len();
        if let (Some(c), 1..) = (name.chars().next(), values.len()) {
            initials.add(c, values.len());
        }
    }
    (count, initials)
}

/// The first letters of `s`, padded to four.
fn push_four(s: impl Iterator<Item = char>, out: &mut String) {
    let end = out.len() + 4;
    out.extend(s.filter(char::is_ascii_alphabetic).take(4).map(|c| c.to_ascii_lowercase()));
    while out.len() < end {
        out.push('0');
    }
}

fn push_req_ctype(val: &str, out: &mut String) {
    let subtype = val.split_once('/').map_or(val, |(_, subtype)| subtype);
    push_four(subtype.chars().take_while(|c| *c != ';'), out)
}

fn push_accept_lang(val: &str, out: &mut String) {
    push_four(val.chars().take_while(|c| !matches!(c, ',' | ';')), out)
}

fn get_auth_type(val: &str) -> char {
    if val.is_empty() {
        return 'n';
    }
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

fn get_referer_flag(ref_val: &str, host_val: &str) -> char {
    if ref_val.is_empty() {
        return 'n';
    }
    if host_val.is_empty() {
        return 'x';
    }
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

fn push_cookie_fields(cookie_val: &str, out: &mut String) {
    // Only the first char of each cookie name is kept — a pair
    // starting with '=' (or empty) contributes nothing.
    let mut names = Initials::new();
    cookie_val
        .split(';')
        .filter_map(|pair| pair.trim_start().chars().next().filter(|c| *c != '='))
        .take(MAX_PARAMS)
        .for_each(|c| names.add(c, 1));
    if names.is_empty() {
        out.push_str("nil");
    } else {
        names.write(out);
    }
}

/// is_req_fp_body parity — true when the content type is one the
/// fingerprint body parser handles (json/form; graphql belongs to
/// API Armor's own body parser).
pub fn is_fp_body(req: &Request) -> bool {
    matches!(detect_body_ctype(first(req, "content-type")), Some("json") | Some("form"))
}

fn detect_body_ctype(ct: &str) -> Option<&'static str> {
    let essence = ct.split(';').next()?.trim();
    let (typ, subtype) = essence.split_once('/')?;
    if !typ.trim().eq_ignore_ascii_case("application") {
        return None;
    }
    let subtype = subtype.trim();
    let is = |s: &str| subtype.eq_ignore_ascii_case(s);
    let json_suffix = subtype.as_bytes().last_chunk().is_some_and(|end: &[u8; 5]| end.eq_ignore_ascii_case(b"+json"));
    if is("json") || json_suffix {
        return Some("json");
    }
    if is("x-www-form-urlencoded") {
        return Some("form");
    }
    is("graphql").then_some("graphql")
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
        let base62 = |bytes: &[u8]| {
            let mut out = String::new();
            push_base62(bytes, &mut out);
            out
        };
        assert_eq!(base62(b""), "0");
        assert_eq!(base62(&[0; 9]), "0");
        // 0x0000003D = 61 → "z"
        assert_eq!(base62(&[0, 0, 0, 61]), "z");
        // 62 → "10"
        assert_eq!(base62(&[0, 0, 0, 62]), "10");
        // The digits of a number that is some 62^n more than others are
        // those of the others: nothing is lost between two steps.
        assert_eq!(base62(&62u64.pow(5).to_be_bytes()), "100000");
        assert_eq!(base62(&(62u64.pow(10) - 1).to_be_bytes()), "zzzzzzzzzz");
        assert_eq!(base62(&[0xff; PATH_MAX]), base62(&[0xff; PATH_MAX + 1]));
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

    /// The type of ASCII is what the regexes make of it.
    #[test]
    fn type_codes_without_regexes() {
        let mut n: u64 = 1;
        let mut roll = |sides: usize| {
            n = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (n >> 33) as usize % sides
        };
        let seeds = ["2024-01-02T03:04:05Z", "2024-01-02T03:04:05.123+01:00", "2024-01-02T03:04:05-0100",
                     "2024-01-02", "03:04:05", "-42", "3.14", "-.5", ".", "-", "7", "x", "hello"];
        for _ in 0..200_000 {
            let mut v = seeds[roll(seeds.len())].as_bytes().to_vec();
            for _ in 0..roll(3) {
                let at = roll(v.len() + 1);
                let c = b"0123456789-+:.TZz x"[roll(19)];
                match roll(3) {
                    0 => v.insert(at, c),
                    1 if at < v.len() => v[at] = c,
                    _ => v.truncate(at),
                }
            }
            if !v.is_empty() {
                let text = std::str::from_utf8(&v).unwrap();
                assert_eq!(ascii_type(&v), unicode_type(text), "{text}");
            }
        }
        assert_eq!(detect_type("\u{663}\u{664}"), 'i');
        assert_eq!(detect_type("\u{e9}"), 'c');
    }

    fn req_with_body(ct: Option<&str>, body: &[u8]) -> Request {
        let mut r = Request::default();
        r.fields.insert("uri".into(), xngin_rs::Value::Str("/p".into()));
        if let Some(ct) = ct {
            r.headers.insert("content-type".into(), vec![ct.to_string().into()]);
        }
        r.body = body.to_vec();
        r
    }

    #[test]
    fn parse_body_off_skips_body_params() {
        let r = req_with_body(Some("application/json"), br#"{"user":"alice","id":42}"#);
        let fp = compute(&r, Body::Skip);
        // is_req_fp_body_oversize parity — body params nil, not parsed.
        assert_eq!(fp.param_keys(), "nil");
        assert_eq!(fp.param_types(), "nil");
        assert_eq!(fp.param_lens(), "0");
        assert_eq!(fp.body_depth, 0);
    }

    #[test]
    fn parse_body_on_extracts_body_params() {
        let r = req_with_body(Some("application/json"), br#"{"user":"alice","id":42}"#);
        let fp = compute(&r, Body::Parse);
        // Sorted by param name: id, user → initials/types/lengths.
        assert_eq!(fp.param_keys(), "iu");
        assert_eq!(fp.param_types(), "is");
        assert_eq!(fp.param_lens(), "2-5");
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
        let fp = compute(&r, Body::Parse);
        assert_eq!(fp.param_keys(), "iu");
        assert_eq!(fp.param_types(), "is");
        assert_eq!(fp.param_lens(), "2-5");
        assert_eq!(fp.body_depth, 1);
    }

    #[test]
    fn url_decode_handles_multibyte_utf8_after_percent() {
        // Regression: slicing &s[i+1..i+3] panicked when a multi-byte UTF-8 char followed '%'.
        assert_eq!(url_decode("a=%é"), "a=%é");
        assert_eq!(url_decode("%20%é%2F"), " %é/");
    }
}
