//! Request parameters the way a web application will read them: query
//! string, body fields (urlencoded, multipart and JSON) and cookies.
//!
//! Business-logic rules compare these values with the caller's identity,
//! so a value the application sees and the agent does not is a bypass.
//! Every occurrence of a name is returned (PHP keeps the last, others the
//! first), names are compared the way PHP registers them (`user.id` and
//! `user id` arrive as `user_id`), and a body that cannot be read in full
//! says so instead of looking empty.

use memchr::memmem;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use xngin_rs::{Request, Text, Value};

use crate::modules::rules::{uri_query, url_decode};

pub(crate) type Pairs = Vec<(String, String)>;

/// Body fields, or how much of them could be read.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Form {
    pub fields: Pairs,
    /// The body was cut, or its encoding is one parsers disagree on:
    /// `fields` may miss values the application reads.
    pub partial: bool,
}

/// Split a parameter name into PHP's variable name and its array suffix:
/// leading spaces dropped, cut at NUL, `.`/space (and an unclosed `[`)
/// turned into `_`. `user.id[0]` is (`user_id`, `[0]`).
fn split_name(raw: &str) -> (String, &str) {
    let name = raw.trim_start_matches(' ');
    let name = name.split('\0').next().unwrap_or("");
    let (base, suffix) = match name.find('[') {
        Some(i) if i > 0 && name[i..].contains(']') => name.split_at(i),
        _ => (name, ""),
    };
    let base = base
        .chars()
        .map(|c| if matches!(c, '.' | ' ' | '[') { '_' } else { c })
        .collect();
    (base, suffix)
}

/// A configured parameter name, prepared for comparison. `id` also matches
/// its array forms (`id[]`, `id[0]`); `filter[user]` matches that key and
/// what is nested under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParamName {
    base: String,
    suffix: String,
}

impl ParamName {
    pub(crate) fn new(name: &str) -> Self {
        let (base, suffix) = split_name(name);
        Self {
            base,
            suffix: suffix.to_ascii_lowercase(),
        }
    }

    /// ASCII case is ignored: ASP.NET and others read `ID` as `id`.
    pub(crate) fn matches(&self, raw: &str) -> bool {
        let (base, suffix) = split_name(raw);
        if !base.eq_ignore_ascii_case(&self.base) {
            return false;
        }
        suffix
            .to_ascii_lowercase()
            .strip_prefix(self.suffix.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('['))
    }
}

/// `a=1&b=2`. A pair holding a raw `;` is also read as `;`-separated:
/// some frameworks split there, and browsers never send one unescaped.
pub(crate) fn pairs(raw: &str) -> Pairs {
    let mut out = Vec::new();
    let mut push = |piece: &str| {
        let (k, v) = piece.split_once('=').unwrap_or((piece, ""));
        if !k.is_empty() {
            out.push((url_decode(k), url_decode(v)));
        }
    };
    for piece in raw.split('&') {
        push(piece);
        if piece.contains(';') {
            piece.split(';').for_each(&mut push);
        }
    }
    out
}

pub(crate) fn query(req: &Request) -> Pairs {
    uri_query(req).map(pairs).unwrap_or_default()
}

fn cookie_pair(raw: &str) -> Option<(&str, &str)> {
    let (k, v) = raw.split_once('=')?;
    let v = v.trim();
    let v = v
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(v);
    Some((k.trim(), v))
}

/// Every `name=value` of every Cookie header, undecoded. On a response
/// stream these are the cookies of the request it answers.
fn raw_cookies(req: &Request) -> impl Iterator<Item = (&str, &str)> {
    let answered: &[(Text, Value)] = match req.fields.get("req-headers") {
        Some(Value::Kvl(pairs)) if req.msg == "http-response" => pairs,
        _ => &[],
    };
    let answered = answered.iter().filter_map(|(k, v)| match v {
        Value::Str(s) if k.eq_ignore_ascii_case("cookie") => Some(s.as_str()),
        _ => None,
    });
    let own = (req.msg != "http-response").then(|| req.headers.get("cookie")).flatten();
    own.into_iter()
        .flatten()
        .map(Text::as_str)
        .chain(answered)
        .flat_map(|h| h.split(';'))
        .filter_map(cookie_pair)
}

/// The value a response gives cookie `name`: the last one wins, as in the
/// browser (PHP sends the old and the new session ID when it changes). None
/// when the cookie is not set, or deleted.
pub(crate) fn set_cookie<'r>(resp: &'r Request, name: &str) -> Option<&'r str> {
    let want = split_name(name).0;
    let last = resp
        .headers
        .get("set-cookie")?
        .iter()
        .rev()
        .find_map(|line| {
            let (first, attrs) = line.split_once(';').unwrap_or((line, ""));
            let (k, v) = cookie_pair(first)?;
            (split_name(&decode_raw(k)).0 == want).then_some((v, attrs))
        })?;
    let (value, attrs) = last;
    let expired = attrs.split(';').filter_map(cookie_pair).any(|(k, v)| {
        (k.eq_ignore_ascii_case("max-age") && v.parse::<i64>().is_ok_and(|n| n <= 0))
            || (k.eq_ignore_ascii_case("expires") && v.contains("1970"))
    });
    (!value.is_empty() && value != "deleted" && !expired).then_some(value)
}

/// Cookies with percent-escapes decoded (`+` stays: cookies are not forms).
pub(crate) fn cookies(req: &Request) -> Pairs {
    raw_cookies(req)
        .map(|(k, v)| (decode_raw(k), decode_raw(v)))
        .collect()
}

/// Distinct non-empty values of one cookie. Names compare as PHP registers
/// them, so `access.token` cannot shadow a verified `access_token`.
pub(crate) fn cookie_values<'r>(req: &'r Request, name: &str) -> Vec<&'r str> {
    let want = split_name(name).0;
    let mut out: Vec<&str> = Vec::new();
    for (k, v) in raw_cookies(req) {
        if !v.is_empty() && split_name(&decode_raw(k)).0 == want && !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

fn decode_raw(s: &str) -> String {
    if s.contains('%') {
        url_decode(&s.replace('+', "%2B"))
    } else {
        s.to_string()
    }
}

pub(crate) fn form(req: &Request) -> Form {
    let declared = crate::modules::request_body_len(req);
    if declared == 0 && req.body.is_empty() && !req.body_truncated {
        return Form::default();
    }
    let types = req.headers.get("content-type").map(|v| &**v).unwrap_or(&[]);
    let ct = types.last().map(Text::as_str).unwrap_or("");
    let essence = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let cut = req.body_truncated || declared > req.body.len() as u64;
    // Applications that decode the raw body themselves (`php://input`) do
    // not look at the type. Browsers escape a leading `{` or `[` in a form.
    let json = matches!(req.body.trim_ascii_start().first(), Some(b'{' | b'['));
    let (fields, clean) = match essence.as_str() {
        "application/x-www-form-urlencoded" => {
            let mut fields = pairs(&String::from_utf8_lossy(&req.body));
            let mut clean = readable_charset(ct);
            if json {
                let (more, ok) = json_fields(&req.body);
                fields.extend(more);
                clean &= ok;
            }
            (fields, clean)
        }
        "multipart/form-data" => multipart(&req.body, ct),
        // Laravel, Rails and others read a JSON body as form input.
        t if t == "application/json" || t.ends_with("+json") => json_fields(&req.body),
        _ if types.len() > 1 => (Vec::new(), false),
        _ if json => json_fields(&req.body),
        // Not a form: the application fills no form fields from it.
        _ => return Form::default(),
    };
    Form {
        fields,
        partial: cut || !clean || types.len() > 1,
    }
}

/// A charset such as `ibm037` makes ASP.NET read other bytes than we do.
fn readable_charset(ct: &str) -> bool {
    ct.split(';').skip(1).all(|p| {
        let Some((k, v)) = p.split_once('=') else {
            return true;
        };
        !k.trim().eq_ignore_ascii_case("charset")
            || matches!(
                v.trim().trim_matches('"').to_ascii_lowercase().as_str(),
                "utf-8" | "utf8" | "us-ascii" | "iso-8859-1" | "windows-1252"
            )
    })
}

/// Scalars of a JSON object under their form names (`user[id]`), and
/// whether it parsed. A repeated key keeps every value, and each entry of a
/// top-level array (a batch) is read as if it were the whole body.
fn json_fields(body: &[u8]) -> (Pairs, bool) {
    let mut out = Vec::new();
    let mut de = serde_json::Deserializer::from_slice(body);
    let ok = JsonFields { key: String::new(), out: &mut out }.deserialize(&mut de).is_ok() && de.end().is_ok();
    (out, ok)
}

struct JsonFields<'o> {
    key: String,
    out: &'o mut Pairs,
}

impl JsonFields<'_> {
    fn child(&mut self, name: &str) -> JsonFields<'_> {
        let key = if self.key.is_empty() {
            name.to_string()
        } else {
            format!("{}[{name}]", self.key)
        };
        JsonFields { key, out: self.out }
    }

    fn put(self, value: String) {
        if !self.key.is_empty() {
            self.out.push((self.key, value));
        }
    }
}

impl<'de> DeserializeSeed<'de> for JsonFields<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonFields<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, v: bool) -> Result<(), E> {
        self.put(v.to_string());
        Ok(())
    }
    fn visit_i64<E>(self, v: i64) -> Result<(), E> {
        self.put(v.to_string());
        Ok(())
    }
    fn visit_u64<E>(self, v: u64) -> Result<(), E> {
        self.put(v.to_string());
        Ok(())
    }
    fn visit_f64<E>(self, v: f64) -> Result<(), E> {
        self.put(v.to_string());
        Ok(())
    }
    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        self.put(v.to_string());
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        if self.key.is_empty() {
            while seq.next_element_seed(JsonFields { key: String::new(), out: self.out })?.is_some() {}
            return Ok(());
        }
        let mut i = 0usize;
        while seq.next_element_seed(self.child(&i.to_string()))?.is_some() {
            i += 1;
        }
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        while let Some(k) = map.next_key::<String>()? {
            map.next_value_seed(self.child(&k))?;
        }
        Ok(())
    }
}

/// Text fields of a multipart body, and whether every part was plain
/// enough that all parsers read it the same way.
fn multipart(body: &[u8], ct: &str) -> (Pairs, bool) {
    let mut boundaries = ct.split(';').skip(1).filter_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"'))
    });
    let (Some(boundary), None) = (boundaries.next(), boundaries.next()) else {
        return (Vec::new(), false);
    };
    if boundary.is_empty() {
        return (Vec::new(), false);
    }
    let delim = format!("--{boundary}").into_bytes();
    let mut fields = Vec::new();
    let mut clean = true;
    let mut closed = false;
    let mut starts: Vec<usize> = memmem::find_iter(body, &delim).collect();
    // Text before the first delimiter is a preamble some parsers read.
    clean &= starts.first() == Some(&0);
    starts.push(body.len());
    for w in starts.windows(2) {
        let part = &body[(w[0] + delim.len()).min(w[1])..w[1]];
        if part.starts_with(b"--") {
            closed = true;
            break;
        }
        match part_field(part) {
            Some(Some(field)) => fields.push(field),
            Some(None) => {}
            None => clean = false,
        }
    }
    (fields, clean && closed)
}

/// `Some(Some(field))` for a text field, `Some(None)` for a file, `None`
/// when the part is one that parsers disagree on.
fn part_field(part: &[u8]) -> Option<Option<(String, String)>> {
    let part = part.strip_prefix(b"\r\n")?.strip_suffix(b"\r\n")?;
    let split = memmem::find(part, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&part[..split]).ok()?;
    let value = &part[split + 4..];
    let mut name = None;
    let mut file = false;
    for line in head.split("\r\n") {
        let (key, val) = line.split_once(':')?;
        match key.to_ascii_lowercase().as_str() {
            "content-disposition" => {
                let mut quoted = false;
                let mut params = val.split(|c| {
                    quoted ^= c == '"';
                    c == ';' && !quoted
                });
                if name.is_some() || !params.next()?.trim().eq_ignore_ascii_case("form-data") {
                    return None;
                }
                for p in params {
                    let (k, v) = p.trim().split_once('=')?;
                    let v = v.strip_prefix('"')?.strip_suffix('"')?;
                    let k = k.to_ascii_lowercase();
                    // `a;b.txt` is an ordinary file name, but a parser that
                    // splits inside quotes would take `a; name=id` apart.
                    let splits = v.contains(';') && (k != "filename" || v.contains('='));
                    if v.contains(['"', '\\']) || splits {
                        return None;
                    }
                    match k.as_str() {
                        "name" if name.is_none() => name = Some(v.to_string()),
                        "filename" if !file => file = true,
                        _ => return None,
                    }
                }
            }
            "content-type" => {}
            // base64 / quoted-printable: decoded by some, not by PHP.
            "content-transfer-encoding"
                if matches!(
                    val.trim().to_ascii_lowercase().as_str(),
                    "7bit" | "8bit" | "binary"
                ) => {}
            "content-length" => {}
            _ => return None,
        }
    }
    let name = name?;
    Some((!file).then(|| (name, String::from_utf8_lossy(value).into_owned())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xngin_rs::Value;

    fn req(uri: &str, headers: &[(&str, &str)], body: &[u8]) -> Request {
        let mut r = Request {
            body: body.to_vec(),
            ..Default::default()
        };
        r.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
        r.fields.insert("body-len".into(), Value::Uint(body.len() as u64));
        for (k, v) in headers {
            r.headers.entry(k.to_string().into()).or_default().push(v.to_string().into());
        }
        r
    }

    fn pairs(p: &[(&str, &str)]) -> Pairs {
        p.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");
    const MULTI: (&str, &str) = ("content-type", "multipart/form-data; boundary=XX");

    #[test]
    fn names_compare_as_php_registers_them() {
        let n = ParamName::new("user_id");
        for same in ["user_id", "user.id", "user id", " user_id", "user[id", "USER_ID", "user_id[]", "user_id[0]", "user_id\0x"] {
            assert!(n.matches(same), "{same:?}");
        }
        for other in ["userid", "user_id2", "my_user_id", "user"] {
            assert!(!n.matches(other), "{other:?}");
        }
        let nested = ParamName::new("filter[user]");
        assert!(nested.matches("filter[user]") && nested.matches("Filter[User]"));
        assert!(nested.matches("filter[user][]"));
        assert!(!nested.matches("filter[role]") && !nested.matches("filter"));
    }

    #[test]
    fn query_keeps_every_occurrence_and_splits_semicolons() {
        assert_eq!(query(&req("/a?id=1&id=%32&x", &[], b"")), pairs(&[("id", "1"), ("id", "2"), ("x", "")]));
        let q = query(&req("/a?x=1;id=9", &[], b""));
        assert!(q.contains(&("id".into(), "9".into())));
        assert!(q.contains(&("x".into(), "1;id=9".into())));
    }

    #[test]
    fn cookies_are_read_from_every_header() {
        let r = req("/", &[("cookie", "a=1; uid=\"7\""), ("cookie", "uid=%38+x")], b"");
        assert_eq!(cookies(&r), pairs(&[("a", "1"), ("uid", "7"), ("uid", "8+x")]));
        let t = req("/", &[("cookie", "access.token=forged; access_token=good; access_token=good; access_token=")], b"");
        assert_eq!(cookie_values(&t, "access_token"), ["forged", "good"]);
        assert!(cookie_values(&t, "Access_Token").is_empty());
    }

    #[test]
    fn urlencoded_forms() {
        let f = form(&req("/", &[FORM], b"id=1&id=2"));
        assert_eq!(f, Form { fields: pairs(&[("id", "1"), ("id", "2")]), partial: false });
        // Not a form, and no body at all.
        assert_eq!(form(&req("/", &[("content-type", "text/plain")], b"id=1")), Form::default());
        assert_eq!(form(&req("/", &[FORM], b"")), Form::default());
        // Cut, or declared longer than what was captured.
        let mut cut = req("/", &[FORM], b"id=1");
        cut.body_truncated = true;
        assert!(form(&cut).partial);
        let mut long = req("/", &[FORM], b"id=1");
        long.fields.insert("body-len".into(), Value::Uint(9_000_000));
        assert!(form(&long).partial);
        // Encodings other parsers read differently.
        assert!(form(&req("/", &[("content-type", "application/x-www-form-urlencoded; charset=ibm037")], b"id=1")).partial);
        assert!(form(&req("/", &[("content-type", "text/plain"), FORM], b"id=1")).partial);
    }

    #[test]
    fn json_bodies_read_as_form_fields() {
        const JSON: (&str, &str) = ("content-type", "application/json; charset=utf-8");
        let f = form(&req("/", &[JSON], br#"{"id":1,"id":"2","u":{"id":3},"ids":[4,null],"b":true}"#));
        let want = pairs(&[("id", "1"), ("id", "2"), ("u[id]", "3"), ("ids[0]", "4"), ("b", "true")]);
        assert_eq!(f, Form { fields: want, partial: false });
        let batch = form(&req("/", &[JSON], br#"[{"id":1},{"id":2,"u":{"id":3}},7]"#));
        assert_eq!(batch, Form { fields: pairs(&[("id", "1"), ("id", "2"), ("u[id]", "3")]), partial: false });
        assert!(form(&req("/", &[JSON], br#"{"id":1,}"#)).partial);
        assert!(form(&req("/", &[JSON], br#"{"id":1} x"#)).partial);
        // Nesting past serde_json's limit is an error, not a stack overflow.
        assert!(form(&req("/", &[JSON], "[".repeat(5000).as_bytes())).partial);
    }

    #[test]
    fn json_is_read_whatever_type_it_claims() {
        for headers in [&[][..], &[("content-type", "text/plain")][..], &[("content-type", "")][..]] {
            let f = form(&req("/", headers, b" {\"id\": 7}"));
            assert_eq!(f, Form { fields: pairs(&[("id", "7")]), partial: false }, "{headers:?}");
            assert!(form(&req("/", headers, b"{\"id\": 7")).partial, "{headers:?}");
            assert_eq!(form(&req("/", headers, b"id=7")), Form::default(), "{headers:?}");
            let batch = form(&req("/", headers, b"[{\"id\": 7}]"));
            assert_eq!(batch, Form { fields: pairs(&[("id", "7")]), partial: false }, "{headers:?}");
        }
        for body in [&b"{\"id\":7}"[..], b"[{\"id\":7}]"] {
            let f = form(&req("/", &[FORM], body));
            assert!(f.fields.contains(&("id".into(), "7".into())) && !f.partial, "{f:?}");
        }
        assert!(form(&req("/", &[FORM], b"{\"id\":7")).partial);
        assert!(form(&req("/", &[MULTI], b"{\"id\":7}")).partial);
    }

    #[test]
    fn multipart_text_fields_are_read_and_files_skipped() {
        let body = b"--XX\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n42\r\n\
            --XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nid=9\r\n--XX--\r\n";
        assert_eq!(form(&req("/", &[MULTI], body)), Form { fields: pairs(&[("id", "42")]), partial: false });
        let named = b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a; b.txt\"\r\n\r\nx\r\n--XX--\r\n";
        assert_eq!(form(&req("/", &[MULTI], named)), Form::default());
    }

    #[test]
    fn ambiguous_multipart_is_partial() {
        let part = |head: &str| format!("--XX\r\n{head}\r\n\r\n42\r\n--XX--\r\n").into_bytes();
        for head in [
            // PHP reads `filename*` parts as plain fields.
            "Content-Disposition: form-data; name=\"id\"; filename*=UTF-8''x",
            "Content-Disposition: form-data; name=\"id\"; filename =\"x\"",
            "Content-Disposition: form-data; name=\"a\"; name=\"id\"",
            "Content-Disposition: form-data; name=id",
            "Content-Disposition: form-data; name=\"a; b\"",
            "Content-Disposition: form-data; name=\"a\"; filename=\"x; name=id\"",
            "Content-Disposition: form-data",
            "Content-Disposition: form-data; name=\"id\"\r\nContent-Transfer-Encoding: base64",
        ] {
            assert!(form(&req("/", &[MULTI], &part(head))).partial, "{head}");
        }
        let ok = part("Content-Disposition: form-data; name=\"id\"");
        assert!(!form(&req("/", &[MULTI], &ok)).partial);
        assert!(form(&req("/", &[("content-type", "multipart/form-data")], &ok)).partial);
        assert!(form(&req("/", &[MULTI], &ok[..ok.len() - 8])).partial, "unterminated");
        let bare_lf = b"--XX\nContent-Disposition: form-data; name=\"id\"\n\n42\n--XX--\n";
        assert!(form(&req("/", &[MULTI], bare_lf)).partial);
    }

    #[test]
    fn response_cookies_and_the_request_they_answer() {
        let mut r = req("/", &[], b"");
        r.msg = "http-response".into();
        let set = |r: &mut Request, lines: &[&str]| {
            r.headers.insert("set-cookie".into(), lines.iter().map(|l| l.to_string().into()).collect::<Vec<Text>>());
        };
        assert_eq!(set_cookie(&r, "PHPSESSID"), None);
        // PHP sends the old and then the new ID; other cookies follow.
        set(&mut r, &["PHPSESSID=old; path=/", "PHPSESSID=new; path=/; HttpOnly", "lang=en"]);
        assert_eq!(set_cookie(&r, "PHPSESSID"), Some("new"));
        assert_eq!(set_cookie(&r, "phpsessid"), None);
        for gone in ["=; path=/", "=deleted; Max-Age=0", "=x; max-age=0", "=x; Expires=Thu, 01-Jan-1970 00:00:01 GMT"] {
            set(&mut r, &[&format!("PHPSESSID{gone}")]);
            assert_eq!(set_cookie(&r, "PHPSESSID"), None, "{gone}");
        }
        set(&mut r, &["connect.sid=\"s%3Aa.b%2B\"; Max-Age=60"]);
        assert_eq!(set_cookie(&r, "connect.sid"), Some("s%3Aa.b%2B"));

        // Cookies of a response stream are those of its request.
        r.headers.insert("cookie".into(), vec!["sid=response".into()]);
        assert!(cookie_values(&r, "sid").is_empty());
        let sent = vec![("host".into(), Value::Str("h".into())), ("cookie".into(), Value::Str("a=1; sid=s1".into()))];
        r.fields.insert("req-headers".into(), Value::Kvl(sent));
        assert_eq!(cookie_values(&r, "sid"), ["s1"]);
    }
}
