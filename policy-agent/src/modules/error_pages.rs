//! Custom error pages for deny verdicts — HAProxy `errorfile`/`http-error`
//! parity. The backend ships `{{ var }}` templates per (listener, status);
//! on a deny of status N the page is rendered with request fields and set
//! as the verdict body. nginx's `error_page` covers native/upstream errors;
//! this path covers agent denies (WAF / rules / rate limits), which never
//! reach nginx error processing.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use xngin_rs::{Request, Text, Value, Verdict};

use crate::config::ErrorPageCfg;

pub type PageMap = HashMap<String, HashMap<String, ErrorPageCfg>>;

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Render `{{ name }}` placeholders in a page template.
fn render(template: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        match tail.find("}}") {
            Some(end) => {
                let name = tail[..end].trim();
                if let Some(v) = lookup(name) {
                    out.push_str(&v);
                }
                rest = &tail[end + 2..];
            }
            None => {
                out.push_str("{{");
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

fn var_of<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    if let Some(Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k.as_str() == name {
                if let Value::Str(s) = v {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers.get(name).and_then(|v| v.last()).map(Text::as_str)
}

fn path_of(req: &Request) -> String {
    req.get("uri")
        .map(|u| u.split(['?', '#']).next().unwrap_or("/").to_string())
        .unwrap_or_else(|| "/".into())
}

fn query_of(req: &Request) -> String {
    req.get("uri")
        .and_then(|u| u.split_once('?').map(|(_, q)| q.to_string()))
        .unwrap_or_default()
}

/// ISO-8601-ish timestamp without pulling chrono (matches the
/// `{{ timestamp }}` preview format closely enough for error pages).
fn iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = secs / 86400;
    let tod = secs % 86400;
    let (h, m, s) = (tod / 3600, tod % 3600 / 60, tod % 60);
    // civil-from-days (Howard Hinnant's algorithm)
    let z = days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// If the verdict is a deny and a page exists for this
/// (listener, status), render it into the verdict body.
/// Verdict vars (e.g. `rate_limit_window` pushed by the deny site)
/// take precedence over request-derived values.
/// `uid` is the request's minted unique_id — `waf_unique_id` renders it
/// (matching the event-log value), `request_id` keeps the engine id.
pub fn apply(pages: &PageMap, req: &Request, v: &mut Verdict, uid: &str) {
    if v.action != "deny" || v.body.is_some() {
        return;
    }
    let status = match v.status {
        Some(s) => s,
        None => return,
    };
    if status == crate::modules::NO_ANSWER {
        return;
    }
    let listener = var_of(req, "listener_id").unwrap_or("*");
    let page = pages
        .get(listener)
        .or_else(|| pages.get("*"))
        .and_then(|by_code| by_code.get(&status.to_string()))
        .or_else(|| pages.get("*").and_then(|m| m.get(&status.to_string())));
    let Some(page) = page else { return };
    if page.content.is_empty() {
        return;
    }
    let escape_html = {
        let ct = page.content_type.to_ascii_lowercase();
        ct.contains("html") || ct.contains("xml")
    };
    let lookup = |name: &str| -> Option<String> {
        let raw = match name {
            "request_id" => req.get("request-id").map(str::to_string),
            "waf_unique_id" | "unique_id" => Some(uid.to_string()),
            "client_ip" => crate::modules::rules::src_ip(req).map(|a| a.to_string()),
            "client_port" => match req.fields.get("src-port") {
                Some(xngin_rs::Value::Uint(p)) => Some(p.to_string()),
                Some(xngin_rs::Value::Int(p)) => Some(p.to_string()),
                _ => None,
            },
            "frontend_ip" => req.get_ip("dst-ip").map(|a| a.to_string()),
            "frontend_port" => match req.fields.get("dst-port") {
                Some(xngin_rs::Value::Uint(p)) => Some(p.to_string()),
                Some(xngin_rs::Value::Int(p)) => Some(p.to_string()),
                _ => None,
            },
            "method" => req.get("method").map(str::to_string),
            "uri" => req.get("uri").map(str::to_string),
            "path" => Some(path_of(req)),
            "query" => Some(query_of(req)),
            "host" => req.get("host").map(str::to_string),
            "user_agent" => header(req, "user-agent").map(str::to_string),
            "referer" => header(req, "referer").map(str::to_string),
            "timestamp" => Some(iso_now()),
            "backend_name" | "haproxy_server" => var_of(req, "backend_id").map(str::to_string),
            "frontend_name" => var_of(req, "listener_name").map(str::to_string),
            _ => None,
        }
        .or_else(|| v.vars.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.to_string()));
        if escape_html {
            raw.map(|s| html_escape(&s))
        } else {
            raw
        }
    };
    let body = render(&page.content, &lookup).into_bytes();
    v.body = Some(body);
    v.content_type = Some(page.content_type.clone());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_vars_and_leaves_unknown_empty() {
        let t = "err {{ code }} for {{client_ip}} tail";
        let out = render(t, &|n| (n == "client_ip").then(|| "1.2.3.4".into()));
        assert_eq!(out, "err  for 1.2.3.4 tail");
    }

    #[test]
    fn unclosed_brace_passthrough() {
        assert_eq!(render("a {{ b", &|_| None), "a {{ b");
    }

    #[test]
    fn apply_html_escapes_request_fields_for_html_pages() {
        let mut pages = PageMap::new();
        let mut by_code = HashMap::new();
        by_code.insert(
            "403".into(),
            ErrorPageCfg {
                content_type: "text/html; charset=utf-8".into(),
                content: "<p>{{ uri }} / {{ user_agent }}</p>".into(),
            },
        );
        pages.insert("*".into(), by_code);

        let mut fields = xngin_rs::Map::new();
        fields.insert(
            "uri".into(),
            Value::Str("/<script>alert(1)</script>".into()),
        );
        let mut headers = xngin_rs::Map::new();
        headers.insert("user-agent".into(), vec!["\"onmouseover='x'".into()]);
        let req = Request {
            msg: "http-request".into(),
            async_mode: false,
            fields,
            headers,
            body: Vec::new(),
            full_body: true,
            body_truncated: false,
            headers_truncated: false,
        };
        let mut v = Verdict::deny(403, "blocked");
        apply(&pages, &req, &mut v, "uid-1");
        let rendered = String::from_utf8(v.body.unwrap()).unwrap();
        assert!(!rendered.contains("<script>"));
        assert!(rendered.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(rendered.contains("&quot;onmouseover=&#x27;x&#x27;"));
    }

    #[test]
    fn a_connection_that_is_closed_without_an_answer_gets_no_page() {
        let page = ErrorPageCfg {
            content_type: "text/plain".into(),
            content: "bye".into(),
        };
        let pages = PageMap::from([("*".into(), HashMap::from([("444".into(), page)]))]);
        let mut v = Verdict::deny(crate::modules::NO_ANSWER, "blocked");
        apply(&pages, &Request::default(), &mut v, "uid-1");
        assert_eq!(v.body, None);
    }
}
