//! Which page or API call a request is, for business-logic rules.
//!
//! The same endpoint description serves two questions with opposite safe
//! answers. A rule that protects an endpoint asks [`Endpoint::covers`]:
//! any plausible reading of the request counts, and so does what cannot be
//! read. A login or a sequence step asks [`Endpoint::proves`], because the
//! answer is held in the caller's favour: every reading has to agree.

use std::cell::OnceCell;

use aho_corasick::AhoCorasick;
use xngin_rs::{Request, Text};

use crate::config::LogicParamCfg;
use crate::modules::armor::effective_methods;
use crate::modules::armor::pathutil::{loose_path_segments, path_segments};
use crate::modules::page::unescape;
use crate::modules::params::{self, Form, Pairs, ParamName};
use crate::modules::rules::url_decode;

const USERNAME_MAX: usize = 256;
/// Bytes of a request's links that are kept until its response.
const LINKS_MAX: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Path,
    Query,
    Form,
    /// Query, form or cookie: PHP's `$_REQUEST` holds all three unless
    /// `request_order` says otherwise, and the cookie wins.
    Param,
    Cookie,
}

impl Source {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "path" => Self::Path,
            "query" => Self::Query,
            "form" => Self::Form,
            "param" => Self::Param,
            "cookie" => Self::Cookie,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Form => "form",
            Self::Param => "param",
            Self::Cookie => "cookie",
        }
    }
}

#[derive(Debug)]
pub(crate) struct Param {
    pub source: Source,
    pub label: String,
    name: ParamName,
    value: String,
}

impl Param {
    pub fn load(cfg: &LogicParamCfg) -> anyhow::Result<Self> {
        let source = Source::parse(&cfg.source)
            .ok_or_else(|| anyhow::anyhow!("unknown parameter source '{}'", cfg.source))?;
        anyhow::ensure!(!cfg.name.is_empty(), "a parameter has no name");
        Ok(Self {
            source,
            label: cfg.name.clone(),
            name: ParamName::new(&cfg.name),
            value: cfg.value.clone(),
        })
    }

    /// The values a request sends when the user follows a link or form.
    pub fn sent<'a>(&'a self, to: &'a Target, captures: &'a Pairs) -> impl Iterator<Item = &'a str> {
        let pairs: &[(String, String)] = match self.source {
            Source::Path => captures,
            Source::Cookie => &[],
            _ => &to.fields,
        };
        pairs.iter().filter(|(k, _)| self.name.matches(k)).map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Seg {
    Lit(String),
    Param(String),
}

/// A path template. `:name` is one segment, a final `*` is any rest.
#[derive(Debug)]
pub(crate) struct Template {
    segs: Vec<Seg>,
    rest: bool,
    /// Ends in a script (`/invoice.php`): what follows is PATH_INFO.
    script: bool,
}

/// Servers run these with anything after them passed as PATH_INFO.
fn is_script(seg: &str) -> bool {
    let Some((_, ext)) = seg.rsplit_once('.') else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "php" | "phtml" | "asp" | "aspx" | "ashx" | "jsp" | "cfm" | "cgi" | "pl"
    ) || ext
        .strip_prefix("php")
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()))
}

/// `/` and `/index.php` are one resource, and so are `/users/1` and
/// `/index.php/users/1`.
fn is_index(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    (lower.starts_with("index.") || lower.starts_with("default."))
        && (is_script(&lower) || matches!(lower.as_str(), "index.html" | "index.htm"))
}

impl Template {
    pub fn compile(path: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(path.starts_with('/'), "path must start with '/'");
        let mut segs = Vec::new();
        let mut rest = false;
        let mut script = false;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            anyhow::ensure!(!rest, "'*' is only allowed as the last path segment");
            script = false;
            if seg == "*" {
                rest = true;
            } else if let Some(name) = seg.strip_prefix(':') {
                anyhow::ensure!(!name.is_empty(), "a path parameter has no name");
                segs.push(Seg::Param(name.to_ascii_lowercase()));
            } else {
                script = is_script(seg);
                if !is_index(seg) {
                    segs.push(Seg::Lit(seg.to_ascii_lowercase()));
                }
            }
        }
        Ok(Self { segs, rest, script })
    }

    /// The path's parameters when `path` is this endpoint.
    pub fn capture(&self, path: &[String]) -> Option<Pairs> {
        if let Some(found) = self.capture_exact(path) {
            return Some(found);
        }
        let end = path.iter().position(|s| is_script(s))? + 1;
        (self.script && end < path.len())
            .then(|| self.capture_exact(&path[..end]))
            .flatten()
    }

    fn capture_exact(&self, path: &[String]) -> Option<Pairs> {
        let mut out = Vec::new();
        let mut segs = path.iter().filter(|s| !is_index(s));
        for want in &self.segs {
            let got = segs.next()?;
            match want {
                Seg::Lit(l) if got.eq_ignore_ascii_case(l) => {}
                Seg::Lit(_) => return None,
                Seg::Param(name) => out.push((name.clone(), got.clone())),
            }
        }
        (self.rest || segs.next().is_none()).then_some(out)
    }

    /// The last fixed part, which a link to here has to contain; empty when
    /// there is none.
    fn landmark(&self) -> &str {
        let fixed = |s: &'_ Seg| matches!(s, Seg::Lit(_));
        match self.segs.iter().rfind(|s| fixed(s)) {
            Some(Seg::Lit(l)) => l,
            _ => "",
        }
    }

    pub fn has_param(&self, name: &str) -> bool {
        self.segs
            .iter()
            .any(|s| matches!(s, Seg::Param(p) if p.eq_ignore_ascii_case(name)))
    }
}


pub(crate) struct Found {
    pub values: Vec<String>,
    pub partial: bool,
}

/// The request's parts, each parsed at most once and only when a rule asks.
pub(crate) struct View<'r> {
    pub req: &'r Request,
    methods: Vec<String>,
    /// One reading, or every plausible one when escapes make it ambiguous.
    paths: Vec<Vec<String>>,
    query: OnceCell<Pairs>,
    form: OnceCell<Form>,
    cookies: OnceCell<Pairs>,
}

impl<'r> View<'r> {
    pub fn new(req: &'r Request) -> Self {
        let uri = req.get("uri").unwrap_or("/");
        Self {
            req,
            methods: effective_methods(req),
            paths: path_segments(uri)
                .map(|p| vec![p])
                .unwrap_or_else(|_| loose_path_segments(uri).into()),
            query: OnceCell::new(),
            form: OnceCell::new(),
            cookies: OnceCell::new(),
        }
    }

    /// Path parameters of every reading that is this endpoint.
    fn path_matches(&self, t: &Template) -> Option<Pairs> {
        let mut found: Option<Pairs> = None;
        for captured in self.paths.iter().filter_map(|p| t.capture(p)) {
            found.get_or_insert_default().extend(captured);
        }
        found
    }

    pub fn values(&self, p: &Param, captures: &Pairs) -> Found {
        let pick = |pairs: &Pairs| -> Vec<String> {
            pairs
                .iter()
                .filter(|(k, _)| p.name.matches(k))
                .map(|(_, v)| v.clone())
                .collect()
        };
        let query = || pick(self.query.get_or_init(|| params::query(self.req)));
        let form = || self.form.get_or_init(|| params::form(self.req));
        let cookies = || pick(self.cookies.get_or_init(|| params::cookies(self.req)));
        match p.source {
            Source::Path => Found {
                values: pick(captures),
                partial: false,
            },
            Source::Query => Found {
                values: query(),
                partial: false,
            },
            Source::Form => Found {
                values: pick(&form().fields),
                partial: form().partial,
            },
            Source::Param => {
                let mut values = query();
                values.extend(pick(&form().fields));
                values.extend(cookies());
                Found {
                    values,
                    partial: form().partial || self.req.headers_truncated,
                }
            }
            Source::Cookie => Found {
                values: cookies(),
                partial: self.req.headers_truncated,
            },
        }
    }

    /// Links in the request to a page with one of these names. The response
    /// may repeat them: a link back, or where to go after the login. None
    /// when the request cannot be read in full.
    pub fn links(&self, landmarks: &[&str]) -> Option<Vec<String>> {
        let form = self.form.get_or_init(|| params::form(self.req));
        if form.partial || self.req.headers_truncated {
            return None;
        }
        let query = self.query.get_or_init(|| params::query(self.req));
        let cookies = self.cookies.get_or_init(|| params::cookies(self.req));
        let fields = query.iter().chain(&form.fields).chain(cookies).map(|(_, v)| v.as_str());
        let referers = self.req.headers.get("referer").into_iter().flatten().map(Text::as_str);
        let mut links: Vec<String> = Vec::new();
        let mut size = 0;
        for value in fields.chain(referers) {
            // Escaped once more for every page it has been passed through, or
            // with what HTML has for it.
            let mut value = value.to_string();
            for _ in 0..3 {
                let plain = url_decode(&unescape(value.as_bytes()));
                if plain == value {
                    break;
                }
                value = plain;
            }
            let value = value.to_lowercase();
            if value.contains(['/', '?', '=', '&']) && landmarks.iter().any(|l| value.contains(l)) {
                size += value.len();
                if size > LINKS_MAX {
                    return None;
                }
                links.push(value);
            }
        }
        Some(links)
    }

    /// The name typed into a login form, if there is no doubt about it. Which
    /// of two values the application used cannot be told from outside, and
    /// the wrong one would hand the caller someone else's identity.
    ///
    /// PHP's `$_REQUEST` prefers a cookie to the form, so a cookie that says
    /// something else is such a doubt. It never supplies the name itself: the
    /// form may have carried the real one in a field we do not know.
    pub fn username(&self, name: &ParamName) -> Option<String> {
        let form = self.form.get_or_init(|| params::form(self.req));
        if form.partial || self.req.headers_truncated {
            return None;
        }
        let query = self.query.get_or_init(|| params::query(self.req));
        let cookies = self.cookies.get_or_init(|| params::cookies(self.req));
        let named = |(k, _): &&(String, String)| name.matches(k);
        let mut typed = query.iter().chain(&form.fields).filter(named).map(|(_, v)| v.trim());
        let first = typed.next().filter(|v| !v.is_empty() && v.len() <= USERNAME_MAX)?;
        let mut sent = cookies.iter().filter(named).map(|(_, v)| v.trim());
        (typed.all(|v| v == first) && sent.all(|v| v == first)).then(|| first.to_string())
    }
}

/// Methods, path and conditions that pick out one page or API call.
#[derive(Debug)]
pub(crate) struct Endpoint {
    methods: Vec<String>,
    path: Template,
    conditions: Vec<Param>,
}

impl Endpoint {
    pub fn load(methods: &[String], path: &str, conditions: &[LogicParamCfg]) -> anyhow::Result<Self> {
        let path = Template::compile(path)?;
        let conditions = conditions.iter().map(Param::load).collect::<Result<Vec<_>, _>>()?;
        for c in &conditions {
            anyhow::ensure!(c.source != Source::Path, "a condition cannot be a path parameter");
        }
        Ok(Self {
            methods: methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
            path,
            conditions,
        })
    }

    pub fn has_param(&self, name: &str) -> bool {
        self.path.has_param(name)
    }

    /// HEAD is GET without a body. OPTIONS (CORS preflight, which carries
    /// no credentials) counts only when it is named.
    fn takes(&self, method: &str) -> bool {
        if self.methods.is_empty() {
            return method != "OPTIONS";
        }
        self.methods.iter().any(|w| w == method || (method == "HEAD" && w == "GET"))
    }

    /// The path parameters when some reading of the request is this
    /// endpoint. A condition that cannot be read counts as met.
    pub fn covers(&self, view: &View<'_>) -> Option<Pairs> {
        if !view.methods.iter().any(|m| self.takes(m)) {
            return None;
        }
        let captures = view.path_matches(&self.path)?;
        for cond in &self.conditions {
            let found = view.values(cond, &captures);
            if !found.partial && !found.values.iter().any(|v| v.eq_ignore_ascii_case(&cond.value)) {
                return None;
            }
        }
        Some(captures)
    }

    /// The path parameters when a link or form leads here. Nobody follows it
    /// yet, so only what it says can rule it out: not a cookie, and not the
    /// method, since the same record is shown to be opened and to be saved.
    pub fn leads(&self, to: &Target) -> Option<Pairs> {
        let holds = |c: &Param| c.source == Source::Cookie || to.has(&c.name, &c.value) == Some(true);
        self.conditions.iter().all(holds).then(|| self.path.capture(&to.path)).flatten()
    }

    pub fn landmark(&self) -> &str {
        self.path.landmark()
    }

    /// Whether the request is this endpoint however it is read.
    pub fn proves(&self, view: &View<'_>) -> bool {
        view.methods.iter().all(|m| self.takes(m))
            && view.paths.iter().all(|p| self.path.capture(p).is_some())
            && self.conditions.iter().all(|cond| {
                let found = view.values(cond, &Vec::new());
                !found.partial
                    && !found.values.is_empty()
                    && found.values.iter().all(|v| v.eq_ignore_ascii_case(&cond.value))
            })
    }
}

/// What the response to a login or a step looks like when it worked.
#[derive(Debug)]
pub(crate) struct Success {
    statuses: Vec<u16>,
    /// Where a redirect has to lead.
    location: Option<Destination>,
}

impl Success {
    pub fn load(statuses: &[u16], location: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(!statuses.is_empty(), "no success status");
        Ok(Self { statuses: statuses.to_vec(), location: Destination::load(location)? })
    }

    /// `uri` is the request's target, `location` the response header.
    ///
    /// PHP applications answer a wrong password with a redirect back to the
    /// form as often as with the form itself, so a redirect to the same page
    /// is a failure unless the configured location says otherwise.
    pub fn met(&self, at: &Endpoint, uri: &str, status: u16, location: Option<&str>) -> bool {
        if !self.statuses.contains(&status) {
            return false;
        }
        if !(300..400).contains(&status) {
            return self.location.is_none();
        }
        let Some(target) = location.and_then(|l| Target::of(uri, l)) else {
            return false;
        };
        // `?page=login` on a front controller: Some(false) is another page,
        // None does not say.
        let conditions: Vec<Option<bool>> = at
            .conditions
            .iter()
            .filter(|c| matches!(c.source, Source::Query | Source::Param))
            .map(|c| target.has(&c.name, &c.value))
            .collect();
        match &self.location {
            Some(want) => {
                let same_page = !conditions.is_empty() && conditions.iter().all(|c| *c == Some(true));
                let back = same_page && at.path.capture(&target.path).is_some();
                want.is(&target) && !back
            }
            None => at.path.capture(&target.path).is_none() || conditions.contains(&Some(false)),
        }
    }
}

/// A page to be redirected to: a path and, if any, query parameters.
#[derive(Debug)]
struct Destination {
    path: Template,
    params: Vec<(ParamName, String)>,
}

impl Destination {
    fn load(location: &str) -> anyhow::Result<Option<Self>> {
        let (path, query) = location.split_once('?').unwrap_or((location, ""));
        if path.is_empty() {
            return Ok(None);
        }
        let params = params::pairs(query).into_iter().map(|(k, v)| (ParamName::new(&k), v)).collect();
        Ok(Some(Self { path: Template::compile(path)?, params }))
    }

    fn is(&self, target: &Target) -> bool {
        self.path.capture(&target.path).is_some() && self.params.iter().all(|(k, v)| target.has(k, v) == Some(true))
    }
}

/// Where a redirect or a link leads.
pub(crate) struct Target {
    pub path: Vec<String>,
    /// The query and, for a form, its fields.
    pub fields: Pairs,
}

impl Target {
    /// `uri` is the request's target, `location` the response header.
    pub fn of(uri: &str, location: &str) -> Option<Self> {
        let target = resolve(uri, location.trim());
        let path = path_segments(&target).ok()?;
        let query = target.split('#').next().unwrap_or("").split_once('?').map_or("", |(_, q)| q);
        Some(Self { path, fields: params::pairs(query) })
    }

    /// Whether a parameter has this value; None when it is not there.
    fn has(&self, name: &ParamName, value: &str) -> Option<bool> {
        let mut found = self.fields.iter().filter(|(k, _)| name.matches(k)).peekable();
        found.peek()?;
        Some(found.any(|(_, v)| v.eq_ignore_ascii_case(value)))
    }
}

/// How the application says no: with a status, by sending the user to
/// another page, or in the text of an ordinary one.
#[derive(Debug)]
pub(crate) struct Refusal {
    statuses: Vec<u16>,
    location: Option<Destination>,
    texts: Option<AhoCorasick>,
}

impl Refusal {
    pub fn load(statuses: &[u16], location: &str, texts: &[String]) -> anyhow::Result<Self> {
        let texts: Vec<&String> = texts.iter().filter(|t| !t.is_empty()).collect();
        let refusal = Self {
            statuses: statuses.to_vec(),
            location: Destination::load(location)?,
            texts: (!texts.is_empty())
                .then(|| AhoCorasick::builder().ascii_case_insensitive(true).build(&texts))
                .transpose()?,
        };
        anyhow::ensure!(
            !statuses.is_empty() || refusal.location.is_some() || refusal.texts.is_some(),
            "nothing says when a request was refused"
        );
        Ok(refusal)
    }

    /// `body` is only read when a text has to be looked for.
    pub fn met<B: AsRef<[u8]>>(
        &self,
        uri: &str,
        status: u16,
        location: Option<&str>,
        body: impl FnOnce() -> B,
    ) -> bool {
        let sent_to = |want: &Destination| {
            (300..400).contains(&status) && location.and_then(|l| Target::of(uri, l)).is_some_and(|t| want.is(&t))
        };
        self.statuses.contains(&status)
            || self.location.as_ref().is_some_and(sent_to)
            || self.texts.as_ref().is_some_and(|t| t.is_match(body().as_ref()))
    }
}

/// Path and query of a `Location`, which may be absolute, relative or only
/// a query string.
pub(crate) fn resolve(uri: &str, location: &str) -> String {
    let base = uri.split(['?', '#']).next().unwrap_or("/");
    let scheme = location.find("://").filter(|i| {
        *i > 0 && location[..*i].bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    });
    let authority = scheme.map(|i| &location[i + 3..]).or_else(|| location.strip_prefix("//"));
    if let Some(rest) = authority {
        let path = rest.find(['/', '?', '#']).map_or("", |i| &rest[i..]);
        return if path.starts_with('/') { path.into() } else { format!("/{path}") };
    }
    match location.chars().next() {
        None | Some('#') => uri.to_string(),
        Some('/') => location.to_string(),
        Some('?') => format!("{base}{location}"),
        Some(_) => format!("{}/{location}", base.rsplit_once('/').map_or("", |(dir, _)| dir)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cond(name: &str, value: &str) -> LogicParamCfg {
        LogicParamCfg { source: "param".into(), name: name.into(), value: value.into() }
    }

    #[test]
    fn locations_resolve_like_a_browser() {
        for (location, want) in [
            ("/home.php", "/home.php"),
            ("home.php?a=1", "/app/home.php?a=1"),
            ("./home.php", "/app/./home.php"),
            ("?page=home", "/app/login.php?page=home"),
            ("", "/app/login.php?next=1"),
            ("#top", "/app/login.php?next=1"),
            ("https://example.com/home.php", "/home.php"),
            ("https://example.com", "/"),
            ("HTTPS://example.com?a=1", "/?a=1"),
            ("//example.com/x", "/x"),
        ] {
            assert_eq!(resolve("/app/login.php?next=1", location), want, "{location}");
        }
        // A colon in the query does not make a scheme.
        assert_eq!(resolve("/a", "b?u=https://x/y"), "/b?u=https://x/y");
    }

    #[test]
    fn a_redirect_back_to_the_form_is_a_failure() {
        let at = Endpoint::load(&[], "/app/login.php", &[]).unwrap();
        let met = |s: &Success, status, location| s.met(&at, "/app/login.php", status, location);
        let away = Success::load(&[302], "").unwrap();
        assert!(met(&away, 302, Some("/app/home.php")));
        for back in ["/app/login.php", "login.php?error=1", "?error=1", "", "/app/x/../Login.php", "https://h/app/login.php"] {
            assert!(!met(&away, 302, Some(back)), "{back}");
        }
        assert!(!met(&away, 302, None));
        assert!(!met(&away, 303, Some("/app/home.php")));
        assert!(!met(&away, 200, None));
        assert!(met(&Success::load(&[200], "").unwrap(), 200, None));

        let home = Success::load(&[302, 200], "/app/home.php?tab=:x").unwrap();
        assert!(!met(&home, 302, Some("/app/home.php")));
        assert!(!met(&home, 302, Some("/app/other.php?tab=:x")));
        assert!(met(&home, 302, Some("home.php?tab=:x&b=1")));
        // Told where it goes, a page without a redirect is not it.
        assert!(!met(&home, 200, None));
        assert!(Success::load(&[], "").is_err());
    }

    #[test]
    fn an_application_has_several_ways_to_say_no() {
        let no_body = || -> Vec<u8> { panic!("not needed") };
        let by_status = Refusal::load(&[401, 403, 404], "", &[]).unwrap();
        assert!(by_status.met("/a", 404, None, no_body));
        assert!(!by_status.met("/a", 200, None, no_body) && !by_status.met("/a", 302, Some("/login"), no_body));

        let by_page = Refusal::load(&[], "/error.php?code=403", &[]).unwrap();
        let sent = |status, location| by_page.met("/app/invoice.php?id=1", status, Some(location), no_body);
        assert!(sent(302, "/error.php?code=403&back=1") && sent(303, "https://shop.example/error.php?code=403"));
        assert!(!sent(302, "/error.php") && !sent(302, "/error.php?code=500") && !sent(302, "error.php?code=403"));
        assert!(!sent(200, "/error.php?code=403"));

        let by_text = Refusal::load(&[403], "", &["Access denied".into(), "Kein Zugriff".into(), String::new()]).unwrap();
        let shows = |body: &str| by_text.met("/a", 200, None, || body.to_string());
        assert!(shows("<h1>ACCESS DENIED</h1>") && shows("Kein Zugriff!"));
        assert!(!shows("<h1>Invoice 7</h1>") && !shows(""));
        assert!(by_text.met("/a", 403, None, no_body));

        assert!(Refusal::load(&[], "", &[String::new()]).is_err());
        assert!(Refusal::load(&[], "error.php", &[]).is_err());
    }

    #[test]
    fn front_controllers_redirect_to_themselves() {
        let at = Endpoint::load(&[], "/index.php", &[cond("page", "login")]).unwrap();
        let met = |s: &Success, location| s.met(&at, "/index.php?page=login", 302, Some(location));
        let away = Success::load(&[302], "").unwrap();
        assert!(met(&away, "/index.php?page=home"));
        assert!(met(&away, "/other.php"));
        assert!(!met(&away, "/index.php?page=login&error=1"));
        // It does not say which page: nobody gets an identity from a guess.
        assert!(!met(&away, "/index.php"));
        assert!(!met(&away, "/"));
        let root = Success::load(&[302], "/index.php").unwrap();
        assert!(met(&root, "/index.php") && met(&root, "/"));
        assert!(!met(&root, "/index.php?page=login&error=1"));
    }
}
