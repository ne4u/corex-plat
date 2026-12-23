//! Where the links and forms of an HTML page lead.
//!
//! This reads tags the way a browser does, but builds no document: a form is
//! what stands between `<form>` and `</form>`. URLs that scripts put together
//! are out of reach; those written out in an `onclick` or `data-` attribute
//! are not.

use std::borrow::Cow;

use memchr::{memchr, memmem};

use crate::modules::endpoint::Target;
use crate::modules::params::Pairs;

/// Different `formaction` targets of one form. Each is combined with all of
/// its fields.
const FORM_TARGETS: usize = 20;

type Attrs<'a> = Vec<(&'a [u8], &'a [u8])>;

struct Tag<'a> {
    name: &'a [u8],
    end: bool,
    attrs: Attrs<'a>,
}

impl<'a> Tag<'a> {
    fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }

    fn attr(&self, name: &str) -> Option<Cow<'a, str>> {
        self.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes())).map(|(_, v)| unescape(v))
    }
}

/// The tags of a page, without what comments and scripts contain.
struct Tags<'a> {
    html: &'a [u8],
    at: usize,
}

impl<'a> Tags<'a> {
    fn rest(&self) -> &'a [u8] {
        &self.html[self.at..]
    }

    fn skip_while(&mut self, f: impl Fn(u8) -> bool) -> &'a [u8] {
        let rest = self.rest();
        let n = rest.iter().position(|b| !f(*b)).unwrap_or(rest.len());
        self.at += n;
        &rest[..n]
    }

    /// Go on behind the next `end`, or to the end of the page.
    fn skip_past(&mut self, end: &[u8]) {
        self.at = memmem::find(self.rest(), end).map_or(self.html.len(), |i| self.at + i + end.len());
    }

    /// The content of these elements is text, whatever it looks like.
    fn skip_text_of(&mut self, name: &[u8]) {
        while let Some(i) = memmem::find(self.rest(), b"</") {
            self.at += i;
            if self.rest()[2..].get(..name.len()).is_some_and(|n| n.eq_ignore_ascii_case(name)) {
                return;
            }
            self.at += 2;
        }
        self.at = self.html.len();
    }

    fn attrs(&mut self) -> Attrs<'a> {
        let space = |b: u8| b.is_ascii_whitespace();
        let mut attrs = Vec::new();
        loop {
            self.skip_while(|b| space(b) || b == b'/');
            let from = self.at;
            match self.rest().first() {
                None => return attrs,
                Some(b'>') => {
                    self.at += 1;
                    return attrs;
                }
                // Only as the first character is `=` part of a name.
                Some(_) => self.at += 1,
            }
            self.skip_while(|b| !space(b) && !matches!(b, b'/' | b'>' | b'='));
            let name = &self.html[from..self.at];
            self.skip_while(space);
            let mut value: &[u8] = b"";
            if self.rest().first() == Some(&b'=') {
                self.at += 1;
                self.skip_while(space);
                value = match self.rest().first() {
                    Some(&quote @ (b'"' | b'\'')) => {
                        self.at += 1;
                        let value = self.skip_while(|b| b != quote);
                        self.at = self.html.len().min(self.at + 1);
                        value
                    }
                    _ => self.skip_while(|b| !space(b) && b != b'>'),
                };
            }
            attrs.push((name, value));
        }
    }
}

impl<'a> Iterator for Tags<'a> {
    type Item = Tag<'a>;

    fn next(&mut self) -> Option<Tag<'a>> {
        loop {
            self.at += memchr(b'<', self.rest())? + 1;
            let end = self.rest().first() == Some(&b'/');
            if end {
                self.at += 1;
            }
            match self.rest().first()? {
                b if b.is_ascii_alphabetic() => {}
                b'!' if self.rest().starts_with(b"!--") => {
                    // `<!-->` is a whole comment.
                    self.at += 1;
                    self.skip_past(b"-->");
                    continue;
                }
                b'!' | b'?' => {
                    self.skip_past(b">");
                    continue;
                }
                _ => continue,
            }
            let name = self.skip_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'/' | b'>'));
            let tag = Tag { name, end, attrs: self.attrs() };
            if !end && ["script", "style", "textarea", "title", "xmp"].iter().any(|n| tag.is(n)) {
                self.skip_text_of(name);
            }
            return Some(tag);
        }
    }
}

/// Character references that a URL or an identifier may hold. Without the
/// `;`, `&copy=1` is a parameter.
pub(crate) fn unescape(raw: &[u8]) -> Cow<'_, str> {
    let raw = String::from_utf8_lossy(raw);
    if !raw.contains('&') {
        return raw;
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw.as_ref();
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let name = rest.as_bytes().iter().take(12).position(|b| *b == b';').map(|end| &rest[1..end]);
        let known = name.and_then(|name| match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => {
                let code = name.strip_prefix('#')?;
                let code = match code.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => code.parse(),
                };
                char::from_u32(code.ok()?)
            }
        });
        match (known, name) {
            (Some(c), Some(name)) => {
                out.push(c);
                rest = &rest[name.len() + 2..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// The URL in `5; url=/next.php`, a `Refresh` header or its `<meta>` twin.
pub(crate) fn refresh_url(value: &str) -> Option<&str> {
    let (_, rest) = value.split_once([';', ','])?;
    let rest = rest.trim_start();
    let url = match rest.get(..3) {
        Some(u) if u.eq_ignore_ascii_case("url") => rest[3..].trim_start().strip_prefix('=')?.trim_start(),
        _ => rest,
    };
    Some(url.trim_matches(['\'', '"', ' ']))
}

/// A link to follow, not a script or a mail address.
fn target(base: &str, url: &str) -> Option<Target> {
    let url = url.trim();
    let scheme = url.find([':', '/', '?', '#']).filter(|i| url[*i..].starts_with(':')).map(|i| &url[..i]);
    if scheme.is_some_and(|s| !s.eq_ignore_ascii_case("http") && !s.eq_ignore_ascii_case("https")) {
        return None;
    }
    Target::of(base, url)
}

struct Form {
    actions: Vec<String>,
    fields: Pairs,
}

impl Form {
    fn targets(self, base: &str, found: &mut impl FnMut(Target)) {
        for action in &self.actions {
            if let Some(mut to) = target(base, action) {
                to.fields.extend(self.fields.iter().cloned());
                found(to);
            }
        }
    }
}

/// Calls `found` for every link, and for every form with all its fields.
/// `uri` is the page's own.
pub(crate) fn targets(uri: &str, html: &[u8], mut found: impl FnMut(Target)) {
    let mut base = uri.to_string();
    let mut form: Option<Form> = None;
    let mut select: Option<String> = None;
    let mut tags = Tags { html, at: 0 };
    while let Some(tag) = tags.next() {
        if tag.is("form") {
            if let Some(done) = form.take() {
                done.targets(&base, &mut found);
            }
            let action = || tag.attr("action").unwrap_or_default().into_owned();
            form = (!tag.end).then(|| Form { actions: vec![action()], fields: Vec::new() });
        }
        if tag.is("select") {
            select = tag.attr("name").filter(|_| !tag.end).map(Cow::into_owned);
        }
        if tag.end {
            continue;
        }
        if tag.is("base") {
            if let Some(href) = tag.attr("href") {
                base = crate::modules::endpoint::resolve(uri, href.trim());
            }
            continue;
        }
        if tag.is("meta") {
            let content = tag.attr("content").filter(|_| tag.attr("http-equiv").is_some_and(|h| h.eq_ignore_ascii_case("refresh")));
            if let Some(to) = content.as_deref().and_then(refresh_url).and_then(|url| target(&base, url)) {
                found(to);
            }
            continue;
        }
        if let Some(form) = &mut form {
            let field = if tag.is("option") {
                let text = || {
                    let rest = tags.rest();
                    let text = unescape(&rest[..memchr(b'<', rest).unwrap_or(rest.len())]);
                    Cow::Owned(text.trim().to_string())
                };
                select.clone().map(|name| (name, tag.attr("value").unwrap_or_else(text)))
            } else if tag.is("input") || tag.is("button") {
                tag.attr("name").map(Cow::into_owned).zip(tag.attr("value"))
            } else {
                None
            };
            form.fields.extend(field.filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k, v.into_owned())));
            if let Some(action) = tag.attr("formaction").map(Cow::into_owned) {
                if form.actions.len() < FORM_TARGETS && !form.actions.contains(&action) {
                    form.actions.push(action);
                }
            }
        }
        for (name, value) in &tag.attrs {
            let is = |n: &&str| name.eq_ignore_ascii_case(n.as_bytes());
            let starts = |p: &&str| name.get(..p.len()).is_some_and(|n| n.eq_ignore_ascii_case(p.as_bytes()));
            if ["href", "src", "formaction", "data", "xlink:href"].iter().any(is) {
                target(&base, &unescape(value)).into_iter().for_each(&mut found);
            } else if ["on", "data-", "hx-"].iter().any(starts) {
                // `location.href='invoice.php?id=5'`, or JSON with `\/`.
                let value = unescape(value).replace("\\/", "/");
                let urls = value.split(['\'', '"', '`']).filter(|v| v.contains(['/', '?']));
                urls.filter_map(|url| target(&base, url)).for_each(&mut found);
            }
        }
    }
    if let Some(open) = form {
        open.targets(&base, &mut found);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `path?field=value&…` of every target.
    fn read(uri: &str, html: &str) -> Vec<String> {
        let mut out = Vec::new();
        targets(uri, html.as_bytes(), |t| {
            let fields: Vec<String> = t.fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
            out.push(format!("/{}?{}", t.path.join("/"), fields.join("&")));
        });
        out
    }

    #[test]
    fn links_are_found_however_they_are_written() {
        for (html, want) in [
            ("<a href=\"invoice.php?id=5&amp;tab=2\">", "/app/invoice.php?id=5&tab=2"),
            ("<A\n HREF = 'invoice.php?id=5' class=x>", "/app/invoice.php?id=5"),
            ("<a class=x href=/invoice.php?id=5>", "/invoice.php?id=5"),
            ("<a href=\"https://shop.example/invoice.php?id=5#top\">", "/invoice.php?id=5"),
            ("<a href=\"&#47;invoice.php&#x3f;id=5\">", "/invoice.php?id=5"),
            ("<a href=\"?id=5&copy=1\">", "/app/list.php?id=5&copy=1"),
            ("<iframe src=../invoice.php?id=5 />", "/invoice.php?id=5"),
            ("<tr onclick=\"location.href='invoice.php?id=5'\">", "/app/invoice.php?id=5"),
            ("<tr data-url=\"\\/invoice.php?id=5\">", "/invoice.php?id=5"),
            ("<meta http-equiv=Refresh content=\"0; URL='invoice.php?id=5'\">", "/app/invoice.php?id=5"),
            ("<base href=\"/other/\"><a href=\"invoice.php?id=5\">", "/other/invoice.php?id=5"),
            ("a < b <a href=x.php?id=5>", "/app/x.php?id=5"),
            ("<!-- --><a href=x.php?id=5>", "/app/x.php?id=5"),
            ("<!--><a href=x.php?id=5>", "/app/x.php?id=5"),
            ("<title><a href=no></title><a href=x.php?id=5>", "/app/x.php?id=5"),
        ] {
            assert_eq!(read("/app/list.php?page=2", html), [want], "{html}");
        }
        for html in [
            "<!-- <a href=/x?id=5> -->",
            "<script>'<a href=\"/x?id=5\">'</script>",
            "<TEXTAREA><a href=/x?id=5></textarea>",
            "<a href=\"javascript:show(5)\">",
            "<a href=\"mailto:a@example.com\">",
            "<div data-id=5 class=\"/x?id=5\" title=\"/x?id=5\">",
            "<input name=q value=\"/x?id=5\">",
            "<a name=x>",
            "<a href=\"/x?id=5",
        ] {
            let found = read("/", html);
            assert!(found.is_empty() || html.ends_with("id=5"), "{html}: {found:?}");
        }
    }

    #[test]
    fn a_form_leads_there_with_all_its_fields() {
        let html = r#"<form method=post action="invoice.php?a=1"><input type=hidden name=id value=5>
            <select name=copy><option value=6>six<option> 7 </option><option value=""></select><option value=9>
            <input name=note><button name=do value=pay formaction="/pay.php">Pay</button></form><input name=x value=8>
            <form><input name="id" value="1"></form><form action=/open.php><input name=id value=2>"#;
        assert_eq!(
            read("/app/list.php?p=1", html),
            [
                "/pay.php?",
                "/app/invoice.php?a=1&id=5&copy=6&copy=7&do=pay",
                "/pay.php?id=5&copy=6&copy=7&do=pay",
                "/app/list.php?p=1&id=1",
                "/open.php?id=2",
            ]
        );
        // Many buttons do not multiply many fields.
        let row = |i: usize| format!("<input name=id value={i}><button formaction=/x/{i}>");
        let html = format!("<form action=/all>{}", (0..5000).map(row).collect::<String>());
        let (mut n, mut fields) = (0, 0);
        targets("/", html.as_bytes(), |t| (n, fields) = (n + 1, fields + t.fields.len()));
        assert_eq!((n, fields), (5000 + FORM_TARGETS, 5000 * FORM_TARGETS));
    }

    #[test]
    fn a_refresh_may_name_the_next_page() {
        for (value, want) in [
            ("0;url=/a?id=1", Some("/a?id=1")),
            ("3; URL = '/a'", Some("/a")),
            ("0, /a", Some("/a")),
            ("5", None),
        ] {
            assert_eq!(refresh_url(value), want, "{value}");
        }
    }

    #[test]
    fn any_bytes_can_be_read() {
        let bits: [&[u8]; 20] = [
            b"<", b">", b"</", b"<!--", b"-->", b"<a href=", b"\"", b"'", b"=", b"/", b"&#x", b";", b"&", b"\xff\xc3",
            b"<form ", b"</form>", b"<script>", b"<option", b" ", "ü".as_bytes(),
        ];
        for _ in 0..3000 {
            let html: Vec<u8> = (0..rand::random_range(0..40)).flat_map(|_| bits[rand::random_range(0..20)]).copied().collect();
            targets("/a/b?c=1", &html, |_| {});
        }
    }
}
