//! What a `mask` rule finds in a body, and how it is hidden for good.
//!
//! The patterns of the built-in detectors only find candidates. Most long
//! numbers of a page are something else: a timestamp, an order number, a
//! coordinate. So each candidate is also looked at as what it claims to be.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use regex::bytes::Regex;

use crate::modules::armor::pii::luhn_ok;

/// Sent instead of a value of which nothing may be seen. It has the same
/// length for all values.
pub const HIDDEN: &str = "***";

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Custom,
    Email,
    Phone,
    Ssn,
    Card,
    Ip,
}

/// Finds the values that a rule hides.
pub struct Finder {
    re: Regex,
    kind: Kind,
}

/// A value that has to be replaced.
pub struct Found {
    pub range: Range<usize>,
    /// The body is JSON, and this is not in a string: what takes its place
    /// needs quotes, or it is no longer JSON.
    pub quote: bool,
    /// It is in a JSON string, where some characters are escaped.
    pub escaped: bool,
}

impl Finder {
    pub fn custom(pattern: &str) -> Result<Self, regex::Error> {
        Ok(Self { re: Regex::new(pattern)?, kind: Kind::Custom })
    }

    pub fn detector(name: &str) -> Option<Self> {
        let (kind, pattern) = match name {
            "email" => (Kind::Email, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
            "phone" => (Kind::Phone, r"[+(]?[0-9][0-9 ().\-/\u{A0}]{7,30}[0-9]"),
            "ssn" => (Kind::Ssn, r"(?-u:\b)[0-9]{3}-[0-9]{2}-[0-9]{4}(?-u:\b)"),
            "credit_card" => (Kind::Card, r"[0-9](?:[ -]?[0-9]){12,22}"),
            "ip" => (
                Kind::Ip,
                r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*",
            ),
            _ => return None,
        };
        Some(Self { re: Regex::new(pattern).ok()?, kind })
    }

    /// Everything to hide in `body`, from its start to its end.
    pub fn find_all(&self, body: &[u8], json: bool) -> Vec<Found> {
        let mut all = Vec::new();
        let mut text = JsonText { body, pos: 0, in_string: false };
        let mut from = 0;
        while let Some(range) = self.next(body, from) {
            let in_string = json && text.in_string_at(range.start);
            let bare = if json && !in_string { bare_value(body, &range, from) } else { None };
            from = bare.as_ref().unwrap_or(&range).end;
            all.push(Found { quote: bare.is_some(), escaped: in_string, range: bare.unwrap_or(range) });
        }
        all
    }

    fn next(&self, body: &[u8], mut from: usize) -> Option<Range<usize>> {
        while from <= body.len() {
            let m = self.re.find_at(body, from)?.range();
            if m.is_empty() {
                from = m.end + 1;
                continue;
            }
            let found = match self.kind {
                Kind::Custom => Some(m.clone()),
                Kind::Email => is_email(&body[m.clone()]).then(|| m.clone()),
                Kind::Ssn => (!continues(body, &m, b"-")).then(|| m.clone()),
                Kind::Ip => ip(body, &m),
                Kind::Card => longest(body, &m, is_card),
                Kind::Phone => longest(body, &m, is_phone),
            };
            if found.is_some() {
                return found;
            }
            from = match self.kind {
                // The next group of digits can be the start of one.
                Kind::Card | Kind::Phone => {
                    let digit = m.start + body[m.clone()].iter().position(u8::is_ascii_digit)?;
                    digit + body[digit..m.end].iter().take_while(|b| b.is_ascii_digit()).count()
                }
                _ => m.end,
            };
        }
        None
    }

    /// `text` with only so much left that its owner recognizes it.
    pub fn hint(&self, text: &str) -> String {
        match self.kind {
            Kind::Email => match text.split_once('@') {
                Some((name, domain)) if name.len() > 1 => format!("{}{HIDDEN}@{domain}", &name[..1]),
                Some((_, domain)) => format!("{HIDDEN}@{domain}"),
                None => HIDDEN.into(),
            },
            Kind::Ip => {
                let (sep, rest) = if text.contains(':') { (":", "*") } else { (".", "*.*") };
                let mut groups = text.split(sep);
                match (groups.next(), groups.next()) {
                    (Some(a), Some(b)) => format!("{a}{sep}{b}{sep}{rest}"),
                    _ => HIDDEN.into(),
                }
            }
            _ => {
                let n = text.chars().filter(|c| c.is_alphanumeric()).count();
                let mut hide = n - if n >= 8 { 4 } else { n / 4 };
                text.chars()
                    .map(|c| {
                        if hide == 0 || !c.is_alphanumeric() {
                            return c;
                        }
                        hide -= 1;
                        '*'
                    })
                    .collect()
            }
        }
    }
}

/// Follows the strings of a JSON text.
struct JsonText<'a> {
    body: &'a [u8],
    pos: usize,
    in_string: bool,
}

impl JsonText<'_> {
    /// Whether `at` is in a string. It has to grow from call to call.
    fn in_string_at(&mut self, at: usize) -> bool {
        while self.pos < at {
            match self.body[self.pos] {
                b'"' => self.in_string = !self.in_string,
                b'\\' if self.in_string => self.pos += 1,
                _ => {}
            }
            self.pos += 1;
        }
        self.in_string
    }
}

/// The whole number, `true` or `null` that `found` is a part of.
fn bare_value(body: &[u8], found: &Range<usize>, from: usize) -> Option<Range<usize>> {
    let part = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.');
    if !body[found.clone()].iter().all(part) {
        return None;
    }
    let before = body[from..found.start].iter().rev().take_while(|b| part(b)).count();
    let after = body[found.end..].iter().take_while(|b| part(b)).count();
    Some(found.start - before..found.end + after)
}

fn word(b: Option<&u8>) -> bool {
    b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Whether `r` is only a part of something: of a word, or of more digits that
/// one of `joints` connects.
fn continues(body: &[u8], r: &Range<usize>, joints: &[u8]) -> bool {
    let (before, after) = (&body[..r.start], &body[r.end..]);
    let digit = |b: Option<&u8>| b.is_some_and(u8::is_ascii_digit);
    word(before.last())
        || word(after.first())
        || before.split_last().is_some_and(|(b, rest)| joints.contains(b) && digit(rest.last()))
        || after.split_first().is_some_and(|(b, rest)| joints.contains(b) && digit(rest.first()))
}

/// The longest start of the candidate `m` that ends with a group of digits
/// and is what `check` looks for.
fn longest(body: &[u8], m: &Range<usize>, check: fn(&[u8], &Range<usize>) -> bool) -> Option<Range<usize>> {
    let digit = |i: usize| i < m.end && body[i].is_ascii_digit();
    (m.start + 1..=m.end)
        .rev()
        .filter(|&end| digit(end - 1) && !digit(end))
        .map(|end| m.start..end)
        .find(|r| check(body, r))
}

/// `logo@2x.png` is a picture for sharp screens.
fn is_email(text: &[u8]) -> bool {
    const FILES: [&str; 10] = ["png", "jpg", "jpeg", "gif", "webp", "svg", "avif", "css", "js", "mjs"];
    let end = text.rsplit(|b| *b == b'.').next().unwrap_or_default();
    !FILES.iter().any(|file| end.eq_ignore_ascii_case(file.as_bytes()))
}

fn ip(body: &[u8], m: &Range<usize>) -> Option<Range<usize>> {
    let text = std::str::from_utf8(&body[m.clone()]).ok()?;
    if !text.contains(':') {
        // One more group: a version.
        return (!continues(body, m, b".") && text.parse::<Ipv4Addr>().is_ok()).then(|| m.clone());
    }
    // The dot or colon after it belongs to the sentence.
    let text = match text.trim_end_matches(['.', ':']) {
        short if text.ends_with("::") => &text[..short.len() + 2],
        short => short,
    };
    let r = m.start..m.start + text.len();
    let groups = text.split(':').filter(|g| !g.is_empty()).count();
    let real = groups > 1 && text.bytes().any(|b| b.is_ascii_digit()) && text.parse::<Ipv6Addr>().is_ok();
    (real && !continues(body, &r, b"")).then_some(r)
}

fn digits(text: &[u8]) -> String {
    text.iter().filter(|b| b.is_ascii_digit()).map(|b| *b as char).collect()
}

/// The lengths and first digits that cards have, and the check digit.
fn is_card(body: &[u8], r: &Range<usize>) -> bool {
    if continues(body, r, b".-") {
        return false;
    }
    let d = digits(&body[r.clone()]);
    let Some(start) = d.get(..2).and_then(|s| s.parse::<u8>().ok()) else {
        return false;
    };
    let brand = match start {
        40..=49 => matches!(d.len(), 13 | 16 | 19),
        22..=27 | 51..=55 => d.len() == 16,
        34 | 37 => d.len() == 15,
        30 | 36 | 38 | 39 => (14..=19).contains(&d.len()),
        35 | 60 | 62 | 64 | 65 | 81 => (16..=19).contains(&d.len()),
        50 | 56..=59 | 61 | 63 | 66..=69 => (13..=19).contains(&d.len()),
        _ => false,
    };
    brand && luhn_ok(&d)
}

/// `+`, parentheses, a leading zero or the usual groups say that a number is
/// one to call.
fn is_phone(body: &[u8], r: &Range<usize>) -> bool {
    let text = &body[r.clone()];
    let d = digits(text);
    let n = d.len();
    if !(8..=15).contains(&n) || continues(body, r, b".:-/") {
        return false;
    }
    if text[0] == b'+' {
        return true;
    }
    let groups: Vec<&[u8]> = text.split(|b| !b.is_ascii_digit()).filter(|g| !g.is_empty()).collect();
    let count = |sep: u8| text.iter().filter(|b| **b == sep).count();
    let plain = groups.len() == 1;
    // An ID in an address, a number with decimals, a path, a date, an IP address.
    if (plain && r.start > 0 && body[r.start - 1] == b'/')
        || (groups.len() == 2 && count(b'.') == 1)
        || count(b'/') > 1
        || is_date(text, &groups)
        || std::str::from_utf8(text).is_ok_and(|t| t.parse::<Ipv4Addr>().is_ok())
    {
        return false;
    }
    if text[0] == b'(' {
        return n >= 9;
    }
    if d.starts_with('0') {
        return !d.starts_with("000") && n >= 9 && (!plain || n <= 11 || d.starts_with("00"));
    }
    let lengths: Vec<usize> = groups.iter().map(|g| g.len()).collect();
    let from = |i: usize, min: u8| d.as_bytes()[i] >= min;
    // North America: neither the area nor the exchange starts with 0 or 1. The
    // second is known too little to insist on it when the groups are right.
    let local = |at: usize| from(at, b'2') && from(at + 3, b'2');
    match n {
        10 if lengths == [3, 3, 4] => from(0, b'2'),
        11 if lengths == [1, 3, 3, 4] => d.starts_with('1') && from(1, b'2'),
        10 if local(0) && matches!(lengths[..], [10] | [3, 7]) => true,
        11 if d.starts_with('1') && local(1) => matches!(lengths[..], [11] | [1, 10] | [1, 3, 7]),
        10 => lengths == [5, 5] && from(0, b'6'),
        9 => lengths == [3, 3, 3] && from(0, b'6'),
        _ => false,
    }
}

/// `2026-12-26 10` or `26.12.2026 1`.
fn is_date(text: &[u8], groups: &[&[u8]]) -> bool {
    let [a, b, c, ..] = groups else { return false };
    let shape = matches!((a.len(), b.len(), c.len()), (4, 1..=2, 1..=2) | (1..=2, 1..=2, 2 | 4));
    let seps: Vec<u8> = text.iter().copied().filter(|b| !b.is_ascii_digit()).collect();
    // `01.23.45.67.89` goes on in the same way.
    shape && matches!(seps[0], b'.' | b'-' | b'/') && seps[0] == seps[1] && seps.get(2) != Some(&seps[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found<'a>(name: &str, text: &'a str) -> Vec<&'a str> {
        let f = Finder::detector(name).unwrap();
        f.find_all(text.as_bytes(), false).into_iter().map(|f| &text[f.range]).collect()
    }

    #[test]
    fn cards_and_only_cards() {
        for card in [
            "4111111111111111", "4111 1111 1111 1111", "5500-0000-0000-0004", "3782 822463 10005",
            "6011000990139424", "2223003122003222", "30569309025904",
        ] {
            assert_eq!(found("credit_card", &format!("card: {card}, thanks")), [card]);
        }
        // Next to other numbers.
        assert_eq!(found("credit_card", "12 4111 1111 1111 1111 123"), ["4111 1111 1111 1111"]);
        for other in [
            "1735228800000", "20261226000017", "4111111111111112", "a4111111111111111", "0.4111111111111111",
            "41111111111111110000", "12345678901234567890123456789",
        ] {
            assert!(found("credit_card", other).is_empty(), "{other}");
        }
    }

    #[test]
    fn phone_numbers_and_only_those() {
        for phone in [
            "+1 (555) 123-4567", "+15551234567", "(555) 223-4567", "555-123-4567", "555.223.4567", "5552234567",
            "1-555-123-4567", "030 1234567", "030/1234567", "+49 (0)30 123456", "01 23 45 67 89", "01.23.45.67.89",
            "01711234567", "0049 30 1234567", "612 345 678", "98765 43210", "+44\u{a0}20\u{a0}7946\u{a0}0958",
        ] {
            assert_eq!(found("phone", &format!("Call {phone}.")), [phone]);
            assert_eq!(found("phone", &format!("<b>{phone}</b>")), [phone]);
        }
        assert_eq!(found("phone", "href=\"tel:+15551234567\""), ["+15551234567"]);
        assert_eq!(found("phone", "1200 800 100 555-223-4567 7"), ["555-223-4567"]);
        for other in [
            "2026-12-26", "2026-12-26 10:00", "2026-12-26T10:00:00", "26.12.2026 10", "12/26/2026 100", "192.168.100.100",
            "37.774929123", "-0.123456789", "1735228800", "1735228800000", "100000012345", "1200 800 600", "123-45-6789",
            "/orders/5552234567", "id5552234567", "2026/12/26/1234", "000000123456", "4111 1111 1111 1111",
            "8-4-4-4-12", "1.2.3.4.5.6.7.8.9",
        ] {
            assert!(found("phone", other).is_empty(), "{other}: {:?}", found("phone", other));
        }
    }

    #[test]
    fn addresses() {
        assert_eq!(
            found("ip", "from 203.0.113.7, 2001:db8::1. or [fe80::1]:443"),
            ["203.0.113.7", "2001:db8::1", "fe80::1"]
        );
        for other in ["999.1.1.1", "1.2.3.4.5", "12:30:45", "std::ffi", "a::b", "00:1a:2b:3c:4d:5e", "v1.2.3.4"] {
            assert!(found("ip", other).is_empty(), "{other}: {:?}", found("ip", other));
        }
        assert_eq!(found("email", "a.b+c@example.co.uk, logo@2x.png"), ["a.b+c@example.co.uk"]);
        assert_eq!(found("ssn", "123-45-6789 1-123-45-6789 123-45-6789-1"), ["123-45-6789"]);
    }

    #[test]
    fn hints() {
        for (name, text, hint) in [
            ("credit_card", "4111 1111 1111 1111", "**** **** **** 1111"),
            ("phone", "+1 (555) 123-4567", "+* (***) ***-4567"),
            ("ssn", "123-45-6789", "***-**-6789"),
            ("email", "jane@example.com", "j***@example.com"),
            ("email", "j@example.com", "***@example.com"),
            ("ip", "203.0.113.7", "203.0.*.*"),
            ("ip", "2001:db8::1", "2001:db8:*"),
        ] {
            assert_eq!(Finder::detector(name).unwrap().hint(text), hint);
        }
        let custom = Finder::custom(r"\d+").unwrap();
        assert_eq!(custom.hint("1234"), "***4");
        assert_eq!(custom.hint("123"), "***");
        assert_eq!(custom.hint("ä2345678"), "****5678");
    }

    #[test]
    fn json_strings_and_numbers() {
        let body = br#"{"a\"4111111111111111":"4111 1111 1111 1111","n":4111111111111111,"m":[-4111111111111111.0]}"#;
        let card = Finder::detector("credit_card").unwrap();
        let all: Vec<_> = card
            .find_all(body, true)
            .into_iter()
            .map(|f| (std::str::from_utf8(&body[f.range]).unwrap(), f.quote, f.escaped))
            .collect();
        assert_eq!(
            all,
            [("4111111111111111", false, true), ("4111 1111 1111 1111", false, true), ("4111111111111111", true, false)]
        );
        // A part of a number: all of it has to go. More than a value: left as it is.
        let part = Finder::custom("234").unwrap().find_all(b"[-12345.6]", true);
        assert_eq!((part[0].range.clone(), part[0].quote), (1..9, true));
        let more = Finder::custom(r#""n":\d+"#).unwrap().find_all(br#"{"n":12}"#, true);
        assert_eq!((more[0].range.clone(), more[0].quote), (1..7, false));
    }

    #[test]
    fn many_numbers_take_no_time() {
        let table = "1 2 3 4 5 6 7 8 9 0 ".repeat(50_000);
        let start = std::time::Instant::now();
        for name in ["credit_card", "phone", "ip"] {
            Finder::detector(name).unwrap().find_all(table.as_bytes(), true);
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(20), "{:?}", start.elapsed());
        // An expression that also matches nothing ends.
        assert!(Finder::custom("x*").unwrap().find_all(b"abc", false).is_empty());
    }
}
