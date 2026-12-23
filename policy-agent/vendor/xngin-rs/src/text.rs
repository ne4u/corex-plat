//! The strings and maps of a [`Request`](crate::Request) and a
//! [`Verdict`](crate::Verdict). Every request brings dozens of them, so
//! they are cheap to make, to look up and to drop.
//!
//! coreX local, see UPSTREAM.md.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::{Deref, Index};
use std::sync::Arc;

/// Immutable text that reads as a `str`: a constant, a string of its own,
/// or a part of the text that came with one NOTIFY. Parts share that text,
/// so a part that is kept keeps all of it: keep a copy
/// ([`into_string`](Self::into_string)) instead.
#[derive(Clone)]
pub struct Text(Repr);

#[derive(Clone)]
enum Repr {
    Const(&'static str),
    Own(String),
    Part { of: Arc<str>, at: u32, len: u32 },
}

impl Text {
    pub const fn constant(s: &'static str) -> Self {
        Text(Repr::Const(s))
    }

    pub fn as_str(&self) -> &str {
        match &self.0 {
            Repr::Const(s) => s,
            Repr::Own(s) => s,
            Repr::Part { of, at, len } => &of[*at as usize..][..*len as usize],
        }
    }

    pub fn into_string(self) -> String {
        match self.0 {
            Repr::Own(s) => s,
            _ => self.as_str().to_owned(),
        }
    }
}

impl Default for Text {
    fn default() -> Self {
        Text::constant("")
    }
}

impl Deref for Text {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        self
    }
}

impl Borrow<str> for Text {
    fn borrow(&self) -> &str {
        self
    }
}

impl From<&'static str> for Text {
    fn from(s: &'static str) -> Self {
        Text::constant(s)
    }
}

impl From<String> for Text {
    fn from(s: String) -> Self {
        Text(Repr::Own(s))
    }
}

/// Whose clones share the text.
impl From<Arc<str>> for Text {
    fn from(s: Arc<str>) -> Self {
        match u32::try_from(s.len()) {
            Ok(len) => Text(Repr::Part { of: s, at: 0, len }),
            Err(_) => Text(Repr::Own(s.as_ref().to_owned())),
        }
    }
}

impl From<Text> for String {
    fn from(t: Text) -> Self {
        t.into_string()
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl Hash for Text {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.as_str().hash(h)
    }
}

impl Eq for Text {}

impl PartialEq for Text {
    fn eq(&self, other: &Text) -> bool {
        self.as_str() == other.as_str()
    }
}

macro_rules! equals {
    ($($t:ty),*) => {$(
        impl PartialEq<$t> for Text {
            fn eq(&self, other: &$t) -> bool {
                self.as_str() == &other[..]
            }
        }
        impl PartialEq<Text> for $t {
            fn eq(&self, other: &Text) -> bool {
                &self[..] == other.as_str()
            }
        }
    )*};
}
equals!(str, &str, String);

/// Names most requests carry, shortest first.
#[rustfmt::skip]
static NAMES: [&str; 92] = [
    "te",
    "dnt", "ja4", "sni", "tls", "uri", "via",
    "alpn", "date", "etag", "from", "host", "ja4h", "ja4l", "ja4t", "vars", "vary",
    "h2-fp", "h3-fp", "range",
    "accept", "ch-raw", "cookie", "dst-ip", "expect", "ja4one", "method", "origin", "pragma", "scheme",
    "server", "src-ip", "status",
    "expires", "headers", "quic-tp", "referer", "sec-gpc", "upgrade", "x-cache",
    "body-len", "dst-port", "if-match", "if-range", "ja4h-raw", "location", "priority", "quic-gir",
    "quic-tps", "src-port",
    "forwarded", "sec-ch-ua", "x-api-key", "x-real-ip",
    "connection", "fp-skipped", "keep-alive", "request-id", "set-cookie", "user-agent",
    "req-headers", "tls-version", "traceparent",
    "content-type", "http-version", "x-csrf-token", "x-request-id",
    "accept-ranges", "authorization", "cache-control", "if-none-match", "last-modified",
    "body-truncated", "content-length", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
    "accept-encoding", "accept-language", "headers-dropped", "x-forwarded-for",
    "content-encoding", "sec-ch-ua-mobile", "x-requested-with",
    "headers-truncated", "if-modified-since", "transfer-encoding", "x-forwarded-proto",
    "sec-ch-ua-platform",
    "upgrade-insecure-requests",
    "access-control-request-method",
];
const LONGEST: usize = 29;

/// How many of [`NAMES`] are shorter than each length: where those of a
/// length start.
const STARTS: [u8; LONGEST + 2] = {
    let mut starts = [0; LONGEST + 2];
    let mut i = 0;
    while i < NAMES.len() {
        let len = NAMES[i].len();
        assert!(len <= LONGEST && (i == 0 || NAMES[i - 1].len() <= len));
        let mut longer = len + 1;
        while longer < starts.len() {
            starts[longer] += 1;
            longer += 1;
        }
        i += 1;
    }
    starts
};

/// Where `name` is in [`NAMES`].
fn known(name: &[u8]) -> Option<usize> {
    let len = name.len();
    if len > LONGEST {
        return None;
    }
    (STARTS[len] as usize..STARTS[len + 1] as usize).find(|at| NAMES[*at].as_bytes() == name)
}

/// The text of a NOTIFY, taken in one walk over the payload and cut into
/// [`Text`]s in a second one. A conn reuses its buffers.
#[derive(Default)]
pub(crate) struct TextBuf {
    all: String,
    /// The length of each string in `all`, or [`KNOWN`] and where its
    /// constant is in [`NAMES`]; before the strings of a list, how many
    /// entries it has.
    cuts: Vec<u32>,
}

const KNOWN: u32 = 1 << 31;

impl TextBuf {
    pub(crate) fn clear(&mut self) {
        self.all.clear();
        self.cuts.clear();
    }

    /// The next string, lossily decoded where it is not UTF-8.
    pub(crate) fn push(&mut self, s: &[u8]) {
        let from = self.all.len();
        match std::str::from_utf8(s) {
            Ok(s) => self.all.push_str(s),
            Err(_) => self.all.push_str(&String::from_utf8_lossy(s)),
        }
        // at most three times a frame, and a frame's length is a u32
        self.cuts.push((self.all.len() - from) as u32 & !KNOWN);
    }

    pub(crate) fn push_name(&mut self, name: &[u8]) {
        match known(name) {
            Some(at) => self.cuts.push(KNOWN | at as u32),
            None => self.push(name),
        }
    }

    /// A list whose entries `push` pushes, and counts.
    pub(crate) fn push_list<E>(
        &mut self,
        push: impl FnOnce(&mut Self) -> Result<u32, E>,
    ) -> Result<(), E> {
        let at = self.cuts.len();
        self.cuts.push(0);
        self.cuts[at] = push(self)?;
        Ok(())
    }

    /// Hands out the strings in the order they were pushed.
    pub(crate) fn cutter(&self) -> Cutter<'_> {
        Cutter {
            all: Arc::from(self.all.as_str()),
            at: 0,
            cuts: self.cuts.iter(),
        }
    }
}

pub(crate) struct Cutter<'b> {
    all: Arc<str>,
    at: u32,
    cuts: std::slice::Iter<'b, u32>,
}

impl Cutter<'_> {
    /// How many entries the next list has.
    pub(crate) fn count(&mut self) -> usize {
        self.cuts.next().map_or(0, |n| *n as usize)
    }

    pub(crate) fn cut(&mut self) -> Text {
        match self.cuts.next() {
            None | Some(0) => Text::default(),
            Some(cut) if cut & KNOWN != 0 => Text::constant(NAMES[(cut & !KNOWN) as usize]),
            Some(len) => {
                let at = self.at;
                self.at += len;
                Text(Repr::Part { of: self.all.clone(), at, len: *len })
            }
        }
    }
}

/// Entries found by scanning their [`tag`]s; more are found by hash, so
/// that a request with thousands of headers is no slower per header.
const SCANNED: usize = 48;

/// Enough of a name to tell most apart without reading the entry.
#[inline]
fn tag(name: &str) -> u32 {
    let b = name.as_bytes();
    match b {
        [] => 0,
        [first, ..] => u32::from_le_bytes([b.len() as u8, *first, b[b.len() / 2], b[b.len() - 1]]),
    }
}

/// A map from names to values, in the order they were inserted.
#[derive(Clone)]
pub struct Map<V> {
    tags: [u32; SCANNED],
    entries: Vec<(Text, V)>,
    /// Where each name is, once there are more than [`SCANNED`].
    index: Option<HashMap<Text, usize>>,
}

impl<V> Default for Map<V> {
    fn default() -> Self {
        Map { tags: [0; SCANNED], entries: Vec::new(), index: None }
    }
}

impl<V> Map<V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(n: usize) -> Self {
        Map { entries: Vec::with_capacity(n), ..Self::default() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn find(&self, name: &str) -> Option<usize> {
        if let Some(index) = &self.index {
            return index.get(name).copied();
        }
        let tag = tag(name);
        self.tags
            .iter()
            .zip(&self.entries)
            .position(|(t, (n, _))| *t == tag && *n == *name)
    }

    pub fn get(&self, name: &str) -> Option<&V> {
        self.find(name).map(|at| &self.entries[at].1)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut V> {
        self.find(name).map(|at| &mut self.entries[at].1)
    }

    pub fn contains_key(&self, name: &str) -> bool {
        self.find(name).is_some()
    }

    /// Append an entry whose name is not in the map.
    fn append(&mut self, name: Text, value: V) -> &mut V {
        let at = self.entries.len();
        if at < SCANNED {
            self.tags[at] = tag(&name);
        } else {
            let entries = &self.entries;
            self.index
                .get_or_insert_with(|| entries.iter().map(|e| e.0.clone()).zip(0..).collect())
                .insert(name.clone(), at);
        }
        self.entries.push((name, value));
        &mut self.entries[at].1
    }

    /// Set the value of `name`; returns the one it replaces.
    pub fn insert(&mut self, name: Text, value: impl Into<V>) -> Option<V> {
        let value = value.into();
        match self.find(&name) {
            Some(at) => Some(std::mem::replace(&mut self.entries[at].1, value)),
            None => {
                self.append(name, value);
                None
            }
        }
    }

    pub fn entry(&mut self, name: Text) -> Entry<'_, V> {
        Entry { map: self, name }
    }

    pub fn remove(&mut self, name: &str) -> Option<V> {
        let at = self.find(name)?;
        let (_, value) = self.entries.remove(at);
        // the entries behind it moved: tag or index them anew
        let entries = std::mem::take(&mut self.entries);
        *self = entries.into_iter().collect();
        Some(value)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.index = None;
    }

    pub fn iter(&self) -> Iter<'_, V> {
        self.into_iter()
    }

    pub fn keys(&self) -> impl Iterator<Item = &Text> {
        self.entries.iter().map(|e| &e.0)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|e| &e.1)
    }
}

/// The place of a name in a [`Map`].
pub struct Entry<'m, V> {
    map: &'m mut Map<V>,
    name: Text,
}

impl<'m, V: Default> Entry<'m, V> {
    pub fn or_default(self) -> &'m mut V {
        match self.map.find(&self.name) {
            Some(at) => &mut self.map.entries[at].1,
            None => self.map.append(self.name, V::default()),
        }
    }
}

type Pair<V> = fn(&(Text, V)) -> (&Text, &V);
pub type Iter<'m, V> = std::iter::Map<std::slice::Iter<'m, (Text, V)>, Pair<V>>;

impl<'m, V> IntoIterator for &'m Map<V> {
    type Item = (&'m Text, &'m V);
    type IntoIter = Iter<'m, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter().map(|(name, value)| (name, value))
    }
}

impl<V> IntoIterator for Map<V> {
    type Item = (Text, V);
    type IntoIter = std::vec::IntoIter<(Text, V)>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<K: Into<Text>, T: Into<V>, V> Extend<(K, T)> for Map<V> {
    fn extend<I: IntoIterator<Item = (K, T)>>(&mut self, entries: I) {
        for (name, value) in entries {
            self.insert(name.into(), value);
        }
    }
}

impl<K: Into<Text>, T: Into<V>, V> FromIterator<(K, T)> for Map<V> {
    fn from_iter<I: IntoIterator<Item = (K, T)>>(entries: I) -> Self {
        let entries = entries.into_iter();
        let mut map = Map::with_capacity(entries.size_hint().0);
        map.extend(entries);
        map
    }
}

impl<V> Index<&str> for Map<V> {
    type Output = V;
    fn index(&self, name: &str) -> &V {
        self.get(name).expect("no such name")
    }
}

impl<V: fmt::Debug> fmt::Debug for Map<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self).finish()
    }
}

/// The values of a header, in order; most have one.
#[derive(Clone, PartialEq)]
pub enum Values {
    One(Text),
    Many(Vec<Text>),
}

impl Values {
    pub fn push(&mut self, value: Text) {
        *self = match std::mem::take(self) {
            Values::One(first) => Values::Many(vec![first, value]),
            Values::Many(none) if none.is_empty() => Values::One(value),
            Values::Many(mut some) => {
                some.push(value);
                Values::Many(some)
            }
        }
    }
}

impl Default for Values {
    fn default() -> Self {
        Values::Many(Vec::new())
    }
}

impl From<Vec<Text>> for Values {
    fn from(values: Vec<Text>) -> Self {
        Values::Many(values)
    }
}

impl Deref for Values {
    type Target = [Text];
    fn deref(&self) -> &[Text] {
        match self {
            Values::One(value) => std::slice::from_ref(value),
            Values::Many(values) => values,
        }
    }
}

impl<'v> IntoIterator for &'v Values {
    type Item = &'v Text;
    type IntoIter = std::slice::Iter<'v, Text>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Debug for Values {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self).finish()
    }
}
