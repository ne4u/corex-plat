//! GraphQL document parser for API Armor.
//!
//! Builds a small AST (operations, fragment definitions, selection sets,
//! spreads) instead of counting braces. Fragment spreads are expanded with
//! cycle detection. `operationName` selects among multiple operations;
//! a document that starts with a fragment does not default to `query`.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

/// Result of parsing a GraphQL query.
#[derive(Debug, Clone, Default)]
pub struct GraphqlAnalysis {
    pub operation: String,
    pub operation_name: String,
    pub depth: i32,
    pub complexity: i32,
    pub field_count: i32,
    pub alias_count: i32,
    pub fragment_count: i32,
    pub query_hash: String,
    pub valid: bool,
    pub error: String,
}

const MAX_NODES: i32 = 100_000;
const MAX_PARSE_DEPTH: i32 = 64;
pub const BATCH_CAP: usize = 10;

/// Parse a GraphQL query string and return analysis metrics.
pub fn analyze(query: &str) -> GraphqlAnalysis {
    analyze_named(query, None)
}

/// Parse `query`, selecting `operation_name` when the document has several.
pub fn analyze_named(query: &str, operation_name: Option<&str>) -> GraphqlAnalysis {
    let mut result = GraphqlAnalysis::default();
    let trimmed = query.trim();
    if trimmed.is_empty() {
        result.valid = false;
        result.error = "empty query".to_string();
        return result;
    }
    if trimmed.len() > 65_536 {
        result.valid = false;
        result.error = "query too large".to_string();
        return result;
    }
    let doc = match parse_document(trimmed) {
        Ok(doc) => doc,
        Err(err) => {
            result.valid = false;
            result.error = err.to_string();
            if result.error.contains("too deep") {
                result.depth = MAX_PARSE_DEPTH.saturating_add(1);
            }
            result.operation = risky_operation_guess(trimmed);
            return result;
        }
    };
    if doc.ops.is_empty() {
        result.valid = false;
        result.error = "missing operation".to_string();
        return result;
    }
    let selected = if let Some(name) = operation_name.filter(|n| !n.is_empty()) {
        match doc.ops.iter().find(|op| op.name.as_deref() == Some(name)) {
            Some(op) => op,
            None => {
                result.valid = false;
                result.error = format!("unknown operationName {name}");
                result.operation = riskiest(&doc.ops);
                return result;
            }
        }
    } else if doc.ops.len() == 1 {
        &doc.ops[0]
    } else {
        result.valid = false;
        result.error = "operationName required when document has multiple operations".to_string();
        result.operation = riskiest(&doc.ops);
        return result;
    };
    let mut metrics = Metrics::default();
    let mut stack = Vec::new();
    if let Err(err) = walk(&selected.root, 0, &doc.frags, &mut stack, &mut metrics) {
        result.valid = false;
        result.error = err.to_string();
        if result.error.contains("too deep") {
            result.depth = MAX_PARSE_DEPTH.saturating_add(1);
        }
        result.operation = selected.kind.clone();
        result.operation_name = selected.name.clone().unwrap_or_default();
        return result;
    }
    result.operation = selected.kind.clone();
    result.operation_name = selected.name.clone().unwrap_or_default();
    result.depth = metrics.depth;
    result.complexity = metrics.complexity;
    result.field_count = metrics.fields;
    result.alias_count = metrics.aliases;
    result.fragment_count = metrics.fragments;
    result.query_hash = compute_query_hash(trimmed);
    result.valid = true;
    result
}

/// Analyze every element of a GraphQL batch. Over-cap batches are invalid.
pub fn analyze_batch(items: &[(&str, Option<&str>)]) -> GraphqlAnalysis {
    if items.is_empty() {
        let mut result = GraphqlAnalysis::default();
        result.valid = false;
        result.error = "empty batch".into();
        return result;
    }
    if items.len() > BATCH_CAP {
        let mut result = GraphqlAnalysis::default();
        result.valid = false;
        result.error = format!("batch exceeds cap of {BATCH_CAP}");
        return result;
    }
    let parts: Vec<GraphqlAnalysis> = items
        .iter()
        .map(|(query, name)| analyze_named(query, *name))
        .collect();
    let mut out = GraphqlAnalysis::default();
    out.valid = parts.iter().all(|p| p.valid);
    out.operation = if parts.iter().any(|p| p.operation == "mutation") {
        "mutation".into()
    } else if parts.iter().any(|p| p.operation == "subscription") {
        "subscription".into()
    } else if parts.iter().any(|p| p.operation == "query") {
        "query".into()
    } else {
        String::new()
    };
    for part in &parts {
        out.depth = out.depth.max(part.depth);
        out.complexity = out.complexity.saturating_add(part.complexity);
        out.field_count = out.field_count.saturating_add(part.field_count);
        out.alias_count = out.alias_count.saturating_add(part.alias_count);
        out.fragment_count = out.fragment_count.saturating_add(part.fragment_count);
        if out.error.is_empty() && !part.error.is_empty() {
            out.error = part.error.clone();
        }
        if out.operation_name.is_empty() {
            out.operation_name = part.operation_name.clone();
        }
        if out.query_hash.is_empty() {
            out.query_hash = part.query_hash.clone();
        }
    }
    out
}

fn risky_operation_guess(query: &str) -> String {
    if query.contains("mutation") {
        "mutation".into()
    } else if query.contains("subscription") {
        "subscription".into()
    } else {
        String::new()
    }
}

fn riskiest(ops: &[Op]) -> String {
    if ops.iter().any(|op| op.kind == "mutation") {
        "mutation".into()
    } else if ops.iter().any(|op| op.kind == "subscription") {
        "subscription".into()
    } else {
        "query".into()
    }
}

#[derive(Default)]
struct Metrics {
    depth: i32,
    complexity: i32,
    fields: i32,
    aliases: i32,
    fragments: i32,
    nodes: i32,
}

fn walk(
    sels: &[Sel],
    depth: i32,
    frags: &HashMap<String, Vec<Sel>>,
    stack: &mut Vec<String>,
    m: &mut Metrics,
) -> Result<(), &'static str> {
    for sel in sels {
        m.nodes = m.nodes.saturating_add(1);
        if m.nodes > MAX_NODES {
            return Err("query too large");
        }
        if depth > MAX_PARSE_DEPTH {
            return Err("query too deep");
        }
        match sel {
            Sel::Field { alias, children } => {
                m.fields = m.fields.saturating_add(1);
                if *alias {
                    m.aliases = m.aliases.saturating_add(1);
                }
                m.complexity = m.complexity.saturating_add(1);
                if !children.is_empty() {
                    let next = depth.saturating_add(1);
                    if next > m.depth {
                        m.depth = next;
                    }
                    m.complexity = m.complexity.saturating_add(next);
                    walk(children, next, frags, stack, m)?;
                }
            }
            Sel::Spread(name) => {
                m.fragments = m.fragments.saturating_add(1);
                if stack.iter().any(|seen| seen == name) {
                    return Err("fragment cycle");
                }
                let Some(body) = frags.get(name) else {
                    return Err("unknown fragment");
                };
                stack.push(name.clone());
                walk(body, depth, frags, stack, m)?;
                stack.pop();
            }
            Sel::Inline(children) => {
                m.fragments = m.fragments.saturating_add(1);
                walk(children, depth, frags, stack, m)?;
            }
        }
    }
    Ok(())
}

enum Sel {
    Field { alias: bool, children: Vec<Sel> },
    Spread(String),
    Inline(Vec<Sel>),
}

struct Op {
    kind: String,
    name: Option<String>,
    root: Vec<Sel>,
}

struct Doc {
    ops: Vec<Op>,
    frags: HashMap<String, Vec<Sel>>,
}

struct P<'a> {
    s: &'a str,
    i: usize,
}

fn parse_document(src: &str) -> Result<Doc, &'static str> {
    let mut p = P { s: src, i: 0 };
    let mut ops = Vec::new();
    let mut frags = HashMap::new();
    loop {
        p.skip();
        if p.eof() {
            break;
        }
        if p.peek_kw("fragment") {
            let (name, body) = p.parse_fragment()?;
            if frags.insert(name.clone(), body).is_some() {
                return Err("duplicate fragment");
            }
        } else if p.peek() == Some('{')
            || p.peek_kw("query")
            || p.peek_kw("mutation")
            || p.peek_kw("subscription")
        {
            ops.push(p.parse_operation()?);
        } else {
            return Err("unexpected token");
        }
    }
    if !p.eof() {
        return Err("trailing input");
    }
    Ok(Doc { ops, frags })
}

impl<'a> P<'a> {
    fn eof(&self) -> bool {
        self.i >= self.s.len()
    }

    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }

    fn peek(&mut self) -> Option<char> {
        self.skip();
        self.rest().chars().next()
    }

    fn skip(&mut self) {
        loop {
            let rest = self.rest();
            let Some(c) = rest.chars().next() else {
                return;
            };
            if c.is_whitespace() || c == ',' || c == '\u{feff}' {
                self.i += c.len_utf8();
                continue;
            }
            if c == '#' {
                if let Some(rel) = rest.find('\n') {
                    self.i += rel + 1;
                } else {
                    self.i = self.s.len();
                }
                continue;
            }
            return;
        }
    }

    fn bump(&mut self) -> Option<char> {
        self.skip();
        let c = self.rest().chars().next()?;
        self.i += c.len_utf8();
        Some(c)
    }

    fn peek_kw(&mut self, kw: &str) -> bool {
        self.skip();
        let rest = self.rest();
        if !rest.starts_with(kw) {
            return false;
        }
        match rest[kw.len()..].chars().next() {
            Some(c) if is_name_char(c) => false,
            _ => true,
        }
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.peek_kw(kw) {
            self.i += kw.len();
            true
        } else {
            false
        }
    }

    fn parse_operation(&mut self) -> Result<Op, &'static str> {
        self.skip();
        let (kind, named) = if self.eat_kw("query") {
            ("query", true)
        } else if self.eat_kw("mutation") {
            ("mutation", true)
        } else if self.eat_kw("subscription") {
            ("subscription", true)
        } else {
            ("query", false)
        };
        let name = if named { self.optional_name()? } else { None };
        if self.peek() == Some('(') {
            self.skip_balanced('(', ')')?;
        }
        self.skip_directives()?;
        let root = self.parse_selection_set(0)?;
        Ok(Op {
            kind: kind.to_string(),
            name,
            root,
        })
    }

    fn parse_fragment(&mut self) -> Result<(String, Vec<Sel>), &'static str> {
        if !self.eat_kw("fragment") {
            return Err("expected fragment");
        }
        let name = self.require_name()?;
        if name == "on" {
            return Err("fragment name on is reserved");
        }
        if !self.eat_kw("on") {
            return Err("expected on");
        }
        let _ty = self.require_name()?;
        self.skip_directives()?;
        let body = self.parse_selection_set(0)?;
        Ok((name, body))
    }

    fn parse_selection_set(&mut self, depth: u32) -> Result<Vec<Sel>, &'static str> {
        if depth > MAX_PARSE_DEPTH as u32 {
            return Err("query too deep");
        }
        self.skip();
        if self.bump() != Some('{') {
            return Err("missing selection set");
        }
        let mut sels = Vec::new();
        loop {
            self.skip();
            if self.eof() {
                return Err("unbalanced braces");
            }
            if self.rest().starts_with('}') {
                self.i += 1;
                break;
            }
            sels.push(self.parse_selection(depth)?);
        }
        Ok(sels)
    }

    fn parse_selection(&mut self, depth: u32) -> Result<Sel, &'static str> {
        self.skip();
        if self.rest().starts_with("...") {
            self.i += 3;
            self.skip();
            if self.peek_kw("on") || self.peek() == Some('{') || self.peek() == Some('@') {
                if self.eat_kw("on") {
                    let _ty = self.require_name()?;
                }
                self.skip_directives()?;
                let body = self.parse_selection_set(depth + 1)?;
                return Ok(Sel::Inline(body));
            }
            let name = self.require_name()?;
            self.skip_directives()?;
            return Ok(Sel::Spread(name));
        }
        let first = self.require_name()?;
        let (alias, field_name) = if self.peek() == Some(':') {
            self.bump();
            (true, self.require_name()?)
        } else {
            (false, first)
        };
        let _ = field_name;
        if self.peek() == Some('(') {
            self.skip_balanced('(', ')')?;
        }
        self.skip_directives()?;
        let children = if self.peek() == Some('{') {
            self.parse_selection_set(depth + 1)?
        } else {
            Vec::new()
        };
        Ok(Sel::Field { alias, children })
    }

    fn optional_name(&mut self) -> Result<Option<String>, &'static str> {
        self.skip();
        let Some(c) = self.rest().chars().next() else {
            return Ok(None);
        };
        if is_name_start(c) {
            Ok(Some(self.require_name()?))
        } else {
            Ok(None)
        }
    }

    fn require_name(&mut self) -> Result<String, &'static str> {
        self.skip();
        let rest = self.rest();
        let mut chars = rest.chars();
        let Some(first) = chars.next() else {
            return Err("expected name");
        };
        if !is_name_start(first) {
            return Err("expected name");
        }
        let mut len = first.len_utf8();
        for c in chars {
            if is_name_char(c) {
                len += c.len_utf8();
            } else {
                break;
            }
        }
        let name = rest[..len].to_string();
        self.i += len;
        Ok(name)
    }

    fn skip_directives(&mut self) -> Result<(), &'static str> {
        while self.peek() == Some('@') {
            self.bump();
            let _name = self.require_name()?;
            if self.peek() == Some('(') {
                self.skip_balanced('(', ')')?;
            }
        }
        Ok(())
    }

    fn skip_balanced(&mut self, open: char, close: char) -> Result<(), &'static str> {
        self.skip();
        if self.bump() != Some(open) {
            return Err("expected delimiter");
        }
        let mut depth = 1i32;
        while let Some(c) = self.rest().chars().next() {
            if c == '"' {
                self.skip_string()?;
                continue;
            }
            if c == '#' {
                self.bump();
                while let Some(cc) = self.rest().chars().next() {
                    self.i += cc.len_utf8();
                    if cc == '\n' {
                        break;
                    }
                }
                continue;
            }
            self.i += c.len_utf8();
            if c == open {
                depth = depth.saturating_add(1);
            } else if c == close {
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            }
        }
        Err("unbalanced parentheses")
    }

    fn skip_string(&mut self) -> Result<(), &'static str> {
        self.skip();
        if self.bump() != Some('"') {
            return Err("expected string");
        }
        let rest = self.rest();
        if rest.starts_with("\"\"") {
            self.i += 2;
            let mut quotes = 0u8;
            while let Some(c) = self.rest().chars().next() {
                self.i += c.len_utf8();
                if c == '"' {
                    quotes += 1;
                    if quotes == 3 {
                        return Ok(());
                    }
                } else {
                    quotes = 0;
                }
            }
            return Err("unterminated block string");
        }
        while let Some(c) = self.rest().chars().next() {
            self.i += c.len_utf8();
            match c {
                '\\' => {
                    let Some(n) = self.rest().chars().next() else {
                        return Err("unterminated string");
                    };
                    self.i += n.len_utf8();
                }
                '"' => return Ok(()),
                '\n' | '\r' => return Err("unterminated string"),
                _ => {}
            }
        }
        Err("unterminated string")
    }
}

fn is_name_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic()
}

fn is_name_char(c: char) -> bool {
    is_name_start(c) || c.is_ascii_digit()
}

fn compute_query_hash(query: &str) -> String {
    let normalized: String = query
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    let hash = hasher.finalize();
    hash.iter().take(8).map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_query() {
        let q = "{ user { id name } }";
        let a = analyze(q);
        assert!(a.valid, "{}", a.error);
        assert_eq!(a.operation, "query");
        assert_eq!(a.depth, 1);
        assert_eq!(a.field_count, 3);
    }

    #[test]
    fn test_mutation() {
        let q = "mutation { createUser(input: {name: \"test\"}) { id } }";
        let a = analyze(q);
        assert!(a.valid, "{}", a.error);
        assert_eq!(a.operation, "mutation");
    }

    #[test]
    fn test_deep_query() {
        let q = "{ user { posts { comments { author { name } } } } }";
        let a = analyze(q);
        assert!(a.valid, "{}", a.error);
        assert_eq!(a.depth, 4);
    }

    #[test]
    fn test_alias() {
        let q = "{ myUser: user { id } }";
        let a = analyze(q);
        assert!(a.valid, "{}", a.error);
        assert_eq!(a.alias_count, 1);
    }

    #[test]
    fn test_fragment_spread() {
        let q = "{ user { ...userFields } } fragment userFields on User { id name }";
        let a = analyze(q);
        assert!(a.valid, "{}", a.error);
        assert_eq!(a.fragment_count, 1);
        assert_eq!(a.depth, 1);
    }

    #[test]
    fn fragment_spread_expands_depth() {
        let q = "{ user { ...F } } fragment F on User { posts { comments { id } } }";
        let a = analyze(q);
        assert!(a.valid, "{}", a.error);
        assert_eq!(a.depth, 3);
    }

    #[test]
    fn fragment_before_mutation_is_not_a_query() {
        let q = "fragment F on User { id } mutation Create { createUser { id } }";
        let a = analyze(q);
        assert!(a.valid, "{}", a.error);
        assert_eq!(a.operation, "mutation");
        assert_eq!(a.operation_name, "Create");
    }

    #[test]
    fn multiple_operations_require_name_and_surface_mutation() {
        let q = "query Q { a { id } } mutation M { b { id } }";
        let unnamed = analyze(q);
        assert!(!unnamed.valid);
        assert_eq!(unnamed.operation, "mutation");
        let named = analyze_named(q, Some("Q"));
        assert!(named.valid, "{}", named.error);
        assert_eq!(named.operation, "query");
        assert_eq!(named.operation_name, "Q");
    }

    #[test]
    fn fragment_cycle_is_invalid() {
        let q = "{ ...A } fragment A on T { ...B } fragment B on T { ...A }";
        let a = analyze(q);
        assert!(!a.valid);
        assert!(a.error.contains("cycle"));
    }

    #[test]
    fn batch_cap_and_mixed_operations() {
        let items = [
            ("{ a { id } }", None),
            ("mutation { b { id } }", None),
        ];
        let a = analyze_batch(&items);
        assert!(a.valid, "{}", a.error);
        assert_eq!(a.operation, "mutation");
        let mut big = Vec::new();
        for _ in 0..11 {
            big.push(("{ a { id } }", None));
        }
        assert!(!analyze_batch(&big).valid);
    }

    #[test]
    fn test_empty_query() {
        let a = analyze("");
        assert!(!a.valid);
        assert_eq!(a.error, "empty query");
    }

    #[test]
    fn test_query_hash_deterministic() {
        let q1 = "{ user { id } }";
        let q2 = "{  user  {  id  }  }";
        let a1 = analyze(q1);
        let a2 = analyze(q2);
        assert_eq!(a1.query_hash, a2.query_hash);
    }

    #[test]
    fn test_escaped_quotes_comments_and_block_strings() {
        let q = r#"{ user(name: "a\"b") { posts { comments { id } } } }"#;
        let a = analyze(q);
        assert!(a.valid, "err={}", a.error);
        assert_eq!(a.depth, 3);

        let q_comment = "# \"unclosed in comment\n{ user { posts { id } } }";
        let ac = analyze(q_comment);
        assert!(ac.valid, "err={}", ac.error);
        assert_eq!(ac.depth, 2);

        let q_block = "{ user(bio: \"\"\"hello \"world\" \"\"\") { id } }";
        let ab = analyze(q_block);
        assert!(ab.valid, "err={}", ab.error);
        assert_eq!(ab.depth, 1);
    }

    #[test]
    fn deeply_nested_query_is_rejected() {
        let mut q = String::new();
        for _ in 0..80 {
            q.push_str("{a");
        }
        for _ in 0..80 {
            q.push('}');
        }
        let analysis = analyze(&q);
        assert!(!analysis.valid);
        assert!(analysis.error.contains("deep"));
        assert!(analysis.depth > 10);
    }

    #[test]
    fn test_invalid_queries_rejected() {
        assert!(!analyze("{ user { id }").valid);
        assert!(!analyze("{ user { id } } }").valid);
        assert!(!analyze("not graphql at all").valid);
        assert!(!analyze(r#"{ user(a: "unterminated) { id } }"#).valid);
    }
}
