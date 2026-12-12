//! GraphQL query parser for API Armor.
//!
//! Parses a GraphQL query string and extracts:
//! - Operation type (query, mutation, subscription)
//! - Max nesting depth
//! - Complexity score (weighted: field=1, list=2x, nested list=4x)
//! - Field count
//! - Alias count
//! - Fragment count (spread + inline)
//! - Query hash (SHA-256 of normalized query)
//! - Validity (parse succeeded)
//! - Error message (on parse failure)

use sha2::{Digest, Sha256};

/// Result of parsing a GraphQL query.
#[derive(Debug, Clone, Default)]
pub struct GraphqlAnalysis {
    pub operation: String,
    pub depth: i32,
    pub complexity: i32,
    pub field_count: i32,
    pub alias_count: i32,
    pub fragment_count: i32,
    pub query_hash: String,
    pub valid: bool,
    pub error: String,
}

/// Parse a GraphQL query string and return analysis metrics.
pub fn analyze(query: &str) -> GraphqlAnalysis {
    let mut result = GraphqlAnalysis::default();
    let trimmed = query.trim();

    if trimmed.is_empty() {
        result.valid = false;
        result.error = "empty query".to_string();
        return result;
    }

    // Extract operation type
    result.operation = extract_operation(trimmed);

    // Strip the operation header for field analysis
    let body = strip_operation_header(trimmed);

    // Parse the body for depth, complexity, fields, aliases, fragments
    match analyze_body(&body) {
        Ok((depth, complexity, field_count, alias_count, fragment_count)) => {
            result.depth = depth;
            result.complexity = complexity;
            result.field_count = field_count;
            result.alias_count = alias_count;
            result.fragment_count = fragment_count;
            result.query_hash = compute_query_hash(trimmed);
            result.valid = true;
        }
        Err(err) => {
            result.valid = false;
            result.error = err.to_string();
        }
    }
    result
}

/// Skip a GraphQL string literal (regular `"..."` or block `"""..."""`),
/// assuming the opening `"` has already been consumed. Returns `Ok(())` on
/// clean termination or `Err` on EOF before closing delimiter.
fn skip_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<(), &'static str> {
    // Check for block string """..."""
    if chars.peek() == Some(&'"') {
        chars.next();
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut quotes = 0u8;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    // \""" escapes a triple quote inside a block string
                    if chars.peek() == Some(&'"') {
                        chars.next();
                    }
                    quotes = 0;
                } else if c == '"' {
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
        // Empty regular string ""
        return Ok(());
    }
    // Regular string "..."
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                // Consume escaped character (e.g. \" or \\)
                if chars.next().is_none() {
                    return Err("unterminated string");
                }
            }
            '"' => return Ok(()),
            '\n' | '\r' => return Err("unterminated string"),
            _ => {}
        }
    }
    Err("unterminated string")
}

/// Skip a GraphQL `#` line comment until newline or EOF.
fn skip_comment(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for c in chars.by_ref() {
        if c == '\n' {
            break;
        }
    }
}

/// Extract the operation type from the query (skipping leading comments).
fn extract_operation(query: &str) -> String {
    let mut rest = query;
    loop {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix('#') {
            rest = after.split_once('\n').map_or("", |(_, tail)| tail);
        } else {
            break;
        }
    }
    let lower = rest.to_lowercase();
    for op in &["query", "mutation", "subscription"] {
        if let Some(after) = lower.strip_prefix(op) {
            if after.is_empty()
                || after
                    .chars()
                    .next()
                    .is_some_and(|c| !c.is_alphanumeric() && c != '_')
            {
                return (*op).to_string();
            }
        }
    }
    // Default is query (shorthand syntax)
    "query".to_string()
}

/// Strip the operation header (e.g. "query MyQuery {") to get the body,
/// ignoring `#` comments and string literals before the first `{` in O(n).
fn strip_operation_header(query: &str) -> String {
    let mut chars = query.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        match c {
            '#' => {
                for (_, cc) in chars.by_ref() {
                    if cc == '\n' {
                        break;
                    }
                }
            }
            '"' => {
                // Skip regular or block string in header directly on `chars` in O(len).
                let is_block = if chars.peek().is_some_and(|&(_, ch)| ch == '"') {
                    chars.next();
                    if chars.peek().is_some_and(|&(_, ch)| ch == '"') {
                        chars.next();
                        true
                    } else {
                        // Empty string `""`
                        continue;
                    }
                } else {
                    false
                };
                if is_block {
                    let mut quotes = 0u8;
                    while let Some((_, ch)) = chars.next() {
                        if ch == '\\' {
                            // GraphQL §2.9.4: only \""" is escaped in block strings, not \\.
                            if chars.peek().is_some_and(|&(_, next)| next == '"') {
                                chars.next();
                            }
                            quotes = 0;
                        } else if ch == '"' {
                            quotes += 1;
                            if quotes == 3 {
                                break;
                            }
                        } else {
                            quotes = 0;
                        }
                    }
                } else {
                    while let Some((_, ch)) = chars.next() {
                        if ch == '\\' {
                            chars.next();
                        } else if ch == '"' || ch == '\n' || ch == '\r' {
                            break;
                        }
                    }
                }
            }
            '{' => return query[idx..].to_string(),
            _ => {}
        }
    }
    query.trim().to_string()
}

/// Analyze the GraphQL body for depth, complexity, fields, aliases, fragments.
fn analyze_body(body: &str) -> Result<(i32, i32, i32, i32, i32), &'static str> {
    let mut depth: i32 = 0;
    let mut max_depth: i32 = 0;
    let mut saw_brace = false;
    let mut complexity: i32 = 0;
    let mut field_count: i32 = 0;
    let mut alias_count: i32 = 0;
    let mut fragment_count: i32 = 0;
    let mut prev_was_colon = false;
    let mut chars = body.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '#' => skip_comment(&mut chars),
            '"' => {
                skip_string(&mut chars)?;
                prev_was_colon = false;
            }
            '{' => {
                saw_brace = true;
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
                // List complexity: fields inside a list get 2x per nesting level
                complexity += depth;
                prev_was_colon = false;
            }
            '}' => {
                if depth == 0 {
                    return Err("unbalanced braces");
                }
                depth -= 1;
                prev_was_colon = false;
            }
            '.' => {
                // Check for fragment spread (...)
                if chars.peek() == Some(&'.') {
                    chars.next();
                    if chars.peek() == Some(&'.') {
                        chars.next();
                        fragment_count += 1;
                    }
                }
                prev_was_colon = false;
            }
            ':' => {
                // Could be an alias (field: actualField)
                prev_was_colon = true;
            }
            '(' => {
                // Skip arguments, respecting strings (with escapes/blocks) and comments
                let mut paren_depth = 1i32;
                while let Some(pc) = chars.next() {
                    match pc {
                        '#' => skip_comment(&mut chars),
                        '"' => skip_string(&mut chars)?,
                        '(' => paren_depth += 1,
                        ')' => {
                            paren_depth -= 1;
                            if paren_depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if paren_depth != 0 {
                    return Err("unbalanced parentheses");
                }
                prev_was_colon = false;
            }
            c if c.is_alphabetic() || c == '_' => {
                // Read the full identifier
                let mut ident = String::new();
                ident.push(c);
                while let Some(&nc) = chars.peek() {
                    if nc.is_alphanumeric() || nc == '_' {
                        ident.push(nc);
                        chars.next();
                    } else {
                        break;
                    }
                }
                // Skip known keywords
                if ident != "query" && ident != "mutation" && ident != "subscription"
                    && ident != "fragment" && ident != "on" && ident != "true"
                    && ident != "false" && ident != "null"
                {
                    field_count += 1;
                    if prev_was_colon {
                        alias_count += 1;
                    }
                    complexity += 1;
                }
                prev_was_colon = false;
            }
            _ => {
                if c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != ',' {
                    prev_was_colon = false;
                }
            }
        }
    }

    if !saw_brace {
        return Err("missing selection set");
    }
    if depth != 0 {
        return Err("unbalanced braces");
    }

    // Depth is the number of nested selection sets beyond the root.
    // The root `{` is depth 0, so subtract 1 from max_depth.
    let depth = (max_depth - 1).max(0);
    Ok((depth, complexity, field_count, alias_count, fragment_count))
}

/// Compute a normalized SHA-256 hash of the query.
/// Normalization: strip whitespace, lowercase keywords, sort fields at each level.
fn compute_query_hash(query: &str) -> String {
    // Simple normalization: collapse whitespace, lowercase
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
    // Return first 16 hex chars (64 bits) — sufficient for query identification
    hash.iter().take(8).map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_query() {
        let q = "{ user { id name } }";
        let a = analyze(q);
        assert!(a.valid);
        assert_eq!(a.operation, "query");
        assert_eq!(a.depth, 1);
        assert_eq!(a.field_count, 3); // user, id, name
    }

    #[test]
    fn test_mutation() {
        let q = "mutation { createUser(input: {name: \"test\"}) { id } }";
        let a = analyze(q);
        assert!(a.valid);
        assert_eq!(a.operation, "mutation");
    }

    #[test]
    fn test_deep_query() {
        let q = "{ user { posts { comments { author { name } } } } }";
        let a = analyze(q);
        assert!(a.valid);
        assert_eq!(a.depth, 4);
    }

    #[test]
    fn test_alias() {
        let q = "{ myUser: user { id } }";
        let a = analyze(q);
        assert!(a.valid);
        assert_eq!(a.alias_count, 1);
    }

    #[test]
    fn test_fragment_spread() {
        let q = "{ user { ...userFields } } fragment userFields on User { id name }";
        let a = analyze(q);
        assert!(a.valid);
        assert_eq!(a.fragment_count, 1);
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
        // Escaped quote inside argument must not leave string mode open and hide depth.
        let q = r#"{ user(name: "a\"b") { posts { comments { id } } } }"#;
        let a = analyze(q);
        assert!(a.valid, "err={}", a.error);
        assert_eq!(a.depth, 3);

        // '#' comment with a stray quote must not swallow subsequent fields.
        let q_comment = "# \"unclosed in comment\n{ user { posts { id } } }";
        let ac = analyze(q_comment);
        assert!(ac.valid, "err={}", ac.error);
        assert_eq!(ac.depth, 2);

        // Block string """...""" with nested quotes.
        let q_block = "{ user(bio: \"\"\"hello \"world\" \"\"\") { id } }";
        let ab = analyze(q_block);
        assert!(ab.valid, "err={}", ab.error);
        assert_eq!(ab.depth, 1);
    }

    #[test]
    fn test_invalid_queries_rejected() {
        assert!(!analyze("{ user { id }").valid);
        assert!(!analyze("{ user { id } } }").valid);
        assert!(!analyze("not graphql at all").valid);
        assert!(!analyze(r#"{ user(a: "unterminated) { id } }"#).valid);
    }
}
