//! Regex validation for custom DLP/guardrail patterns.
//!
//! Authoritative Rust-side check: compiles the pattern with the `regex` crate
//! so unsupported features fail here. Unlike Python's `re`, Rust's regex
//! engine executes in linear time, so no fragile pattern-text ReDoS heuristic
//! is needed. The backend `/api/v1/mcp/validate-regex` endpoint mirrors this.

use regex::RegexBuilder;

/// Reason a regex was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegexValidationError {
    /// Empty pattern.
    Empty,
    /// Invalid syntax / unsupported feature (Rust `regex` compile failure).
    Invalid(String),
}

/// Validate a regex pattern. Returns `Ok(())` if it compiles with the Rust
/// regex engine, otherwise the rejection reason.
pub fn validate_regex(
    pattern: &str,
    case_insensitive: bool,
    multi_line: bool,
) -> Result<(), RegexValidationError> {
    if pattern.trim().is_empty() {
        return Err(RegexValidationError::Empty);
    }

    let mut builder = RegexBuilder::new(pattern);
    builder.size_limit(2 * 1024 * 1024);
    if case_insensitive {
        builder.case_insensitive(true);
    }
    if multi_line {
        builder.multi_line(true);
    }
    match builder.build() {
        Ok(_) => Ok(()),
        Err(e) => Err(RegexValidationError::Invalid(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_pattern_ok() {
        assert!(validate_regex(r"\bsecret\b", true, false).is_ok());
        assert!(validate_regex(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", true, false).is_ok());
        assert!(validate_regex(r"(password|secret)", true, false).is_ok());
    }

    #[test]
    fn empty_rejected() {
        assert_eq!(
            validate_regex("", true, false),
            Err(RegexValidationError::Empty)
        );
        assert_eq!(
            validate_regex("   ", true, false),
            Err(RegexValidationError::Empty)
        );
    }

    #[test]
    fn alternation_accepted() {
        assert!(validate_regex(r"(a|b)+", true, false).is_ok());
    }

    #[test]
    fn rust_unsupported_rejected() {
        let r = validate_regex(r"(a)\1", true, false);
        assert!(matches!(r, Err(RegexValidationError::Invalid(_))));
        let r = validate_regex(r"foo(?=bar)", true, false);
        assert!(matches!(r, Err(RegexValidationError::Invalid(_))));
        let r = validate_regex(r"(?<=foo)bar", true, false);
        assert!(matches!(r, Err(RegexValidationError::Invalid(_))));
    }

    #[test]
    fn flags_applied() {
        assert!(validate_regex(r"SECRET", true, false).is_ok());
        assert!(validate_regex(r"^foo$", false, true).is_ok());
    }
}
