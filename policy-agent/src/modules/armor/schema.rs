//! API Armor schema validator — JSON Schema validation for API request bodies.
//!
//! Validates parsed JSON request bodies against JSON Schema definitions derived
//! from OpenAPI specs or learned from traffic. The validator supports a subset
//! of JSON Schema Draft 2020-12 sufficient for API request validation:
//! - type (string, number, integer, boolean, object, array, null)
//! - properties (object)
//! - required (object)
//! - items (array)
//! - minLength, maxLength (string)
//! - minimum, maximum (number/integer)
//! - enum, const, not, allOf, anyOf, oneOf
//! - pattern (regex, precompiled when the bundle loads)
//! - additionalProperties (bool or schema, including when `properties` is absent)
//! - $ref (local JSON pointer, cycle-capped), format, nullable

/// Validation result.
#[derive(Debug, Clone, Default)]
pub struct ValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
}

impl ValidationResult {
    pub fn ok() -> Self {
        ValidationResult {
            valid: true,
            errors: Vec::new(),
        }
    }

    pub fn fail(msg: impl Into<String>) -> Self {
        ValidationResult {
            valid: false,
            errors: vec![msg.into()],
        }
    }

    pub fn add_error(&mut self, msg: impl Into<String>) {
        self.valid = false;
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(msg.into());
        }
    }
}

const MAX_ERRORS: usize = 20;
const MAX_SCHEMA_DEPTH: u32 = 32;

/// Validate a JSON value against a JSON Schema.
/// The schema should be a serde_json::Value following JSON Schema conventions.
pub fn validate(value: &serde_json::Value, schema: &serde_json::Value) -> ValidationResult {
    let patterns = compile_patterns(schema);
    validate_compiled(value, schema, &patterns)
}

/// Validate with regexes compiled at bundle load.
pub fn validate_compiled(
    value: &serde_json::Value,
    schema: &serde_json::Value,
    patterns: &std::collections::HashMap<String, regex::Regex>,
) -> ValidationResult {
    let mut result = ValidationResult::ok();
    let mut ctx = Ctx {
        root: schema,
        patterns,
        stack: Vec::new(),
        depth: 0,
    };
    validate_value(value, schema, "", &mut ctx, &mut result);
    result
}

struct Ctx<'a> {
    root: &'a serde_json::Value,
    patterns: &'a std::collections::HashMap<String, regex::Regex>,
    stack: Vec<String>,
    depth: u32,
}

/// Walk a schema once and compile every `pattern` keyword.
pub fn compile_patterns(schema: &serde_json::Value) -> std::collections::HashMap<String, regex::Regex> {
    let mut out = std::collections::HashMap::new();
    collect_patterns(schema, &mut out);
    out
}

fn collect_patterns(schema: &serde_json::Value, out: &mut std::collections::HashMap<String, regex::Regex>) {
    let Some(obj) = schema.as_object() else {
        return;
    };
    if let Some(pattern) = obj.get("pattern").and_then(|v| v.as_str()) {
        if !out.contains_key(pattern) {
            if let Ok(re) = regex::Regex::new(pattern) {
                out.insert(pattern.to_string(), re);
            }
        }
    }
    for value in obj.values() {
        match value {
            serde_json::Value::Object(_) => collect_patterns(value, out),
            serde_json::Value::Array(items) => {
                for item in items {
                    collect_patterns(item, out);
                }
            }
            _ => {}
        }
    }
}

fn validate_value(
    value: &serde_json::Value,
    schema: &serde_json::Value,
    path: &str,
    ctx: &mut Ctx<'_>,
    result: &mut ValidationResult,
) {
    if ctx.depth > MAX_SCHEMA_DEPTH {
        result.add_error(format!("{}: schema depth exceeded", path_or_root(path)));
        return;
    }
    let schema_obj = match schema.as_object() {
        Some(obj) => obj,
        None => return,
    };

    if let Some(reference) = schema_obj.get("$ref").and_then(|v| v.as_str()) {
        if ctx.stack.iter().any(|seen| seen == reference) {
            result.add_error(format!("{}: cyclic $ref {}", path_or_root(path), reference));
            return;
        }
        let Some(target) = resolve_pointer(ctx.root, reference).cloned() else {
            result.add_error(format!("{}: unresolvable $ref {}", path_or_root(path), reference));
            return;
        };
        ctx.stack.push(reference.to_string());
        ctx.depth += 1;
        validate_value(value, &target, path, ctx, result);
        ctx.depth -= 1;
        ctx.stack.pop();
        return;
    }

    if value.is_null() && schema_obj.get("nullable").and_then(|v| v.as_bool()) == Some(true) {
        return;
    }
    if let Some(expected) = schema_obj.get("const") {
        if expected != value {
            result.add_error(format!("{}: value does not match const", path_or_root(path)));
        }
    }
    if let Some(subs) = schema_obj.get("allOf").and_then(|v| v.as_array()) {
        for sub in subs {
            ctx.depth += 1;
            validate_value(value, sub, path, ctx, result);
            ctx.depth -= 1;
        }
    }
    if let Some(subs) = schema_obj.get("anyOf").and_then(|v| v.as_array()) {
        let mut matched = false;
        for sub in subs {
            let mut sub_result = ValidationResult::ok();
            ctx.depth += 1;
            validate_value(value, sub, path, ctx, &mut sub_result);
            ctx.depth -= 1;
            if sub_result.valid {
                matched = true;
                break;
            }
        }
        if !matched {
            result.add_error(format!("{}: does not match anyOf", path_or_root(path)));
        }
    }
    if let Some(subs) = schema_obj.get("oneOf").and_then(|v| v.as_array()) {
        let mut matched = 0u32;
        for sub in subs {
            let mut sub_result = ValidationResult::ok();
            ctx.depth += 1;
            validate_value(value, sub, path, ctx, &mut sub_result);
            ctx.depth -= 1;
            if sub_result.valid {
                matched = matched.saturating_add(1);
            }
        }
        if matched != 1 {
            result.add_error(format!("{}: expected exactly one oneOf match", path_or_root(path)));
        }
    }
    if let Some(sub) = schema_obj.get("not") {
        let mut sub_result = ValidationResult::ok();
        ctx.depth += 1;
        validate_value(value, sub, path, ctx, &mut sub_result);
        ctx.depth -= 1;
        if sub_result.valid {
            result.add_error(format!("{}: must not match not schema", path_or_root(path)));
        }
    }

    // Check type
    if let Some(type_val) = schema_obj.get("type") {
        if !check_type(value, type_val) {
            result.add_error(format!(
                "{}: expected type {:?}, got {}",
                path_or_root(path),
                type_val,
                json_type_name(value)
            ));
            return;
        }
    }

    // Check enum
    if let Some(enum_arr) = schema_obj.get("enum") {
        if let Some(enum_vals) = enum_arr.as_array() {
            if !enum_vals.contains(value) {
                result.add_error(format!(
                    "{}: value not in enum {:?}",
                    path_or_root(path),
                    enum_arr
                ));
            }
        }
    }

    // String constraints
    if let Some(s) = value.as_str() {
        let chars = s.chars().count() as u64;
        if let Some(min_len) = schema_obj.get("minLength").and_then(|v| v.as_u64()) {
            if chars < min_len {
                result.add_error(format!(
                    "{}: string length {} < minLength {}",
                    path_or_root(path),
                    chars,
                    min_len
                ));
            }
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(|v| v.as_u64()) {
            if chars > max_len {
                result.add_error(format!(
                    "{}: string length {} > maxLength {}",
                    path_or_root(path),
                    chars,
                    max_len
                ));
            }
        }
        if let Some(pattern) = schema_obj.get("pattern").and_then(|v| v.as_str()) {
            if !match_pattern(s, pattern, ctx.patterns) {
                result.add_error(format!(
                    "{}: string does not match pattern {:?}",
                    path_or_root(path),
                    pattern
                ));
            }
        }
        if let Some(format) = schema_obj.get("format").and_then(|v| v.as_str()) {
            if !match_format(s, format) {
                result.add_error(format!("{}: string does not match format {format}", path_or_root(path)));
            }
        }
    }

    // Number constraints
    if let Some(n) = value.as_f64() {
        if let Some(min) = schema_obj.get("minimum").and_then(|v| v.as_f64()) {
            if n < min {
                result.add_error(format!("{}: value {} < minimum {}", path_or_root(path), n, min));
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(|v| v.as_f64()) {
            if n > max {
                result.add_error(format!("{}: value {} > maximum {}", path_or_root(path), n, max));
            }
        }
    }

    // Object validation
    if let Some(obj) = value.as_object() {
        // Check required fields
        if let Some(required) = schema_obj.get("required").and_then(|v| v.as_array()) {
            for req in required {
                if let Some(req_name) = req.as_str() {
                    if !obj.contains_key(req_name) {
                        result.add_error(format!("{}: missing required field {:?}", path_or_root(path), req_name));
                    }
                }
            }
        }

        // Validate properties
        if let Some(properties) = schema_obj.get("properties").and_then(|v| v.as_object()) {
            for (key, prop_schema) in properties {
                if let Some(val) = obj.get(key) {
                    let child_path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{}.{}", path, key)
                    };
                    ctx.depth += 1;
                    validate_value(val, prop_schema, &child_path, ctx, result);
                    ctx.depth -= 1;
                }
            }
        }

        if let Some(addl) = schema_obj.get("additionalProperties") {
            let properties = schema_obj.get("properties").and_then(|v| v.as_object());
            let known = |key: &str| properties.is_some_and(|props| props.contains_key(key));
            match addl {
                serde_json::Value::Bool(false) => {
                    for key in obj.keys() {
                        if !known(key) {
                            result.add_error(format!(
                                "{}: additional property {:?} not allowed",
                                path_or_root(path),
                                key
                            ));
                        }
                    }
                }
                serde_json::Value::Object(_) => {
                    for (key, val) in obj {
                        if !known(key) {
                            let child_path = if path.is_empty() {
                                key.clone()
                            } else {
                                format!("{}.{}", path, key)
                            };
                            ctx.depth += 1;
                            validate_value(val, addl, &child_path, ctx, result);
                            ctx.depth -= 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Array validation
    if let Some(arr) = value.as_array() {
        if let Some(items_schema) = schema_obj.get("items") {
            for (i, item) in arr.iter().enumerate() {
                let child_path = format!("{}[{}]", path, i);
                ctx.depth += 1;
                validate_value(item, items_schema, &child_path, ctx, result);
                ctx.depth -= 1;
            }
        }
        if let Some(min_items) = schema_obj.get("minItems").and_then(|v| v.as_u64()) {
            if (arr.len() as u64) < min_items {
                result.add_error(format!(
                    "{}: array length {} < minItems {}",
                    path_or_root(path),
                    arr.len(),
                    min_items
                ));
            }
        }
        if let Some(max_items) = schema_obj.get("maxItems").and_then(|v| v.as_u64()) {
            if (arr.len() as u64) > max_items {
                result.add_error(format!(
                    "{}: array length {} > maxItems {}",
                    path_or_root(path),
                    arr.len(),
                    max_items
                ));
            }
        }
    }
}

/// Check if a JSON value matches the expected type.
fn check_type(value: &serde_json::Value, type_val: &serde_json::Value) -> bool {
    let type_str = match type_val.as_str() {
        Some(s) => s,
        None => {
            // Could be an array of types
            if let Some(types) = type_val.as_array() {
                return types.iter().any(|t| check_type(value, t));
            }
            return true; // Unknown type format = no constraint
        }
    };

    match type_str {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.is_i64() || value.is_u64() || (value.is_f64() && value.as_f64().is_some_and(|f| f.fract() == 0.0)),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        _ => true, // Unknown type = no constraint
    }
}

/// Get a human-readable type name for a JSON value.
fn json_type_name(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Format a path for error messages.
fn path_or_root(path: &str) -> String {
    if path.is_empty() {
        "root".to_string()
    } else {
        path.to_string()
    }
}

/// Match a JSON Schema `pattern` (standard regex, with safe glob fallback for
/// legacy `*` wildcards that aren't valid regexes).
fn resolve_pointer<'a>(root: &'a serde_json::Value, reference: &str) -> Option<&'a serde_json::Value> {
    let pointer = reference.strip_prefix("#")?;
    if pointer.is_empty() {
        return Some(root);
    }
    let pointer = pointer.strip_prefix('/')?;
    let mut cur = root;
    for raw in pointer.split('/') {
        let part = raw.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            serde_json::Value::Object(map) => map.get(&part)?,
            serde_json::Value::Array(items) => {
                let idx: usize = part.parse().ok()?;
                items.get(idx)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

fn match_format(value: &str, format: &str) -> bool {
    match format {
        "email" => value.contains('@') && !value.contains(' ') && value.split('@').count() == 2,
        "uuid" => {
            let parts: Vec<&str> = value.split('-').collect();
            parts.len() == 5
                && [8, 4, 4, 4, 12]
                    .iter()
                    .zip(parts.iter())
                    .all(|(n, p)| p.len() == *n && p.bytes().all(|c| c.is_ascii_hexdigit()))
        }
        "date-time" => value.contains('T') && value.len() >= 16,
        "uri" => value.starts_with("http://") || value.starts_with("https://"),
        _ => true,
    }
}

fn match_pattern(
    s: &str,
    pattern: &str,
    compiled: &std::collections::HashMap<String, regex::Regex>,
) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(re) = compiled.get(pattern) {
        return re.is_match(s);
    }
    if let Ok(re) = regex::Regex::new(pattern) {
        return re.is_match(s);
    }
    if pattern.starts_with('*') && pattern.ends_with('*') && pattern.len() >= 2 {
        s.contains(&pattern[1..pattern.len() - 1])
    } else if let Some(suffix) = pattern.strip_prefix('*') {
        s.ends_with(suffix)
    } else if let Some(prefix) = pattern.strip_suffix('*') {
        s.starts_with(prefix)
    } else {
        s == pattern
    }
}

/// Infer a JSON Schema from a JSON value.
/// This is used by the learned schema feature to build schemas from observed traffic.
pub fn infer_schema(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Null => serde_json::json!({"type": "null"}),
        serde_json::Value::Bool(_) => serde_json::json!({"type": "boolean"}),
        serde_json::Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                serde_json::json!({"type": "integer"})
            } else {
                serde_json::json!({"type": "number"})
            }
        }
        serde_json::Value::String(s) => {
            let mut schema = serde_json::json!({"type": "string"});
            if let Some(map) = schema.as_object_mut() {
                map.insert("minLength".to_string(), serde_json::json!(0));
                map.insert("maxLength".to_string(), serde_json::json!(s.chars().count()));
            }
            schema
        }
        serde_json::Value::Array(arr) => {
            let items_schema = if arr.is_empty() {
                serde_json::json!({})
            } else {
                // Infer from first element
                infer_schema(&arr[0])
            };
            serde_json::json!({
                "type": "array",
                "items": items_schema,
                "minItems": 0,
                "maxItems": arr.len(),
            })
        }
        serde_json::Value::Object(obj) => {
            let mut properties = serde_json::Map::new();
            let mut required = Vec::new();
            for (key, val) in obj {
                properties.insert(key.clone(), infer_schema(val));
                required.push(serde_json::json!(key));
            }
            serde_json::json!({
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": true,
            })
        }
    }
}

/// Merge two schemas, broadening constraints to accommodate both observations.
/// Used by learned schema inference to merge schemas from multiple requests.
fn collect_type_names(value: Option<&serde_json::Value>, out: &mut Vec<String>) {
    match value {
        Some(serde_json::Value::String(name)) => {
            if !out.iter().any(|existing| existing == name) {
                out.push(name.clone());
            }
        }
        Some(serde_json::Value::Array(items)) => {
            for item in items {
                collect_type_names(Some(item), out);
            }
        }
        _ => {}
    }
}

pub fn merge_schemas(s1: &serde_json::Value, s2: &serde_json::Value) -> serde_json::Value {
    let mut names = Vec::new();
    collect_type_names(s1.get("type"), &mut names);
    collect_type_names(s2.get("type"), &mut names);
    if names.is_empty() {
        return serde_json::json!({});
    }
    if names.len() > 1 {
        return serde_json::json!({"type": names});
    }
    let t1 = Some(names[0].as_str());

    let mut merged = s1.clone();
    if let Some(map) = merged.as_object_mut() {
        map.insert("type".into(), serde_json::json!(names[0]));
    }

    if t1 == Some("object") {
        // Merge properties
        let mut props = s1
            .get("properties")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();

        if let Some(s2_props) = s2.get("properties").and_then(|v| v.as_object()) {
            for (key, val2) in s2_props {
                if let Some(val1) = props.get(key) {
                    props.insert(key.clone(), merge_schemas(val1, val2));
                } else {
                    props.insert(key.clone(), val2.clone());
                }
            }
        }

        // Required = intersection (only fields required in both)
        let req1: Vec<String> = s1
            .get("required")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let req2: Vec<String> = s2
            .get("required")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let required: Vec<&String> = req1.iter().filter(|r| req2.contains(r)).collect();

        if let Some(map) = merged.as_object_mut() {
            map.insert("properties".to_string(), serde_json::Value::Object(props));
            map.insert(
                "required".to_string(),
                serde_json::Value::Array(
                    required.iter().map(|r| serde_json::json!(r)).collect(),
                ),
            );
        }
    } else if t1 == Some("string") {
        // Broaden maxLength, narrow minLength
        let max1 = s1.get("maxLength").and_then(|v| v.as_u64()).unwrap_or(0);
        let max2 = s2.get("maxLength").and_then(|v| v.as_u64()).unwrap_or(0);
        let min1 = s1.get("minLength").and_then(|v| v.as_u64()).unwrap_or(0);
        let min2 = s2.get("minLength").and_then(|v| v.as_u64()).unwrap_or(0);

        if let Some(map) = merged.as_object_mut() {
            map.insert("maxLength".to_string(), serde_json::json!(max1.max(max2)));
            map.insert("minLength".to_string(), serde_json::json!(min1.min(min2)));
        }
    } else if t1 == Some("array") {
        let items = match (
            s1.get("items"),
            s2.get("items"),
        ) {
            (Some(a), Some(b)) => merge_schemas(a, b),
            (Some(a), None) => a.clone(),
            (None, Some(b)) => b.clone(),
            (None, None) => serde_json::json!({}),
        };
        let max1 = s1.get("maxItems").and_then(|v| v.as_u64());
        let max2 = s2.get("maxItems").and_then(|v| v.as_u64());
        let min1 = s1.get("minItems").and_then(|v| v.as_u64()).unwrap_or(0);
        let min2 = s2.get("minItems").and_then(|v| v.as_u64()).unwrap_or(0);
        if let Some(map) = merged.as_object_mut() {
            map.insert("items".into(), items);
            map.insert("minItems".into(), serde_json::json!(min1.min(min2)));
            match (max1, max2) {
                (Some(a), Some(b)) => {
                    map.insert("maxItems".into(), serde_json::json!(a.max(b)));
                }
                _ => {
                    map.remove("maxItems");
                }
            }
        }
    } else if t1 == Some("integer") || t1 == Some("number") {
        let min1 = s1.get("minimum").and_then(|v| v.as_f64());
        let min2 = s2.get("minimum").and_then(|v| v.as_f64());
        let max1 = s1.get("maximum").and_then(|v| v.as_f64());
        let max2 = s2.get("maximum").and_then(|v| v.as_f64());
        if let Some(map) = merged.as_object_mut() {
            if let Some(min) = match (min1, min2) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            } {
                map.insert("minimum".into(), serde_json::json!(min));
            }
            if let Some(max) = match (max1, max2) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            } {
                map.insert("maximum".into(), serde_json::json!(max));
            }
        }
    }

    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_validate_simple_object() {
        let value = json!({"name": "test", "age": 30});
        let schema = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "age": {"type": "integer"}
            },
            "required": ["name", "age"]
        });
        let result = validate(&value, &schema);
        assert!(result.valid);
    }

    #[test]
    fn test_validate_missing_required() {
        let value = json!({"name": "test"});
        let schema = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "age": {"type": "integer"}
            },
            "required": ["name", "age"]
        });
        let result = validate(&value, &schema);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("age")));
    }

    #[test]
    fn test_validate_wrong_type() {
        let value = json!({"name": 123, "age": 30});
        let schema = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "age": {"type": "integer"}
            }
        });
        let result = validate(&value, &schema);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("expected type")));
    }

    #[test]
    fn test_validate_string_constraints() {
        let value = json!("ab");
        let schema = json!({"type": "string", "minLength": 3, "maxLength": 10});
        let result = validate(&value, &schema);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("minLength")));
    }

    #[test]
    fn test_validate_number_constraints() {
        let value = json!(15);
        let schema = json!({"type": "integer", "minimum": 0, "maximum": 10});
        let result = validate(&value, &schema);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("maximum")));
    }

    #[test]
    fn test_validate_enum() {
        let value = json!("blue");
        let schema = json!({"type": "string", "enum": ["red", "green", "blue"]});
        let result = validate(&value, &schema);
        assert!(result.valid);
    }

    #[test]
    fn test_validate_enum_fail() {
        let value = json!("yellow");
        let schema = json!({"type": "string", "enum": ["red", "green", "blue"]});
        let result = validate(&value, &schema);
        assert!(!result.valid);
    }

    #[test]
    fn test_validate_array() {
        let value = json!([1, 2, 3]);
        let schema = json!({
            "type": "array",
            "items": {"type": "integer"},
            "minItems": 1,
            "maxItems": 5
        });
        let result = validate(&value, &schema);
        assert!(result.valid);
    }

    #[test]
    fn test_validate_nested_object() {
        let value = json!({
            "user": {
                "name": "test",
                "address": {
                    "city": "NYC"
                }
            }
        });
        let schema = json!({
            "type": "object",
            "properties": {
                "user": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "address": {
                            "type": "object",
                            "properties": {
                                "city": {"type": "string"}
                            }
                        }
                    }
                }
            }
        });
        let result = validate(&value, &schema);
        assert!(result.valid);
    }

    #[test]
    fn test_infer_schema_simple() {
        let value = json!({"name": "test", "age": 30});
        let schema = infer_schema(&value);
        assert_eq!(schema.get("type").unwrap(), "object");
        assert!(schema.get("properties").is_some());
    }

    #[test]
    fn test_merge_schemas_same_type() {
        let s1 = json!({"type": "string", "maxLength": 10, "minLength": 2});
        let s2 = json!({"type": "string", "maxLength": 20, "minLength": 1});
        let merged = merge_schemas(&s1, &s2);
        assert_eq!(merged.get("maxLength").unwrap(), 20);
        assert_eq!(merged.get("minLength").unwrap(), 1);
    }

    #[test]
    fn test_merge_schemas_different_types() {
        let s1 = json!({"type": "string"});
        let s2 = json!({"type": "integer"});
        let merged = merge_schemas(&s1, &s2);
        let types = merged.get("type").unwrap().as_array().unwrap();
        assert_eq!(types.len(), 2);
    }

    #[test]
    fn test_pattern_wildcard_and_regex() {
        // Regression: pattern="*" previously panicked on &pattern[1..0].
        let star = json!({"type": "string", "pattern": "*"});
        assert!(validate(&json!("anything"), &star).valid);

        // OpenAPI regex pattern support.
        let re = json!({"type": "string", "pattern": "^[a-z0-9]+$"});
        assert!(validate(&json!("abc123"), &re).valid);
        assert!(!validate(&json!("ABC!"), &re).valid);
    }

    #[test]
    fn string_length_counts_chars_and_errors_are_capped() {
        let schema = json!({"type": "string", "maxLength": 1});
        assert!(validate(&json!("é"), &schema).valid);
        let mut obj = serde_json::Map::new();
        for i in 0..30 {
            obj.insert(format!("k{i}"), json!(1));
        }
        let closed = json!({"type": "object", "additionalProperties": false});
        let result = validate(&serde_json::Value::Object(obj), &closed);
        assert!(!result.valid);
        assert!(result.errors.len() <= 20);
    }

    #[test]
    fn local_ref_const_and_combinators() {
        let schema = json!({
            "$ref": "#/$defs/User",
            "$defs": {
                "User": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {"name": {"type": "string", "const": "ada"}}
                }
            }
        });
        assert!(validate(&json!({"name": "ada"}), &schema).valid);
        assert!(!validate(&json!({"name": "grace"}), &schema).valid);
        let any = json!({"anyOf": [{"type": "string"}, {"type": "integer"}]});
        assert!(validate(&json!("a"), &any).valid);
        assert!(validate(&json!(1), &any).valid);
        assert!(!validate(&json!(true), &any).valid);
    }

    #[test]
    fn merge_widens_arrays_and_flattens_type_unions() {
        let a = json!({"type": "array", "items": {"type": "integer"}, "minItems": 0, "maxItems": 1});
        let b = json!({"type": "array", "items": {"type": "integer"}, "minItems": 0, "maxItems": 4});
        let merged = merge_schemas(&a, &b);
        assert_eq!(merged["maxItems"], 4);
        let nested = merge_schemas(
            &json!({"type": ["string", "integer"]}),
            &json!({"type": "boolean"}),
        );
        let types = nested["type"].as_array().unwrap();
        assert_eq!(types.len(), 3);
        assert!(types.iter().all(|t| !t.is_array()));
    }
}
