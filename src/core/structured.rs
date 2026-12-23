//! Structured output: a self-contained JSON Schema validator and loop helpers (design doc §14.8).
//!
//! No external JSON Schema crate is used — this module implements the widely used JSON Schema
//! keywords directly on `serde_json::Value` so structured output works identically for every
//! [`crate::providers::LlmProvider`] without changing provider request types:
//!
//! * `type` (single name or array of names; `integer` accepts integral floats too),
//! * `properties`, `required`, `additionalProperties` (boolean or schema),
//! * `items` (schema or tuple array; `additionalItems` when tuple), `minItems`, `maxItems`, `uniqueItems`,
//! * `enum`, `const`,
//! * `allOf`, `anyOf`, `oneOf`,
//! * `minLength`, `maxLength` (Unicode scalar count, `.chars().count()`), `pattern` (`regex` crate),
//! * `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum` (numeric draft-6+ form and the
//!   draft-4 boolean form alongside `minimum`/`maximum`),
//! * boolean schemas (`true` accepts everything, `false` rejects everything).
//!
//! As in standard JSON Schema, type-specific keywords only apply to instances of the matching
//! type (e.g. `required` is ignored for non-objects; combine with `type` to constrain types).

use anthropic::types::messages::{Tool as SdkTool, ToolInputSchema, ToolUnion};
use regex::Regex;
use serde_json::{Value, json};

/// Maximum number of schema violations collected in one [`validate_value`] call.
pub const MAX_SCHEMA_ERRORS: usize = 20;
/// Name of the virtual tool advertised to the model when `output_schema` is set.
pub const STRUCTURED_OUTPUT_TOOL_NAME: &str = "structured_output";
/// Maximum number of failed `structured_output` tool calls tolerated before giving up.
pub const MAX_STRUCT_RETRIES: u32 = 4;
/// Maximum number of reminder follow-ups after non-conforming `end_turn` replies.
pub const MAX_END_TURN_REMINDERS: u32 = 3;

/// Validate `instance` against JSON Schema `schema`.
///
/// Returns `Ok(())` when valid, or `Err(violations)` containing up to [`MAX_SCHEMA_ERRORS`]
/// human-readable strings, each prefixed with its JSONPath-style location (e.g.
/// `$.items[2].price: expected number, got string`).
pub fn validate_value(schema: &Value, instance: &Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    validate_inner(schema, instance, "$", &mut errors);
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

fn full(errors: &[String]) -> bool {
    errors.len() >= MAX_SCHEMA_ERRORS
}

fn push(errors: &mut Vec<String>, message: String) {
    if !full(errors) {
        errors.push(message);
    }
}

fn type_name(instance: &Value) -> &'static str {
    match instance {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0) {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn matches_type(name: &str, instance: &Value) -> bool {
    match name {
        "null" => instance.is_null(),
        "boolean" => instance.is_boolean(),
        "integer" => is_integer(instance),
        "number" => instance.is_number(),
        "string" => instance.is_string(),
        "array" => instance.is_array(),
        "object" => instance.is_object(),
        _ => false,
    }
}

fn is_integer(instance: &Value) -> bool {
    instance.as_i64().is_some()
        || instance.as_u64().is_some()
        || instance.as_f64().is_some_and(|f| f.is_finite() && f.fract() == 0.0)
}

/// JSONPath child segment: `$.foo` for identifier-like keys, `$["a b"]` otherwise.
fn child_path(parent: &str, key: &str) -> String {
    let mut chars = key.chars();
    let is_ident = match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {
            chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        _ => false,
    };
    if is_ident {
        format!("{parent}.{key}")
    } else {
        let quoted = serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""));
        format!("{parent}[{quoted}]")
    }
}

fn short_json(value: &Value) -> String {
    let text = value.to_string();
    if text.chars().count() > 200 {
        let truncated: String = text.chars().take(199).collect();
        format!("{truncated}…")
    } else {
        text
    }
}

fn validate_inner(schema: &Value, instance: &Value, path: &str, errors: &mut Vec<String>) {
    if full(errors) {
        return;
    }
    match schema {
        Value::Bool(true) => return,
        Value::Bool(false) => {
            push(errors, format!("{path}: schema is false (no value allowed)"));
            return;
        }
        Value::Object(_) => {}
        // Non-object, non-boolean schema values are not valid JSON Schemas; treat leniently.
        _ => return,
    }

    // `const` and `enum` apply to every instance type.
    if let Some(expected) = schema.get("const")
        && expected != instance
    {
        push(
            errors,
            format!("{path}: value must be constant {} (got {})", short_json(expected), short_json(instance)),
        );
    }
    if let Some(Value::Array(allowed)) = schema.get("enum")
        && !allowed.iter().any(|candidate| candidate == instance)
    {
        push(
            errors,
            format!("{path}: value {} is not in enum {}", short_json(instance), short_json(&Value::Array(allowed.clone()))),
        );
    }

    // `type`: string or array of strings.
    if let Some(ty) = schema.get("type") {
        let (ok, expected_desc) = match ty {
            Value::String(name) => (matches_type(name, instance), name.clone()),
            Value::Array(names) => {
                let mut descs = Vec::new();
                let mut matched = false;
                for entry in names {
                    if let Some(name) = entry.as_str() {
                        descs.push(name.to_string());
                        if matches_type(name, instance) {
                            matched = true;
                        }
                    }
                }
                (matched, descs.join(" or "))
            }
            _ => (true, String::new()),
        };
        if !expected_desc.is_empty() && !ok {
            push(
                errors,
                format!("{path}: expected {expected_desc}, got {}", type_name(instance)),
            );
        }
    }

    // Combinators.
    if let Some(Value::Array(branches)) = schema.get("allOf") {
        for (index, branch) in branches.iter().enumerate() {
            if full(errors) {
                break;
            }
            let mut branch_errors = Vec::new();
            validate_inner(branch, instance, path, &mut branch_errors);
            for err in branch_errors {
                push(errors, format!("{err} (allOf branch {index} failed)"));
            }
        }
    }
    if let Some(Value::Array(branches)) = schema.get("anyOf") {
        if !branches.is_empty() {
            let mut branch_results = Vec::with_capacity(branches.len());
            for branch in branches {
                let mut branch_errors = Vec::new();
                validate_inner(branch, instance, path, &mut branch_errors);
                branch_results.push(branch_errors);
            }
            if branch_results.iter().all(|errs| !errs.is_empty()) {
                push(
                    errors,
                    format!("{path}: value does not match anyOf (none of the {} branches matched)", branches.len()),
                );
                for (index, errs) in branch_results.iter().enumerate() {
                    if full(errors) {
                        break;
                    }
                    if let Some(first) = errs.first() {
                        push(errors, format!("{first} (anyOf branch {index} failed)"));
                    }
                }
            }
        } else {
            push(errors, format!("{path}: anyOf must list at least one schema"));
        }
    }
    if let Some(Value::Array(branches)) = schema.get("oneOf") {
        let mut matched_indices = Vec::new();
        let mut branch_results = Vec::with_capacity(branches.len());
        for (index, branch) in branches.iter().enumerate() {
            let mut branch_errors = Vec::new();
            validate_inner(branch, instance, path, &mut branch_errors);
            if branch_errors.is_empty() {
                matched_indices.push(index);
            }
            branch_results.push(branch_errors);
        }
        if matched_indices.len() != 1 {
            if matched_indices.is_empty() {
                push(errors, format!("{path}: value does not match exactly one schema in oneOf (0 branches matched)"));
                for (index, errs) in branch_results.iter().enumerate() {
                    if full(errors) {
                        break;
                    }
                    if let Some(first) = errs.first() {
                        push(errors, format!("{first} (oneOf branch {index} failed)"));
                    }
                }
            } else {
                push(
                    errors,
                    format!(
                        "{path}: value matched {} schemas in oneOf (branches {matched_indices:?}), expected exactly 1",
                        matched_indices.len()
                    ),
                );
            }
        }
    }

    // Object keywords.
    if let Some(obj) = instance.as_object() {
        if let Some(Value::Array(required)) = schema.get("required") {
            for key in required.iter().filter_map(Value::as_str) {
                if !obj.contains_key(key) {
                    push(errors, format!("{path}: missing required property '{key}'"));
                }
            }
        }
        if let Some(Value::Object(props)) = schema.get("properties") {
            for (key, subschema) in props {
                if let Some(value) = obj.get(key) {
                    let sub_path = child_path(path, key);
                    validate_inner(subschema, value, &sub_path, errors);
                }
            }
        }
        if let Some(additional) = schema.get("additionalProperties") {
            match additional {
                Value::Bool(false) => {
                    for key in obj.keys() {
                        let known = schema
                            .get("properties")
                            .and_then(Value::as_object)
                            .is_some_and(|props| props.contains_key(key));
                        if !known {
                            push(errors, format!("{path}: additional property '{key}' is not allowed"));
                        }
                    }
                }
                Value::Object(_) | Value::Bool(true) => {
                    for (key, value) in obj {
                        let known = schema
                            .get("properties")
                            .and_then(Value::as_object)
                            .is_some_and(|props| props.contains_key(key));
                        if !known {
                            let sub_path = child_path(path, key);
                            validate_inner(additional, value, &sub_path, errors);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Array keywords.
    if let Some(arr) = instance.as_array() {
        if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64)
            && (arr.len() as u64) < min_items
        {
            push(
                errors,
                format!("{path}: expected at least {min_items} items, got {}", arr.len()),
            );
        }
        if let Some(max_items) = schema.get("maxItems").and_then(Value::as_u64)
            && (arr.len() as u64) > max_items
        {
            push(
                errors,
                format!("{path}: expected at most {max_items} items, got {}", arr.len()),
            );
        }
        if schema.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            for i in 0..arr.len() {
                if full(errors) {
                    break;
                }
                if let Some(first_dup) = (0..i).find(|&j| arr[j] == arr[i]) {
                    push(
                        errors,
                        format!("{path}[{i}]: duplicate item (first occurrence at index {first_dup})"),
                    );
                }
            }
        }
        if let Some(items) = schema.get("items") {
            match items {
                Value::Array(tuple_schemas) => {
                    for (index, value) in arr.iter().enumerate() {
                        if let Some(subschema) = tuple_schemas.get(index) {
                            let sub_path = format!("{path}[{index}]");
                            validate_inner(subschema, value, &sub_path, errors);
                        } else if let Some(additional) = schema.get("additionalItems") {
                            match additional {
                                Value::Bool(false) => push(
                                    errors,
                                    format!("{path}[{index}]: additional tuple items are not allowed"),
                                ),
                                Value::Object(_) | Value::Bool(true) => {
                                    let sub_path = format!("{path}[{index}]");
                                    validate_inner(additional, value, &sub_path, errors);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Value::Object(_) | Value::Bool(_) => {
                    for (index, value) in arr.iter().enumerate() {
                        let sub_path = format!("{path}[{index}]");
                        validate_inner(items, value, &sub_path, errors);
                    }
                }
                _ => {}
            }
        }
    }

    // String keywords.
    if let Some(s) = instance.as_str() {
        let length = s.chars().count() as u64;
        if let Some(min_len) = schema.get("minLength").and_then(Value::as_u64)
            && length < min_len
        {
            push(
                errors,
                format!("{path}: string length {length} is less than minLength {min_len}"),
            );
        }
        if let Some(max_len) = schema.get("maxLength").and_then(Value::as_u64)
            && length > max_len
        {
            push(
                errors,
                format!("{path}: string length {length} exceeds maxLength {max_len}"),
            );
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
            // Rust's `regex` crate supports full regular expressions (character classes,
            // groups, alternation, anchors, Unicode classes, ...) but deliberately excludes
            // lookaround and backreferences. A pattern using those unsupported constructs
            // fails to compile: never panic — skip that pattern check and let the other
            // keywords constrain the value.
            match Regex::new(pattern) {
                Ok(regex) => {
                    if !regex.is_match(s) {
                        push(errors, format!("{path}: string does not match pattern {pattern:?}"));
                    }
                }
                Err(err) => {
                    tracing::debug!(pattern, %err, "skipping unsupported/invalid JSON Schema pattern");
                }
            }
        }
    }

    // Numeric keywords.
    if let Some(n) = instance.as_f64() {
        let minimum = schema.get("minimum").and_then(Value::as_f64);
        let maximum = schema.get("maximum").and_then(Value::as_f64);
        if let Some(min) = minimum
            && n < min
        {
            push(errors, format!("{path}: number {n} is less than minimum {min}"));
        }
        if let Some(max) = maximum
            && n > max
        {
            push(errors, format!("{path}: number {n} is greater than maximum {max}"));
        }
        if let Some(ex) = schema.get("exclusiveMinimum") {
            if let Some(bound) = ex.as_f64() {
                if n <= bound {
                    push(errors, format!("{path}: number {n} must be greater than exclusiveMinimum {bound}"));
                }
            } else if ex.as_bool() == Some(true)
                && let Some(min) = minimum
                && n <= min
            {
                push(errors, format!("{path}: number {n} must be strictly greater than minimum {min}"));
            }
        }
        if let Some(ex) = schema.get("exclusiveMaximum") {
            if let Some(bound) = ex.as_f64() {
                if n >= bound {
                    push(errors, format!("{path}: number {n} must be less than exclusiveMaximum {bound}"));
                }
            } else if ex.as_bool() == Some(true)
                && let Some(max) = maximum
                && n >= max
            {
                push(errors, format!("{path}: number {n} must be strictly less than maximum {max}"));
            }
        }
    }
}

/// Extract a JSON value from a model text reply.
///
/// Tries a direct parse of the trimmed text first, then markdown code fences
/// (```` ```json ... ``` ```` or bare ```` ``` ... ``` ````) and finally a `{...}` / `[...]`
/// span embedded in surrounding prose.
pub fn extract_json_candidate(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return Some(value);
    }

    // Markdown fenced code blocks (possibly multiple or surrounded by prose).
    let mut offset = 0usize;
    while let Some(start_rel) = trimmed[offset..].find("```") {
        let inner_start = offset + start_rel + 3;
        let Some(end_rel) = trimmed[inner_start..].find("```") else {
            break;
        };
        let inner_end = inner_start + end_rel;
        let mut inner = trimmed[inner_start..inner_end].trim();
        // Strip an optional info string (`json`, `JSON`, etc.) on the fence opening.
        if let Some(rest) = inner.strip_prefix("json").or_else(|| inner.strip_prefix("JSON")) {
            let rest = rest.trim();
            if rest.starts_with('{') || rest.starts_with('[') {
                inner = rest;
            }
        }
        if let Ok(value) = serde_json::from_str::<Value>(inner) {
            return Some(value);
        }
        if let Some((first_line, rest)) = inner.split_once('\n')
            && first_line.trim().chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && let Ok(value) = serde_json::from_str::<Value>(rest.trim())
        {
            return Some(value);
        }
        offset = inner_end + 3;
    }

    // Outermost `{...}` then `[...]` spans embedded in prose.
    for (open, close) in [('{', '}'), ('[', ']')] {
        if let (Some(start), Some(end)) = (trimmed.find(open), trimmed.rfind(close))
            && end > start
            && let Ok(value) = serde_json::from_str::<Value>(&trimmed[start..=end])
        {
            return Some(value);
        }
    }
    None
}

/// Build the virtual `structured_output` tool definition advertised to the model.
///
/// Its `input_schema` is the required JSON Schema itself, so the model is prompted natively
/// by the tool schema and its tool-call arguments carry the structured payload.
pub fn structured_output_tool(schema: &Value) -> ToolUnion {
    // Tool arguments must be an object on the Messages API; a boolean schema constrains the
    // validated value via `validate_value` rather than a non-object tool `input_schema`.
    let input_schema = if schema.is_object() { schema.clone() } else { json!({}) };
    let tool = SdkTool::new(
        STRUCTURED_OUTPUT_TOOL_NAME,
        ToolInputSchema::from_raw(input_schema),
    )
    .description("Submit the final structured result matching the required JSON Schema.");
    ToolUnion::from(tool)
}

/// Dynamic system-prompt section describing the required structured output.
pub fn system_prompt_section(schema: &Value) -> String {
    let pretty = serde_json::to_string_pretty(schema).unwrap_or_else(|_| schema.to_string());
    format!(
        "# Structured output required\n\
You must produce a final result conforming to the following JSON Schema. Prefer calling the `structured_output` tool with your result JSON. Alternatively, reply with ONLY a raw JSON value (no markdown fences, no extra prose) matching the schema. The schema is:\n\
```json\n{pretty}\n```"
    )
}

/// User reminder appended when the model ended its turn without a schema-valid JSON value.
pub fn end_turn_reminder_message(errors: &[String]) -> String {
    let details = if errors.is_empty() {
        "none (no parseable JSON value found in your reply)".to_string()
    } else {
        errors.join("; ")
    };
    format!(
        "Your previous response did not satisfy the required JSON Schema. Please call the `structured_output` tool now with valid arguments, or reply with only the JSON value. Errors (if any): {details}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(schema: Value, instance: Value) {
        assert_eq!(validate_value(&schema, &instance), Ok(()), "expected valid: schema={schema} instance={instance}");
    }

    fn err(schema: Value, instance: Value) -> Vec<String> {
        let errs = validate_value(&schema, &instance).expect_err("expected schema violation");
        assert!(!errs.is_empty());
        assert!(errs.len() <= MAX_SCHEMA_ERRORS);
        errs
    }

    #[test]
    fn empty_true_and_false_schemas() {
        ok(json!({}), json!(null));
        ok(json!({}), json!({"a": [1, 2]}));
        ok(json!(true), json!("anything"));
        let errs = err(json!(false), json!(42));
        assert!(errs[0].starts_with("$:"), "{errs:?}");
    }

    #[test]
    fn type_single_and_array_and_type_names() {
        ok(json!({"type": "string"}), json!("hi"));
        let errs = err(json!({"type": "string"}), json!(12));
        assert_eq!(errs, vec!["$: expected string, got integer".to_string()]);

        for (name, sample) in [
            ("object", json!({})),
            ("array", json!([])),
            ("string", json!("s")),
            ("number", json!(1.25)),
            ("integer", json!(3)),
            ("boolean", json!(false)),
            ("null", Value::Null),
        ] {
            ok(json!({"type": name}), sample);
            let mismatch = if name == "object" { json!("mismatch") } else { json!({}) };
            assert!(validate_value(&json!({"type": name}), &mismatch).is_err());
        }
        ok(json!({"type": ["string", "null"]}), Value::Null);
        ok(json!({"type": ["string", "null"]}), json!("x"));
        let errs = err(json!({"type": ["string", "null"]}), json!(5));
        assert!(errs[0].contains("expected string or null, got integer"), "{errs:?}");
    }

    #[test]
    fn integer_vs_number_semantics() {
        ok(json!({"type": "integer"}), json!(10));
        ok(json!({"type": "integer"}), json!(-3));
        ok(json!({"type": "integer"}), json!(2.0));
        ok(json!({"type": "number"}), json!(2));
        ok(json!({"type": "number"}), json!(2.5));
        err(json!({"type": "integer"}), json!(2.5));
        err(json!({"type": "number"}), json!("2"));
    }

    #[test]
    fn object_required_properties_and_nested_error_paths() {
        let schema = json!({
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["price"],
                        "properties": {"price": {"type": "number"}}
                    }
                }
            },
            "required": ["items"]
        });
        ok(
            schema.clone(),
            json!({"items": [{"price": 1.5}, {"price": 3}]}),
        );

        let errs = err(
            schema.clone(),
            json!({"items": [{"price": "high"}, {}]}),
        );
        assert!(errs.iter().any(|e| e == "$.items[0].price: expected number, got string"), "{errs:?}");
        assert!(errs.iter().any(|e| e.contains("missing required property 'price'")), "{errs:?}");

        let errs = err(schema, json!({}));
        assert_eq!(errs, vec!["$: missing required property 'items'".to_string()]);
        // `required`/`properties` do not constrain non-objects (standard JSON Schema applicability).
        ok(json!({"required": ["items"]}), json!(42));
    }

    #[test]
    fn non_identifier_keys_use_bracket_paths() {
        let schema = json!({"properties": {"a b": {"type": "string"}}});
        let errs = err(schema, json!({"a b": 1}));
        assert_eq!(errs[0], "$[\"a b\"]: expected string, got integer");
    }

    #[test]
    fn additional_properties_false_and_schema() {
        let strict = json!({
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "additionalProperties": false
        });
        ok(strict.clone(), json!({"name": "ok"}));
        let errs = err(strict, json!({"name": "ok", "extra": 1}));
        assert_eq!(errs, vec!["$: additional property 'extra' is not allowed".to_string()]);

        let typed = json!({
            "type": "object",
            "additionalProperties": {"type": "integer"}
        });
        ok(typed.clone(), json!({"x": 1, "y": 2}));
        let errs = err(typed, json!({"x": "no"}));
        assert_eq!(errs, vec!["$.x: expected integer, got string".to_string()]);
    }

    #[test]
    fn array_items_tuple_min_max_and_unique() {
        ok(json!({"items": {"type": "integer"}}), json!([1, 2, 3]));
        let errs = err(json!({"items": {"type": "integer"}}), json!([1, "x", 3]));
        assert_eq!(errs, vec!["$[1]: expected integer, got string".to_string()]);

        ok(json!({"minItems": 2, "maxItems": 3}), json!([1, 2]));
        err(json!({"minItems": 2}), json!([1]));
        err(json!({"maxItems": 1}), json!([1, 2]));

        ok(json!({"uniqueItems": true}), json!([1, 2, 3]));
        let dup = err(json!({"uniqueItems": true}), json!([{"a": 1}, {"a": 2}, {"a": 1}]));
        assert!(dup[0].contains("$[2]: duplicate item"), "{dup:?}");
        ok(json!({"uniqueItems": true}), json!([1, "1", true]));

        // Tuple validation + additionalItems.
        let tuple = json!({
            "items": [{"type": "string"}, {"type": "number"}],
            "additionalItems": false
        });
        ok(tuple.clone(), json!(["a", 1]));
        err(tuple, json!(["a", 1, true]));
    }

    #[test]
    fn enum_and_const_keywords() {
        ok(json!({"enum": ["red", "green", 3]}), json!("red"));
        ok(json!({"enum": ["red", 3]}), json!(3));
        let errs = err(json!({"enum": ["red", "blue"]}), json!("yellow"));
        assert!(errs[0].contains("not in enum"), "{errs:?}");
        ok(json!({"enum": [{"a": 1}]}), json!({"a": 1}));
        err(json!({"enum": [{"a": 1}]}), json!({"a": 2}));

        ok(json!({"const": 42}), json!(42));
        err(json!({"const": 42}), json!(43));
    }

    #[test]
    fn combinators_all_any_one_of_report_branches() {
        ok(json!({"allOf": [{"type": "number"}, {"minimum": 5}]}), json!(6));
        let errs = err(json!({"allOf": [{"type": "number"}, {"minimum": 5}]}), json!(3));
        assert!(errs.iter().any(|e| e.contains("allOf branch 1 failed")), "{errs:?}");

        let any = json!({"anyOf": [{"type": "string"}, {"type": "integer", "minimum": 10}]});
        ok(any.clone(), json!("yes"));
        ok(any.clone(), json!(20));
        let errs = err(any, json!(3));
        assert!(errs[0].contains("anyOf"), "{errs:?}");
        assert!(errs.iter().any(|e| e.contains("anyOf branch 0 failed")), "{errs:?}");
        assert!(errs.iter().any(|e| e.contains("anyOf branch 1 failed")), "{errs:?}");

        let one = json!({"oneOf": [{"type": "integer"}, {"type": "number", "minimum": 0}]});
        ok(one.clone(), json!(-5)); // integer, not >= 0 -> only branch 0
        ok(one.clone(), json!(1.5)); // not integer, >= 0 -> only branch 1
        let multi = err(one.clone(), json!(5)); // matches both!
        assert!(multi[0].contains("matched 2 schemas in oneOf"), "{multi:?}");
        let none = err(one, json!(-1.5));
        assert!(none[0].contains("oneOf"), "{none:?}");
        assert!(none.iter().any(|e| e.contains("oneOf branch 0 failed")), "{none:?}");
    }

    #[test]
    fn string_length_uses_char_count_and_pattern_uses_regex() {
        ok(json!({"minLength": 2, "maxLength": 3}), json!("中文测"));
        // 3 Chinese chars = 3 characters (9 UTF-8 bytes).
        ok(json!({"minLength": 3, "maxLength": 3}), json!("中文测"));
        err(json!({"minLength": 2}), json!("字"));
        let errs = err(json!({"maxLength": 2}), json!("中文测"));
        assert!(errs[0].contains("string length 3 exceeds maxLength 2"), "{errs:?}");

        let pat = json!({"pattern": "^[a-z]+-[0-9]{2}$"});
        ok(pat.clone(), json!("ab-42"));
        ok(json!({"pattern": "foo"}), json!("prefix-foo-suffix")); // unanchored per JSON Schema
        err(pat, json!("AB-42"));

        // Invalid / unsupported lookaround pattern must never panic; skipped gracefully.
        ok(json!({"pattern": "(?=lookahead)"}), json!("anything"));
        ok(json!({"pattern": "["}), json!("anything"));
    }

    #[test]
    fn numeric_bounds_and_exclusive_variants() {
        ok(json!({"minimum": 0, "maximum": 10}), json!(0));
        ok(json!({"minimum": 0, "maximum": 10}), json!(10));
        err(json!({"minimum": 0}), json!(-0.1));
        err(json!({"maximum": 10}), json!(10.1));

        ok(json!({"exclusiveMinimum": 0}), json!(0.01));
        err(json!({"exclusiveMinimum": 0}), json!(0));
        ok(json!({"exclusiveMaximum": 10}), json!(9.99));
        err(json!({"exclusiveMaximum": 10}), json!(10));

        // Draft-4 boolean exclusive form.
        ok(json!({"minimum": 0, "exclusiveMinimum": true}), json!(1));
        err(json!({"minimum": 0, "exclusiveMinimum": true}), json!(0));
        err(json!({"maximum": 5, "exclusiveMaximum": true}), json!(5));
    }

    #[test]
    fn errors_are_capped_at_max_schema_errors() {
        let schema = json!({"type": "array", "items": {"type": "integer"}});
        let instance = Value::Array((0..200).map(|_| json!("bad")).collect());
        let errs = err(schema, instance);
        assert_eq!(errs.len(), MAX_SCHEMA_ERRORS);
    }

    #[test]
    fn extract_json_candidate_handles_raw_fences_and_prose() {
        assert_eq!(extract_json_candidate("  {\"a\": 1} "), Some(json!({"a": 1})));
        assert_eq!(extract_json_candidate("```json\n{\"a\": 2}\n```"), Some(json!({"a": 2})));
        assert_eq!(extract_json_candidate("```\n[1, 2]\n```"), Some(json!([1, 2])));
        assert_eq!(extract_json_candidate("Here is the result: ```json {\"x\": true} ``` done"), Some(json!({"x": true})));
        assert_eq!(extract_json_candidate("Result follows: {\"k\": [1, {\"n\": 2}]} -- end"), Some(json!({"k": [1, {"n": 2}]})));
        assert_eq!(extract_json_candidate("not json"), None);
        assert_eq!(extract_json_candidate("   "), None);
    }

    #[test]
    fn virtual_tool_and_prompt_section_expose_schema() {
        let schema = json!({
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
            "additionalProperties": false
        });
        let tool = structured_output_tool(&schema);
        let value = serde_json::to_value(&tool).unwrap();
        assert_eq!(value["name"], "structured_output");
        assert_eq!(value["input_schema"], schema);
        assert!(value["description"].as_str().unwrap().contains("JSON Schema"));

        let section = system_prompt_section(&schema);
        assert!(section.starts_with("# Structured output required"));
        assert!(section.contains("`structured_output`"));
        assert!(section.contains("additionalProperties"));
        assert!(section.contains("```json"));

        let reminder = end_turn_reminder_message(&["$.a: missing".to_string()]);
        assert!(reminder.contains("structured_output"));
        assert!(reminder.contains("Errors (if any): $.a: missing"));
    }
}
