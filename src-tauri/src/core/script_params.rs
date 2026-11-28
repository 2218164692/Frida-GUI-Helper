//! `@frida-gui` declarative script parameters (ARCHITECTURE §4.6).
//!
//! A Frida script may carry one metadata comment that describes the inputs the
//! workbench should ask for. [`parse`] turns that comment into a
//! [`Metadata`] schema; [`prepare`] both parses and replaces every
//! `{{name}}` placeholder with a **JavaScript literal**, so the runner never
//! concatenates user text into code and never evaluates anything.
//!
//! ```
//! # use frida_gui_helper_lib::core::script_params;
//! let source = "/* @frida-gui {\"parameters\":[{\"name\":\"pkg\",\"type\":\"string\",\"required\":true}]} */\nattach({{pkg}});";
//! let mut values = script_params::ParamValues::new();
//! values.insert("pkg".to_owned(), serde_json::Value::from("com.example.app"));
//! let prepared = script_params::prepare(source, &values).expect("valid script");
//! assert!(prepared.source.contains("attach(\"com.example.app\");"));
//! ```
//!
//! The contract is inherited verbatim from v1.0.9 `internal/scriptparams`:
//!
//! - only JavaScript comments are scanned, so the pragma inside a single-,
//!   double- or backtick-quoted string is ignored;
//! - a script may declare **one** block, optionally closed by
//!   `@end-frida-gui`, and unknown JSON fields are rejected rather than
//!   ignored;
//! - `hasDefault` distinguishes a declared `false`/`0`/`""` from an omitted
//!   default;
//! - an optional parameter without a default renders as `undefined`, and a
//!   placeholder no parameter declares is a validation error, not a surprise at
//!   run time;
//! - a script without metadata is returned byte for byte unchanged.

use std::collections::BTreeMap;
use std::fmt;

use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::error::{AppError, ErrorCode};

/// The pragma that introduces a metadata block.
const METADATA_MARKER: &str = "@frida-gui";

/// The optional marker that closes a metadata block.
const END_MARKER: &str = "@end-frida-gui";

/// JavaScript literal used for an omitted optional parameter.
const UNDEFINED_LITERAL: &str = "undefined";

/// Values the form submits, keyed by parameter name.
pub type ParamValues = BTreeMap<String, Value>;

/// Input control and validation rule for one parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParameterType {
    /// Free text.
    String,
    /// A finite JSON number.
    Number,
    /// `true` or `false`.
    Boolean,
    /// One of the declared [`Parameter::options`].
    Select,
}

impl ParameterType {
    /// The string this type carries in the metadata JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Select => "select",
        }
    }

    /// Reads a declared type, refusing anything the renderer cannot encode.
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "string" => Ok(Self::String),
            "number" => Ok(Self::Number),
            "boolean" => Ok(Self::Boolean),
            "select" => Ok(Self::Select),
            other => Err(format!("Unsupported parameter type: {other:?}")),
        }
    }
}

/// One declared script parameter.
///
/// `default` is the single source of truth for "a default was declared": it is
/// `Some` for `false`, `0`, and `""` alike and `None` only when the metadata
/// omitted the field. Every parameter is built through validation, so the type
/// invariant (default matches the declared type) cannot be violated.
#[derive(Debug, Clone, PartialEq)]
pub struct Parameter {
    /// Placeholder name, also the identifier a value is submitted under.
    pub name: String,
    /// Form label; falls back to [`Parameter::name`].
    pub label: String,
    /// Optional help text.
    pub description: String,
    /// Optional input hint.
    pub placeholder: String,
    /// Input control and validation rule.
    pub kind: ParameterType,
    /// Whether an omitted value blocks rendering.
    pub required: bool,
    /// Declared default, already validated against [`Parameter::kind`].
    pub default: Option<Value>,
    /// Allowed values for [`ParameterType::Select`], empty otherwise.
    pub options: Vec<String>,
}

impl Parameter {
    /// Whether the metadata declared a default, including `false`/`0`/`""`.
    #[must_use]
    pub fn has_default(&self) -> bool {
        self.default.is_some()
    }
}

impl Serialize for Parameter {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("label", &self.label)?;
        if !self.description.is_empty() {
            map.serialize_entry("description", &self.description)?;
        }
        if !self.placeholder.is_empty() {
            map.serialize_entry("placeholder", &self.placeholder)?;
        }
        map.serialize_entry("type", &self.kind)?;
        map.serialize_entry("required", &self.required)?;
        if let Some(default) = &self.default {
            map.serialize_entry("default", default)?;
        }
        map.serialize_entry("hasDefault", &self.has_default())?;
        if !self.options.is_empty() {
            map.serialize_entry("options", &self.options)?;
        }
        map.end()
    }
}

/// The parameter form a script declares.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    /// Form title.
    pub name: String,
    /// Form description.
    pub description: String,
    /// Declared parameters, in form order.
    pub parameters: Vec<Parameter>,
}

/// A script with its metadata resolved and its placeholders rendered.
#[derive(Debug, Clone, PartialEq)]
pub struct PreparedScript {
    /// Source ready to execute.
    pub source: String,
    /// Declared schema, `None` for a legacy script without metadata.
    pub metadata: Option<Metadata>,
}

/// The parsed schema, under the name the architecture contract uses (§4.6).
///
/// [`Metadata`] is the same type: the alias exists so callers can speak the
/// documented vocabulary
/// ([`ParameterSchema`](self::ParameterSchema), [`RenderedScript`](self::RenderedScript))
/// without a second conversion layer.
pub type ParameterSchema = Metadata;

/// The result of [`prepare`], under the name the architecture contract uses.
///
/// [`PreparedScript`] is the same type, aliased for the same reason as
/// [`ParameterSchema`](self::ParameterSchema).
pub type RenderedScript = PreparedScript;

/// Extracts the declared parameter schema.
///
/// # Errors
///
/// [`ErrorCode::ScriptInvalid`] when the metadata block is malformed, appears
/// twice, carries an unknown field, or declares a parameter that cannot be
/// rendered. A script without metadata is not an error: it yields `Ok(None)`.
pub fn parse(source: &str) -> Result<Option<Metadata>, AppError> {
    let mut payload: Option<String> = None;

    for comment in extract_comments(source) {
        let Some(candidate) = metadata_json(&comment)? else {
            continue;
        };
        if payload.is_some() {
            return Err(script_invalid(
                "A script may declare only one @frida-gui metadata block",
            ));
        }
        payload = Some(candidate);
    }

    let Some(payload) = payload else {
        return Ok(None);
    };

    let raw: RawMetadata = serde_json::from_str(&payload)
        .map_err(|error| script_invalid(format!("Invalid @frida-gui metadata: {error}")))?;

    let mut metadata = Metadata {
        name: raw.name.trim().to_owned(),
        description: raw.description.trim().to_owned(),
        parameters: Vec::with_capacity(raw.parameters.len()),
    };
    let mut seen = std::collections::BTreeSet::new();
    for (index, item) in raw.parameters.into_iter().enumerate() {
        let parameter = normalize_parameter(item, index + 1)?;
        if !seen.insert(parameter.name.clone()) {
            return Err(parameter_error(
                index + 1,
                format!("Duplicate parameter name: {}", parameter.name),
            ));
        }
        metadata.parameters.push(parameter);
    }

    Ok(Some(metadata))
}

/// Parses `source` and substitutes every `{{name}}` placeholder.
///
/// # Errors
///
/// Whatever [`parse`] reports, plus [`ErrorCode::ParamsInvalid`] for a supplied
/// value that does not match its parameter (unknown name, missing required,
/// wrong type, value outside `options`) and [`ErrorCode::ScriptInvalid`] for a
/// placeholder no parameter declares.
pub fn prepare(source: &str, values: &ParamValues) -> Result<PreparedScript, AppError> {
    let Some(metadata) = parse(source)? else {
        return Ok(PreparedScript {
            source: source.to_owned(),
            metadata: None,
        });
    };

    let resolved = resolve_values(&metadata, values)?;
    let rendered = render_source(source, &resolved)?;

    Ok(PreparedScript {
        source: rendered,
        metadata: Some(metadata),
    })
}

/// Renders `source` with `values`, returning the executable script.
///
/// # Errors
///
/// As [`prepare`]. A script without metadata is returned unchanged, even when
/// `values` is non-empty.
pub fn render(source: &str, values: &ParamValues) -> Result<String, AppError> {
    prepare(source, values).map(|prepared| prepared.source)
}

/// One parameter's value after defaults and required-ness are applied.
#[derive(Debug, Clone, PartialEq)]
enum Resolved {
    /// Renders as the `undefined` literal.
    Undefined,
    /// Renders as a JSON-encoded JavaScript literal.
    Value(Value),
}

fn render_source(source: &str, resolved: &BTreeMap<String, Resolved>) -> Result<String, AppError> {
    let mut rendered = String::with_capacity(source.len());
    let mut cursor = 0;

    while let Some(placeholder) = find_placeholder(source, cursor) {
        rendered.push_str(&source[cursor..placeholder.start]);

        match resolved.get(placeholder.name) {
            Some(Resolved::Undefined) => rendered.push_str(UNDEFINED_LITERAL),
            Some(Resolved::Value(value)) => {
                rendered.push_str(&javascript_literal(value)?);
            }
            None => {
                return Err(script_invalid(format!(
                    "The script uses an undeclared parameter placeholder: {}",
                    placeholder.name
                )));
            }
        }

        cursor = placeholder.end;
    }

    rendered.push_str(&source[cursor..]);
    Ok(rendered)
}

/// A `{{name}}` placeholder located in the source.
struct Placeholder<'a> {
    start: usize,
    end: usize,
    name: &'a str,
}

/// Finds the next placeholder at or after `from`.
///
/// Mirrors the v1.0.9 pattern `\{\{\s*([^{}]+?)\s*\}\}`: empty or
/// brace-containing bodies are not placeholders, and a rejected `{{` lets a
/// later one inside it win.
fn find_placeholder(source: &str, from: usize) -> Option<Placeholder<'_>> {
    let bytes = source.as_bytes();
    let mut search = from;

    while let Some(open) = find_bytes(bytes, search, b"{{") {
        let inner_start = open + 2;

        if let Some(close) = find_bytes(bytes, inner_start, b"}}") {
            let inner = &source[inner_start..close];
            if !inner.contains(['{', '}']) {
                let name = inner.trim();
                if !name.is_empty() {
                    return Some(Placeholder {
                        start: open,
                        end: close + 2,
                        name,
                    });
                }
            }
        }

        search = open + 1;
    }

    None
}

/// Validates supplied values, applies defaults, and marks omitted optionals.
fn resolve_values(
    metadata: &Metadata,
    supplied: &ParamValues,
) -> Result<BTreeMap<String, Resolved>, AppError> {
    let declared: BTreeMap<&str, &Parameter> = metadata
        .parameters
        .iter()
        .map(|parameter| (parameter.name.as_str(), parameter))
        .collect();

    let unknown: Vec<&str> = supplied
        .keys()
        .map(String::as_str)
        .filter(|name| !declared.contains_key(name))
        .collect();
    if !unknown.is_empty() {
        return Err(params_invalid(format!(
            "Undeclared script parameters were supplied: {}",
            unknown.join(", ")
        )));
    }

    let mut resolved = BTreeMap::new();
    for parameter in &metadata.parameters {
        let value = match supplied.get(&parameter.name) {
            Some(value) => {
                validate_value(parameter, value).map_err(|reason| {
                    params_invalid(format!(
                        "Invalid value for script parameter {}: {reason}",
                        parameter.name
                    ))
                })?;
                Resolved::Value(value.clone())
            }
            None => match &parameter.default {
                Some(default) => Resolved::Value(default.clone()),
                None if parameter.required => {
                    return Err(params_invalid(format!(
                        "Missing required script parameter: {}",
                        parameter.name
                    )));
                }
                None => Resolved::Undefined,
            },
        };

        resolved.insert(parameter.name.clone(), value);
    }

    Ok(resolved)
}

fn normalize_parameter(raw: RawParameter, position: usize) -> Result<Parameter, AppError> {
    let name = raw.name.trim().to_owned();
    let mut parameter = Parameter {
        label: raw.label.trim().to_owned(),
        description: raw.description.trim().to_owned(),
        placeholder: raw.placeholder.trim().to_owned(),
        kind: ParameterType::parse(&raw.kind)
            .map_err(|reason| parameter_error(position, reason))?,
        required: raw.required,
        default: None,
        options: raw.options,
        name,
    };

    if !is_valid_parameter_name(&parameter.name) {
        return Err(parameter_error(
            position,
            format!(
                "Invalid parameter name {:?}: use letters, digits, `_` and `-`, and do not start with a digit",
                parameter.name
            ),
        ));
    }
    if parameter.label.is_empty() {
        parameter.label = parameter.name.clone();
    }

    match parameter.kind {
        ParameterType::String | ParameterType::Number | ParameterType::Boolean => {
            if !parameter.options.is_empty() {
                return Err(parameter_error(
                    position,
                    format!(
                        "A {} parameter cannot declare options",
                        parameter.kind.as_str()
                    ),
                ));
            }
        }
        ParameterType::Select => {
            if parameter.options.is_empty() {
                return Err(parameter_error(
                    position,
                    "A select parameter must declare at least one option",
                ));
            }
            for (index, option) in parameter.options.iter().enumerate() {
                if option.trim().is_empty() {
                    return Err(parameter_error(
                        position,
                        format!("Select option #{} is empty", index + 1),
                    ));
                }
                if parameter.options[..index].contains(option) {
                    return Err(parameter_error(
                        position,
                        format!("Duplicate select option: {option:?}"),
                    ));
                }
            }
        }
    }

    match raw.default {
        DefaultSlot::Absent => {}
        DefaultSlot::Present(Value::Null) => {
            return Err(parameter_error(position, "default cannot be null"));
        }
        DefaultSlot::Present(value) => {
            validate_value(&parameter, &value).map_err(|reason| {
                parameter_error(position, format!("Invalid default: {reason}"))
            })?;
            parameter.default = Some(value);
        }
    }

    Ok(parameter)
}

/// Checks one value against its parameter, returning a user-facing reason.
fn validate_value(parameter: &Parameter, value: &Value) -> Result<(), String> {
    match parameter.kind {
        ParameterType::String => match value {
            Value::String(text) => {
                if parameter.required && text.trim().is_empty() {
                    return Err("a required string cannot be blank".to_owned());
                }
                Ok(())
            }
            other => Err(format!("expected a string, received {}", value_type(other))),
        },
        ParameterType::Number => {
            if is_finite_number(value) {
                Ok(())
            } else {
                Err(format!(
                    "expected a finite number, received {}",
                    value_type(value)
                ))
            }
        }
        ParameterType::Boolean => match value {
            Value::Bool(_) => Ok(()),
            other => Err(format!(
                "expected a boolean, received {}",
                value_type(other)
            )),
        },
        ParameterType::Select => match value {
            Value::String(selected) => {
                if parameter.options.iter().any(|option| option == selected) {
                    Ok(())
                } else {
                    Err(format!(
                        "{selected:?} is not one of the declared options ({})",
                        parameter.options.join(", ")
                    ))
                }
            }
            other => Err(format!(
                "expected a select string, received {}",
                value_type(other)
            )),
        },
    }
}

/// Whether `value` is a JSON number a JavaScript literal can express.
///
/// JSON cannot carry `NaN` or an infinity, so the only numeric failure left is
/// an integer too large for `f64`; that is rejected rather than silently
/// rounded.
fn is_finite_number(value: &Value) -> bool {
    match value {
        Value::Number(number) => {
            number.as_i64().is_some()
                || number.as_u64().is_some()
                || number.as_f64().is_some_and(f64::is_finite)
        }
        _ => false,
    }
}

/// Encodes a value as a JavaScript literal without evaluating anything.
///
/// `serde_json` already escapes quotes, backslashes, and control characters;
/// the two characters it leaves alone — U+2028 and U+2029 — terminate a line in
/// a JavaScript parser, so they are escaped here.
fn javascript_literal(value: &Value) -> Result<String, AppError> {
    let encoded = serde_json::to_string(value).map_err(|error| {
        AppError::internal(format!("Unable to encode a script parameter: {error}"))
    })?;

    if !encoded.contains(['\u{2028}', '\u{2029}']) {
        return Ok(encoded);
    }

    Ok(encoded
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

/// The JSON shape of a parameter, before validation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawParameter {
    #[serde(default)]
    name: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    placeholder: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    required: bool,
    #[serde(default, deserialize_with = "capture_default")]
    default: DefaultSlot,
    #[serde(default)]
    options: Vec<String>,
}

/// The JSON shape of the metadata block.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMetadata {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    parameters: Vec<RawParameter>,
}

/// Distinguishes an omitted default from a declared one, including `null`.
///
/// `#[serde(default)]` means the hook runs only when the key is present, so a
/// declared `null` is still visible and can be rejected.
#[derive(Debug, Default)]
enum DefaultSlot {
    #[default]
    Absent,
    Present(Value),
}

fn capture_default<'de, D: Deserializer<'de>>(deserializer: D) -> Result<DefaultSlot, D::Error> {
    Value::deserialize(deserializer).map(DefaultSlot::Present)
}

/// Whether `name` satisfies `^[A-Za-z_][A-Za-z0-9_-]*$`.
fn is_valid_parameter_name(name: &str) -> bool {
    let mut characters = name.chars();

    match characters.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }

    characters.all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

/// The JSON type name shown in validation messages.
fn value_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Reads the metadata payload of one comment, if it carries one.
fn metadata_json(comment: &str) -> Result<Option<String>, AppError> {
    let normalized = normalize_comment(comment);
    let Some(marker) = normalized.find(METADATA_MARKER) else {
        return Ok(None);
    };

    let after_marker = &normalized[marker + METADATA_MARKER.len()..];
    if let Some(first) = after_marker.chars().next() {
        if !matches!(first, '{' | '\r' | '\n' | ' ' | '\t') {
            return Ok(None);
        }
    }

    let payload = after_marker.trim();
    if !payload.starts_with('{') {
        return Err(script_invalid(
            "The @frida-gui marker must be followed by a JSON object",
        ));
    }

    let (object, rest) = extract_json_object(payload)?;
    let rest = rest.trim();
    if !rest.is_empty() && rest != END_MARKER {
        return Err(script_invalid(format!(
            "Only the optional {END_MARKER} marker may follow the @frida-gui JSON"
        )));
    }

    Ok(Some(object))
}

/// Cuts the first balanced JSON object out of `payload`.
fn extract_json_object(payload: &str) -> Result<(String, String), AppError> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;

    for (index, byte) in payload.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }

        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                if depth == 0 {
                    return Err(script_invalid(
                        "The @frida-gui JSON object has unbalanced braces",
                    ));
                }
                depth -= 1;
                if depth == 0 {
                    let end = index + 1;
                    return Ok((payload[..end].to_owned(), payload[end..].to_owned()));
                }
            }
            _ => {}
        }
    }

    Err(script_invalid("The @frida-gui JSON object is not closed"))
}

/// Strips the leading `*` decoration a block comment puts on every line.
fn normalize_comment(comment: &str) -> String {
    let unified = comment.replace("\r\n", "\n");

    unified
        .split('\n')
        .map(|line| {
            let line = line.trim();
            line.strip_prefix('*').map_or(line, str::trim)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Collects every JavaScript comment body, skipping quoted strings.
fn extract_comments(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut comments = Vec::new();
    let mut index = 0;

    while index < bytes.len() {
        match bytes[index] {
            b'\'' | b'"' | b'`' => index = skip_quoted(bytes, index, bytes[index]),
            b'/' => {
                let Some(next) = bytes.get(index + 1).copied() else {
                    index += 1;
                    continue;
                };
                match next {
                    b'*' => match find_bytes(bytes, index + 2, b"*/") {
                        Some(end) => {
                            comments.push(source[index + 2..end].to_owned());
                            index = end + 2;
                        }
                        None => {
                            comments.push(source[index + 2..].to_owned());
                            return comments;
                        }
                    },
                    b'/' => {
                        let (comment, next_index) = read_line_comment(source, index);
                        comments.push(comment);
                        index = next_index;
                    }
                    _ => index += 1,
                }
            }
            _ => index += 1,
        }
    }

    comments
}

/// Reads one `//` comment and its directly consecutive `//` continuation lines.
fn read_line_comment(source: &str, mut index: usize) -> (String, usize) {
    let bytes = source.as_bytes();
    let mut lines: Vec<&str> = Vec::new();

    loop {
        let line_start = index + 2;
        match find_byte(bytes, line_start, b'\n') {
            None => {
                lines.push(trim_carriage_return(&source[line_start..]));
                return (lines.join("\n"), bytes.len());
            }
            Some(line_end) => {
                lines.push(trim_carriage_return(&source[line_start..line_end]));

                let mut next = line_end + 1;
                while next < bytes.len() && matches!(bytes[next], b' ' | b'\t') {
                    next += 1;
                }
                if next + 1 < bytes.len() && bytes[next] == b'/' && bytes[next + 1] == b'/' {
                    index = next;
                    continue;
                }

                return (lines.join("\n"), line_end + 1);
            }
        }
    }
}

/// Skips a quoted JavaScript string and returns the index after its closing
/// quote. A single- or double-quoted string cannot span a newline.
fn skip_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut escaped = false;

    for (offset, byte) in bytes.iter().enumerate().skip(start + 1) {
        if escaped {
            escaped = false;
        } else if *byte == b'\\' {
            escaped = true;
        } else if *byte == quote || (quote != b'`' && matches!(*byte, b'\r' | b'\n')) {
            return offset + 1;
        }
    }

    bytes.len()
}

fn trim_carriage_return(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn find_byte(haystack: &[u8], from: usize, needle: u8) -> Option<usize> {
    haystack
        .get(from..)?
        .iter()
        .position(|byte| *byte == needle)
        .map(|offset| from + offset)
}

/// Absolute index of `needle` in `haystack`, searching from `from`.
fn find_bytes(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let haystack = haystack.get(from..)?;
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }

    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| from + offset)
}

fn script_invalid(message: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::ScriptInvalid, message)
}

fn params_invalid(message: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::ParamsInvalid, message)
}

fn parameter_error(position: usize, message: impl fmt::Display) -> AppError {
    script_invalid(format!("Parameter #{position}: {message}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A script exercising all four parameter types and their defaults.
    const COMPLETE: &str = r#"/*
 * @frida-gui
 * {
 *   "name": "Inspector",
 *   "description": "Runtime options",
 *   "parameters": [
 *     {"name":"packageName","label":"Package","placeholder":"com.example.app","type":"string","required":true},
 *     {"name":"retryCount","type":"number","default":3},
 *     {"name":"verbose","type":"boolean","default":false},
 *     {"name":"moduleName","type":"select","default":"liba.so","options":["liba.so","libb.so"]}
 *   ]
 * }
 */
const packageName = {{packageName}};
const retryCount = {{retryCount}};
const verbose = {{verbose}};
const moduleName = {{moduleName}};
"#;

    fn values(pairs: &[(&str, Value)]) -> ParamValues {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect()
    }

    fn parse_error(source: &str) -> AppError {
        match parse(source) {
            Ok(metadata) => panic!("expected a rejected schema, parsed {metadata:?}"),
            Err(error) => error,
        }
    }

    #[test]
    fn parse_reads_a_block_comment_schema() {
        let metadata = parse(COMPLETE).expect("parses").expect("has metadata");

        assert_eq!(metadata.name, "Inspector");
        assert_eq!(metadata.description, "Runtime options");
        assert_eq!(metadata.parameters.len(), 4);

        let package = &metadata.parameters[0];
        assert_eq!(package.label, "Package");
        assert_eq!(package.placeholder, "com.example.app");
        assert!(package.required);
        assert_eq!(package.kind, ParameterType::String);
        assert!(!package.has_default());

        let retry = &metadata.parameters[1];
        assert_eq!(retry.default, Some(json!(3)));
        assert!(retry.has_default());

        let verbose = &metadata.parameters[2];
        assert_eq!(verbose.default, Some(json!(false)));
        assert!(verbose.has_default());

        let module = &metadata.parameters[3];
        assert_eq!(module.label, "moduleName");
        assert_eq!(module.options, ["liba.so", "libb.so"]);
    }

    #[test]
    fn parse_reads_consecutive_line_comments() {
        let source = r#"// @frida-gui
// {
//   "parameters": [{"name":"enabled","type":"boolean","default":true}]
// }
const enabled = {{enabled}};"#;

        let metadata = parse(source).expect("parses").expect("has metadata");

        assert_eq!(metadata.parameters.len(), 1);
        assert_eq!(metadata.parameters[0].default, Some(json!(true)));
    }

    #[test]
    fn parse_accepts_the_optional_end_marker() {
        let source = "/* @frida-gui {\"parameters\":[]} @end-frida-gui */\nconst x = 1;";

        let metadata = parse(source).expect("parses").expect("has metadata");

        assert!(metadata.parameters.is_empty());
    }

    #[test]
    fn parse_ignores_the_marker_inside_quoted_strings() {
        let sources = [
            "const example = \"/* @frida-gui {invalid} */\";",
            "const example = '// @frida-gui {\"parameters\":[]}';",
            "const example = `/* @frida-gui {\"parameters\":[]} */`;",
            r#"const example = "escaped \" /* @frida-gui {\"parameters\":[]} */";"#,
        ];

        for source in sources {
            assert_eq!(
                parse(source).expect("parses"),
                None,
                "the pragma inside a string literal must be ignored: {source}"
            );
        }
    }

    #[test]
    fn parse_rejects_duplicate_metadata_blocks() {
        let source = concat!(
            "/* @frida-gui {\"parameters\":[]} */\n",
            "/* @frida-gui {\"parameters\":[]} */"
        );

        let error = parse_error(source);

        assert_eq!(error.code, ErrorCode::ScriptInvalid);
        assert!(error.message.contains("only one"), "{}", error.message);
    }

    #[test]
    fn parse_rejects_unknown_fields() {
        let error = parse_error("/* @frida-gui {\"unexpected\":true,\"parameters\":[]} */");

        assert_eq!(error.code, ErrorCode::ScriptInvalid);
        assert!(error.message.contains("unexpected"), "{}", error.message);
    }

    #[test]
    fn parse_rejects_a_marker_without_json() {
        let error = parse_error("// @frida-gui\nconst x = 1;");

        assert_eq!(error.code, ErrorCode::ScriptInvalid);
        assert!(error.message.contains("JSON object"), "{}", error.message);
    }

    #[test]
    fn parse_rejects_trailing_content_after_the_json() {
        let error = parse_error("/* @frida-gui {\"parameters\":[]} trailing */");

        assert_eq!(error.code, ErrorCode::ScriptInvalid);
        assert!(
            error.message.contains("@end-frida-gui"),
            "{}",
            error.message
        );
    }

    #[test]
    fn parse_rejects_an_unclosed_json_object() {
        let error = parse_error("/* @frida-gui {\"parameters\":[ */");

        assert_eq!(error.code, ErrorCode::ScriptInvalid);
        assert!(error.message.contains("not closed"), "{}", error.message);
    }

    #[test]
    fn parse_rejects_unknown_parameter_fields() {
        let error = parse_error(
            "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"string\",\"extra\":1}]} */",
        );

        assert_eq!(error.code, ErrorCode::ScriptInvalid);
        assert!(error.message.contains("extra"), "{}", error.message);
    }

    #[test]
    fn parse_rejects_invalid_parameter_declarations() {
        let cases = [
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"1bad\",\"type\":\"string\"}]} */",
                "Invalid parameter name",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"has space\",\"type\":\"string\"}]} */",
                "Invalid parameter name",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"object\"}]} */",
                "Unsupported parameter type",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"select\"}]} */",
                "at least one option",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"select\",\"options\":[\"a\",\"a\"]}]} */",
                "Duplicate select option",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"select\",\"options\":[\"  \"]}]} */",
                "is empty",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"string\",\"options\":[\"a\"]}]} */",
                "cannot declare options",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"boolean\",\"default\":\"yes\"}]} */",
                "Invalid default",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"string\",\"default\":null}]} */",
                "null",
            ),
            (
                "/* @frida-gui {\"parameters\":[{\"name\":\"x\",\"type\":\"string\"},{\"name\":\"x\",\"type\":\"string\"}]} */",
                "Duplicate parameter name",
            ),
        ];

        for (source, expected) in cases {
            let error = parse_error(source);
            assert_eq!(error.code, ErrorCode::ScriptInvalid);
            assert!(
                error.message.contains(expected),
                "expected {expected:?} in {:?}",
                error.message
            );
        }
    }

    #[test]
    fn parameter_names_accept_letters_digits_underscore_and_hyphen() {
        let source =
            "/* @frida-gui {\"parameters\":[{\"name\":\"_a-b_9\",\"type\":\"string\"}]} */";

        let metadata = parse(source).expect("parses").expect("has metadata");

        assert_eq!(metadata.parameters[0].name, "_a-b_9");
    }

    #[test]
    fn a_parameter_without_a_label_falls_back_to_its_name() {
        let metadata = parse(COMPLETE).expect("parses").expect("has metadata");

        assert_eq!(metadata.parameters[1].label, "retryCount");
    }

    #[test]
    fn false_zero_and_empty_string_are_declared_defaults() {
        let source = r#"/* @frida-gui {
  "parameters": [
    {"name":"text","type":"string","default":""},
    {"name":"count","type":"number","default":0},
    {"name":"enabled","type":"boolean","default":false},
    {"name":"omitted","type":"boolean"}
  ]
} */
const text = {{text}};
const count = {{count}};
const enabled = {{enabled}};
const omitted = {{omitted}};"#;

        let prepared = prepare(source, &ParamValues::new()).expect("renders");

        let parameters = &prepared.metadata.expect("metadata").parameters;
        assert!(parameters[..3].iter().all(Parameter::has_default));
        assert!(!parameters[3].has_default());
        assert_eq!(parameters[0].default, Some(json!("")));
        assert_eq!(parameters[1].default, Some(json!(0)));
        assert_eq!(parameters[2].default, Some(json!(false)));

        assert!(prepared.source.contains("const text = \"\";"));
        assert!(prepared.source.contains("const count = 0;"));
        assert!(prepared.source.contains("const enabled = false;"));
        assert!(prepared.source.contains("const omitted = undefined;"));
    }

    #[test]
    fn render_encodes_strings_as_javascript_literals() {
        let source = "/* @frida-gui {\"parameters\":[{\"name\":\"v\",\"type\":\"string\",\"required\":true}]} */\nconst v = {{v}};";
        let hostile = "a\"b'c\\d\ne\rf\tg\u{2028}h\u{2029}i";

        let rendered = render(source, &values(&[("v", json!(hostile))])).expect("renders");

        assert!(rendered.contains(r#"const v = "a\"b'c\\d\ne\rf\tg\u2028h\u2029i";"#));
        assert!(
            !rendered.contains('\u{2028}') && !rendered.contains('\u{2029}'),
            "line separators must not survive as raw characters"
        );
    }

    #[test]
    fn render_encodes_numbers_booleans_and_selects() {
        let supplied = values(&[
            ("packageName", json!("com.example.app")),
            ("retryCount", json!(7.5)),
            ("verbose", json!(true)),
            ("moduleName", json!("libb.so")),
        ]);

        let rendered = render(COMPLETE, &supplied).expect("renders");

        assert!(rendered.contains("const retryCount = 7.5;"));
        assert!(rendered.contains("const verbose = true;"));
        assert!(rendered.contains("const moduleName = \"libb.so\";"));
    }

    #[test]
    fn render_applies_defaults_for_classic_frida_gui_templates() {
        let rendered = render(
            COMPLETE,
            &values(&[("packageName", json!("com.example.app"))]),
        )
        .expect("renders");

        assert!(rendered.contains("const retryCount = 3;"));
        assert!(rendered.contains("const verbose = false;"));
        assert!(rendered.contains("const moduleName = \"liba.so\";"));
    }

    #[test]
    fn render_accepts_whitespace_around_a_placeholder_name() {
        let source = "/* @frida-gui {\"parameters\":[{\"name\":\"a\",\"type\":\"number\",\"default\":1}]} */\nconst a = {{  a  }};";

        let rendered = render(source, &ParamValues::new()).expect("renders");

        assert!(rendered.contains("const a = 1;"));
    }

    #[test]
    fn an_empty_placeholder_is_not_a_placeholder() {
        let source =
            "/* @frida-gui {\"parameters\":[{\"name\":\"a\",\"type\":\"number\",\"default\":1}]} */\nconst a = {{}} + {{ }};";

        let rendered = render(source, &ParamValues::new()).expect("renders");

        assert!(rendered.contains("const a = {{}} + {{ }};"));
    }

    #[test]
    fn render_rejects_unknown_supplied_parameters() {
        let error = render(
            COMPLETE,
            &values(&[("packageName", json!("ok")), ("typo", json!(true))]),
        )
        .expect_err("unknown parameter");

        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(error.message.contains("typo"), "{}", error.message);
    }

    #[test]
    fn render_rejects_missing_required_parameters() {
        let error = render(COMPLETE, &ParamValues::new()).expect_err("required");

        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(error.message.contains("packageName"), "{}", error.message);
    }

    #[test]
    fn render_rejects_a_blank_required_string() {
        let error = render(COMPLETE, &values(&[("packageName", json!("   "))]))
            .expect_err("blank required");

        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(error.message.contains("blank"), "{}", error.message);
    }

    #[test]
    fn render_rejects_values_that_do_not_match_the_declared_type() {
        let cases = [
            ("packageName", json!(123), "string"),
            ("retryCount", json!("7"), "number"),
            ("verbose", json!("true"), "boolean"),
            ("moduleName", json!("libx.so"), "options"),
        ];

        for (name, value, expected) in cases {
            let supplied = values(&[("packageName", json!("com.example.app")), (name, value)]);
            let error = render(COMPLETE, &supplied).expect_err("type mismatch");

            assert_eq!(error.code, ErrorCode::ParamsInvalid);
            assert!(
                error.message.contains(expected),
                "expected {expected:?} in {:?}",
                error.message
            );
        }
    }

    #[test]
    fn render_rejects_values_that_are_not_finite_numbers() {
        // JSON cannot carry NaN or an infinity, so serde_json encodes them as
        // `null`; whichever non-number shape arrives, a `number` parameter must
        // refuse it rather than render a literal a JS parser would reject.
        let cases = [
            Value::Null,
            json!(f64::NAN),
            json!(f64::INFINITY),
            json!(f64::NEG_INFINITY),
            json!("7"),
            json!(true),
            json!([]),
            json!({}),
        ];

        for value in cases {
            let supplied = values(&[
                ("packageName", json!("com.example.app")),
                ("retryCount", value.clone()),
            ]);
            let error = render(COMPLETE, &supplied).expect_err("not a finite number");

            assert_eq!(error.code, ErrorCode::ParamsInvalid, "value {value:?}");
            assert!(
                error.message.contains("finite number"),
                "value {value:?} produced {:?}",
                error.message
            );
        }
    }

    #[test]
    fn parse_rejects_a_number_default_json_cannot_express() {
        // 1e309 is outside f64, so it is not a finite number a JavaScript
        // literal could carry: the schema is refused at parse time.
        let error = parse_error(
            "/* @frida-gui {\"parameters\":[{\"name\":\"n\",\"type\":\"number\",\"default\":1e309}]} */",
        );

        assert_eq!(error.code, ErrorCode::ScriptInvalid);
        assert!(
            error.message.contains("number out of range"),
            "{}",
            error.message
        );
    }

    #[test]
    fn render_rejects_undeclared_placeholders() {
        let source = "/* @frida-gui {\"parameters\":[{\"name\":\"known\",\"type\":\"string\",\"default\":\"ok\"}]} */\nconst value = {{unknown}};";

        let error = render(source, &ParamValues::new()).expect_err("undeclared placeholder");

        assert_eq!(error.code, ErrorCode::ScriptInvalid);
        assert!(error.message.contains("unknown"), "{}", error.message);
    }

    #[test]
    fn a_script_without_metadata_is_returned_byte_for_byte() {
        let source = "const packageName = \"{{packageName}}\";\r\n// trailing comment";

        assert_eq!(parse(source).expect("parses"), None);

        let rendered = render(
            source,
            &values(&[("packageName", json!("ignored")), ("unknown", json!(true))]),
        )
        .expect("passes through");

        assert_eq!(rendered, source);
    }

    #[test]
    fn prepare_reports_metadata_and_rendered_source_together() {
        let prepared = prepare(
            COMPLETE,
            &values(&[("packageName", json!("com.example.app"))]),
        )
        .expect("prepares");

        assert_eq!(prepared.metadata.expect("metadata").parameters.len(), 4);
        assert!(prepared
            .source
            .contains("const packageName = \"com.example.app\";"));
    }

    #[test]
    fn a_parameter_serialises_its_default_and_has_default_flag() {
        let metadata = parse(COMPLETE).expect("parses").expect("has metadata");
        let encoded = serde_json::to_value(&metadata).expect("serialises");

        let verbose = &encoded["parameters"][2];
        assert_eq!(verbose["hasDefault"], json!(true));
        assert_eq!(verbose["default"], json!(false));
        assert_eq!(verbose["type"], json!("boolean"));

        let package = &encoded["parameters"][0];
        assert_eq!(package["hasDefault"], json!(false));
        assert!(
            package.get("default").is_none(),
            "an omitted default must not serialise as null"
        );
    }
}
