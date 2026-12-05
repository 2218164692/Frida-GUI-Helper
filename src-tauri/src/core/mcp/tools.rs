//! The 32 tools the MCP surface offers (ARCHITECTURE §4.13).
//!
//! A tool is a thin, named delegation onto a core module plus the JSON Schema
//! that tells an agent how to call it. The registry is the single list: the
//! `tools/list` payload and the dispatcher are both built from it, so a tool
//! cannot be advertised without an implementation or implemented without being
//! advertised.
//!
//! Argument handling is deliberately forgiving about shape and strict about
//! meaning: a missing optional field takes the documented default, a blank
//! required field is a `params_invalid` failure naming the field, and no tool
//! guesses a device serial.
//!
//! Every result carries a boolean `ok` at the top level: `true` when the tool
//! produced one, `false` beside the error fields when it refused. An agent can
//! therefore branch on `result.ok` without knowing which tool it called, which
//! is what makes the envelopes predictable.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use serde::Serialize;
use serde_json::{json, Value};

use crate::core::script_params::ParamValues;
use crate::core::storage::{ResolvedConnection, DEFAULT_GADGET_HOST};

use crate::core::frida::{InjectMode, TargetKind};
use crate::error::{AppError, ErrorCode};

use super::Shared;

/// A tool call in progress: a boxed future, so one registry can hold handlers of
/// different shapes.
pub(crate) type ToolFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ToolOutcome, AppError>> + Send + 'a>>;

/// A handler: the shared runtime state and the call arguments, in that order.
pub(crate) type ToolHandler = for<'a> fn(&'a Shared, &'a Value) -> ToolFuture<'a>;

/// One advertised tool.
pub(crate) struct ToolEntry {
    /// The name a client calls.
    pub(crate) name: &'static str,
    /// One paragraph: what it does and when to use it.
    pub(crate) description: &'static str,
    /// JSON Schema for the call arguments.
    ///
    /// A function, not a value: the registry is consulted on every dispatch and
    /// every status poll, and building 32 schemas to answer "which handler is
    /// this" would allocate for nothing.
    pub(crate) input_schema: fn() -> Value,
    /// The implementation.
    pub(crate) handler: ToolHandler,
}

impl ToolEntry {
    fn new(
        name: &'static str,
        description: &'static str,
        input_schema: fn() -> Value,
        handler: ToolHandler,
    ) -> Self {
        Self {
            name,
            description,
            input_schema,
            handler,
        }
    }

    /// The wire shape `tools/list` publishes.
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": (self.input_schema)(),
        })
    }
}

/// What one tool produced.
pub(crate) struct ToolOutcome {
    /// Machine-readable result, also rendered as the text block.
    structured: Value,
    /// Whether the call failed in a way the agent must act on.
    is_error: bool,
    /// The failure message, kept for the call counters.
    message: Option<String>,
}

impl ToolOutcome {
    /// A result the tool produced.
    ///
    /// A JSON object is guaranteed to carry `ok: true`, inserted once and never
    /// duplicated: a tool that reports its own `ok` (the diagnostic operation)
    /// keeps the value it produced.
    pub(crate) fn ok(structured: Value) -> Self {
        Self {
            structured: with_ok(structured, true),
            is_error: false,
            message: None,
        }
    }

    /// A failure the tool reported instead of throwing.
    ///
    /// MCP expects an execution failure as a result with `isError: true`, so the
    /// model can read the message and the recovery hint.
    pub(crate) fn failed(error: &AppError) -> Self {
        Self::failed_with(error, Value::Null)
    }

    /// A failure that also carries context the agent needs to diagnose it.
    ///
    /// `extra` fields — a `sessionId`, collected `crashEvidence` — are merged
    /// beside the serialised [`AppError`], and the error's own fields always win
    /// so the envelope contract cannot be overwritten by a tool.
    pub(crate) fn failed_with(error: &AppError, extra: Value) -> Self {
        let mut structured = serde_json::to_value(error)
            .unwrap_or_else(|_| json!({"code": error.code.as_str(), "message": error.message}));

        if let (Some(fields), Value::Object(extra)) = (structured.as_object_mut(), extra) {
            for (key, value) in extra {
                if key != "ok" {
                    fields.entry(key).or_insert(value);
                }
            }
        }

        Self {
            structured: with_ok(structured, false),
            is_error: true,
            message: Some(error.message.clone()),
        }
    }

    /// The failure message, when this outcome is a failure.
    pub(crate) fn failure_message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// The `tools/call` result envelope.
    pub(crate) fn into_result(self) -> Value {
        let text = serde_json::to_string_pretty(&self.structured)
            .unwrap_or_else(|_| self.structured.to_string());

        json!({
            "content": [{"type": "text", "text": text}],
            "structuredContent": self.structured,
            "isError": self.is_error,
        })
    }
}

/// Builds the registry for the module that declares it.
macro_rules! tool_entries {
    ($($name:literal => ($description:literal, $schema:expr, $handler:path)),+ $(,)?) => {
        pub(crate) fn entries() -> Vec<$crate::core::mcp::tools::ToolEntry> {
            vec![$(
                $crate::core::mcp::tools::ToolEntry::new(
                    $name,
                    $description,
                    || $schema,
                    $handler,
                ),
            )+]
        }
    };
}

/// Every tool, in documentation order.
fn registry() -> Vec<ToolEntry> {
    let mut entries = settings::entries();
    entries.extend(device::entries());
    entries.extend(script::entries());
    entries.extend(session::entries());
    entries.extend(profile::entries());

    entries
}

/// How many tools the surface offers.
pub(crate) fn count() -> usize {
    registry().len()
}

/// The `tools/list` payload.
pub(crate) fn catalog() -> Vec<Value> {
    registry().iter().map(ToolEntry::to_json).collect()
}

/// Whether `name` is a tool this build ships.
pub(crate) fn is_known(name: &str) -> bool {
    registry().iter().any(|entry| entry.name == name)
}

/// The marker `get_settings` returns in place of the bearer token.
///
/// The token is a secret the user pastes into an agent's config; reading it back
/// through a tool would put it in the model's context, in a transcript, and in
/// whatever log the transcript lands in. The settings panel shows it instead.
pub(crate) const REDACTED_TOKEN: &str = "[redacted]";

/// Runs one tool.
///
/// # Errors
///
/// [`ErrorCode::ParamsInvalid`] when the tool does not exist, and whatever the
/// tool itself refuses with.
pub(crate) async fn call(
    shared: &Shared,
    name: &str,
    arguments: &Value,
) -> Result<ToolOutcome, AppError> {
    let entries = registry();
    let Some(entry) = entries.iter().find(|entry| entry.name == name) else {
        return Err(params_error(&format!("unknown tool: {name}")));
    };

    (entry.handler)(shared, arguments).await
}

/// A boundary refusal naming what was wrong.
pub(crate) fn params_error(message: &str) -> AppError {
    AppError::new(ErrorCode::ParamsInvalid, message)
}

/// A required, non-blank string argument.
pub(crate) fn require_str<'a>(arguments: &'a Value, key: &str) -> Result<&'a str, AppError> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| params_error(&format!("{key} is required and must not be blank")))
}

/// An optional, non-blank string argument.
pub(crate) fn optional_str(arguments: &Value, key: &str) -> Option<String> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// An optional flag with a documented default.
pub(crate) fn flag(arguments: &Value, key: &str, default: bool) -> bool {
    arguments
        .get(key)
        .and_then(Value::as_bool)
        .unwrap_or(default)
}

/// The endpoint and token a tool call connects with.
///
/// The persisted connection is the default, so an agent that was told "the app
/// is in remote mode" needs no endpoint. An explicit `remoteHost` on the call
/// wins, and the saved token is inherited only for the host it belongs to.
///
/// `isGadget` overrides a saved USB mode for one call: the saved host is kept
/// when there is one, and the loopback default is filled in otherwise, because a
/// gadget is reached over TCP even when nothing was ever saved. The flag is the
/// same one the engine reads, so no consumer has to re-read the setting.
///
/// A token is registered with the log ring before it is returned: the tool that
/// asked for it is about to spawn a process whose argument vector quotes it, and
/// a secret that reached one line cannot be un-logged.
pub(crate) fn connection(shared: &Shared, arguments: &Value) -> ResolvedConnection {
    let remote_host = optional_str(arguments, "remoteHost");
    let token = optional_str(arguments, "token");
    if let Some(token) = token.as_deref() {
        shared.deps().diagnostics.register_secret(token);
    }

    let resolved = shared
        .deps()
        .storage
        .settings()
        .get()
        .connection
        .resolve(remote_host.as_deref(), token.as_deref());
    if let Some(token) = resolved.token.as_deref() {
        shared.deps().diagnostics.register_secret(token);
    }

    if flag(arguments, "isGadget", false) && !resolved.is_gadget {
        return ResolvedConnection {
            remote_host: Some(
                resolved
                    .remote_host
                    .unwrap_or_else(|| DEFAULT_GADGET_HOST.to_owned()),
            ),
            token: resolved.token,
            is_gadget: true,
        };
    }

    resolved
}

/// The serial a call names, or `None` when a remote endpoint replaces it.
///
/// Nothing here guesses a device: a call that names neither a serial nor an
/// endpoint is refused with the two ways to fix it.
pub(crate) fn serial_argument(
    arguments: &Value,
    connection: &ResolvedConnection,
) -> Result<Option<String>, AppError> {
    match optional_str(arguments, "serial") {
        Some(serial) => Ok(Some(serial)),
        None if connection.is_remote() => Ok(None),
        None => Err(params_error(
            "serial is required unless remoteHost — or a saved remote connection — names the endpoint",
        )),
    }
}

/// The identity to report for the endpoint a call uses.
///
/// A remote endpoint has no serial, and the engine files its sessions under
/// `remote:<host>`; reporting the same string keeps a tool answer and a session
/// snapshot addressable by one key.
pub(crate) fn connection_label(serial: Option<String>, connection: &ResolvedConnection) -> String {
    serial
        .or_else(|| {
            connection.remote_host.as_deref().map(|host| {
                // The same display key the session registry files a session under,
                // so a gadget is never confused with a remote frida-server.
                if connection.is_gadget {
                    format!("gadget:{host}")
                } else {
                    format!("remote:{host}")
                }
            })
        })
        .unwrap_or_default()
}

/// An optional count, clamped into `1..=max`.
pub(crate) fn bounded(arguments: &Value, key: &str, default: u64, max: u64) -> usize {
    let requested = arguments
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or(default)
        .clamp(1, max);

    usize::try_from(requested).unwrap_or(usize::MAX)
}

/// An optional `u64` with a documented default, clamped into `0..=max`.
pub(crate) fn bounded_wait(arguments: &Value, key: &str, default: u64, max: u64) -> u64 {
    arguments
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or(default)
        .min(max)
}

/// An optional `u64` clamped into `min..=max`, defaulting when it is absent.
pub(crate) fn bounded_ranged(
    arguments: &Value,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> u64 {
    arguments
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or(default)
        .clamp(min, max)
}

/// A timeout in milliseconds, `timeoutMs` with the shared 100..=60000 bounds.
pub(crate) fn timeout_ms(arguments: &Value) -> std::time::Duration {
    std::time::Duration::from_millis(bounded_ranged(arguments, "timeoutMs", 10_000, 100, 60_000))
}

/// An optional array of strings.
pub(crate) fn string_list(arguments: &Value, key: &str) -> Result<Vec<String>, AppError> {
    let Some(value) = arguments.get(key) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = value.as_array() else {
        return Err(params_error(&format!("{key} must be an array of strings")));
    };

    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| params_error(&format!("{key} must be an array of strings")))
        })
        .collect()
}

/// An optional object of string values, `None` when the field is absent.
pub(crate) fn string_map(
    arguments: &Value,
    key: &str,
) -> Result<Option<BTreeMap<String, String>>, AppError> {
    let Some(value) = arguments.get(key) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let Some(fields) = value.as_object() else {
        return Err(params_error(&format!(
            "{key} must be an object mapping names to strings"
        )));
    };

    let mut map = BTreeMap::new();
    for (name, value) in fields {
        let Some(text) = value.as_str() else {
            return Err(params_error(&format!(
                "{key} must be an object mapping names to strings, and {name} is not a string"
            )));
        };
        map.insert(name.clone(), text.to_owned());
    }

    Ok(Some(map))
}

/// The `@frida-gui` values a call submitted, keyed by parameter name.
pub(crate) fn param_values(arguments: &Value, key: &str) -> Result<ParamValues, AppError> {
    let Some(value) = arguments.get(key) else {
        return Ok(ParamValues::new());
    };
    if value.is_null() {
        return Ok(ParamValues::new());
    }
    let Some(fields) = value.as_object() else {
        return Err(params_error(&format!(
            "{key} must be an object of parameter names"
        )));
    };

    Ok(fields
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect())
}

/// An optional regular expression, refused with the reason when it does not
/// compile.
pub(crate) fn regex_arg(
    arguments: &Value,
    key: &str,
) -> Result<Option<regex_lite::Regex>, AppError> {
    let Some(pattern) = optional_str(arguments, key) else {
        return Ok(None);
    };

    regex_lite::Regex::new(&pattern)
        .map(Some)
        .map_err(|error| params_error(&format!("{key} is not a valid regular expression: {error}")))
}

/// `attach` or `spawn`.
pub(crate) fn inject_mode(arguments: &Value, key: &str) -> Result<InjectMode, AppError> {
    match require_str(arguments, key)? {
        "attach" => Ok(InjectMode::Attach),
        "spawn" => Ok(InjectMode::Spawn),
        other => Err(params_error(&format!(
            "{key} must be \"attach\" or \"spawn\", not \"{other}\""
        ))),
    }
}

/// `pid`, `package`, or `name`.
pub(crate) fn target_kind(arguments: &Value, key: &str) -> Result<TargetKind, AppError> {
    match require_str(arguments, key)? {
        "pid" => Ok(TargetKind::Pid),
        "package" => Ok(TargetKind::Package),
        "name" => Ok(TargetKind::Name),
        other => Err(params_error(&format!(
            "{key} must be \"pid\", \"package\", or \"name\", not \"{other}\""
        ))),
    }
}

/// Serialises one core value into the structured result.
pub(crate) fn encode<T: Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or_else(
        |error| json!({"error": "the result could not be encoded", "detail": error.to_string()}),
    )
}

/// Whether `haystack` mentions `needle`, case-insensitively.
pub(crate) fn matches_query(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// A tool result that is already JSON.
pub(crate) fn ok(value: Value) -> Result<ToolOutcome, AppError> {
    Ok(ToolOutcome::ok(value))
}

/// Guarantees the boolean `ok` on a JSON object result, once.
fn with_ok(structured: Value, ok: bool) -> Value {
    let Value::Object(mut fields) = structured else {
        return structured;
    };

    fields.entry("ok".to_owned()).or_insert(Value::Bool(ok));

    Value::Object(fields)
}

/// The workbench status payload, shared with the `frida://workbench/status`
/// resource.
pub(crate) fn workbench_status(shared: &Shared) -> Value {
    settings::status_value(shared)
}

// Declared last so every child module sees the `tool_entries!` macro above.
mod device;
mod profile;
mod script;
mod session;
mod session_logs;
mod settings;
