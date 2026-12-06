//! The session DTOs and their wire contract (docs/ARCHITECTURE.md §4.4, §6.4).
//!
//! These are the values the workbench renders and the `session:updated` event
//! carries, so the wire shape is part of the IPC contract: camelCase fields,
//! `snake_case` enum strings, and absent optionals omitted rather than sent as
//! `null`, because a running session genuinely has no end time.
//!
//! [`SessionId`] is a newtype on purpose. Every log line, event, and temp file is
//! keyed by it, and a bare `String` makes it possible to file one session's
//! output under a neighbouring id with a mistyped field that still compiles.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::script_params::ParamValues;
use crate::events::{LogLevel, LogStream, SessionState};

/// Cap on one session log file until a caller asks for another.
pub const DEFAULT_MAX_LOG_FILE_BYTES: u64 = 50 * 1024 * 1024;

/// How a session targets the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectMode {
    /// Attach to something already running.
    Attach,
    /// Spawn the target and inject before its entry point runs.
    Spawn,
}

/// What kind of thing [`StartRequest::target`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// A numeric process id, attach only.
    Pid,
    /// A package name, which resolves to the app's main process.
    Package,
    /// A process name, matched by the CLI.
    Name,
}

/// Why a session's process is no longer running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitReason {
    /// A caller asked to stop it.
    Stopped,
    /// The shutdown deadline passed before the process confirmed its exit.
    Cancelled,
    /// The CLI exited zero on its own.
    Completed,
    /// The CLI exited non-zero.
    Failed,
}

/// Stable identity of one session.
///
/// A newtype, not a bare `String`: the registry, the log ring, and every event
/// key on it, so output can never be filed under a neighbouring session by a
/// mistyped field. It serialises as the plain string the frontend expects.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SessionId(String);

impl SessionId {
    /// Allocates the next identity for this process.
    pub(super) fn generate(order: u64) -> Self {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or_default();

        Self(format!("s-{nanos:x}-{order:x}"))
    }

    /// The identifier as the wire and the UI see it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for SessionId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for SessionId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Everything one injection needs.
///
/// The value is the *original* request: `restart` re-runs exactly this, so a
/// re-injection cannot drift from what the user submitted.
#[derive(Debug, Clone, PartialEq)]
pub struct StartRequest {
    /// Device serial; never empty, never implicit.
    ///
    /// A remote session has no USB serial: [`super::args::normalize`] fills this
    /// with `remote:<host>` so the display and grouping key is never blank.
    pub serial: String,
    /// Remote `frida-server` endpoint (`host:port`), when the session is remote.
    ///
    /// Present means "connect over the network": the CLI receives `-H <host>`
    /// instead of `-D <serial>`, and the bridge asks Frida's device manager for
    /// a remote device.
    pub remote_host: Option<String>,
    /// Bearer token the remote server requires.
    ///
    /// A secret: it travels to the CLI and the owner-only bridge config, and it
    /// is never part of a [`SessionInfo`], a log line, or a diagnostic bundle.
    pub token: Option<String>,
    /// Attach or spawn.
    pub mode: InjectMode,
    /// What `target` names.
    pub target_kind: TargetKind,
    /// Pid, package, or process name.
    pub target: String,
    /// Script name for display; `custom-script` when blank.
    pub script_name: String,
    /// Script source, including any `@frida-gui` metadata block.
    pub script_source: String,
    /// Values for the metadata block's parameters.
    pub values: ParamValues,
    /// Identity of the workbook script this session came from, when it has one.
    ///
    /// The library is a separate store, so this is a display key rather than a
    /// foreign key: a session whose script was deleted afterwards still starts.
    pub script_id: Option<String>,
    /// Extra Frida CLI flags the caller asked for.
    ///
    /// In CLI mode they are appended to the argument vector verbatim. A flag
    /// only the CLI understands also forces CLI mode, because the structured
    /// runner has no equivalent for it.
    pub extra_args: Vec<String>,
    /// Extra environment variables for the spawned process.
    ///
    /// Applied on top of the UTF-8 variables the engine always sets, so a caller
    /// can override them deliberately but never silently loses them.
    pub env: BTreeMap<String, String>,
    /// Whether the endpoint is a `frida-gadget` embedded in the app.
    ///
    /// A gadget needs no `adb`, no root, and no `frida-server` binary, and it
    /// cannot spawn: the process it lives in is already running. `false` keeps
    /// every existing request on the `frida-server` path unchanged.
    pub is_gadget: bool,
    /// Where this session's output is also written, when it is written at all.
    ///
    /// A path that names a `.log` file is opened exactly as given. Anything else
    /// names the directory the engine creates the session's own file in, named by
    /// [`super::session_log_filename`] — which is the shape the settings panel
    /// sends, because only the engine knows the session id that filename carries.
    pub log_file: Option<PathBuf>,
    /// Cap on [`StartRequest::log_file`], in bytes; [`DEFAULT_MAX_LOG_FILE_BYTES`]
    /// unless the user configured another size.
    pub max_log_file_bytes: u64,
}

impl StartRequest {
    /// A request with no `@frida-gui` values, for the common legacy script.
    #[must_use]
    pub fn new(
        serial: impl Into<String>,
        mode: InjectMode,
        target_kind: TargetKind,
        target: impl Into<String>,
        script_source: impl Into<String>,
    ) -> Self {
        Self {
            serial: serial.into(),
            remote_host: None,
            token: None,
            mode,
            target_kind,
            target: target.into(),
            script_name: String::new(),
            script_source: script_source.into(),
            values: ParamValues::new(),
            script_id: None,
            extra_args: Vec::new(),
            env: BTreeMap::new(),
            is_gadget: false,
            log_file: None,
            max_log_file_bytes: DEFAULT_MAX_LOG_FILE_BYTES,
        }
    }
}

/// One session as the workbench sees it.
///
/// Absent optional values are omitted from the wire rather than sent as `null`:
/// a session that is still running has no `endedAt`, `exitReason`, `exitCode`, or
/// `error`, and a null would claim otherwise.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    /// Stable identity.
    pub session_id: SessionId,
    /// Device the session targets: a serial, or `remote:<host>` for a remote one.
    pub serial: String,
    /// Remote `frida-server` endpoint, when the session connects over the network.
    ///
    /// Absent for a USB session. The token never appears here: a DTO reaches the
    /// webview, an exported bundle, and every log an observer mirrors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_host: Option<String>,
    /// Attach or spawn.
    pub mode: InjectMode,
    /// What the target names.
    pub target_kind: TargetKind,
    /// Pid, package, or process name.
    pub target: String,
    /// Script name for the tab.
    pub script_name: String,
    /// Lifecycle state.
    pub state: SessionState,
    /// RFC 3339, millisecond precision, UTC.
    pub started_at: String,
    /// RFC 3339, set once the session ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// Wall-clock lifetime in milliseconds; at least one once it ran.
    pub duration_ms: u64,
    /// How it ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_reason: Option<ExitReason>,
    /// The CLI's exit code, `-1` when a signal killed it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// User-facing explanation for a failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Target process id, once one is known.
    ///
    /// A pid target carries it immediately; a package or name target learns it
    /// from the runner's `ready` frame, which is what turns "attached to a
    /// package" into a number the user can correlate with `ps`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// The workbook script this session was started from, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_id: Option<String>,
    /// The `@frida-gui` values this session was rendered with.
    ///
    /// Kept on the session so a restart can offer the same form, and so a
    /// diagnostics bundle can reproduce what was injected.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub values: ParamValues,
    /// RFC 3339 of the last line that was not CLI chrome.
    ///
    /// A session that has not printed anything since it attached is silent, not
    /// dead; the UI uses this to tell the two apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event_at: Option<String>,
    /// Which runner owns the process: `bridge` or `cli`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    /// Crash evidence the runner collected, or that a caller attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crash_evidence: Option<Value>,
    /// Lines currently retained for this session.
    pub log_count: usize,
    /// The file this session's complete output is written to, when one is.
    ///
    /// The retained ring is bounded and a restart adds a new session, so this is
    /// what a user exports when they need every line a long run produced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_file_path: Option<String>,
}

impl SessionInfo {
    /// The snapshot published the moment the child was spawned.
    pub(super) fn running(id: &SessionId, request: &StartRequest) -> Self {
        Self {
            session_id: id.clone(),
            serial: request.serial.clone(),
            remote_host: request.remote_host.clone(),
            mode: request.mode,
            target_kind: request.target_kind,
            target: request.target.clone(),
            script_name: request.script_name.clone(),
            state: SessionState::Running,
            started_at: timestamp_now(),
            ended_at: None,
            duration_ms: 0,
            exit_reason: None,
            exit_code: None,
            error: None,
            pid: target_pid(request),
            script_id: request.script_id.clone(),
            values: request.values.clone(),
            last_event_at: None,
            runner: None,
            crash_evidence: None,
            log_count: 0,
            log_file_path: None,
        }
    }
}

/// The pid a request already names, when the target *is* a pid.
fn target_pid(request: &StartRequest) -> Option<u32> {
    if request.target_kind != TargetKind::Pid {
        return None;
    }

    request.target.trim().parse().ok()
}

/// One retained line of session output.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLogEntry {
    /// Owning session.
    pub session_id: SessionId,
    /// Monotonic within the session, starting at one.
    pub sequence: u64,
    /// RFC 3339, millisecond precision, UTC.
    pub timestamp: String,
    /// Which pipe produced it.
    pub stream: LogStream,
    /// Severity the line is recorded under.
    pub level: LogLevel,
    /// The text, already truncated and marked.
    pub message: String,
    /// What produced the entry: `log`, `send`, `error`, `meta`, or `detached`.
    ///
    /// `None` for a plain CLI stdout/stderr line, which is the legacy shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    /// The structured `send()` payload, when the entry came from one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    /// Binary data carried beside the payload, base64, bounded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
    /// Whether the line is runner chrome rather than script output.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub meta: bool,
    /// The script line an uncaught exception came from, when Frida reported one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_number: Option<u32>,
}

/// What one `session_export_logs` call wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogExportOutcome {
    /// The file that now holds the export.
    pub path: String,
    /// How many lines it carries.
    pub lines: usize,
    /// How many bytes it occupies.
    pub bytes: u64,
}

/// RFC 3339 in UTC with millisecond precision, as every event field requires.
pub(super) fn timestamp_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Milliseconds, with the "it ran, so it took time" floor v1.0.9 established.
pub(super) fn duration_ms(duration: Duration) -> u64 {
    let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);

    if duration.is_zero() {
        0
    } else {
        millis.max(1)
    }
}
