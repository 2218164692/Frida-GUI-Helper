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

use std::time::{Duration, SystemTime};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::core::script_params::ParamValues;
use crate::events::{LogLevel, LogStream, SessionState};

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
    pub serial: String,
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
            mode,
            target_kind,
            target: target.into(),
            script_name: String::new(),
            script_source: script_source.into(),
            values: ParamValues::new(),
        }
    }
}

/// One session as the workbench sees it.
///
/// Absent optional values are omitted from the wire rather than sent as `null`:
/// a session that is still running has no `endedAt`, `exitReason`, `exitCode`, or
/// `error`, and a null would claim otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    /// Stable identity.
    pub session_id: SessionId,
    /// Device the session targets.
    pub serial: String,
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
    /// Lines currently retained for this session.
    pub log_count: usize,
}

impl SessionInfo {
    /// The snapshot published the moment the child was spawned.
    pub(super) fn running(id: &SessionId, request: &StartRequest) -> Self {
        Self {
            session_id: id.clone(),
            serial: request.serial.clone(),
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
            log_count: 0,
        }
    }
}

/// One retained line of session output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
