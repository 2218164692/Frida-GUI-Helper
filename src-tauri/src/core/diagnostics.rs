//! `diagnostics` — evidence, recovery, and the redacted bundle
//! (docs/ARCHITECTURE.md §4.7).
//!
//! Three surfaces, one redaction rule:
//!
//! - [`classify`] turns Frida/ADB failure text into a cause plus a recovery
//!   action, so the drawer shows "the spawn timed out — attach instead" rather
//!   than a stack trace.
//! - [`LogBuffer`] is the bounded application log: every line is redacted and
//!   classified before it is stored or emitted as `app:log`, so the terminal,
//!   the IPC boundary, and the bundle all show the same scrubbed text.
//! - [`Diagnostics::bundle`] writes the support archive: `report.json`,
//!   `logs.txt`, `frida-server.log`, `logcat-frida.txt`, and `README.txt`, each
//!   redacted, each size-capped, with the raw environment block and any script
//!   source deliberately absent.
//!
//! The invariant that makes all three safe: **nothing leaves this module
//! unredacted**. A caller never has to remember to scrub, and a bundle never
//! carries a serial, a home directory, a credential, or a user's script.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::{SecondsFormat, Utc};
use serde::Serialize;

use crate::error::AppError;
use crate::events::{AppLog, EventPayload, EventSink, LogLevel};
use crate::platform::Platform;

mod bundle;
mod classify;
mod redact;
#[cfg(test)]
mod tests;

pub use bundle::{BundleOutcome, BundleRequest, DeviceReport, ENTRIES};
pub use classify::{classify, DiagnosticCode, DiagnosticFinding};
pub use redact::{
    redact, Redaction, DEVICE_SERIAL_LABEL, LOCAL_PATH_LABEL, TEMP_LABEL, TOKEN_LABEL, USER_LABEL,
};

/// Default number of retained application log lines.
///
/// Four thousand, not two: a failed injection mirrors up to fifty session lines
/// per session into this ring, so a workbench with a dozen sessions would
/// otherwise evict the application's own history to make room for them.
pub const DEFAULT_MAX_ENTRIES: usize = 4_000;
/// Default byte budget of the application log: two mebibytes, matching the line
/// budget the same way the session ring matches its own.
pub const DEFAULT_MAX_BYTES: usize = 2 * 1_024 * 1_024;

/// Budgets of the application log.
///
/// Every field has a production default; tests shrink them so eviction is
/// observable without writing thousands of lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogLimits {
    /// Lines retained. The newest line is always kept.
    pub max_entries: usize,
    /// Bytes of message text retained.
    pub max_bytes: usize,
}

impl Default for LogLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

/// One retained application log line.
///
/// `message` is already redacted; `finding` is set when the line matched a
/// diagnostic rule, so a log tab can render the recovery bar from history and
/// not only from a live event.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    /// Monotonic across the buffer's lifetime, starting at one.
    pub seq: u64,
    /// RFC 3339, millisecond precision, UTC.
    pub timestamp: String,
    /// Severity the line is recorded under.
    pub level: LogLevel,
    /// Producer: `app`, `adb`, `frida`, `storage`, …
    pub source: String,
    /// The line, already redacted.
    pub message: String,
    /// Cause and recovery, when the line matched a rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<DiagnosticFinding>,
}

/// The bounded, redacting application log.
///
/// The ring keeps the newest line even when it alone exceeds the budget: the
/// line that explains a failure must never be the one evicted. Sequence numbers
/// keep increasing across [`LogBuffer::clear`], so a UI that asks for everything
/// after the last sequence it saw cannot miss a line that arrives after a clear.
pub struct LogBuffer {
    limits: LogLimits,
    sink: Arc<dyn EventSink>,
    state: Mutex<LogState>,
}

impl fmt::Debug for LogBuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LogBuffer")
            .field("limits", &self.limits)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct LogState {
    entries: VecDeque<LogEntry>,
    bytes: usize,
    next_seq: u64,
    secrets: Vec<String>,
}

impl LogBuffer {
    /// Creates a buffer with the production budgets and no known secrets.
    #[must_use]
    pub fn new(sink: Arc<dyn EventSink>) -> Self {
        Self::with_limits(LogLimits::default(), sink)
    }

    /// Creates a buffer with explicit budgets.
    #[must_use]
    pub fn with_limits(limits: LogLimits, sink: Arc<dyn EventSink>) -> Self {
        Self {
            limits,
            sink,
            state: Mutex::new(LogState {
                entries: VecDeque::new(),
                bytes: 0,
                next_seq: 0,
                secrets: Vec::new(),
            }),
        }
    }

    /// Replaces the values every future line is scrubbed against.
    pub fn set_secrets<I, S>(&self, secrets: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut state = lock(&self.state);
        state.secrets = secrets.into_iter().map(Into::into).collect();
    }

    /// Adds one value to the scrub list.
    pub fn register_secret(&self, secret: impl Into<String>) {
        let secret = secret.into();
        if secret.trim().is_empty() {
            return;
        }

        let mut state = lock(&self.state);
        if !state.secrets.contains(&secret) {
            state.secrets.push(secret);
        }
    }

    /// A copy of the values future lines are scrubbed against.
    #[must_use]
    pub fn secrets(&self) -> Vec<String> {
        lock(&self.state).secrets.clone()
    }

    /// Redacts, classifies, stores, and emits one line.
    ///
    /// Emission happens after the lock is released, so a slow sink cannot
    /// serialise producers, and it always carries the stored text — one
    /// redaction, one classification, one sequence number per line.
    pub fn push(&self, level: LogLevel, source: &str, message: &str) -> LogEntry {
        let entry = {
            let mut state = lock(&self.state);

            let redaction = redact(message, &state.secrets);
            state.next_seq += 1;

            let entry = LogEntry {
                seq: state.next_seq,
                timestamp: timestamp_now(),
                level,
                source: source.to_owned(),
                finding: classify(source, &redaction.text),
                message: redaction.text,
            };

            state.bytes += entry.message.len();
            state.entries.push_back(entry.clone());

            while state.entries.len() > 1
                && (state.entries.len() > self.limits.max_entries
                    || state.bytes > self.limits.max_bytes)
            {
                if let Some(evicted) = state.entries.pop_front() {
                    state.bytes = state.bytes.saturating_sub(evicted.message.len());
                }
            }

            entry
        };

        self.emit(&entry);
        entry
    }

    fn emit(&self, entry: &LogEntry) {
        let mut payload = AppLog::new(entry.level, entry.source.clone(), entry.message.clone());
        if let Some(finding) = &entry.finding {
            if let Ok(value) = serde_json::to_value(finding) {
                payload = payload.with_finding(value);
            }
        }
        payload.emit(self.sink.as_ref());
    }

    /// Retained entries in sequence order, optionally only those after `after`.
    #[must_use]
    pub fn entries(&self, after: Option<u64>) -> Vec<LogEntry> {
        let state = lock(&self.state);
        state
            .entries
            .iter()
            .filter(|entry| after.map_or(true, |after| entry.seq > after))
            .cloned()
            .collect()
    }

    /// Drops every retained line. Sequence numbers keep increasing.
    pub fn clear(&self) {
        let mut state = lock(&self.state);
        state.entries.clear();
        state.bytes = 0;
    }

    /// How many lines are retained right now.
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.state).entries.len()
    }

    /// Whether no line is retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The diagnostics service: one log ring, one bundle writer.
///
/// Owns the platform seam so the bundle can scrub the per-user directories it
/// did not have to be told about, and so the archive is written with owner-only
/// permissions.
pub struct Diagnostics {
    platform: Arc<dyn Platform>,
    logs: Arc<LogBuffer>,
}

impl fmt::Debug for Diagnostics {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Diagnostics")
            .field("logs", &self.logs)
            .finish_non_exhaustive()
    }
}

impl Diagnostics {
    /// Creates the service and registers the host directories it will scrub.
    #[must_use]
    pub fn new(platform: Arc<dyn Platform>, sink: Arc<dyn EventSink>) -> Self {
        Self::with_logs(platform, Arc::new(LogBuffer::new(sink)))
    }

    /// Adopts a buffer the caller already shares.
    ///
    /// The Tauri shell needs one ring for three readers: the modules that write
    /// lines, the `app:log` bridge that routes them here, and `log_list`. Sharing
    /// the `Arc` keeps that one ring, one redaction pass, and one sequence space.
    #[must_use]
    pub fn with_logs(platform: Arc<dyn Platform>, logs: Arc<LogBuffer>) -> Self {
        logs.set_secrets(base_secrets(platform.as_ref()));

        Self { platform, logs }
    }

    /// The bounded application log.
    #[must_use]
    pub fn logs(&self) -> &LogBuffer {
        self.logs.as_ref()
    }

    /// Registers one more value — the active serial, a chosen tool path — that
    /// every future log line and bundle must not leak.
    pub fn register_secret(&self, secret: impl Into<String>) {
        self.logs.register_secret(secret);
    }

    /// Redacts `text` with everything this service knows.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        redact(text, &self.logs.secrets()).text
    }

    /// Writes the support archive the user exports.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`](crate::error::ErrorCode::ParamsInvalid) when
    /// the destination has no file name, and
    /// [`ErrorCode::StorageIo`](crate::error::ErrorCode::StorageIo) when the
    /// archive cannot be written.
    pub fn bundle(&self, request: BundleRequest) -> Result<BundleOutcome, AppError> {
        let logs = bundle::format_logs(&self.logs.entries(None));
        bundle::write(
            self.platform.as_ref(),
            &request,
            &logs,
            &self.logs.secrets(),
        )
    }
}

/// The directories and executables every line and bundle is scrubbed against.
///
/// Best effort: a platform that cannot report one of them simply contributes
/// nothing, and the pattern layer still catches a home directory or a temp path.
fn base_secrets(platform: &dyn Platform) -> Vec<String> {
    let mut secrets = Vec::new();

    for directory in [
        platform.home_dir(),
        platform.config_dir(),
        platform.cache_dir(),
        platform.temp_dir(),
    ]
    .into_iter()
    .filter_map(Result::ok)
    {
        secrets.push(directory.to_string_lossy().into_owned());
    }

    if let Ok(cwd) = std::env::current_dir() {
        secrets.push(cwd.to_string_lossy().into_owned());
    }
    if let Ok(executable) = std::env::current_exe() {
        if let Some(directory) = executable.parent() {
            secrets.push(directory.to_string_lossy().into_owned());
        }
    }

    secrets
}

/// RFC 3339 in UTC with millisecond precision, as every event field requires.
fn timestamp_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
