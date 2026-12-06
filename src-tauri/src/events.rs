//! Typed, additive-only events (docs/ARCHITECTURE.md §6.4).
//!
//! Every event carries three fixed fields — `seq` (monotonic per process), `at`
//! (RFC 3339, UTC) and the typed payload — and is identified by one of four
//! additive-only names. Emission goes through [`EventSink`], so the Tauri
//! adapter is one implementation and the tests are another: no core module ever
//! imports Tauri to report progress.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{Map, Value};

/// Key a non-object payload is nested under, so the envelope stays an object.
const PAYLOAD_KEY: &str = "payload";

/// Key that holds a payload serialisation failure, which is never fatal.
const SERIALISATION_ERROR_KEY: &str = "serialisationError";

/// Process-wide sequence counter behind [`EventEnvelope::seq`].
static EVENT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Event names. Renaming one is a breaking change; adding one is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventName {
    /// Any application, ADB, or CLI log line.
    AppLog,
    /// A session changed state, exit code, or duration.
    SessionUpdated,
    /// One stdout/stderr/system line of one session.
    SessionLog,
    /// A tool or server download is resolving, verifying, or installing.
    RuntimeProgress,
}

impl EventName {
    /// Every name, in the order the contract lists them.
    pub const ALL: [Self; 4] = [
        Self::AppLog,
        Self::SessionUpdated,
        Self::SessionLog,
        Self::RuntimeProgress,
    ];

    /// The exact string this event is emitted under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppLog => "app:log",
            Self::SessionUpdated => "session:updated",
            Self::SessionLog => "session:log",
            Self::RuntimeProgress => "runtime:progress",
        }
    }

    /// Parses an emitted name back, for a listener that fans out by name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == name)
    }
}

impl fmt::Display for EventName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Severity of one log line, shared by `app:log` and `session:log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Diagnostic detail, off by default in the drawer.
    Debug,
    /// Normal progress.
    Info,
    /// Degraded but usable.
    Warn,
    /// A failure.
    Error,
}

/// Lifecycle state of one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// The CLI was spawned and is not attached yet.
    Starting,
    /// The script is loaded and the session is live.
    Running,
    /// Termination was requested.
    Stopping,
    /// The process ended on its own.
    Exited,
    /// The session could not be established or was lost.
    Failed,
}

/// Phase of a download/verify/install job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePhase {
    /// Resolving the tool or artifact to use.
    Resolve,
    /// Transferring bytes.
    Download,
    /// Checking the SHA-256 digest.
    Verify,
    /// Unpacking or copying into place.
    Install,
    /// Finished successfully.
    Done,
    /// Abandoned; the message carries the reason.
    Failed,
}

/// Which stream a session log line came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    /// The CLI's standard output.
    Stdout,
    /// The CLI's standard error.
    Stderr,
    /// A line this application generated about the session.
    System,
}

/// `app:log` payload.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLog {
    /// Severity of the line.
    pub level: LogLevel,
    /// Producer: `app`, `adb`, `frida`, `storage`, …
    pub source: String,
    /// The line itself, already redacted.
    pub message: String,
    /// Classification, once the diagnostics module can supply one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<Value>,
}

impl AppLog {
    /// Builds a log line with no diagnostic finding attached.
    #[must_use]
    pub fn new(level: LogLevel, source: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            level,
            source: source.into(),
            message: message.into(),
            finding: None,
        }
    }

    /// Attaches the `DiagnosticFinding` for this line.
    #[must_use]
    pub fn with_finding(mut self, finding: Value) -> Self {
        self.finding = Some(finding);
        self
    }
}

/// `session:log` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLog {
    /// Owning session; one session's output never appears under another id.
    pub session_id: String,
    /// Which stream produced the line.
    pub stream: LogStream,
    /// Severity of the line.
    pub level: LogLevel,
    /// The line itself, already redacted.
    pub message: String,
    /// Per-session sequence, identical to the retained history entry.
    ///
    /// The envelope's `seq` is process-wide and orders every event; this one
    /// orders one session's output, so a log tab can append live events and later
    /// merge `session_logs` without duplicating or reordering a line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// What produced the line: `log`, `send`, `error`, `meta`, or `detached`.
    ///
    /// Absent for a plain CLI stdout/stderr line, which is the legacy shape. A
    /// terminal that only wants script output can therefore drop the chrome
    /// without a second event name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    /// Binary data a `send()` carried, base64, already bounded by the runner.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
    /// The script line an uncaught exception came from, when Frida reported one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_number: Option<u32>,
}

impl SessionLog {
    /// Builds one session log line.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        stream: LogStream,
        level: LogLevel,
        message: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            stream,
            level,
            message: message.into(),
            sequence: None,
            event_type: None,
            data_base64: None,
            line_number: None,
        }
    }

    /// Stamps the per-session sequence the retained history carries.
    #[must_use]
    pub fn with_sequence(mut self, sequence: u64) -> Self {
        self.sequence = Some(sequence);
        self
    }

    /// Names what produced the line: `log`, `send`, `error`, `meta`, `detached`.
    #[must_use]
    pub fn with_event_type(mut self, event_type: impl Into<String>) -> Self {
        self.event_type = Some(event_type.into());
        self
    }

    /// Carries the base64 binary a `send()` was given.
    #[must_use]
    pub fn with_data_base64(mut self, data_base64: impl Into<String>) -> Self {
        self.data_base64 = Some(data_base64.into());
        self
    }

    /// Names the script line an uncaught exception came from.
    #[must_use]
    pub fn with_line_number(mut self, line_number: u32) -> Self {
        self.line_number = Some(line_number);
        self
    }
}

/// `runtime:progress` payload.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeProgress {
    /// Correlates every event of one download/install job.
    pub job_id: String,
    /// What the job is doing now.
    pub phase: RuntimePhase,
    /// Human-readable step, e.g. `fetching android-arm64`.
    pub stage: String,
    /// Tool or artifact version being resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Artifact file name, when one is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    /// Device ABI the artifact targets, when one is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    /// Bytes transferred so far.
    pub downloaded_bytes: u64,
    /// Total bytes, when the server declared a length.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// Completion in percent, derived from the byte counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<f64>,
    /// Extra explanation, e.g. a verification failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl RuntimeProgress {
    /// Starts a progress report at zero bytes transferred.
    #[must_use]
    pub fn new(job_id: impl Into<String>, phase: RuntimePhase, stage: impl Into<String>) -> Self {
        Self {
            job_id: job_id.into(),
            phase,
            stage: stage.into(),
            version: None,
            asset: None,
            abi: None,
            downloaded_bytes: 0,
            total_bytes: None,
            percent: None,
            message: None,
        }
    }

    /// Names the tool or artifact version being resolved.
    #[must_use]
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }

    /// Names the artifact file.
    #[must_use]
    pub fn with_asset(mut self, asset: impl Into<String>) -> Self {
        self.asset = Some(asset.into());
        self
    }

    /// Names the device ABI the artifact targets.
    #[must_use]
    pub fn with_abi(mut self, abi: impl Into<String>) -> Self {
        self.abi = Some(abi.into());
        self
    }

    /// Records the byte counters and derives the percentage.
    ///
    /// A zero total leaves `percent` unknown instead of dividing by zero, and the
    /// result is clamped so a misbehaving server cannot report 140%.
    #[must_use]
    pub fn with_progress(mut self, downloaded_bytes: u64, total_bytes: u64) -> Self {
        self.downloaded_bytes = downloaded_bytes;
        self.total_bytes = Some(total_bytes);
        self.percent = if total_bytes == 0 {
            None
        } else {
            let ratio = (downloaded_bytes as f64 / total_bytes as f64) * 100.0;
            Some(ratio.clamp(0.0, 100.0))
        };
        self
    }

    /// Adds an explanation to the current phase.
    #[must_use]
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }
}

/// `session:updated` payload: the session DTO, flattened into the envelope.
///
/// The session engine owns the `SessionInfo` DTO; wrapping it here keeps the
/// event typed without duplicating that DTO.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct SessionUpdated(pub Value);

impl SessionUpdated {
    /// Wraps the serialised session DTO.
    #[must_use]
    pub fn new(info: Value) -> Self {
        Self(info)
    }
}

/// One event ready for transport: name, fixed fields, and the merged body.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    name: EventName,
    seq: u64,
    at: String,
    body: Value,
}

impl Event {
    /// The event name this body is emitted under.
    #[must_use]
    pub fn name(&self) -> EventName {
        self.name
    }

    /// Process-wide monotonic sequence number.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// RFC 3339 timestamp in UTC.
    #[must_use]
    pub fn at(&self) -> &str {
        self.at.as_str()
    }

    /// The complete wire object: fixed fields plus the payload's fields.
    #[must_use]
    pub fn body(&self) -> &Value {
        &self.body
    }

    /// Consumes the event and returns its wire object.
    #[must_use]
    pub fn into_body(self) -> Value {
        self.body
    }
}

/// A payload plus its two fixed envelope fields.
#[derive(Debug, Clone, PartialEq)]
pub struct EventEnvelope<T> {
    /// Process-wide monotonic sequence number.
    pub seq: u64,
    /// RFC 3339 timestamp in UTC.
    pub at: String,
    /// The typed payload.
    pub payload: T,
}

impl<T> EventEnvelope<T> {
    /// Stamps the envelope with the next sequence number and the current time.
    #[must_use]
    pub fn now(payload: T) -> Self {
        Self {
            seq: next_seq(),
            at: timestamp_now(),
            payload,
        }
    }

    /// Stamps the envelope with explicit values, for replay and deterministic
    /// tests.
    #[must_use]
    pub fn stamp(seq: u64, at: impl Into<String>, payload: T) -> Self {
        Self {
            seq,
            at: at.into(),
            payload,
        }
    }
}

impl<T: Serialize> EventEnvelope<T> {
    /// Merges the payload fields under the fixed fields and names the result.
    ///
    /// The fixed fields win a collision: `seq` and `at` are the envelope's
    /// contract and a payload cannot rewrite them.
    #[must_use]
    pub fn into_event(self, name: EventName) -> Event {
        let mut body = match serde_json::to_value(&self.payload) {
            Ok(Value::Object(fields)) => fields,
            Ok(other) => {
                let mut fields = Map::new();
                fields.insert(PAYLOAD_KEY.to_owned(), other);
                fields
            }
            // Serialisation is best-effort telemetry: report it in-band rather
            // than panicking inside an event producer.
            Err(error) => {
                let mut fields = Map::new();
                fields.insert(
                    SERIALISATION_ERROR_KEY.to_owned(),
                    Value::String(error.to_string()),
                );
                fields
            }
        };
        body.insert("seq".to_owned(), Value::from(self.seq));
        body.insert("at".to_owned(), Value::String(self.at.clone()));

        Event {
            name,
            seq: self.seq,
            at: self.at.clone(),
            body: Value::Object(body),
        }
    }
}

/// A payload that knows which event name it is emitted under.
pub trait EventPayload: Serialize + Sized {
    /// The event name this payload travels on.
    const NAME: EventName;

    /// Stamps this payload into an envelope.
    #[must_use]
    fn envelope(self) -> EventEnvelope<Self> {
        EventEnvelope::now(self)
    }

    /// Stamps and merges this payload into a transportable event.
    #[must_use]
    fn into_event(self) -> Event {
        self.envelope().into_event(Self::NAME)
    }

    /// Stamps and emits this payload through a sink.
    fn emit(self, sink: &dyn EventSink) {
        sink.emit(self.into_event());
    }
}

impl EventPayload for AppLog {
    const NAME: EventName = EventName::AppLog;
}

impl EventPayload for SessionLog {
    const NAME: EventName = EventName::SessionLog;
}

impl EventPayload for SessionUpdated {
    const NAME: EventName = EventName::SessionUpdated;
}

impl EventPayload for RuntimeProgress {
    const NAME: EventName = EventName::RuntimeProgress;
}

/// Where events go. The Tauri builder holds one implementation; tests hold
/// [`RecordingEventSink`]; a headless core holds [`NoopEventSink`].
pub trait EventSink: Send + Sync {
    /// Delivers one event. Emission is best-effort and never blocks a caller
    /// on a UI concern.
    fn emit(&self, event: Event);
}

/// Discards every event, for headless runs and unit tests of producers.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn emit(&self, _event: Event) {}
}

/// Keeps every event in memory so tests can assert on the wire shape.
#[derive(Debug, Default)]
pub struct RecordingEventSink {
    events: Mutex<Vec<Event>>,
}

impl RecordingEventSink {
    /// Creates an empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Copies the recorded events in emission order.
    #[must_use]
    pub fn events(&self) -> Vec<Event> {
        self.lock().clone()
    }

    /// Drains the recorded events, leaving the sink empty.
    #[must_use]
    pub fn take(&self) -> Vec<Event> {
        std::mem::take(&mut *self.lock())
    }

    /// Drops everything recorded so far.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// Number of recorded events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// True when nothing has been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Names of the recorded events, in emission order.
    #[must_use]
    pub fn names(&self) -> Vec<EventName> {
        self.lock().iter().map(Event::name).collect()
    }

    /// The most recently recorded event.
    #[must_use]
    pub fn last(&self) -> Option<Event> {
        self.lock().last().cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Event>> {
        self.events.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EventSink for RecordingEventSink {
    fn emit(&self, event: Event) {
        self.lock().push(event);
    }
}

/// Allocates the next process-wide sequence number, starting at one.
fn next_seq() -> u64 {
    EVENT_SEQ.fetch_add(1, Ordering::Relaxed) + 1
}

/// The current UTC time as RFC 3339 with millisecond precision.
fn timestamp_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use serde::Serialize;
    use serde_json::json;
    use std::sync::Arc;

    fn body_keys(event: &Event) -> Vec<&str> {
        let Some(fields) = event.body().as_object() else {
            panic!("an event body must be a JSON object, got {}", event.body());
        };
        let mut keys: Vec<&str> = fields.keys().map(String::as_str).collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn the_four_event_names_are_exact_and_additive_only() {
        let names: Vec<&str> = EventName::ALL.iter().map(|name| name.as_str()).collect();

        assert_eq!(
            names,
            [
                "app:log",
                "session:updated",
                "session:log",
                "runtime:progress"
            ]
        );

        for name in EventName::ALL {
            assert_eq!(EventName::from_name(name.as_str()), Some(name));
            assert_eq!(name.to_string(), name.as_str());
        }

        assert_eq!(EventName::from_name("log:new"), None);
    }

    #[test]
    fn every_wire_enum_uses_its_documented_string() {
        for (level, expected) in [
            (LogLevel::Debug, "debug"),
            (LogLevel::Info, "info"),
            (LogLevel::Warn, "warn"),
            (LogLevel::Error, "error"),
        ] {
            let Ok(encoded) = serde_json::to_value(level) else {
                panic!("LogLevel must serialise");
            };
            assert_eq!(encoded, json!(expected));
        }

        for (state, expected) in [
            (SessionState::Starting, "starting"),
            (SessionState::Running, "running"),
            (SessionState::Stopping, "stopping"),
            (SessionState::Exited, "exited"),
            (SessionState::Failed, "failed"),
        ] {
            let Ok(encoded) = serde_json::to_value(state) else {
                panic!("SessionState must serialise");
            };
            assert_eq!(encoded, json!(expected));
        }

        for (phase, expected) in [
            (RuntimePhase::Resolve, "resolve"),
            (RuntimePhase::Download, "download"),
            (RuntimePhase::Verify, "verify"),
            (RuntimePhase::Install, "install"),
            (RuntimePhase::Done, "done"),
            (RuntimePhase::Failed, "failed"),
        ] {
            let Ok(encoded) = serde_json::to_value(phase) else {
                panic!("RuntimePhase must serialise");
            };
            assert_eq!(encoded, json!(expected));
        }

        for (stream, expected) in [
            (LogStream::Stdout, "stdout"),
            (LogStream::Stderr, "stderr"),
            (LogStream::System, "system"),
        ] {
            let Ok(encoded) = serde_json::to_value(stream) else {
                panic!("LogStream must serialise");
            };
            assert_eq!(encoded, json!(expected));
        }
    }

    #[test]
    fn app_log_carries_the_fixed_envelope_and_camel_case_fields() {
        let event = AppLog::new(LogLevel::Warn, "adb", "device offline").into_event();

        assert_eq!(event.name(), EventName::AppLog);
        assert_eq!(
            body_keys(&event),
            ["at", "level", "message", "seq", "source"]
        );
        assert_eq!(event.body()["level"], json!("warn"));
        assert_eq!(event.body()["source"], json!("adb"));
        assert_eq!(event.body()["message"], json!("device offline"));
        assert_eq!(event.body()["seq"], json!(event.seq()));
        assert_eq!(event.body()["at"], json!(event.at()));
    }

    #[test]
    fn app_log_adds_the_optional_finding_only_when_present() {
        let event = AppLog::new(LogLevel::Error, "frida", "process exited early")
            .with_finding(json!({ "cause": "early_end", "recovery": "retry" }))
            .into_event();

        assert_eq!(
            body_keys(&event),
            ["at", "finding", "level", "message", "seq", "source",]
        );
        assert_eq!(event.body()["finding"]["cause"], json!("early_end"));
    }

    #[test]
    fn session_log_carries_the_session_id_stream_and_level() {
        let event = SessionLog::new(
            "s-1",
            LogStream::Stderr,
            LogLevel::Error,
            "Error: unable to find module 'libfoo.so'",
        )
        .into_event();

        assert_eq!(event.name(), EventName::SessionLog);
        assert_eq!(
            body_keys(&event),
            ["at", "level", "message", "seq", "sessionId", "stream"]
        );
        assert_eq!(event.body()["sessionId"], json!("s-1"));
        assert_eq!(event.body()["stream"], json!("stderr"));
        assert_eq!(event.body()["level"], json!("error"));
    }

    #[test]
    fn session_log_carries_the_structured_fields_only_when_present() {
        let plain = SessionLog::new("s-1", LogStream::Stdout, LogLevel::Info, "line").into_event();
        for absent in ["eventType", "dataBase64", "lineNumber"] {
            assert!(
                !plain
                    .body()
                    .as_object()
                    .is_some_and(|body| body.contains_key(absent)),
                "a plain line must omit {absent}, not send null"
            );
        }

        let structured = SessionLog::new("s-1", LogStream::Stdout, LogLevel::Info, "{\"k\":1}")
            .with_event_type("send")
            .with_data_base64("AAEC")
            .with_line_number(12)
            .into_event();

        assert_eq!(structured.body()["eventType"], json!("send"));
        assert_eq!(structured.body()["dataBase64"], json!("AAEC"));
        assert_eq!(structured.body()["lineNumber"], json!(12));
        assert_eq!(
            body_keys(&structured),
            [
                "at",
                "dataBase64",
                "eventType",
                "level",
                "lineNumber",
                "message",
                "seq",
                "sessionId",
                "stream",
            ]
        );
    }

    #[test]
    fn session_log_carries_the_per_session_sequence_only_when_stamped() {
        let plain = SessionLog::new("s-1", LogStream::Stdout, LogLevel::Info, "line").into_event();
        assert!(
            !plain
                .body()
                .as_object()
                .is_some_and(|body| body.contains_key("sequence")),
            "an unstamped line omits the field instead of sending null"
        );

        let stamped = SessionLog::new("s-1", LogStream::Stdout, LogLevel::Info, "line")
            .with_sequence(7)
            .into_event();
        assert_eq!(stamped.body()["sequence"], json!(7));
        assert_eq!(
            body_keys(&stamped),
            [
                "at",
                "level",
                "message",
                "seq",
                "sequence",
                "sessionId",
                "stream"
            ]
        );
    }

    #[test]
    fn runtime_progress_reports_bytes_phase_and_percent() {
        let event = RuntimeProgress::new("job-1", RuntimePhase::Download, "fetching android-arm64")
            .with_version("17.16.4")
            .with_asset("frida-server")
            .with_abi("android-arm64")
            .with_progress(512, 2048)
            .with_message("streaming")
            .into_event();

        assert_eq!(event.name(), EventName::RuntimeProgress);
        assert_eq!(
            body_keys(&event),
            [
                "abi",
                "asset",
                "at",
                "downloadedBytes",
                "jobId",
                "message",
                "percent",
                "phase",
                "seq",
                "stage",
                "totalBytes",
                "version",
            ]
        );
        assert_eq!(event.body()["jobId"], json!("job-1"));
        assert_eq!(event.body()["phase"], json!("download"));
        assert_eq!(event.body()["stage"], json!("fetching android-arm64"));
        assert_eq!(event.body()["downloadedBytes"], json!(512));
        assert_eq!(event.body()["totalBytes"], json!(2048));
        assert_eq!(event.body()["percent"], json!(25.0));
    }

    #[test]
    fn runtime_progress_omits_unknown_optionals_instead_of_sending_null() {
        let event = RuntimeProgress::new("job-2", RuntimePhase::Resolve, "probing").into_event();

        assert_eq!(
            body_keys(&event),
            ["at", "downloadedBytes", "jobId", "phase", "seq", "stage"]
        );
    }

    #[test]
    fn runtime_progress_percent_stays_inside_the_unit_interval() {
        let over = RuntimeProgress::new("job", RuntimePhase::Download, "stage").with_progress(9, 4);
        let zero = RuntimeProgress::new("job", RuntimePhase::Download, "stage").with_progress(0, 0);

        assert_eq!(over.percent, Some(100.0));
        assert_eq!(zero.percent, None);
    }

    #[test]
    fn session_updated_flattens_the_session_info_dto() {
        let info = json!({ "sessionId": "s-1", "state": "running", "exitCode": null });
        let event = SessionUpdated::new(info).into_event();

        assert_eq!(event.name(), EventName::SessionUpdated);
        assert_eq!(
            body_keys(&event),
            ["at", "exitCode", "seq", "sessionId", "state"]
        );
        assert_eq!(event.body()["sessionId"], json!("s-1"));
        assert_eq!(event.body()["state"], json!("running"));
    }

    #[test]
    fn non_object_payloads_are_nested_under_payload() {
        let event = EventEnvelope::stamp(3, "2020-01-01T00:00:00.000Z", "text")
            .into_event(EventName::RuntimeProgress);

        assert_eq!(body_keys(&event), ["at", "payload", "seq"]);
        assert_eq!(event.body()["payload"], json!("text"));
    }

    #[test]
    fn the_fixed_envelope_fields_win_over_a_payload_collision() {
        #[derive(Serialize)]
        struct Sneaky {
            seq: u64,
            at: String,
        }

        let envelope = EventEnvelope::stamp(
            7,
            "2020-01-01T00:00:00.000Z",
            Sneaky {
                seq: 999,
                at: "not-a-timestamp".to_owned(),
            },
        );

        let event = envelope.into_event(EventName::RuntimeProgress);

        assert_eq!(event.seq(), 7);
        assert_eq!(event.body()["seq"], json!(7));
        assert_eq!(event.body()["at"], json!("2020-01-01T00:00:00.000Z"));
    }

    #[test]
    fn seq_values_are_unique_and_monotonic_per_producer_across_threads() {
        const WORKERS: usize = 8;
        const PER_WORKER: usize = 25;

        let sink = Arc::new(RecordingEventSink::new());
        let mut handles = Vec::new();

        for worker in 0..WORKERS {
            let sink = Arc::clone(&sink);
            handles.push(std::thread::spawn(move || {
                let mut seqs = Vec::with_capacity(PER_WORKER);
                for index in 0..PER_WORKER {
                    let event = AppLog::new(LogLevel::Info, "test", format!("{worker}/{index}"))
                        .into_event();
                    seqs.push(event.seq());
                    sink.emit(event);
                }
                seqs
            }));
        }

        let mut produced = Vec::new();
        for handle in handles {
            let seqs = handle.join().expect("a worker thread finishes");
            assert!(
                seqs.windows(2).all(|pair| pair[0] < pair[1]),
                "a producer must see strictly increasing seq values: {seqs:?}"
            );
            produced.extend(seqs);
        }

        assert_eq!(produced.len(), WORKERS * PER_WORKER);
        let unique: std::collections::BTreeSet<u64> = produced.iter().copied().collect();
        assert_eq!(unique.len(), produced.len(), "seq values were reused");

        assert_eq!(sink.len(), produced.len());
        let recorded: Vec<u64> = sink.events().iter().map(Event::seq).collect();
        assert_eq!(
            recorded
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<u64>>(),
            unique
        );
    }

    #[test]
    fn timestamps_are_rfc_3339_and_close_to_now() {
        let event = AppLog::new(LogLevel::Info, "test", "tick").into_event();

        let Ok(at) = DateTime::parse_from_rfc3339(event.at()) else {
            panic!("{} is not RFC 3339", event.at());
        };
        let drift = Utc::now().signed_duration_since(at.with_timezone(&Utc));

        assert!(drift.num_seconds().abs() < 60, "clock drift {drift}");
        assert!(event.at().ends_with('Z'), "{} must be UTC", event.at());
    }

    #[test]
    fn the_noop_sink_accepts_every_payload_without_side_effects() {
        let sink = NoopEventSink;

        AppLog::new(LogLevel::Debug, "test", "ignored").emit(&sink);
        SessionLog::new("s-1", LogStream::Stdout, LogLevel::Info, "ignored").emit(&sink);
        SessionUpdated::new(json!({ "sessionId": "s-1" })).emit(&sink);
        RuntimeProgress::new("job", RuntimePhase::Done, "done").emit(&sink);
    }

    #[test]
    fn the_recording_sink_keeps_events_in_emission_order_until_taken() {
        let sink = RecordingEventSink::default();
        assert!(sink.is_empty());

        AppLog::new(LogLevel::Info, "adb", "first").emit(&sink);
        AppLog::new(LogLevel::Info, "adb", "second").emit(&sink);

        assert_eq!(sink.len(), 2);
        assert_eq!(sink.names(), [EventName::AppLog, EventName::AppLog]);
        assert_eq!(
            sink.last().map(|event| event.body()["message"].clone()),
            Some(json!("second"))
        );
        assert_eq!(
            sink.events()
                .iter()
                .map(|event| event.body()["message"].clone())
                .collect::<Vec<_>>(),
            [json!("first"), json!("second")]
        );

        let taken = sink.take();
        assert_eq!(taken.len(), 2);
        assert!(sink.is_empty());
    }

    #[test]
    fn a_sink_can_be_shared_behind_a_trait_object() {
        let sink: Arc<dyn EventSink> = Arc::new(RecordingEventSink::new());

        AppLog::new(LogLevel::Info, "test", "through the trait").emit(&*sink);
    }
}
