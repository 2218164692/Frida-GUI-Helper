//! The two Tauri adapters: the event bridge and the shutdown hook.
//!
//! Core modules emit through [`EventSink`] and know nothing about the webview
//! (docs/ARCHITECTURE.md §6.4). This module is the only place that turns a sink
//! into `AppHandle::emit`, so the parts that must not import Tauri — every
//! `core/*` module and every `commands/*` module — stay importable from a
//! headless test.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tauri::{AppHandle, Emitter, Runtime};

use crate::core::diagnostics::LogBuffer;
use crate::core::frida::Frida;
use crate::core::mcp::McpServer;
use crate::events::{Event, EventName, EventSink, LogLevel};

/// How long a closing window waits for the sessions to confirm their teardown.
///
/// The deadline is short on purpose: a shutdown that hangs is worse than a
/// session that is killed and reported as cancelled.
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Forwards every event to the webview under its contract name.
///
/// The payload is the merged envelope — the fixed `seq`/`at` fields plus the
/// payload's own fields — so a listener reads one object per event and never has
/// to unwrap a nested body (docs/ARCHITECTURE.md §6.4).
pub struct TauriEventSink<R: Runtime> {
    app: AppHandle<R>,
}

impl<R: Runtime> TauriEventSink<R> {
    /// Wraps the handle every event is emitted through.
    #[must_use]
    pub fn new(app: AppHandle<R>) -> Self {
        Self { app }
    }
}

impl<R: Runtime> EventSink for TauriEventSink<R> {
    fn emit(&self, event: Event) {
        // Best effort: a closed window or a torn-down webview is not a failure a
        // producer can act on, and an event is never a correctness guarantee.
        let _ = self.app.emit(event.name().as_str(), event.into_body());
    }
}

/// Routes `app:log` through the shared [`LogBuffer`] and everything else straight
/// to the webview.
///
/// A module that reports a log line does not redact it and does not classify it:
/// that is one job, owned by the buffer, so a serial number or a home directory
/// cannot reach the terminal through a path that forgot. The buffer re-emits the
/// stored text, which is why `log_list` and the live event always agree.
pub struct LogBridge {
    logs: Arc<LogBuffer>,
    emit: Arc<dyn EventSink>,
}

impl LogBridge {
    /// Builds the bridge over the ring the shell shares with `log_list`.
    #[must_use]
    pub fn new(logs: Arc<LogBuffer>, emit: Arc<dyn EventSink>) -> Self {
        Self { logs, emit }
    }
}

impl EventSink for LogBridge {
    fn emit(&self, event: Event) {
        if event.name() == EventName::AppLog {
            if let Some((level, source, message)) = app_line(event.body()) {
                self.logs.push(level, source, message);
                return;
            }
        }

        self.emit.emit(event);
    }
}

/// Reads the three fields an `app:log` payload must carry.
///
/// A malformed one is forwarded untouched instead of being dropped: losing a
/// line is worse than showing it unredacted to the terminal it was written for.
fn app_line(body: &Value) -> Option<(LogLevel, &str, &str)> {
    let level = log_level(body.get("level")?.as_str()?)?;
    let source = body.get("source")?.as_str()?;
    let message = body.get("message")?.as_str()?;

    Some((level, source, message))
}

fn log_level(name: &str) -> Option<LogLevel> {
    match name {
        "debug" => Some(LogLevel::Debug),
        "info" => Some(LogLevel::Info),
        "warn" => Some(LogLevel::Warn),
        "error" => Some(LogLevel::Error),
        _ => None,
    }
}

/// Stops every live session and the built-in MCP listener when the window closes.
///
/// Both `CloseRequested` and `ExitRequested` fire on a normal quit, and a second
/// teardown would spend the deadline twice for nothing.
pub struct ShutdownHook {
    frida: Arc<Frida>,
    /// The listener, when the shell wired one in. `None` keeps the hook usable by
    /// a test that only owns a session engine.
    mcp: Option<Arc<McpServer>>,
    deadline: Duration,
    done: AtomicBool,
}

impl ShutdownHook {
    /// Builds the hook for the session engine the shell owns.
    #[must_use]
    pub fn new(frida: Arc<Frida>) -> Self {
        Self {
            frida,
            mcp: None,
            deadline: SHUTDOWN_DEADLINE,
            done: AtomicBool::new(false),
        }
    }

    /// Also stops the built-in MCP listener, so a closing window releases its port.
    #[must_use]
    pub fn with_mcp(mut self, mcp: Arc<McpServer>) -> Self {
        self.mcp = Some(mcp);
        self
    }

    /// Shrinks the teardown deadline, so a test never waits five seconds.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Whether the teardown already ran.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }

    /// Stops and reaps every session, returning how many were stopped.
    ///
    /// Idempotent: the second call reports zero. Temp scripts are removed by the
    /// engine whether or not the deadline was met. The MCP listener is closed
    /// first and without waiting: it holds no state worth a deadline, and the
    /// sessions are what the budget is for.
    pub fn run(&self) -> usize {
        if self.done.swap(true, Ordering::SeqCst) {
            return 0;
        }

        if let Some(mcp) = &self.mcp {
            mcp.stop_blocking();
        }

        tauri::async_runtime::block_on(self.frida.stop_all_and_wait(self.deadline))
    }
}

#[cfg(test)]
mod tests;
