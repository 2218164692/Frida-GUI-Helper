//! Tests for the Tauri adapters: the event bridge and the shutdown hook.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::*;
use crate::core::diagnostics::{LogBuffer, LogEntry, LogLimits};
use crate::events::{AppLog, EventEnvelope, EventPayload, RecordingEventSink};

fn bridge() -> (Arc<RecordingEventSink>, LogBridge, Arc<LogBuffer>) {
    let terminal = Arc::new(RecordingEventSink::new());
    let logs = Arc::new(LogBuffer::with_limits(
        LogLimits::default(),
        terminal.clone(),
    ));
    let bridge = LogBridge::new(logs.clone(), terminal.clone());

    (terminal, bridge, logs)
}

#[test]
fn an_app_log_is_redacted_classified_and_emitted_once() {
    let (terminal, bridge, logs) = bridge();
    logs.set_secrets(["/home/alice/frida-scripts".to_owned()]);

    AppLog::new(
        LogLevel::Error,
        "frida",
        "cannot load /home/alice/frida-scripts/hook.js",
    )
    .emit(&bridge);

    let Some(entry) = logs.entries(None).first().cloned() else {
        panic!("the line is retained");
    };
    assert_eq!(entry.source, "frida");
    assert!(!entry.message.contains("alice"), "{}", entry.message);
    assert_eq!(terminal.len(), 1, "the buffer re-emits the stored line");

    let Some(event) = terminal.last() else {
        panic!("the event reached the webview");
    };
    assert_eq!(event.name(), EventName::AppLog);
    assert_eq!(event.body()["message"], json!(entry.message));
}

#[test]
fn a_classified_line_carries_its_finding_to_the_webview() {
    let (terminal, bridge, logs) = bridge();

    AppLog::new(
        LogLevel::Error,
        "frida",
        "Failed to spawn: unable to find process with name 'demo'",
    )
    .emit(&bridge);

    let mut entries: Vec<LogEntry> = logs.entries(None);
    let entry = entries.remove(0);
    assert!(entry.finding.is_some(), "the rule table classifies it");
    assert_eq!(terminal.len(), 1);
    assert!(terminal.last().is_some_and(|event| event
        .body()
        .get("finding")
        .is_some_and(|value| !value.is_null())));
}

#[test]
fn a_session_event_is_forwarded_untouched_and_never_retained_as_a_log() {
    let (terminal, bridge, logs) = bridge();

    bridge.emit(
        EventEnvelope::stamp(
            7,
            "2024-01-01T00:00:00.000Z",
            json!({"sessionId": "s-1", "stream": "stdout", "level": "info", "message": "hi"}),
        )
        .into_event(EventName::SessionLog),
    );

    assert!(logs.is_empty());
    assert_eq!(terminal.len(), 1);
    assert_eq!(
        terminal.names(),
        vec![EventName::SessionLog],
        "the session event keeps its own name"
    );
}

#[test]
fn a_malformed_app_log_is_forwarded_instead_of_dropped() {
    let (terminal, bridge, logs) = bridge();

    bridge.emit(
        EventEnvelope::stamp(
            8,
            "2024-01-01T00:00:00.000Z",
            json!({"level": "info", "source": "app"}),
        )
        .into_event(EventName::AppLog),
    );

    assert!(logs.is_empty(), "an unredactable line is not retained");
    assert_eq!(terminal.len(), 1, "but it still reaches the terminal");
}

#[test]
fn log_levels_round_trip_through_the_bridge_contract() {
    for (name, level) in [
        ("debug", LogLevel::Debug),
        ("info", LogLevel::Info),
        ("warn", LogLevel::Warn),
        ("error", LogLevel::Error),
    ] {
        assert_eq!(log_level(name), Some(level));
    }

    assert_eq!(log_level("trace"), None);
}

/// A stub CLI that blocks until it is stopped, so a live session exists at
/// shutdown. The engine passes `-D <serial>` first, which is why the second
/// argument is the one the stub switches on — the same convention the session
/// engine's own tests use.
#[cfg(windows)]
const BLOCKING_CLI: &str = "@echo off\r\n\
if \"%~1\"==\"--version\" goto version\r\n\
if \"%~2\"==\"block\" goto block\r\n\
echo helper stdout\r\n\
exit /b 0\r\n\
:block\r\n\
ping -n 60 127.0.0.1 >nul\r\n\
exit /b 0\r\n\
:version\r\n\
echo 17.16.4\r\n\
exit /b 0\r\n";

#[cfg(unix)]
const BLOCKING_CLI: &str = "#!/bin/sh\n\
if [ \"$1\" = \"--version\" ]; then echo 17.16.4; exit 0; fi\n\
if [ \"$2\" = \"block\" ]; then sleep 60; exit 0; fi\n\
echo helper stdout\n\
exit 0\n";

#[test]
fn the_shutdown_hook_stops_a_live_session_and_runs_only_once() {
    let harness = crate::commands::test_support::Harness::with_frida_stub(BLOCKING_CLI);

    let info = crate::commands::test_support::run(crate::commands::session::session_start(
        harness.state(),
        crate::commands::dto::SessionStartRequest {
            serial: "block".to_owned(),
            remote_host: None,
            token: None,
            is_gadget: false,
            mode: crate::core::frida::InjectMode::Attach,
            target_kind: crate::core::frida::TargetKind::Name,
            target: "demo".to_owned(),
            script_name: "hook".to_owned(),
            script_source: "Java.perform(function () {});".to_owned(),
            values: crate::core::script_params::ParamValues::new(),
            script_id: None,
            extra_args: Vec::new(),
            env: std::collections::BTreeMap::new(),
        },
    ))
    .expect("the stub starts a session");

    let frida = Arc::clone(&harness.state().frida);
    let hook = ShutdownHook::new(frida.clone()).with_deadline(Duration::from_secs(2));

    assert!(!hook.is_done());
    assert_eq!(hook.run(), 1, "the running session is stopped");
    assert!(hook.is_done());

    let remaining = frida.list();
    assert_eq!(remaining.len(), 1, "history is kept");
    assert_eq!(remaining[0].session_id, info.session_id);
    assert_ne!(
        remaining[0].state,
        crate::events::SessionState::Running,
        "the session is no longer live"
    );
    assert!(
        remaining[0].ended_at.is_some(),
        "the teardown published an end time"
    );

    assert_eq!(hook.run(), 0, "the second call is a no-op");
}
