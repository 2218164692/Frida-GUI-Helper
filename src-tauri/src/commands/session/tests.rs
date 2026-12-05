//! Contract tests for the session commands.
//!
//! The engine itself is covered by `core/frida/tests.rs`; these cases prove the
//! IPC seam: a typed request becomes a session, the id comes back, and an unknown
//! id is a classified failure rather than a silent success.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, run, wire_keys, Harness};
use crate::core::frida::TargetKind;
use crate::error::ErrorCode;

/// The serial every fixture device answers to.
const SERIAL: &str = "R58M1234AB";

/// A stub CLI: it answers `--version` so the resolver keeps a binding, and prints
/// one line otherwise, so a session starts, logs, and finishes without a device.
#[cfg(windows)]
const STUB_CLI: &str = "@echo off\r\n\
if \"%~1\"==\"--version\" goto version\r\n\
echo helper stdout\r\n\
exit /b 0\r\n\
:version\r\n\
echo 17.16.4\r\n\
exit /b 0\r\n";

#[cfg(unix)]
const STUB_CLI: &str = "#!/bin/sh\n\
if [ \"$1\" = \"--version\" ]; then echo 17.16.4; exit 0; fi\n\
echo helper stdout\n\
exit 0\n";

/// A complete request, decoded from the camelCase JSON the webview sends.
fn start_request() -> dto::SessionStartRequest {
    decode(json!({
        "serial": SERIAL,
        "mode": "attach",
        "targetKind": "name",
        "target": "demo",
        "scriptName": "hook",
        "scriptSource": "Java.perform(function () {});",
        "values": {},
    }))
}

#[test]
fn session_start_returns_the_published_session_and_the_list_finds_it() {
    let harness = Harness::with_frida_stub(STUB_CLI);

    let info = run(session_start(harness.state(), start_request()))
        .expect("the stub CLI starts a session");
    let encoded = serde_json::to_value(&info).expect("the session serialises");

    assert!(!info.session_id.as_str().is_empty());
    assert_eq!(info.serial, SERIAL);
    assert_eq!(info.target, "demo");
    assert_eq!(
        field(&encoded, "sessionId"),
        &json!(info.session_id.as_str())
    );
    assert_eq!(field(&encoded, "scriptName"), &json!("hook"));
    assert_eq!(
        wire_keys(&encoded),
        [
            "durationMs",
            "logCount",
            "mode",
            "runner",
            "scriptName",
            "serial",
            "sessionId",
            "startedAt",
            "state",
            "target",
            "targetKind"
        ],
        "a running session omits the fields it does not have"
    );

    let listed = session_list(harness.state()).expect("listing never fails");
    assert!(listed
        .iter()
        .any(|session| session.session_id == info.session_id));

    let stopped = run(session_stop(
        harness.state(),
        decode(json!({"sessionId": info.session_id.as_str()})),
    ))
    .expect("stopping a finished session is idempotent");
    assert_eq!(stopped.session_id, info.session_id);
}

#[test]
fn session_logs_returns_the_retained_lines_of_a_known_session() {
    let harness = Harness::with_frida_stub(STUB_CLI);
    let info = run(session_start(harness.state(), start_request())).expect("a session starts");

    // Wait for the teardown before reading history: the engine publishes the
    // finished state only after both stream readers have drained, so the line the
    // stub printed is retained by the time this returns.
    run(session_stop(
        harness.state(),
        decode(json!({"sessionId": info.session_id.as_str()})),
    ))
    .expect("the session can be stopped");

    let entries = session_logs(
        harness.state(),
        decode(json!({"sessionId": info.session_id.as_str(), "afterSeq": null})),
    )
    .expect("the session is known");

    assert!(
        !entries.is_empty(),
        "the stub printed a line, so history has one"
    );
    for entry in &entries {
        assert_eq!(entry.session_id, info.session_id);
        assert!(!entry.message.is_empty());
        let encoded = serde_json::to_value(entry).expect("the entry serialises");
        assert_eq!(
            wire_keys(&encoded),
            [
                "level",
                "message",
                "sequence",
                "sessionId",
                "stream",
                "timestamp"
            ]
        );
    }
}

#[test]
fn session_restart_reruns_the_original_request_under_a_new_identity() {
    let harness = Harness::with_frida_stub(STUB_CLI);
    let first = run(session_start(harness.state(), start_request())).expect("a session starts");

    let restarted = run(session_restart(
        harness.state(),
        decode(json!({"sessionId": first.session_id.as_str()})),
    ))
    .expect("a finished session can be re-injected");

    assert_ne!(
        restarted.session_id, first.session_id,
        "a restart is a new process, so it gets its own identity"
    );
    assert_eq!(restarted.serial, first.serial);
    assert_eq!(restarted.target, first.target);
    assert_eq!(restarted.script_name, first.script_name);
    assert_eq!(
        session_list(harness.state())
            .expect("listing never fails")
            .len(),
        2,
        "both the original and the restart stay in history"
    );
}

#[test]
fn an_unknown_session_id_is_a_classified_failure() {
    let harness = Harness::with_frida_stub(STUB_CLI);

    let error = run(session_stop(
        harness.state(),
        decode(json!({"sessionId": "s-does-not-exist"})),
    ))
    .expect_err("unknown ids cannot be stopped");
    assert_eq!(error.code, ErrorCode::SessionNotFound);
    assert!(
        error.message.contains("s-does-not-exist"),
        "{}",
        error.message
    );

    let error = session_logs(
        harness.state(),
        decode(json!({"sessionId": "s-does-not-exist"})),
    )
    .expect_err("unknown ids have no history");
    assert_eq!(error.code, ErrorCode::SessionNotFound);
}

#[test]
fn a_blank_id_or_missing_script_is_refused_at_the_boundary() {
    let harness = Harness::with_frida_stub(STUB_CLI);

    let error = run(session_stop(
        harness.state(),
        decode(json!({"sessionId": "   "})),
    ))
    .expect_err("a blank id names nothing");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    let mut request = start_request();
    request.script_source = "  ".to_owned();
    let error = run(session_start(harness.state(), request)).expect_err("a script is required");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    let mut request = start_request();
    request.target = String::new();
    let error = run(session_start(harness.state(), request)).expect_err("a target is required");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    assert!(
        session_list(harness.state())
            .expect("listing never fails")
            .is_empty(),
        "a refused request never creates a session"
    );
}

/// A stub CLI that prints its first two arguments, so the transport flag a
/// remote session is built with is observable without echoing the token.
#[cfg(windows)]
const TRANSPORT_STUB: &str = "@echo off\r\n\
if \"%~1\"==\"--version\" goto version\r\n\
echo %1 %2\r\n\
exit /b 0\r\n\
:version\r\n\
echo 17.16.4\r\n\
exit /b 0\r\n";

#[cfg(unix)]
const TRANSPORT_STUB: &str = "#!/bin/sh\n\
if [ \"$1\" = \"--version\" ]; then echo 17.16.4; exit 0; fi\n\
echo \"$1 $2\"\n\
exit 0\n";

#[test]
fn a_remote_session_needs_no_serial_and_keeps_the_token_secret() {
    let harness = Harness::with_frida_stub(TRANSPORT_STUB);

    let info = run(session_start(
        harness.state(),
        decode(json!({
            "remoteHost": "127.0.0.1:7891",
            "token": "s3cret",
            "mode": "attach",
            "targetKind": "name",
            "target": "demo",
            "scriptSource": "console.log('hi');",
        })),
    ))
    .expect("the stub CLI starts a remote session");

    assert_eq!(
        info.serial, "remote:127.0.0.1:7891",
        "a remote session is filed under its endpoint, not an empty device"
    );
    assert!(
        harness
            .state()
            .logs()
            .secrets()
            .iter()
            .any(|secret| secret == "s3cret"),
        "the token is registered as a secret before the process exists"
    );

    // The teardown publishes the finished state only after both readers drained,
    // so the line the stub printed is retained by the time this returns.
    run(session_stop(
        harness.state(),
        decode(json!({"sessionId": info.session_id.as_str()})),
    ))
    .expect("the session can be stopped");

    let entries = session_logs(
        harness.state(),
        decode(json!({"sessionId": info.session_id.as_str()})),
    )
    .expect("the remote session is known");

    assert!(
        entries
            .iter()
            .any(|entry| entry.message.contains("-H 127.0.0.1:7891")),
        "the CLI was asked for the endpoint: {:?}",
        entries
            .iter()
            .map(|entry| &entry.message)
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_gadget_session_names_no_serial_and_defaults_the_gadget_process() {
    let harness = Harness::with_frida_stub(TRANSPORT_STUB);

    let info = run(session_start(
        harness.state(),
        decode(json!({
            "isGadget": true,
            "mode": "attach",
            "targetKind": "name",
            "target": "  ",
            "scriptSource": "console.log('hi');",
        })),
    ))
    .expect("the stub CLI starts a gadget session");

    assert_eq!(
        info.serial, "gadget:127.0.0.1:27042",
        "a gadget session is filed under its endpoint, not an empty device"
    );
    assert_eq!(
        info.target, "Gadget",
        "the one gadget process is the default"
    );
    assert_eq!(info.target_kind, TargetKind::Name);

    run(session_stop(
        harness.state(),
        decode(json!({"sessionId": info.session_id.as_str()})),
    ))
    .expect("the session can be stopped");

    let entries = session_logs(
        harness.state(),
        decode(json!({"sessionId": info.session_id.as_str()})),
    )
    .expect("the gadget session is known");
    assert!(
        entries
            .iter()
            .any(|entry| entry.message.contains("-H 127.0.0.1:27042")),
        "the CLI was asked for the gadget endpoint: {:?}",
        entries
            .iter()
            .map(|entry| &entry.message)
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_gadget_session_refuses_spawn_with_an_attach_recovery() {
    let harness = Harness::with_frida_stub(TRANSPORT_STUB);

    let error = run(session_start(
        harness.state(),
        decode(json!({
            "isGadget": true,
            "mode": "spawn",
            "targetKind": "name",
            "target": "Gadget",
            "scriptSource": "console.log('hi');",
        })),
    ))
    .expect_err("a gadget already lives inside the running app");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert!(
        error.message.contains("spawn"),
        "the refusal explains why: {}",
        error.message
    );
    assert_eq!(
        error.recovery.map(|action| action.kind),
        Some(crate::error::RecoveryKind::AttachInstead),
        "the recovery points at attach, not at a restart"
    );
    assert!(
        session_list(harness.state())
            .expect("listing never fails")
            .is_empty(),
        "a refused request never creates a session"
    );
}
