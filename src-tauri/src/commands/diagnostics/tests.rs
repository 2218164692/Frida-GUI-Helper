//! Contract tests for the diagnostics and log commands.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, run, wire_keys, Harness};
use crate::error::ErrorCode;
use crate::events::LogLevel;

#[test]
fn diagnostics_classify_names_the_cause_and_the_recovery() {
    let finding = diagnostics_classify(decode(json!({
        "source": "frida",
        "message": "Failed to spawn: unable to find process with name 'demo'",
    })))
    .expect("the line classifies")
    .expect("a rule matches");
    let encoded = serde_json::to_value(&finding).expect("the finding serialises");

    assert_eq!(
        wire_keys(&encoded),
        [
            "action",
            "code",
            "reason",
            "recoverable",
            "recovery",
            "title"
        ]
    );
    assert_eq!(field(&encoded, "code"), &json!("attach-target-missing"));
    assert!(field(&encoded, "recoverable") == &json!(true));
    assert_eq!(
        field(field(&encoded, "recovery"), "kind"),
        &json!("run_preflight")
    );
}

#[test]
fn an_unrecognised_line_classifies_as_nothing_and_a_blank_one_is_refused() {
    let finding = diagnostics_classify(decode(json!({
        "source": "app",
        "message": "everything is fine",
    })))
    .expect("an unmatched line is not an error");

    assert!(finding.is_none());

    let error = diagnostics_classify(decode(json!({"source": "frida", "message": "   "})))
        .expect_err("there is nothing to classify");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);
}

#[test]
fn a_logged_line_is_redacted_retained_and_listed() {
    let harness = Harness::new();
    let home = harness.platform.dirs().home.to_string_lossy().into_owned();

    harness
        .state()
        .logs()
        .push(LogLevel::Info, "app", &format!("loading {home}/hook.js"));

    let entries = log_list(harness.state(), decode(json!({"afterSeq": null})))
        .expect("the ring always reads");
    let encoded = serde_json::to_value(&entries).expect("entries serialise");

    assert_eq!(
        wire_keys(&encoded[0]),
        ["level", "message", "seq", "source", "timestamp"]
    );
    assert_eq!(field(&encoded[0], "level"), &json!("info"));
    assert_eq!(
        harness.emitted.names(),
        vec![crate::events::EventName::AppLog],
        "the line reached the webview through the log bridge"
    );
    assert!(
        !field(&encoded[0], "message")
            .as_str()
            .unwrap_or_default()
            .contains(&home),
        "the home directory never reaches the webview: {}",
        encoded[0]
    );

    let after = log_list(harness.state(), decode(json!({"afterSeq": entries[0].seq})))
        .expect("the ring always reads");
    assert!(after.is_empty(), "afterSeq excludes what was already seen");
}

#[test]
fn log_clear_empties_the_ring_and_keeps_sequence_numbers_increasing() {
    let harness = Harness::new();
    harness
        .state()
        .logs()
        .push(LogLevel::Warn, "adb", "device offline");
    let before = log_list(harness.state(), decode(json!({"afterSeq": null})))
        .expect("the ring always reads");

    log_clear(harness.state()).expect("clearing never fails");
    assert!(log_list(harness.state(), decode(json!({"afterSeq": null})))
        .expect("the ring always reads")
        .is_empty());

    harness
        .state()
        .logs()
        .push(LogLevel::Info, "adb", "device online");
    let after = log_list(harness.state(), decode(json!({"afterSeq": null})))
        .expect("the ring always reads");

    assert_eq!(after.len(), 1);
    assert!(
        after[0].seq > before[0].seq,
        "a sequence number is never reused"
    );
}

#[test]
fn diagnostics_bundle_writes_a_redacted_archive() {
    let harness = Harness::new();
    let destination = harness
        .platform
        .dirs()
        .temp
        .join("support-bundle")
        .to_string_lossy()
        .into_owned();

    let outcome = run(diagnostics_bundle(
        harness.state(),
        decode(json!({
            "destination": destination,
            "device": {"serial": "R58M1234AB", "abi": "arm64-v8a"},
            "serverLog": "frida-server listening",
        })),
    ))
    .expect("the archive is written");
    let encoded = serde_json::to_value(&outcome).expect("the outcome serialises");

    assert_eq!(wire_keys(&encoded), ["path", "redactions", "sizeBytes"]);
    assert!(
        outcome.path.to_string_lossy().ends_with(".zip"),
        "{:?}",
        outcome.path
    );
    assert!(outcome.path.is_file());
    assert!(outcome.size_bytes > 0);
}

#[test]
fn a_blank_bundle_destination_is_refused() {
    let harness = Harness::new();

    let error = run(diagnostics_bundle(
        harness.state(),
        decode(json!({"destination": "   "})),
    ))
    .expect_err("a destination is required");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
}
