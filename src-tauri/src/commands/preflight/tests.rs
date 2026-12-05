//! Contract tests for the pre-flight commands.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, run, wire_keys, Harness};
use crate::core::adb::test_support::Reply;
use crate::error::ErrorCode;

const SERIAL: &str = "R58M1234AB";

#[test]
fn a_preflight_run_reports_every_check_without_changing_the_device() {
    let harness = Harness::new();
    harness.executor.reply(
        "devices -l",
        Reply::ok(format!("List of devices attached\n{SERIAL} device\n")),
    );

    let report = run(preflight_run(
        harness.state(),
        decode(json!({
            "serial": SERIAL,
            "mode": "attach",
            "target": {"kind": "package", "value": "com.example.app"},
        })),
    ))
    .expect("a run always produces a report");
    let encoded = serde_json::to_value(&report).expect("the report serialises");

    assert_eq!(
        wire_keys(&encoded),
        [
            "abi",
            "checkedAt",
            "checks",
            "cliVersion",
            "deviceSerial",
            "ready",
            "serverPath",
            "serverVersion",
            "targetAvailable",
            "warnings"
        ]
    );
    assert_eq!(field(&encoded, "deviceSerial"), &json!(SERIAL));

    let checks = field(&encoded, "checks").as_array().expect("checks array");
    assert_eq!(checks.len(), 7, "all seven checks are reported");
    assert_eq!(
        wire_keys(&checks[0]),
        ["action", "id", "label", "message", "status"]
    );
    assert_eq!(field(&checks[0], "id"), &json!("device"));
    assert_eq!(
        field(&checks[0], "status"),
        &json!("pass"),
        "the device answered"
    );

    assert!(
        !harness.executor.saw("server /data/local/tmp/frida-server"),
        "a run never pushes or starts anything"
    );
}

#[test]
fn a_blank_serial_or_target_kind_is_refused_at_the_boundary() {
    let harness = Harness::new();

    let error = run(preflight_run(
        harness.state(),
        decode(json!({"serial": "  "})),
    ))
    .expect_err("a serial is required");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    let error = run(preflight_run(
        harness.state(),
        decode(json!({
            "serial": SERIAL,
            "target": {"kind": "thread", "value": "main"},
        })),
    ))
    .expect_err("the engine defines three target kinds");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);
}

#[test]
fn an_unknown_check_id_is_refused_before_the_device_is_touched() {
    let harness = Harness::new();

    let error = run(preflight_repair(
        harness.state(),
        decode(json!({
            "checkId": "network",
            "context": {"serial": SERIAL},
        })),
    ))
    .expect_err("there are seven checks, and this is not one");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert!(harness.executor.calls().is_empty());
}

#[test]
fn a_repair_of_a_check_that_needs_no_device_change_reruns_and_reports() {
    let harness = Harness::new();
    harness.executor.reply(
        "devices -l",
        Reply::ok(format!(
            "List of devices attached
{SERIAL} device
"
        )),
    );

    let report = run(preflight_repair(
        harness.state(),
        decode(json!({
            "checkId": "root",
            "context": {"serial": SERIAL, "mode": "attach"},
        })),
    ))
    .expect("a repair always answers with a fresh report");
    let encoded = serde_json::to_value(&report).expect("the report serialises");

    assert_eq!(field(&encoded, "deviceSerial"), &json!(SERIAL));
    assert_eq!(
        field(&encoded, "checks").as_array().map(Vec::len),
        Some(7),
        "the repair re-ran the whole suite"
    );
    assert!(
        !harness.executor.saw("push"),
        "a check that needs a human never pushes anything: {:?}",
        harness.executor.calls()
    );
}

#[test]
fn a_remote_run_names_the_endpoint_instead_of_a_device_and_spawns_nothing() {
    let harness = Harness::new();

    let report = run(preflight_run(
        harness.state(),
        decode(json!({"remoteHost": "127.0.0.1:7891", "token": "s3cret"})),
    ))
    .expect("a remote run always produces a report");
    let encoded = serde_json::to_value(&report).expect("the report serialises");

    assert_eq!(
        field(&encoded, "deviceSerial"),
        &json!("remote:127.0.0.1:7891"),
        "a remote report is filed under its endpoint, not an empty device"
    );
    let checks = field(&encoded, "checks").as_array().expect("checks array");
    assert_eq!(checks.len(), 7, "the same seven checks are reported");
    assert_eq!(field(&checks[0], "id"), &json!("device"));
    assert_eq!(field(&checks[0], "status"), &json!("pass"));
    assert!(
        field(&checks[0], "message")
            .as_str()
            .is_some_and(|message| message.contains("127.0.0.1:7891")),
        "the device check names the endpoint: {}",
        field(&checks[0], "message")
    );

    assert!(
        harness.executor.calls().is_empty(),
        "a remote run has no adb channel to probe: {:?}",
        harness.executor.calls()
    );
    assert!(
        harness
            .state()
            .logs()
            .secrets()
            .iter()
            .any(|secret| secret == "s3cret"),
        "the token is registered before the run"
    );
}

#[test]
fn a_remote_repair_reports_afresh_without_touching_a_device() {
    let harness = Harness::new();

    let report = run(preflight_repair(
        harness.state(),
        decode(json!({
            "checkId": "device",
            "context": {"remoteHost": "127.0.0.1:7891", "token": "s3cret"},
        })),
    ))
    .expect("repairing a remote context re-runs the report");
    let encoded = serde_json::to_value(&report).expect("the report serialises");

    assert_eq!(
        field(&encoded, "deviceSerial"),
        &json!("remote:127.0.0.1:7891")
    );
    assert_eq!(
        field(&encoded, "checks").as_array().map(Vec::len),
        Some(7),
        "the repair answers with the whole report"
    );
    assert!(
        harness.executor.calls().is_empty(),
        "a remote repair pushes nothing: {:?}",
        harness.executor.calls()
    );
}
