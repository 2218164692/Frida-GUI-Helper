//! Contract tests for the run-profile commands.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, wire_keys, Harness};
use crate::error::ErrorCode;

/// A complete profile, decoded from the camelCase JSON the webview sends.
fn profile(name: &str) -> crate::core::storage::ProfileSaveRequest {
    decode(json!({
        "id": "",
        "name": name,
        "deviceSerial": "R58M1234AB",
        "packageName": "com.example.app",
        "target": "com.example.app",
        "mode": "spawn",
        "targetKind": "package",
        "scriptName": "hook",
        "scriptSource": "Java.perform(function () {});",
        "scriptID": "",
        "variables": {"pkg": "com.example.app"},
        "serverPath": "",
    }))
}

#[test]
fn a_profile_round_trips_and_reports_every_camel_case_field() {
    let harness = Harness::new();

    let saved = profile_save(harness.state(), profile("Daily run")).expect("the profile is saved");
    let encoded = serde_json::to_value(&saved).expect("the profile serialises");

    assert_eq!(
        wire_keys(&encoded),
        [
            "createdAt",
            "deviceSerial",
            "extraArgs",
            "id",
            "lastRunAt",
            "mode",
            "name",
            "packageName",
            "scriptID",
            "scriptName",
            "scriptSource",
            "serverPath",
            "target",
            "targetKind",
            "updatedAt",
            "variables"
        ]
    );
    assert_eq!(field(&encoded, "name"), &json!("Daily run"));

    let fetched = profile_get(harness.state(), decode(json!({"id": saved.id})))
        .expect("the profile is readable");
    assert_eq!(fetched, saved);

    assert_eq!(
        profile_list(harness.state())
            .expect("listing never fails")
            .len(),
        1
    );
    assert!(
        profile_last(harness.state())
            .expect("last never fails")
            .is_none(),
        "nothing has run yet"
    );

    let marked = profile_mark_run(harness.state(), decode(json!({"id": saved.id})))
        .expect("a run is recorded");
    assert!(!marked.last_run_at.is_empty());
    assert_eq!(
        profile_last(harness.state())
            .expect("last never fails")
            .map(|profile| profile.id),
        Some(saved.id.clone())
    );

    profile_delete(harness.state(), decode(json!({"id": saved.id})))
        .expect("the profile is deleted");
    assert!(profile_list(harness.state())
        .expect("listing never fails")
        .is_empty());
}

#[test]
fn an_unknown_profile_is_a_classified_failure() {
    let harness = Harness::new();

    let error = profile_get(harness.state(), decode(json!({"id": "profile-missing"})))
        .expect_err("unknown ids cannot be read");

    assert_eq!(error.code, ErrorCode::Internal);
    assert!(
        error.message.contains("profile-missing"),
        "{}",
        error.message
    );
}

#[test]
fn a_blank_id_or_name_is_refused_at_the_boundary() {
    let harness = Harness::new();

    for error in [
        profile_get(harness.state(), decode(json!({"id": "  "}))).expect_err("blank id"),
        profile_delete(harness.state(), decode(json!({"id": "  "}))).expect_err("blank id"),
        profile_mark_run(harness.state(), decode(json!({"id": "  "}))).expect_err("blank id"),
        profile_save(harness.state(), profile("  ")).expect_err("blank name"),
    ] {
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
    }

    assert!(profile_list(harness.state())
        .expect("listing never fails")
        .is_empty());
}
