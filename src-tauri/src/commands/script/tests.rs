//! Contract tests for the script schema and the local script library.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, wire_keys, Harness};
use crate::error::ErrorCode;

/// A script with one required parameter, as `@frida-gui` declares it.
const PARAMETERISED: &str = "/* @frida-gui {\"name\":\"Demo\",\"parameters\":[{\"name\":\"pkg\",\"type\":\"string\",\"required\":true}]} */\nattach({{pkg}});";

#[test]
fn script_parse_returns_the_declared_schema_in_camel_case() {
    let schema = script_parse(decode(json!({"source": PARAMETERISED})))
        .expect("the metadata block is valid")
        .expect("a schema is declared");
    let encoded = serde_json::to_value(&schema).expect("the schema serialises");

    assert_eq!(wire_keys(&encoded), ["description", "name", "parameters"]);
    let parameter = &field(&encoded, "parameters")[0];
    assert_eq!(
        wire_keys(parameter),
        ["hasDefault", "label", "name", "required", "type"]
    );
    assert_eq!(field(parameter, "type"), &json!("string"));
    assert_eq!(field(parameter, "required"), &json!(true));
}

#[test]
fn a_legacy_script_has_no_schema_and_no_error() {
    let schema = script_parse(decode(json!({"source": "Java.perform(function () {});"})))
        .expect("a legacy script is not an error");

    assert!(schema.is_none());
}

#[test]
fn a_blank_source_is_refused_at_the_boundary() {
    let error =
        script_parse(decode(json!({"source": "   "}))).expect_err("there is nothing to parse");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
}

#[test]
fn a_saved_script_round_trips_through_the_library() {
    let harness = Harness::new();

    let saved = script_local_save(
        harness.state(),
        decode(json!({
            "name": "hook",
            "description": "demo",
            "tags": ["one"],
            "favorite": true,
            "source": "Java.perform(function () {});",
            "origin": "local",
        })),
    )
    .expect("the script is saved");
    let encoded = serde_json::to_value(&saved).expect("the script serialises");

    assert_eq!(
        wire_keys(&encoded),
        [
            "createdAt",
            "description",
            "favorite",
            "id",
            "lastUsedAt",
            "name",
            "origin",
            "source",
            "tags",
            "updatedAt"
        ]
    );

    let listed = script_local_list(harness.state()).expect("listing never fails");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, saved.id);

    script_local_record_run(harness.state(), decode(json!({"id": saved.id})))
        .expect("a run is recorded");
    assert!(!script_local_list(harness.state()).expect("listed")[0]
        .last_used_at
        .is_empty());

    script_local_delete(harness.state(), decode(json!({"id": saved.id})))
        .expect("the script is deleted");
    assert!(script_local_list(harness.state())
        .expect("listed")
        .is_empty());
}

#[test]
fn saving_without_a_source_or_a_name_is_refused_before_storage_is_written() {
    let harness = Harness::new();

    for payload in [
        json!({"name": "hook", "source": ""}),
        json!({"name": "  ", "source": "x"}),
    ] {
        let error = script_local_save(harness.state(), decode(payload))
            .expect_err("the record is incomplete");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
    }

    assert!(script_local_list(harness.state())
        .expect("listed")
        .is_empty());
}

#[test]
fn script_import_reads_the_picked_file_and_reports_its_size() {
    let harness = Harness::new();
    let path = harness
        .platform
        .write_file("picked/hook.js", "Java.perform(function () {});");
    let path = path.to_string_lossy().into_owned();

    let imported = script_import(harness.state(), decode(json!({"path": path})))
        .expect("the file is readable");
    let encoded = serde_json::to_value(&imported).expect("the import serialises");

    assert_eq!(
        wire_keys(&encoded),
        ["name", "origin", "sizeBytes", "source"]
    );
    assert_eq!(field(&encoded, "name"), &json!("hook.js"));
    assert_eq!(field(&encoded, "origin"), &json!("imported"));
    assert_eq!(
        field(&encoded, "sizeBytes"),
        &json!("Java.perform(function () {});".len())
    );
    assert!(
        script_local_list(harness.state())
            .expect("listed")
            .is_empty(),
        "importing does not save"
    );
}

#[test]
fn script_import_refuses_a_directory_and_a_blank_path() {
    let harness = Harness::new();
    let directory = harness.platform.write_file("picked/keep.txt", "x");
    let directory = directory.parent().expect("a parent").to_path_buf();

    let error = script_import(
        harness.state(),
        decode(json!({"path": directory.to_string_lossy()})),
    )
    .expect_err("a directory holds no script");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    let error = script_import(harness.state(), decode(json!({"path": "   "})))
        .expect_err("a blank path names nothing");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);
}

#[test]
fn script_hub_list_returns_the_curated_catalog_in_order() {
    let listed = script_hub_list().expect("the hub is embedded data");

    assert_eq!(listed.len(), 16);
    assert_eq!(listed[0].id, "connection-probe", "catalog order is stable");
    assert!(
        listed.iter().all(|template| template.parameter_count <= 6),
        "a template form stays small enough to fill in: six toggles is the ceiling"
    );

    let with_schema = listed
        .iter()
        .filter(|template| template.parameter_count > 0)
        .count();
    assert!(
        with_schema >= 6,
        "the hub must exercise the @frida-gui form, not only raw scripts"
    );

    let encoded = serde_json::to_value(&listed[1]).expect("a template serialises");
    assert_eq!(
        wire_keys(&encoded),
        [
            "apiGeneration",
            "category",
            "description",
            "id",
            "name",
            "parameterCount",
            "safetyNotes",
            "safetyTier",
            "source",
            "tags"
        ]
    );
}
