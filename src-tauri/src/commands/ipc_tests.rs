//! The IPC contract, exercised the way the webview exercises it.
//!
//! Every other suite calls a command function directly, which proves the body but
//! not the seam. These cases go through `tauri::test::get_ipc_response` with the
//! production handler registered, so the command name, the `{ request }` argument
//! key, the camelCase field names, and the `AppError` envelope are all resolved by
//! Tauri and serde exactly as they are at runtime.
//!
//! The argument key is the point: a Tauri command's parameter identifier *is* the
//! JSON key, so one command named `context` or `settings` would break a client
//! that sends `{ request }` for all of them.
//!
//! Responses are asserted on the JSON itself — not decoded into the Rust DTO —
//! because a DTO that only serialises cannot be deserialised back, and the wire
//! shape is what the mirror in `frontend/src/ipc/types.ts` describes.

use serde_json::{json, Value};

use crate::core::adb::test_support::Reply;
use crate::core::storage::Settings;
use crate::error::ErrorCode;
use crate::events::LogLevel;

use super::test_support::{field, wire_keys, Harness};

/// The serial the scripted device answers to.
const SERIAL: &str = "R58M1234AB";

#[test]
fn preflight_run_accepts_a_camel_case_request_under_the_request_key() {
    let harness = Harness::new();
    harness.executor.reply(
        "devices -l",
        Reply::ok(format!("List of devices attached\n{SERIAL} device\n")),
    );
    let ipc = harness.dispatch();

    let report: Value = ipc.invoke(
        "preflight_run",
        json!({
            "serial": SERIAL,
            "mode": "attach",
            "target": {"kind": "package", "value": "com.example.app"},
            "serverPath": "/data/local/tmp/frida-server",
        }),
    );

    assert_eq!(field(&report, "deviceSerial"), &json!(SERIAL));
    assert_eq!(
        wire_keys(&report),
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
    let checks = field(&report, "checks").as_array().expect("checks array");
    assert_eq!(checks.len(), 7);
    assert_eq!(field(&checks[0], "id"), &json!("device"));
    assert_eq!(field(&checks[0], "status"), &json!("pass"));
}

#[test]
fn settings_save_accepts_its_payload_under_the_request_key() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let saved: Settings = ipc.invoke(
        "settings_save",
        json!({
            "toolchain": {"adbOverride": null},
            "managedDir": "",
            "mirrorBaseUrl": "https://mirror.test/frida",
            "proxyUrl": "",
            "theme": "light",
            "terminalHeight": 360,
            "autoPreflightBeforeInject": true,
        }),
    );

    assert_eq!(saved.theme, crate::core::storage::Theme::Light);
    assert_eq!(saved.mirror_base_url, "https://mirror.test/frida");
    assert_eq!(saved.terminal_height, 360);
    assert!(saved.auto_preflight_before_inject);

    let round_trip: Settings = ipc.invoke("settings_get", json!({}));
    assert_eq!(round_trip, saved, "the file returns what the wire reported");
}

#[test]
fn a_unit_argument_command_needs_no_payload_at_all() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let logs: Vec<Value> = ipc.invoke("log_list", json!({}));
    assert!(logs.is_empty());

    let sessions: Vec<Value> = ipc.invoke("session_list", json!({}));
    assert!(sessions.is_empty());

    let info: Value = ipc.invoke("get_app_info", json!({}));
    assert_eq!(
        field(&info, "fridaTargetVersion"),
        &json!(crate::frida_target_version())
    );
}

#[test]
fn a_camel_case_request_produces_a_camel_case_response_on_the_wire() {
    let harness = Harness::new();
    harness
        .state()
        .logs()
        .push(LogLevel::Info, "app", "hello from the ring");
    let ipc = harness.dispatch();

    let entries: Vec<Value> = ipc.invoke("log_list", json!({"afterSeq": null}));
    assert_eq!(
        wire_keys(&entries[0]),
        ["level", "message", "seq", "source", "timestamp"]
    );
    assert_eq!(field(&entries[0], "source"), &json!("app"));
}

#[test]
fn a_command_failure_arrives_as_the_five_field_error_envelope() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let error = ipc.invoke_error("session_stop", json!({"sessionId": "s-missing"}));

    assert_eq!(
        wire_keys(&error),
        ["code", "detail", "message", "recovery", "retryable"]
    );
    assert_eq!(field(&error, "code"), &json!("session_not_found"));
    assert_eq!(field(&error, "retryable"), &json!(false));
    assert_eq!(
        field(field(&error, "recovery"), "kind"),
        &json!("retry"),
        "the recovery the code implies crosses the wire with it"
    );
}

#[test]
fn a_boundary_failure_is_reported_as_params_invalid_not_a_transport_error() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let error = ipc.invoke_error(
        "device_apps",
        json!({"serial": "   ", "includeSystem": false}),
    );

    assert_eq!(
        field(&error, "code"),
        &json!(ErrorCode::ParamsInvalid.as_str())
    );
    assert!(harness.executor.calls().is_empty(), "adb is never spawned");
}

#[test]
fn diagnostics_run_operation_dispatches_through_the_registered_handler() {
    let harness = Harness::new();
    harness.executor.reply(
        "getprop ro.product.cpu.abilist",
        Reply::ok(
            "arm64-v8a,armeabi-v7a
",
        ),
    );
    let ipc = harness.dispatch();

    let output: Value = ipc.invoke(
        "diagnostics_run_operation",
        json!({"id": "device-abi", "serial": SERIAL}),
    );

    assert_eq!(wire_keys(&output), ["id", "lines", "ok", "summary"]);
    assert_eq!(field(&output, "id"), &json!("device-abi"));
    assert_eq!(field(&output, "ok"), &json!(true));
    assert_eq!(
        field(&output, "summary"),
        &json!("primary ABI: arm64-v8a"),
        "the wire carries the scrubbed summary the core produced"
    );
    assert!(field(&output, "lines")
        .as_array()
        .is_some_and(|lines| !lines.is_empty()));

    let error = ipc.invoke_error(
        "diagnostics_run_operation",
        json!({"id": "shell", "serial": SERIAL}),
    );
    assert_eq!(
        field(&error, "code"),
        &json!(ErrorCode::ParamsInvalid.as_str()),
        "an id outside the allowlist is a boundary failure on the wire"
    );
}

#[test]
fn script_parse_and_diagnostics_classify_round_trip_through_the_wire() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let schema: Value = ipc.invoke(
        "script_parse",
        json!({
            "source": "/* @frida-gui {\"name\":\"Demo\",\"parameters\":[{\"name\":\"pkg\",\"type\":\"string\",\"required\":true}]} */\nattach({{pkg}});"
        }),
    );
    assert_eq!(
        wire_keys(&schema),
        ["description", "name", "parameters"],
        "the schema is not nested under a wrapper"
    );
    assert_eq!(
        field(&schema, "parameters")[0]["type"],
        json!("string"),
        "the parameter keeps its camelCase form"
    );

    let finding: Value = ipc.invoke(
        "diagnostics_classify",
        json!({
            "source": "frida",
            "message": "Failed to spawn: unexpectedly timed out while waiting for signal from process with PID 1775"
        }),
    );
    assert_eq!(field(&finding, "code"), &json!("spawn-timeout"));
}

#[test]
fn script_hub_list_answers_the_catalog_over_the_wire() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let templates: Vec<Value> = ipc.invoke("script_hub_list", json!({}));

    assert_eq!(templates.len(), 18, "the hub ships eighteen templates");
    assert_eq!(
        wire_keys(&templates[0]),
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
        ],
        "the template field names are camelCase on the wire"
    );
    assert_eq!(field(&templates[0], "id"), &json!("connection-probe"));

    let ids: Vec<&str> = templates
        .iter()
        .map(|template| {
            template
                .get("id")
                .and_then(Value::as_str)
                .expect("every template carries an id")
        })
        .collect();
    assert!(ids.contains(&"ssl-pinning-basic"));
    assert!(ids.contains(&"native-hook-deferred"));

    let dump = templates
        .iter()
        .find(|template| field(template, "id") == &json!("dex-memory-dump"))
        .expect("the DEX dump is listed");
    assert_eq!(field(dump, "parameterCount"), &json!(4));
    assert!(field(dump, "source")
        .as_str()
        .expect("the source is a string")
        .contains("@frida-gui"));
}

#[test]
fn app_open_url_opens_an_allowlisted_link_and_refuses_another_origin_on_the_wire() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    ipc.invoke::<()>("app_open_url", json!({"url": "https://linux.do/t/topic/1"}));
    ipc.invoke::<()>(
        "app_open_url",
        json!({"url": "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v2.0.1"}),
    );

    assert_eq!(
        harness.platform.opened_urls(),
        [
            "https://linux.do/t/topic/1",
            "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v2.0.1",
        ]
    );

    let error = ipc.invoke_error("app_open_url", json!({"url": "https://evil.example/phish"}));
    assert_eq!(
        field(&error, "code"),
        &json!(ErrorCode::ParamsInvalid.as_str()),
        "an origin outside the allowlist is a boundary failure"
    );
    assert_eq!(
        harness.platform.opened_urls().len(),
        2,
        "a refused link never reaches the shell"
    );
}

#[test]
fn update_check_answers_the_release_feed_over_the_wire() {
    use crate::core::updater::RELEASES_LATEST_URL;

    let harness = Harness::new();
    harness.updater_transport.text(
        RELEASES_LATEST_URL,
        json!({
            "tag_name": "v0.0.1",
            "name": "Frida GUI Helper 0.0.1",
            "html_url": "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v0.0.1",
            "published_at": "2020-01-02T03:04:05Z",
            "body": "An older release.",
            "assets": [],
        })
        .to_string(),
    );
    let ipc = harness.dispatch();

    let result: Value = ipc.invoke("update_check", json!({}));

    assert_eq!(
        wire_keys(&result),
        [
            "currentVersion",
            "installerName",
            "installerSize",
            "installerUrl",
            "latestVersion",
            "notes",
            "publishedAt",
            "releaseName",
            "releaseUrl",
            "sha256SumsUrl",
            "updateAvailable",
        ]
    );
    assert_eq!(field(&result, "latestVersion"), &json!("0.0.1"));
    assert_eq!(field(&result, "updateAvailable"), &json!(false));
    assert_eq!(
        field(&result, "currentVersion"),
        &json!(env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn update_install_downloads_and_verifies_the_installer_over_the_wire() {
    use crate::platform::Platform;
    use sha2::{Digest, Sha256};

    let harness = Harness::new();
    let installer = b"wire installer bytes";
    let digest: String = Sha256::digest(installer)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = "Frida-GUI-Helper_9.9.9_x64-setup.exe";
    let installer_url =
        format!("https://github.com/2218164692/Frida-GUI-Helper/releases/download/v9.9.9/{name}");
    let sums_url =
        "https://github.com/2218164692/Frida-GUI-Helper/releases/download/v9.9.9/SHA256SUMS";
    harness
        .updater_transport
        .text(sums_url, format!("{digest}  {name}\n"))
        .file(installer_url.clone(), installer.to_vec());
    let ipc = harness.dispatch();

    let outcome: Value = ipc.invoke(
        "update_install",
        json!({
            "version": "9.9.9",
            "installerName": name,
            "installerUrl": installer_url,
            "sha256SumsUrl": sums_url,
            "releaseUrl": "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v9.9.9",
        }),
    );

    assert_eq!(
        wire_keys(&outcome),
        [
            "installerPath",
            "launched",
            "releaseUrl",
            "sha256",
            "version"
        ]
    );
    assert_eq!(field(&outcome, "sha256"), &json!(digest));
    assert_eq!(field(&outcome, "launched"), &json!(true));
    let path = std::path::PathBuf::from(
        field(&outcome, "installerPath")
            .as_str()
            .expect("the installer path is a string"),
    );
    assert!(path.is_file(), "the verified installer is on disk");
    assert!(path.starts_with(harness.platform.cache_dir().expect("a cache dir")));
    assert_eq!(
        std::fs::read(path).expect("the installer is readable"),
        installer
    );
}

#[test]
fn the_four_session_call_commands_are_registered_and_share_the_request_key() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    for (command, payload) in [
        (
            "session_call_rpc",
            json!({"sessionId": "s-missing", "method": "ping", "args": [1], "timeoutMs": 2000}),
        ),
        (
            "session_eval",
            json!({"sessionId": "s-missing", "code": "1 + 1", "timeoutMs": 2000}),
        ),
        (
            "session_rpc_exports",
            json!({"sessionId": "s-missing", "timeoutMs": 2000}),
        ),
        (
            "session_export_logs",
            json!({"sessionId": "s-missing", "destination": "C:/logs/out.log"}),
        ),
    ] {
        let error = ipc.invoke_error(command, payload);

        assert_eq!(
            field(&error, "code"),
            &json!(ErrorCode::SessionNotFound.as_str()),
            "{command} decoded its request and reached the engine"
        );
        assert_eq!(
            wire_keys(&error),
            ["code", "detail", "message", "recovery", "retryable"],
            "{command} reports the documented failure envelope"
        );
    }
}

#[test]
fn session_restart_accepts_a_bare_id_and_the_optional_overrides() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    // Both shapes must decode; the unknown id is what fails, not the payload.
    for payload in [
        json!({"sessionId": "s-missing"}),
        json!({
            "sessionId": "s-missing",
            "scriptSource": "console.log(1);",
            "scriptName": "renamed",
            "values": {"pkg": "com.example.app"},
            "extraArgs": ["--runtime=v8"],
        }),
    ] {
        let error = ipc.invoke_error("session_restart", payload);

        assert_eq!(
            field(&error, "code"),
            &json!(ErrorCode::SessionNotFound.as_str())
        );
    }
}

#[test]
fn settings_carry_the_logging_block_over_the_wire() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let saved: Settings = ipc.invoke(
        "settings_save",
        json!({
            "logging": {"mode": "custom_dir", "customDir": "D:/frida/logs", "maxFileMb": 20},
        }),
    );

    assert_eq!(
        saved.logging,
        crate::core::storage::LoggingSettings {
            mode: crate::core::storage::LogSaveMode::CustomDir,
            custom_dir: "D:/frida/logs".to_owned(),
            max_file_mb: 20,
        }
    );

    let round_trip: Settings = ipc.invoke("settings_get", json!({}));
    assert_eq!(
        field(
            &serde_json::to_value(&round_trip).expect("serialises"),
            "logging"
        ),
        &json!({"mode": "custom_dir", "customDir": "D:/frida/logs", "maxFileMb": 20})
    );
}
