//! Behaviour of the log ring and the diagnostic bundle, at the module
//! interface: what a caller can observe through [`LogBuffer`] and
//! [`Diagnostics::bundle`].

use std::fs;
use std::io::Read;
use std::sync::Arc;

use serde_json::Value;

use super::bundle::{BundleRequest, DeviceReport, ENTRIES, MAX_ENTRY_BYTES};
use super::*;
use crate::events::{EventName, LogLevel, RecordingEventSink};
use crate::platform::fake::FakePlatform;
use crate::platform::Platform;

/// A buffer with a recording sink and no host secrets.
fn buffer(limits: LogLimits) -> (LogBuffer, Arc<RecordingEventSink>) {
    let sink = Arc::new(RecordingEventSink::new());
    (LogBuffer::with_limits(limits, sink.clone()), sink)
}

fn small_limits(max_entries: usize) -> LogLimits {
    LogLimits {
        max_entries,
        max_bytes: DEFAULT_MAX_BYTES,
    }
}

#[test]
fn the_ring_keeps_the_newest_lines_and_numbers_them_from_one() {
    let (logs, _sink) = buffer(small_limits(3));

    for index in 1..=5 {
        logs.push(LogLevel::Info, "app", &format!("line {index}"));
    }

    let messages: Vec<String> = logs
        .entries(None)
        .into_iter()
        .map(|entry| entry.message)
        .collect();
    assert_eq!(messages, ["line 3", "line 4", "line 5"]);
    assert_eq!(logs.len(), 3);
    assert_eq!(logs.entries(None)[0].seq, 3);
}

#[test]
fn the_byte_budget_evicts_old_lines_but_never_the_newest() {
    let (logs, _sink) = buffer(LogLimits {
        max_entries: 100,
        max_bytes: 10,
    });

    logs.push(LogLevel::Info, "app", "12345");
    logs.push(LogLevel::Info, "app", "67890");
    logs.push(
        LogLevel::Info,
        "app",
        "a line far larger than the whole budget",
    );

    let retained = logs.entries(None);
    assert_eq!(retained.len(), 1, "the newest line is always kept");
    assert_eq!(
        retained[0].message,
        "a line far larger than the whole budget"
    );
}

#[test]
fn after_seq_returns_only_newer_lines() {
    let (logs, _sink) = buffer(small_limits(10));
    for index in 1..=4 {
        logs.push(LogLevel::Info, "app", &format!("line {index}"));
    }

    let tail = logs.entries(Some(2));
    assert_eq!(tail.len(), 2);
    assert_eq!(
        tail.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
        [3, 4]
    );
    assert!(logs.entries(Some(4)).is_empty());
    assert_eq!(logs.entries(None).len(), 4);
}

#[test]
fn clear_drops_history_without_reusing_a_sequence_number() {
    let (logs, _sink) = buffer(small_limits(10));
    logs.push(LogLevel::Info, "app", "before clear");
    logs.push(LogLevel::Info, "app", "still before clear");

    logs.clear();
    assert!(logs.is_empty());

    let after = logs.push(LogLevel::Info, "app", "after clear");
    assert_eq!(after.seq, 3, "a reader that saw seq 2 never re-reads seq 1");
    assert_eq!(logs.entries(Some(2)).len(), 1);
}

#[test]
fn a_line_is_redacted_before_it_is_stored_or_emitted() {
    let (logs, sink) = buffer(small_limits(10));
    logs.register_secret("FAKE-SERIAL-0001");

    let entry = logs.push(
        LogLevel::Warn,
        "adb",
        "pushing to FAKE-SERIAL-0001 at C:\\Users\\example-user\\AppData\\Local\\Temp\\x",
    );

    assert!(!entry.message.contains("FAKE-SERIAL-0001"));
    assert!(!entry.message.contains("example-user"));
    assert!(entry.message.contains(DEVICE_SERIAL_LABEL));

    let stored = logs.entries(None);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].message, entry.message);

    let events = sink.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].name(), EventName::AppLog);
    assert_eq!(
        events[0].body()["message"].as_str(),
        Some(entry.message.as_str())
    );
}

#[test]
fn a_matching_error_line_carries_its_finding_into_history_and_the_event() {
    let (logs, sink) = buffer(small_limits(10));

    let entry = logs.push(
        LogLevel::Error,
        "frida",
        "Failed to attach: unexpected early end-of-stream",
    );

    let finding = entry.finding.as_ref().expect("the line is classified");
    assert_eq!(finding.code, DiagnosticCode::EarlyEndOfStream);

    let stored = logs.entries(None);
    assert_eq!(
        stored[0].finding.as_ref().map(|f| f.code),
        Some(finding.code)
    );

    let event = sink.last().expect("one event");
    assert_eq!(
        event.body()["finding"]["code"].as_str(),
        Some("early-end-of-stream")
    );
    assert_eq!(event.body()["level"].as_str(), Some("error"));
    assert_eq!(event.body()["source"].as_str(), Some("frida"));
}

#[test]
fn the_two_new_rules_reach_history_with_their_recovery() {
    let (logs, _sink) = buffer(small_limits(10));

    logs.push(
        LogLevel::Error,
        "frida",
        "Failed to communicate with remote frida-server; please ensure that major versions match",
    );
    logs.push(
        LogLevel::Error,
        "session",
        "TransportError: timeout was reached",
    );

    let stored = logs.entries(None);
    let mismatch = stored[0]
        .finding
        .as_ref()
        .expect("the mismatch is classified");
    assert_eq!(mismatch.code, DiagnosticCode::ProtocolMismatch);
    assert_eq!(mismatch.recovery.target.as_deref(), Some("toolchain"));

    let timeout = stored[1]
        .finding
        .as_ref()
        .expect("the timeout is classified");
    assert_eq!(timeout.code, DiagnosticCode::TransportTimeout);
    assert_eq!(timeout.recovery.kind, crate::error::RecoveryKind::Retry);
}

#[test]
fn a_healthy_line_carries_no_finding() {
    let (logs, sink) = buffer(small_limits(10));

    let entry = logs.push(LogLevel::Info, "frida", "Connected to Android device");

    assert_eq!(entry.finding, None);
    assert!(sink
        .last()
        .expect("one event")
        .body()
        .get("finding")
        .is_none());
}

#[test]
fn an_event_omits_the_finding_field_rather_than_sending_null() {
    let (logs, sink) = buffer(small_limits(10));
    logs.push(LogLevel::Info, "app", "nothing to classify");

    let body = sink.last().expect("one event").body().clone();
    assert!(!body.as_object().expect("object").contains_key("finding"));
    assert_eq!(body["message"], "nothing to classify");
}

#[test]
fn the_entry_dto_serialises_with_camel_case_keys() {
    let (logs, _sink) = buffer(small_limits(10));
    logs.push(LogLevel::Warn, "adb", "adb: device offline");

    let value = serde_json::to_value(&logs.entries(None)[0]).expect("serialises");
    assert_eq!(value["seq"], 1);
    assert_eq!(value["level"], "warn");
    assert_eq!(value["source"], "adb");
    assert!(value["timestamp"].as_str().expect("string").ends_with('Z'));
    assert_eq!(value["finding"]["code"], "device-unavailable");
}

/// Builds a service over an isolated fake host.
fn diagnostics() -> (Diagnostics, Arc<FakePlatform>, Arc<RecordingEventSink>) {
    let platform = Arc::new(FakePlatform::new());
    let sink = Arc::new(RecordingEventSink::new());
    (
        Diagnostics::new(platform.clone(), sink.clone()),
        platform,
        sink,
    )
}

fn read_entries(path: &std::path::Path) -> Vec<(String, String)> {
    let file = fs::File::open(path).expect("the archive opens");
    let mut archive = zip::ZipArchive::new(file).expect("the archive is a ZIP");

    let mut entries = Vec::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).expect("the entry opens");
        let mut text = String::new();
        entry.read_to_string(&mut text).expect("the entry is UTF-8");
        entries.push((entry.name().to_owned(), text));
    }
    entries
}

fn bundle_request(platform: &FakePlatform) -> BundleRequest {
    let mut request = BundleRequest::new(
        platform.temp_dir().expect("temp dir").join("bundle"),
        "1.0.9",
    );
    request.device = Some(DeviceReport {
        serial: "FAKE-SERIAL-0001".to_owned(),
        android_release: Some("14".to_owned()),
        sdk: Some("34".to_owned()),
        abi: Some("arm64-v8a".to_owned()),
        selinux: Some("Enforcing".to_owned()),
        server_state: Some("running".to_owned()),
        server_version: Some("17.2.0".to_owned()),
        cli_version: Some("17.2.0".to_owned()),
        version_match: Some(true),
    });
    request.server_log =
        "17.2.0 server on FAKE-SERIAL-0001\nlistening at C:\\Users\\example-user\\AppData\\Local\\Temp\\frida-server.log"
            .to_owned();
    request.logcat =
        "I/frida   ( 1775): loaded /data/local/tmp/hook.js\nE/avc     : denied { ptrace }\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9"
            .to_owned();
    request
}

#[test]
fn a_bundle_carries_exactly_the_documented_entries() {
    let (diagnostics, platform, _sink) = diagnostics();
    diagnostics.logs().push(
        LogLevel::Error,
        "frida",
        "Failed to attach: unexpected early end-of-stream",
    );

    let outcome = diagnostics
        .bundle(bundle_request(&platform))
        .expect("the bundle is written");

    let entries = read_entries(&outcome.path);
    let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ENTRIES);
    assert!(outcome.path.to_string_lossy().ends_with(".zip"));
}

#[test]
fn every_entry_is_redacted_and_the_count_is_reported() {
    let (diagnostics, platform, _sink) = diagnostics();
    diagnostics.register_secret("FAKE-SERIAL-0001");
    diagnostics.logs().push(
        LogLevel::Warn,
        "adb",
        "FAKE-SERIAL-0001 is online; cwd /home/example-user/work",
    );
    diagnostics.logs().push(
        LogLevel::Error,
        "frida",
        "Failed to attach: unexpected early end-of-stream",
    );

    let outcome = diagnostics
        .bundle(bundle_request(&platform))
        .expect("the bundle is written");

    let entries = read_entries(&outcome.path);
    let joined: String = entries.iter().map(|(_, text)| text.as_str()).collect();

    for leaked in [
        "FAKE-SERIAL-0001",
        "example-user",
        "C:\\Users\\",
        "eyJhbGciOiJIUzI1NiJ9",
    ] {
        assert!(
            !joined.contains(leaked),
            "the bundle leaked {leaked:?}:\n{joined}"
        );
    }

    let logs = entries
        .iter()
        .find(|(name, _)| name == "logs.txt")
        .map(|(_, text)| text.as_str())
        .expect("logs.txt exists");
    assert!(logs.contains(DEVICE_SERIAL_LABEL));
    assert!(logs.contains(USER_LABEL));
    assert!(logs.contains("diagnostic="), "the finding line is written");

    // The log ring already redacted its own lines before the bundle saw them,
    // so exactly four remain: the serial in report.json, the serial and the temp
    // directory in frida-server.log, and the bearer token in logcat-frida.txt.
    assert_eq!(outcome.redactions, 4);
    assert!(joined.contains(TEMP_LABEL));
    assert!(joined.contains(TOKEN_LABEL));
}

#[test]
fn the_report_states_what_the_archive_never_contains() {
    let (diagnostics, platform, _sink) = diagnostics();
    let outcome = diagnostics
        .bundle(bundle_request(&platform))
        .expect("the bundle is written");

    let entries = read_entries(&outcome.path);
    let (_, report) = entries
        .iter()
        .find(|(name, _)| name == "report.json")
        .expect("report.json exists");
    let report: Value = serde_json::from_str(report).expect("valid JSON");

    assert_eq!(report["appVersion"], "1.0.9");
    assert_eq!(report["device"]["androidRelease"], "14");
    assert_eq!(report["device"]["versionMatch"], true);
    assert_eq!(report["platform"]["os"], std::env::consts::OS);
    assert!(report["generatedAt"]
        .as_str()
        .expect("string")
        .ends_with('Z'));

    let excluded: Vec<&str> = report["excluded"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(excluded.contains(&"environment variables"));
    assert!(excluded.contains(&"script sources"));

    let keys: Vec<&str> = report
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "appVersion",
            "device",
            "excluded",
            "generatedAt",
            "platform"
        ]
    );
}

#[test]
fn no_entry_contains_an_environment_block_or_a_script_source() {
    let (diagnostics, platform, _sink) = diagnostics();
    let outcome = diagnostics
        .bundle(bundle_request(&platform))
        .expect("the bundle is written");

    for (name, text) in read_entries(&outcome.path) {
        for marker in [
            "PATH=",
            "APPDATA=",
            "FRIDA_GUI_",
            "Java.perform",
            "console.log('secret')",
        ] {
            assert!(!text.contains(marker), "{name} leaked {marker:?}:\n{text}");
        }
    }
}

#[test]
fn the_outcome_reports_the_size_on_disk() {
    let (diagnostics, platform, _sink) = diagnostics();
    let outcome = diagnostics
        .bundle(bundle_request(&platform))
        .expect("the bundle is written");

    let actual = fs::metadata(&outcome.path).expect("the file exists").len();
    assert_eq!(outcome.size_bytes, actual);
    assert!(outcome.size_bytes > 0);
}

#[test]
fn a_missing_zip_suffix_is_appended() {
    let (diagnostics, platform, _sink) = diagnostics();
    let mut request = bundle_request(&platform);
    request.destination = platform.temp_dir().expect("temp dir").join("report");

    let outcome = diagnostics.bundle(request).expect("the bundle is written");

    assert_eq!(
        outcome.path.file_name().and_then(|name| name.to_str()),
        Some("report.zip")
    );
    assert!(outcome.path.exists());
}

#[test]
fn an_oversized_entry_is_truncated_rather_than_written_whole() {
    let (diagnostics, platform, _sink) = diagnostics();
    let mut request = bundle_request(&platform);
    request.server_log = "0123456789abcdef\n".repeat(MAX_ENTRY_BYTES / 16 + 1_000);

    let outcome = diagnostics.bundle(request).expect("the bundle is written");
    let entries = read_entries(&outcome.path);
    let server_log = entries
        .iter()
        .find(|(name, _)| name == "frida-server.log")
        .map(|(_, text)| text.as_str())
        .expect("frida-server.log exists");

    assert!(server_log.len() <= MAX_ENTRY_BYTES);
    assert!(server_log.contains("entry truncated"));
    assert!(outcome.size_bytes <= super::bundle::MAX_BUNDLE_BYTES as u64);
}

#[test]
fn an_entry_with_nothing_collected_says_so() {
    let (diagnostics, platform, _sink) = diagnostics();
    let mut request = bundle_request(&platform);
    request.server_log = String::new();
    request.logcat = "   \n".to_owned();

    let outcome = diagnostics.bundle(request).expect("the bundle is written");
    for (name, text) in read_entries(&outcome.path) {
        if name == "frida-server.log" || name == "logcat-frida.txt" {
            assert!(text.contains("Nothing was collected"), "{name}: {text}");
        }
    }
}

#[test]
fn a_destination_without_a_file_name_is_refused() {
    let (diagnostics, platform, _sink) = diagnostics();
    let mut request = bundle_request(&platform);
    request.destination = std::path::PathBuf::new();

    let error = diagnostics.bundle(request).expect_err("refused");
    assert_eq!(error.code, crate::error::ErrorCode::ParamsInvalid);
}

#[test]
fn writing_twice_replaces_the_archive_instead_of_appending_to_it() {
    let (diagnostics, platform, _sink) = diagnostics();
    let request = bundle_request(&platform);

    let first = diagnostics
        .bundle(request.clone())
        .expect("the first bundle is written");
    let first_size = first.size_bytes;

    let second = diagnostics
        .bundle(request)
        .expect("the second bundle is written");
    assert_eq!(second.path, first.path);
    assert_eq!(
        fs::metadata(&second.path).expect("one file").len(),
        second.size_bytes
    );
    assert!(second.size_bytes >= first_size / 2);
}

#[test]
fn scrub_uses_the_values_the_service_registered() {
    let (diagnostics, _platform, _sink) = diagnostics();
    diagnostics.register_secret("FAKE-SERIAL-0001");

    let scrubbed = diagnostics.scrub("device FAKE-SERIAL-0001 says hello");

    assert_eq!(scrubbed, "device <DEVICE_SERIAL> says hello");
}

#[test]
fn the_service_registers_the_host_directories_it_must_hide() {
    let (diagnostics, platform, _sink) = diagnostics();
    let home = platform
        .home_dir()
        .expect("home")
        .to_string_lossy()
        .into_owned();
    let config = platform
        .config_dir()
        .expect("config")
        .to_string_lossy()
        .into_owned();

    let scrubbed = diagnostics.scrub(&format!("home {home} config {config}"));

    assert!(!scrubbed.contains(&home), "{scrubbed}");
    assert!(!scrubbed.contains(&config), "{scrubbed}");
}
