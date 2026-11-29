//! The allowlist itself: which ids exist, what they parse from, and what the
//! wire calls them.
//!
//! Everything here is pure. The eighteen operations are exercised end to end
//! through a scripted device in `commands/diagnostics/tests.rs`, because that is
//! where the transport lives; these cases pin the table those tests walk.

use super::*;

/// The eighteen ids v1.0.9 shipped, in palette order.
const DOCUMENTED: [&str; 18] = [
    "device-abi",
    "android-version",
    "root-check",
    "toolchain-report",
    "frida-server-pid",
    "frida-server-user",
    "frida-server-path",
    "frida-server-version",
    "frida-compat-report",
    "frida-server-start",
    "frida-server-stop",
    "frida-server-log",
    "frida-logcat",
    "adb-forward-frida",
    "frida-devices",
    "frida-smoke-usb",
    "frida-processes",
    "frida-apps",
];

#[test]
fn the_allowlist_is_exactly_the_eighteen_documented_ids() {
    let ids: Vec<&str> = OperationId::ALL
        .iter()
        .copied()
        .map(OperationId::as_str)
        .collect();

    assert_eq!(ids, DOCUMENTED);
    assert_eq!(OperationId::ALL.len(), 18);
}

#[test]
fn the_wire_form_of_every_id_is_the_documented_id() {
    for id in OperationId::ALL {
        let encoded = serde_json::to_value(id).expect("an id serialises");

        assert_eq!(
            encoded,
            serde_json::json!(id.as_str()),
            "{id:?} must serialise to the id the palette sends"
        );
    }
}

#[test]
fn every_documented_id_parses_and_nothing_else_does() {
    for id in DOCUMENTED {
        assert_eq!(
            OperationId::parse(id).map(OperationId::as_str),
            Some(id),
            "{id} must round trip"
        );
    }

    for rejected in [
        "",
        "   ",
        "device",
        "device-abi-v2",
        "device abi",
        "Device-Abi",
        "DEVICE-ABI",
        "frida_server_pid",
        "frida-server",
        "frida-server-pidx",
        "shell",
        "adb shell rm -rf /",
        "18",
    ] {
        assert_eq!(
            OperationId::parse(rejected),
            None,
            "{rejected:?} must not resolve to an operation"
        );
    }
}

#[test]
fn surrounding_whitespace_is_tolerated_but_the_id_itself_is_not_rewritten() {
    assert_eq!(
        OperationId::parse("  frida-server-pid\n").map(OperationId::as_str),
        Some("frida-server-pid")
    );
}

#[test]
fn only_the_three_device_free_operations_skip_the_serial() {
    let device_free: Vec<&str> = OperationId::ALL
        .into_iter()
        .filter(|id| !id.requires_device())
        .map(OperationId::as_str)
        .collect();

    assert_eq!(
        device_free,
        ["toolchain-report", "frida-devices", "frida-smoke-usb"]
    );
}

#[test]
fn an_unknown_id_names_the_ids_that_work() {
    let error = unknown_operation("  device-abi-v2 ");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert_eq!(error.message, "Unknown operation: device-abi-v2");
    let detail = error.detail.unwrap_or_default();
    assert!(detail.contains("device-abi"), "{detail}");
    assert!(detail.contains("frida-apps"), "{detail}");
    assert_eq!(
        detail.matches(", ").count(),
        17,
        "the detail lists all eighteen ids: {detail}"
    );
}

#[test]
fn a_device_value_is_shown_as_unknown_rather_than_blank() {
    assert_eq!(shown(""), "unknown");
    assert_eq!(shown("   \n"), "unknown");
    assert_eq!(shown(" arm64-v8a "), "arm64-v8a");
}

#[test]
fn a_tail_keeps_only_real_lines_and_respects_the_report_cap() {
    let text = format!(
        "\n  first  \n\n second\n{}",
        "third\n".repeat(MAX_REPORT_LINES + 5)
    );
    let lines = collect_lines(&text);

    assert_eq!(lines[0], "  first");
    assert_eq!(lines[1], " second");
    assert_eq!(lines.len(), MAX_REPORT_LINES, "the cap bounds one report");
    assert!(
        lines.iter().all(|line| !line.is_empty()),
        "blank lines are dropped"
    );
}

#[test]
fn the_cli_line_names_the_executable_and_never_the_local_path() {
    let spec = CommandSpec::new(
        std::path::Path::new("/opt/homebrew/bin/frida-ps"),
        vec!["-U".to_owned()],
        Duration::from_secs(25),
    );

    assert_eq!(spec.display(), "frida-ps -U");
    assert!(!spec.display().contains("homebrew"));
}
