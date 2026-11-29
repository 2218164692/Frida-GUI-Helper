//! Contract tests for the diagnostics and log commands.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, run, wire_keys, Harness};
use crate::core::adb::test_support::Reply;
use crate::core::adb::DEFAULT_SERVER_PATH;
use crate::core::operations::OperationId;
use crate::error::ErrorCode;
use crate::events::{EventName, LogLevel};
use crate::platform::fake::ProbeResponse;

/// The serial the scripted device answers to.
const SERIAL: &str = "R58M1234AB";

/// What the scripted `frida --version` reports.
const FRIDA_VERSION: &str = "17.16.4";

/// A `ps -A` table with one `frida-server` process, as the device prints it.
const PS_TABLE: &str = "USER      PID  PPID    VSZ   RSS WCHAN        ADDR S NAME
     root        1     0  12345  1234 do_epoll_wait    0 S init
     root     4321     1  12345  1234 do_epoll_wait    0 S frida-server
";

/// Runs one operation through the command the webview calls.
fn operate(
    harness: &Harness,
    id: &str,
    serial: Option<&str>,
) -> crate::core::operations::OperationOutput {
    run(diagnostics_run_operation(
        harness.state(),
        decode(json!({"id": id, "serial": serial})),
    ))
    .unwrap_or_else(|error| panic!("{id} was refused at the boundary: {error}"))
}

/// Runs one operation and expects the boundary to refuse it.
fn refuse(harness: &Harness, id: &str, serial: Option<&str>) -> crate::error::AppError {
    run(diagnostics_run_operation(
        harness.state(),
        decode(json!({"id": id, "serial": serial})),
    ))
    .expect_err("the request must be refused before it reaches a device")
}

/// Adds a `frida-ps` fixture, which the isolated `PATH` does not write by default.
fn with_frida_ps(harness: &Harness) {
    let _ = harness.platform.write_executable("bin", "frida-ps");
    harness
        .platform
        .set_probe("frida-ps", ProbeResponse::Ok(FRIDA_VERSION.to_owned()));
    harness.state().toolchain.invalidate();
}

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

/* -------------------------------------------------------------------------- */
/* The eighteen palette operations                                            */
/* -------------------------------------------------------------------------- */

#[test]
fn device_abi_reports_the_primary_abi_of_the_selected_device() {
    let harness = Harness::new();
    harness.executor.reply(
        "getprop ro.product.cpu.abilist",
        Reply::ok("arm64-v8a,armeabi-v7a\n"),
    );

    let output = operate(&harness, "device-abi", Some(SERIAL));

    assert_eq!(output.id, OperationId::DeviceAbi);
    assert!(output.ok, "{output:?}");
    assert_eq!(output.summary, "primary ABI: arm64-v8a");
    assert!(output.lines.iter().any(|line| line.contains("arm64-v8a")));
    assert!(
        harness.executor.saw(&format!("-s {SERIAL}")),
        "the serial travels as its own adb argument, not inside a command line"
    );
}

#[test]
fn android_version_reports_the_release_beside_its_sdk_level() {
    let harness = Harness::new();
    harness
        .executor
        .reply("getprop ro.build.version.release", Reply::ok("13\n"));
    harness
        .executor
        .reply("getprop ro.build.version.sdk", Reply::ok("33\n"));

    let output = operate(&harness, "android-version", Some(SERIAL));

    assert_eq!(output.id, OperationId::AndroidVersion);
    assert!(output.ok);
    assert_eq!(output.summary, "Android 13 (SDK 33)");
}

#[test]
fn root_check_passes_with_a_root_shell_and_fails_with_a_plain_one() {
    let harness = Harness::new();
    harness
        .executor
        .reply("su -c 'id'", Reply::ok("uid=0(root) gid=0(root)\n"));
    let output = operate(&harness, "root-check", Some(SERIAL));
    assert!(output.ok, "{output:?}");
    assert!(output.summary.contains("root"), "{}", output.summary);

    let plain = Harness::new();
    plain.executor.reply("su -c 'id'", Reply::silent());
    plain.executor.reply("su 0 id", Reply::silent());
    plain
        .executor
        .reply("shell id", Reply::ok("uid=2000(shell) gid=2000(shell)\n"));
    let output = operate(&plain, "root-check", Some(SERIAL));
    assert!(!output.ok);
    assert!(output.summary.contains("not root"), "{}", output.summary);
}

#[test]
fn toolchain_report_reads_the_resolver_without_touching_a_device() {
    let harness = Harness::new();
    with_frida_ps(&harness);

    let output = operate(&harness, "toolchain-report", None);

    assert_eq!(output.id, OperationId::ToolchainReport);
    assert!(output.ok, "{output:?}");
    assert!(output.summary.contains("resolve"), "{}", output.summary);
    assert_eq!(output.lines.len(), 3, "adb, frida and frida-ps each report");
    assert!(
        harness.executor.calls().is_empty(),
        "a report reads the snapshot, it does not run adb: {:?}",
        harness.executor.calls()
    );
}

#[test]
fn frida_server_pid_reports_the_pid_and_the_absence_of_one() {
    let harness = Harness::new();
    harness
        .executor
        .reply("pidof frida-server", Reply::ok("4321\n"));
    let output = operate(&harness, "frida-server-pid", Some(SERIAL));
    assert!(output.ok);
    assert_eq!(output.summary, "frida-server pid 4321");

    let stopped = Harness::new();
    stopped
        .executor
        .reply("pidof frida-server", Reply::silent());
    stopped.executor.reply("ps -A | grep", Reply::ok(""));
    let output = operate(&stopped, "frida-server-pid", Some(SERIAL));
    assert!(!output.ok, "a stopped server is a finding, not a pid");
    assert!(output.summary.contains("no frida-server process"));
}

#[test]
fn frida_server_user_names_the_identity_the_process_runs_as() {
    let harness = Harness::new();
    harness.executor.reply("shell ps -A", Reply::ok(PS_TABLE));

    let output = operate(&harness, "frida-server-user", Some(SERIAL));

    assert!(output.ok, "{output:?}");
    assert_eq!(output.summary, "frida-server runs as root");
    assert_eq!(output.lines, ["pid 4321 runs as root"]);
}

#[test]
fn frida_server_path_reports_the_binary_the_device_actually_has() {
    let harness = Harness::new();
    harness
        .executor
        .reply("if [ -f ", Reply::ok(DEFAULT_SERVER_PATH));

    let output = operate(&harness, "frida-server-path", Some(SERIAL));

    assert!(output.ok, "{output:?}");
    assert_eq!(
        output.summary,
        format!("server binary: {DEFAULT_SERVER_PATH}")
    );
}

#[test]
fn frida_server_version_compares_the_device_binary_with_the_desktop_cli() {
    let harness = Harness::new();
    harness
        .executor
        .reply("pidof frida-server", Reply::ok("4321\n"));
    harness
        .executor
        .reply("if [ -f ", Reply::ok(DEFAULT_SERVER_PATH));
    harness
        .executor
        .reply("--version", Reply::ok(FRIDA_VERSION));

    let output = operate(&harness, "frida-server-version", Some(SERIAL));

    assert!(output.ok, "{output:?}");
    assert!(
        output.summary.contains("matches the desktop CLI"),
        "{}",
        output.summary
    );
    assert!(output.lines.iter().any(|line| line.contains("4321")));
    assert!(output.lines.iter().any(|line| line.contains(FRIDA_VERSION)));
}

#[test]
fn frida_compat_report_prints_the_android_facts_and_all_seven_checks() {
    let harness = Harness::new();
    harness.executor.reply(
        "devices -l",
        Reply::ok(format!(
            "List of devices attached\n{SERIAL} device model:Pixel_7\n"
        )),
    );
    harness
        .executor
        .reply("su -c 'id'", Reply::ok("uid=0(root) gid=0(root)\n"));
    harness.executor.reply(
        "getprop ro.product.cpu.abilist",
        Reply::ok("arm64-v8a,armeabi-v7a\n"),
    );
    harness
        .executor
        .reply("getprop ro.build.version.release", Reply::ok("13\n"));
    harness
        .executor
        .reply("getenforce", Reply::ok("Enforcing\n"));
    harness
        .executor
        .reply("pidof frida-server", Reply::silent());
    harness.executor.reply("ps -A | grep", Reply::ok(""));

    let output = operate(&harness, "frida-compat-report", Some(SERIAL));
    let text = output.lines.join("\n");

    assert_eq!(output.id, OperationId::FridaCompatReport);
    assert!(text.contains("Android release: 13"), "{text}");
    assert!(text.contains("ABI: arm64-v8a"), "{text}");
    assert!(text.contains("SELinux: enforcing"), "{text}");
    assert!(
        output.summary.contains("checks failed"),
        "a server that is not running is reported, not hidden: {}",
        output.summary
    );
    assert_eq!(
        output
            .lines
            .iter()
            .filter(|line| line.contains(" · pass · ") || line.contains(" · fail · "))
            .count(),
        7,
        "all seven checks are listed: {text}"
    );
}

#[test]
fn frida_server_start_launches_the_verified_binary_and_reports_its_pid() {
    let harness = Harness::new();
    harness.executor.reply("ps -A | grep", Reply::ok(""));
    harness
        .executor
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("4321\n")]);
    harness
        .executor
        .reply("if [ -f ", Reply::ok(DEFAULT_SERVER_PATH));
    harness.executor.reply("shell chmod", Reply::ok(""));
    harness
        .executor
        .reply("--version", Reply::ok(FRIDA_VERSION));
    harness.executor.reply("nohup", Reply::ok(""));

    let output = operate(&harness, "frida-server-start", Some(SERIAL));

    assert!(output.ok, "{output:?}");
    assert!(output.summary.contains("started"), "{}", output.summary);
    assert!(output.lines.iter().any(|line| line.contains("pid: 4321")));
    assert!(
        harness.executor.saw("nohup"),
        "the server is launched through the launcher the transport owns"
    );
}

#[test]
fn frida_server_stop_reports_what_happened() {
    let harness = Harness::new();
    harness
        .executor
        .replies("pidof frida-server", [Reply::ok("4321\n"), Reply::silent()]);
    harness.executor.reply("ps -A | grep", Reply::ok(""));
    harness.executor.reply("kill -9", Reply::ok(""));

    let output = operate(&harness, "frida-server-stop", Some(SERIAL));

    assert!(output.ok, "{output:?}");
    assert!(output.summary.contains("stopped"), "{}", output.summary);
}

#[test]
fn frida_server_log_returns_the_redacted_tail_of_the_server_log() {
    let harness = Harness::new();
    harness.executor.reply(
        "tail -n",
        Reply::ok("Frida listening on 27042\nhandler attached\n"),
    );

    let output = operate(&harness, "frida-server-log", Some(SERIAL));

    assert!(output.ok, "{output:?}");
    assert_eq!(
        output.lines,
        ["Frida listening on 27042", "handler attached"]
    );
    assert!(
        harness.executor.saw("frida-server.log"),
        "the read names the file the launcher writes"
    );
}

#[test]
fn frida_logcat_keeps_only_the_lines_that_explain_a_failure() {
    let harness = Harness::new();
    harness.executor.reply(
        "logcat -d",
        Reply::ok(
            "01-01 10:00:00.000  1000  1000 I chatty  : uid=1000 system\n\
             01-01 10:00:01.000  4321  4321 F frida-server: listening on 27042\n\
             01-01 10:00:02.000  2000  2000 E audit   : avc: denied { read } for pid=4321\n",
        ),
    );

    let output = operate(&harness, "frida-logcat", Some(SERIAL));

    assert!(output.ok, "{output:?}");
    assert_eq!(output.lines.len(), 2, "{:?}", output.lines);
    assert!(output.lines[0].contains("frida-server"));
    assert!(output.lines[1].contains("avc: denied"));
    assert!(
        output.summary.contains("2 logcat line(s)"),
        "{}",
        output.summary
    );
}

#[test]
fn adb_forward_frida_forwards_both_ports() {
    let harness = Harness::new();
    harness.executor.reply("forward", Reply::ok(""));

    let output = operate(&harness, "adb-forward-frida", Some(SERIAL));

    assert!(output.ok, "{output:?}");
    assert_eq!(
        output.lines,
        [
            "forwarded tcp:27042 to tcp:27042",
            "forwarded tcp:27043 to tcp:27043"
        ]
    );
    assert_eq!(harness.executor.count(&format!("-s {SERIAL}")), 2);
}

#[test]
fn frida_devices_runs_the_cli_that_proves_the_transport_works() {
    let harness = Harness::new();
    let _ = harness.platform.write_executable("bin", "frida-ls-devices");
    harness.executor.reply(
        "frida-ls-devices",
        Reply::ok("Id         Type       Name\nlocal      local      Local system\n"),
    );

    let output = operate(&harness, "frida-devices", None);

    assert_eq!(output.id, OperationId::FridaDevices);
    assert!(output.ok, "{output:?}");
    assert!(
        output.summary.contains("frida-ls-devices"),
        "{}",
        output.summary
    );
    assert!(output
        .lines
        .iter()
        .any(|line| line.contains("Local system")));
}

#[test]
fn the_three_frida_ps_operations_pass_their_own_switches() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness
        .executor
        .reply("frida-ps", Reply::ok(" PID  NAME\n4321  com.example.app\n"));

    let usb = operate(&harness, "frida-smoke-usb", None);
    assert!(usb.ok, "{usb:?}");
    assert!(usb.summary.starts_with("frida-ps -U"), "{}", usb.summary);

    let processes = operate(&harness, "frida-processes", Some(SERIAL));
    assert!(processes.ok, "{processes:?}");
    assert!(
        harness.executor.saw(&format!("frida-ps -D {SERIAL}")),
        "the serial travels as its own argument"
    );
    assert!(
        !harness.executor.saw(&format!("frida-ps -D {SERIAL} -a")),
        "the process list carries no app switch"
    );
    assert!(
        !processes.summary.contains(SERIAL),
        "the summary is scrubbed like every other line: {}",
        processes.summary
    );

    let apps = operate(&harness, "frida-apps", Some(SERIAL));
    assert!(apps.ok, "{apps:?}");
    assert!(
        harness.executor.saw(&format!("frida-ps -D {SERIAL} -a")),
        "the app list adds -a: {:?}",
        harness.executor.calls()
    );
}

#[test]
fn a_failing_cli_is_reported_with_its_own_words_rather_than_as_a_transport_error() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor.reply(
        "frida-ps -U",
        Reply::fail(
            "Failed to connect to remote frida-server: unable to connect to 127.0.0.1:27042",
        ),
    );

    let output = operate(&harness, "frida-smoke-usb", None);

    assert!(!output.ok, "a refused connection is a diagnostic result");
    assert!(
        output
            .lines
            .iter()
            .any(|line| line.contains("unable to connect")),
        "{:?}",
        output.lines
    );
}

#[test]
fn every_allowlisted_operation_is_reachable_through_the_one_command() {
    // One scripted device answers every question the eighteen ask, so each id is
    // proven to dispatch into real logic rather than into a stub.
    for id in OperationId::ALL {
        let harness = Harness::new();
        with_frida_ps(&harness);
        let _ = harness.platform.write_executable("bin", "frida-ls-devices");
        harness.executor.reply("ps -A | grep", Reply::ok(""));
        harness.executor.reply("shell ps -A", Reply::ok(PS_TABLE));
        harness.executor.reply(
            "devices -l",
            Reply::ok(format!(
                "List of devices attached\n{SERIAL} device model:Pixel_7\n"
            )),
        );
        harness.executor.reply(
            "getprop ro.product.cpu.abilist",
            Reply::ok("arm64-v8a,armeabi-v7a\n"),
        );
        harness
            .executor
            .reply("getprop ro.build.version.release", Reply::ok("13\n"));
        harness
            .executor
            .reply("getprop ro.build.version.sdk", Reply::ok("33\n"));
        harness
            .executor
            .reply("su -c 'id'", Reply::ok("uid=0(root) gid=0(root)\n"));
        harness
            .executor
            .reply("getenforce", Reply::ok("Enforcing\n"));
        harness
            .executor
            .replies("pidof frida-server", [Reply::ok("4321\n"), Reply::silent()]);
        harness
            .executor
            .reply("if [ -f ", Reply::ok(DEFAULT_SERVER_PATH));
        harness
            .executor
            .reply("--version", Reply::ok(FRIDA_VERSION));
        harness.executor.reply("forward", Reply::ok(""));
        harness
            .executor
            .reply("tail -n", Reply::ok("Frida listening on 27042\n"));
        harness.executor.reply(
            "logcat -d",
            Reply::ok("01-01 10:00:01.000  4321  4321 F frida-server: listening\n"),
        );
        harness.executor.reply("nohup", Reply::ok(""));
        harness
            .executor
            .reply("frida-ps", Reply::ok(" PID  NAME\n4321  com.example.app\n"));
        harness.executor.reply(
            "frida-ls-devices",
            Reply::ok("Id Type Name\nlocal local Local\n"),
        );

        let output = operate(&harness, id.as_str(), Some(SERIAL));

        assert_eq!(output.id, id, "{} dispatched elsewhere", id.as_str());
        assert!(
            !output.lines.is_empty(),
            "{} produced no line to show",
            id.as_str()
        );
        assert!(
            !output.summary.trim().is_empty(),
            "{} produced no summary",
            id.as_str()
        );
        assert!(
            harness
                .state()
                .logs()
                .entries(None)
                .iter()
                .any(|entry| entry.message == format!("{}: running", id.as_str())),
            "{} did not reach the log ring",
            id.as_str()
        );
    }
}

#[test]
fn operations_publish_their_lines_through_the_redacting_ring() {
    let harness = Harness::new();
    let home = harness.platform.dirs().home.to_string_lossy().into_owned();
    harness.executor.reply(
        "tail -n",
        Reply::ok(format!(
            "server for {SERIAL} wrote {home}/frida-server.log\n"
        )),
    );

    let output = operate(&harness, "frida-server-log", Some(SERIAL));
    let text = output.lines.join("\n");

    assert_eq!(output.lines.len(), 1);
    assert!(
        !text.contains(SERIAL),
        "the serial is scrubbed before the webview sees it: {text}"
    );
    assert!(
        !text.contains(&home),
        "the home directory is scrubbed as well: {text}"
    );
    assert!(
        text.contains("frida-server.log"),
        "the useful part survives: {text}"
    );

    let listed = log_list(harness.state(), decode(json!({"afterSeq": null})))
        .expect("the ring always reads");
    assert_eq!(
        listed.last().map(|entry| entry.message.clone()),
        output.lines.last().cloned(),
        "the terminal shows exactly the text the command returned"
    );
    assert!(
        harness
            .emitted
            .names()
            .iter()
            .all(|name| *name == EventName::AppLog),
        "every line reached the webview as app:log"
    );
}

#[test]
fn an_unknown_operation_id_is_refused_before_any_device_call() {
    let harness = Harness::new();

    let error = refuse(&harness, "frida-server-pid; rm -rf /", Some(SERIAL));

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert!(
        error.message.starts_with("Unknown operation:"),
        "{}",
        error.message
    );
    let detail = error.detail.unwrap_or_default();
    assert!(detail.contains("frida-server-pid"), "{detail}");
    assert!(detail.contains("frida-apps"), "{detail}");
    assert!(
        harness.executor.calls().is_empty(),
        "no process is spawned for an id outside the allowlist: {:?}",
        harness.executor.calls()
    );
}

#[test]
fn a_device_operation_without_a_serial_is_refused_before_any_device_call() {
    let harness = Harness::new();

    for serial in [None, Some(" "), Some("")] {
        let error = refuse(&harness, "frida-server-pid", serial);

        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(
            error.message.contains("needs an Android device"),
            "{}",
            error.message
        );
        assert_eq!(
            error.recovery.map(|action| action.kind),
            Some(crate::error::RecoveryKind::Redetect),
            "the recovery points at the device switcher"
        );
    }

    assert!(
        harness.executor.calls().is_empty(),
        "nothing was spawned: {:?}",
        harness.executor.calls()
    );
}
