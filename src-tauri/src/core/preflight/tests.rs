//! Behavioural tests for the Pre-flight engine, at its public interface.
//!
//! One healthy device fixture covers the passing report; each case then breaks
//! exactly one thing, so a failure is attributable to one check.

use std::sync::Arc;

use super::{CheckId, CheckStatus, InjectionMode, Preflight, PreflightContext, Target, TargetKind};
use crate::core::adb::test_support::{Harness, Reply, FRIDA_VERSION, SERIAL};
use crate::core::adb::DEFAULT_SERVER_PATH;
use crate::core::toolchain::Abi;
use crate::error::ErrorCode;
use crate::platform::fake::ProbeResponse;

/// One attached, authorized device.
const DEVICE_ROW: &str = "List of devices attached\n\
     R58M1234AB\tdevice product:beyond1 model:SM_G973F device:beyond1 transport_id:3\n";

/// A process table with an app, its service process, and a native daemon.
const PS_ROWS: &str = "USER PID PPID VSZ RSS WCHAN ADDR S NAME\n\
     u0_a10 4321 700 2345678 98765 0 0 S com.example.app\n\
     u0_a11 4322 700 2345678 98765 0 0 S com.example.app:worker\n\
     u0_a12 4323 700 2345678 98765 0 0 S surfaceflinger\n";

/// The engine under test, wired to the harness.
fn engine(harness: &Harness) -> Preflight {
    Preflight::new(Arc::new(harness.adb()), Arc::clone(harness.toolchain()))
}

/// A context that attaches to the installed example app.
fn context() -> PreflightContext {
    PreflightContext::new(SERIAL).with_target(Target::new(TargetKind::Package, "com.example.app"))
}

/// Routes every probe a healthy device answers, with `server_version` running.
fn healthy_device(harness: &Harness, server_version: &str) {
    harness
        .executor()
        .reply("devices -l", Reply::ok(DEVICE_ROW))
        .reply("shell su -c 'id'", Reply::ok("uid=0(root) gid=0(root)\n"))
        .reply(
            "shell getprop ro.product.cpu.abilist",
            Reply::ok("arm64-v8a,armeabi-v7a\n"),
        )
        .reply("pidof frida-server", Reply::ok("4321\n"))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        )
        .reply("--version", Reply::ok(server_version))
        .reply(
            "shell pm path",
            Reply::ok("package:/data/app/~~a==/com.example.app-1==/base.apk\n"),
        )
        .reply("shell ps -A", Reply::ok(PS_ROWS));
}

/// Every command that would change the device, which a run must never send.
const MUTATING: [&str; 7] = [
    "push", "chmod", "kill", "nohup", "rm -f", "pkill", "forward",
];

#[test]
fn every_check_has_a_stable_identifier_label_and_action() {
    assert_eq!(CheckId::ALL.len(), 7);

    for id in CheckId::ALL {
        assert_eq!(CheckId::parse(id.as_str()), Some(id));
        assert!(!id.label().is_empty(), "{} needs a label", id.as_str());
        assert!(!id.action().is_empty(), "{} needs an action", id.as_str());
    }

    assert_eq!(CheckId::parse("nonsense"), None);
    assert_eq!(
        CheckId::ALL.map(CheckId::as_str),
        [
            "device",
            "root",
            "abi",
            "cli",
            "server-binary",
            "server",
            "target"
        ]
    );
}

#[tokio::test]
async fn all_seven_checks_pass_in_the_documented_order() {
    let harness = Harness::new();
    harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness).run(&context()).await;

    assert_eq!(report.checks.len(), 7);
    assert_eq!(
        report
            .checks
            .iter()
            .map(|check| check.id.as_str())
            .collect::<Vec<_>>(),
        [
            "device",
            "root",
            "abi",
            "cli",
            "server-binary",
            "server",
            "target"
        ]
    );

    assert!(report.ready, "the fixture device is healthy: {report:?}");
    for check in &report.checks {
        assert_eq!(
            check.status,
            CheckStatus::Pass,
            "{} failed",
            check.id.as_str()
        );
        assert!(!check.label.is_empty());
        assert!(!check.message.is_empty());
        assert_eq!(check.action, None, "a passing check offers no repair");
    }

    assert_eq!(report.abi.as_deref(), Some("arm64-v8a"));
    assert_eq!(report.cli_version.as_deref(), Some(FRIDA_VERSION));
    assert_eq!(report.server_version.as_deref(), Some(FRIDA_VERSION));
    assert_eq!(report.server_path.as_deref(), Some(DEFAULT_SERVER_PATH));
    assert!(report.target_available);
    assert_eq!(report.device_serial, SERIAL);
    assert!(!report.checked_at.is_empty());
}

#[tokio::test]
async fn a_missing_device_short_circuits_every_other_check() {
    let harness = Harness::new();

    let report = engine(&harness).run(&PreflightContext::new("   ")).await;

    assert_eq!(report.checks.len(), 7, "the report always lists all seven");
    assert!(!report.ready);
    assert_eq!(report.checks[0].id, CheckId::Device);
    assert_eq!(report.checks[0].status, CheckStatus::Fail);
    assert!(
        report.checks[0]
            .action
            .as_deref()
            .is_some_and(|action| !action.is_empty()),
        "the failing check needs an action"
    );

    for check in &report.checks[1..] {
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(
            check.message.contains("Not checked"),
            "{} should be reported as skipped: {}",
            check.id.as_str(),
            check.message
        );
        assert!(check
            .action
            .as_deref()
            .is_some_and(|action| !action.is_empty()));
    }

    assert!(
        harness.executor().calls().is_empty(),
        "nothing is probed without a selected device"
    );
}

#[tokio::test]
async fn an_unauthorized_device_fails_the_first_check_and_stops() {
    let harness = Harness::new();
    harness.executor().reply(
        "devices -l",
        Reply::ok("List of devices attached\nR58M1234AB\tunauthorized usb:1-1\n"),
    );

    let report = engine(&harness).run(&context()).await;

    assert!(!report.ready);
    let device = report.check(CheckId::Device).expect("the device check");
    assert_eq!(device.status, CheckStatus::Fail);
    assert!(
        device.message.contains("unauthorized"),
        "{}",
        device.message
    );
    assert!(device
        .action
        .as_deref()
        .is_some_and(|action| action.contains("USB debugging")));
    assert!(!harness.executor().saw("shell su"));
}

#[tokio::test]
async fn every_failing_check_carries_a_non_empty_repair_action() {
    let harness = Harness::without_frida();
    harness
        .executor()
        .reply("devices -l", Reply::ok(DEVICE_ROW))
        .reply("shell su -c 'id'", Reply::silent())
        .reply("shell su 0 id", Reply::silent())
        .reply("shell id", Reply::ok("uid=2000(shell) gid=2000(shell)\n"))
        .reply("shell getprop ro.product.cpu.abilist", Reply::ok("mips\n"))
        .reply("pidof frida-server", Reply::silent())
        .reply("ps -A | grep", Reply::ok(""));

    let report = engine(&harness).run(&PreflightContext::new(SERIAL)).await;

    assert_eq!(
        report
            .failures()
            .iter()
            .map(|check| check.id.as_str())
            .collect::<Vec<_>>(),
        ["root", "cli", "server-binary", "server", "target"]
    );

    for check in report.failures() {
        assert!(!check.label.is_empty());
        assert!(
            !check.message.is_empty(),
            "{} has no message",
            check.id.as_str()
        );
        assert!(
            check
                .action
                .as_deref()
                .is_some_and(|action| !action.is_empty()),
            "{} failed without an action",
            check.id.as_str()
        );
    }

    let root = report.check(CheckId::Root).expect("the root check");
    assert!(root
        .action
        .as_deref()
        .unwrap_or_default()
        .contains("superuser"));
    let binary = report
        .check(CheckId::ServerBinary)
        .expect("the binary check");
    assert!(binary.message.contains("mips"), "{}", binary.message);
    assert!(!report.ready);
}

#[tokio::test]
async fn attach_mode_matches_a_target_by_pid_package_and_name() {
    for (kind, value) in [
        (TargetKind::Pid, "4322"),
        (TargetKind::Package, "com.example.app"),
        (TargetKind::Name, "surfaceflinger"),
        (TargetKind::Name, "com.example.app:worker"),
    ] {
        let harness = Harness::new();
        harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
        healthy_device(&harness, FRIDA_VERSION);

        let report = engine(&harness)
            .run(&PreflightContext::new(SERIAL).with_target(Target::new(kind, value)))
            .await;

        let target = report.check(CheckId::Target).expect("the target check");
        assert_eq!(
            target.status,
            CheckStatus::Pass,
            "{kind:?} {value} should match: {}",
            target.message
        );
        assert!(report.ready, "{:?}", report.checks);
    }
}

#[tokio::test]
async fn attach_mode_reports_a_target_that_is_not_running() {
    let harness = Harness::new();
    harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness)
        .run(
            &PreflightContext::new(SERIAL)
                .with_target(Target::new(TargetKind::Package, "com.missing")),
        )
        .await;

    let target = report.check(CheckId::Target).expect("the target check");
    assert_eq!(target.status, CheckStatus::Fail);
    assert!(target.message.contains("com.missing"), "{}", target.message);
    assert!(target.action.is_some());
    assert!(!report.target_available);
    assert!(!report.ready);
}

#[tokio::test]
async fn spawn_mode_verifies_the_package_path_instead_of_the_process_list() {
    let harness = Harness::new();
    harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness)
        .run(
            &PreflightContext::new(SERIAL)
                .with_mode(InjectionMode::Spawn)
                .with_target(Target::new(TargetKind::Package, "com.example.app")),
        )
        .await;

    assert_eq!(
        report
            .check(CheckId::Target)
            .expect("the target check")
            .status,
        CheckStatus::Pass
    );
    assert!(harness.executor().saw("shell pm path com.example.app"));
    assert!(
        !harness.executor().saw("shell ps -A"),
        "spawn mode has no process list to read"
    );
}

#[tokio::test]
async fn spawn_mode_reports_a_package_that_is_not_installed() {
    let harness = Harness::new();
    harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
    // Registered before the healthy fixture, so `com.missing` reaches `pm path`
    // and answers with nothing.
    harness
        .executor()
        .reply("shell pm path com.missing", Reply::ok(""));
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness)
        .run(
            &PreflightContext::new(SERIAL)
                .with_mode(InjectionMode::Spawn)
                .with_target(Target::new(TargetKind::Package, "com.missing")),
        )
        .await;

    for id in [
        CheckId::Device,
        CheckId::Root,
        CheckId::Abi,
        CheckId::Cli,
        CheckId::ServerBinary,
        CheckId::Server,
    ] {
        assert_eq!(
            report.check(id).expect("every check is present").status,
            CheckStatus::Pass,
            "{} should pass so only the target can fail: {report:?}",
            id.as_str()
        );
    }

    let target = report.check(CheckId::Target).expect("the target check");
    assert_eq!(target.status, CheckStatus::Fail);
    assert!(target.message.contains("com.missing"), "{}", target.message);
    assert!(
        target
            .action
            .as_deref()
            .is_some_and(|action| !action.is_empty()),
        "the failure must be actionable"
    );
    assert!(!report.target_available);
    assert!(!report.ready);
    assert!(
        harness.executor().saw("shell pm path com.missing"),
        "spawn mode verifies the package with pm path"
    );
    assert!(
        !harness.executor().saw("shell ps -A"),
        "spawn mode does not need the process list"
    );
}

#[tokio::test]
async fn a_running_server_without_a_desktop_cli_fails_the_server_check() {
    let harness = Harness::without_frida();
    harness
        .executor()
        .reply("devices -l", Reply::ok(DEVICE_ROW))
        .reply(
            "shell su -c 'id'",
            Reply::ok(
                "uid=0(root)
",
            ),
        )
        .reply(
            "shell getprop ro.product.cpu.abilist",
            Reply::ok(
                "arm64-v8a
",
            ),
        )
        .reply("pidof frida-server", Reply::ok("4321"))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        )
        .reply("--version", Reply::ok(FRIDA_VERSION));

    let report = engine(&harness).run(&PreflightContext::new(SERIAL)).await;

    assert_eq!(
        report.check(CheckId::Cli).expect("the CLI check").status,
        CheckStatus::Fail,
        "the CLI is missing on this host"
    );

    let server = report.check(CheckId::Server).expect("the server check");
    assert_eq!(
        server.status,
        CheckStatus::Fail,
        "a running server cannot be verified without a CLI version"
    );
    assert!(server.message.contains("desktop CLI"), "{}", server.message);
    assert!(server
        .action
        .as_deref()
        .is_some_and(|action| !action.is_empty()));
    assert_eq!(report.server_version.as_deref(), Some(FRIDA_VERSION));
    assert!(!report.ready);
}

#[tokio::test]
async fn the_server_check_requires_an_exact_version_match() {
    for server_version in ["17.16.40", "17.16.4.0", "17.17.0"] {
        let harness = Harness::new();
        harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
        healthy_device(&harness, server_version);

        let report = engine(&harness).run(&context()).await;

        assert_eq!(
            report
                .check(CheckId::ServerBinary)
                .expect("the binary check")
                .status,
            CheckStatus::Pass,
            "the cached artifact is the CLI version"
        );

        let server = report.check(CheckId::Server).expect("the server check");
        assert_eq!(
            server.status,
            CheckStatus::Fail,
            "{server_version} must not pass for {FRIDA_VERSION}"
        );
        assert!(server.message.contains(FRIDA_VERSION), "{}", server.message);
        assert!(
            server.message.contains(server_version),
            "{}",
            server.message
        );
        assert!(!report.ready);
    }
}

#[tokio::test]
async fn a_cosmetic_v_prefix_still_matches_the_cli_version() {
    let harness = Harness::new();
    harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
    healthy_device(&harness, &format!("v{FRIDA_VERSION}\n"));

    let report = engine(&harness).run(&context()).await;

    assert_eq!(
        report
            .check(CheckId::Server)
            .expect("the server check")
            .status,
        CheckStatus::Pass
    );
    assert!(report.ready);
}

#[tokio::test]
async fn an_unsupported_abi_fails_the_server_binary_check() {
    let harness = Harness::new();
    // Registered first, so it wins over the healthy fixture's ABI answer.
    harness
        .executor()
        .reply("shell getprop ro.product.cpu.abilist", Reply::ok("mips\n"));
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness).run(&context()).await;

    let abi = report.check(CheckId::Abi).expect("the ABI check");
    assert_eq!(abi.status, CheckStatus::Pass, "the ABI is readable");

    let binary = report
        .check(CheckId::ServerBinary)
        .expect("the binary check");
    assert_eq!(binary.status, CheckStatus::Fail);
    assert!(binary.message.contains("mips"), "{}", binary.message);
    assert!(binary
        .action
        .as_deref()
        .is_some_and(|action| action.contains("supported ABI")));
}

#[tokio::test]
async fn a_run_never_sends_a_command_that_changes_the_device() {
    let harness = Harness::new();
    // A half-prepared device exercises the failing branches too: no artifact,
    // no server, no target.
    harness
        .executor()
        .reply("devices -l", Reply::ok(DEVICE_ROW))
        .reply("shell su -c 'id'", Reply::ok("uid=0(root)\n"))
        .reply(
            "shell getprop ro.product.cpu.abilist",
            Reply::ok("arm64-v8a\n"),
        )
        .reply("pidof frida-server", Reply::silent())
        .reply("ps -A | grep", Reply::ok(""));

    let report = engine(&harness).run(&context()).await;

    assert!(!report.ready);
    assert!(!report.checks.is_empty());

    for call in harness.executor().calls() {
        for forbidden in MUTATING {
            assert!(
                !call.contains(forbidden),
                "run() sent a mutating command ({forbidden}): {call}"
            );
        }
    }
}

#[tokio::test]
async fn repairing_the_server_binary_installs_the_artifact_and_restarts_the_server() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("devices -l", Reply::ok(DEVICE_ROW))
        .reply("shell su -c 'id'", Reply::ok("uid=0(root)\n"))
        .reply(
            "shell getprop ro.product.cpu.abilist",
            Reply::ok("arm64-v8a\n"),
        )
        .replies(
            "pidof frida-server",
            [Reply::silent(), Reply::silent(), Reply::ok("2000")],
        )
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -d '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok("missing"),
        )
        .reply("push", Reply::ok("1 file pushed"))
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok(FRIDA_VERSION))
        .reply("su -c 'rm -f", Reply::ok(""))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        )
        .reply("shell ps -A", Reply::ok(PS_ROWS));

    let engine = engine(&harness);
    let before = engine.run(&context()).await;
    assert_eq!(
        before
            .check(CheckId::ServerBinary)
            .expect("the binary check")
            .status,
        CheckStatus::Fail,
        "nothing is cached yet"
    );

    // The artifact the user accepted has landed in the cache.
    let artifact = harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);

    let after = engine
        .repair(CheckId::ServerBinary, &context())
        .await
        .expect("the repair succeeds");

    assert!(after.ready, "the repaired device is ready: {after:?}");
    assert_eq!(
        after.check(CheckId::ServerBinary).expect("binary").status,
        CheckStatus::Pass
    );
    assert_eq!(
        after.check(CheckId::Server).expect("server").status,
        CheckStatus::Pass
    );
    assert_eq!(after.server_version.as_deref(), Some(FRIDA_VERSION));

    let calls = harness.executor().calls();
    assert!(
        calls.iter().any(|call| call.contains(&format!(
            "push {} {DEFAULT_SERVER_PATH}",
            artifact.display()
        ))),
        "the ensured artifact is pushed: {calls:?}"
    );
    assert!(
        calls.iter().any(|call| call.contains("su -c 'rm -f")),
        "the server is launched from the pushed binary"
    );
}

#[tokio::test]
async fn repairing_the_server_restarts_a_running_mismatch() {
    let harness = Harness::new();
    harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
    harness
        .executor()
        .reply("devices -l", Reply::ok(DEVICE_ROW))
        .reply("shell su -c 'id'", Reply::ok("uid=0(root)\n"))
        .reply(
            "shell getprop ro.product.cpu.abilist",
            Reply::ok("arm64-v8a\n"),
        )
        .replies(
            "pidof frida-server",
            [
                Reply::ok("1000"),
                Reply::ok("1000"),
                Reply::ok("1000"),
                Reply::silent(),
                Reply::ok("2000"),
            ],
        )
        .reply("ps -A | grep", Reply::ok(""))
        .reply("su -c 'kill -9", Reply::ok(""))
        .reply(
            "if [ -d '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok("missing"),
        )
        .reply("push", Reply::ok("1 file pushed"))
        .reply("shell chmod 755", Reply::ok(""))
        .replies(
            "--version",
            [Reply::ok("17.16.0\n"), Reply::ok(FRIDA_VERSION)],
        )
        .reply("su -c 'rm -f", Reply::ok(""))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        )
        .reply("shell ps -A", Reply::ok(PS_ROWS));

    let engine = engine(&harness);
    let before = engine.run(&context()).await;
    assert_eq!(
        before
            .check(CheckId::Server)
            .expect("the server check")
            .status,
        CheckStatus::Fail,
        "the running server is the wrong version"
    );
    assert_eq!(before.server_version.as_deref(), Some("17.16.0"));

    let after = engine
        .repair(CheckId::Server, &context())
        .await
        .expect("the repair succeeds");

    assert!(after.ready, "{after:?}");
    assert_eq!(after.server_version.as_deref(), Some(FRIDA_VERSION));
    assert!(harness.executor().saw("su -c 'kill -9 1000'"));
    assert!(harness.executor().saw("push"));
}

#[tokio::test]
async fn repairing_a_check_without_an_automatic_repair_only_reruns_the_checks() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("devices -l", Reply::ok("List of devices attached\n"));

    let report = engine(&harness)
        .repair(CheckId::Root, &PreflightContext::new(SERIAL))
        .await
        .expect("the re-run completes");

    assert!(!report.ready);
    assert_eq!(report.checks.len(), 7);
    assert!(!harness.executor().saw("push"));
    assert!(!harness.executor().saw("kill"));
}

#[tokio::test]
async fn repairing_without_a_device_is_an_error() {
    let harness = Harness::new();

    let error = engine(&harness)
        .repair(CheckId::Server, &PreflightContext::new("  "))
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::DeviceNotFound);
    assert!(harness.executor().calls().is_empty());
}

#[tokio::test]
async fn repairing_the_binary_fails_closed_when_no_digest_is_known() {
    let harness = Harness::new();
    harness.executor().reply(
        "shell getprop ro.product.cpu.abilist",
        Reply::ok("arm64-v8a\n"),
    );

    let error = engine(&harness)
        .repair(CheckId::ServerBinary, &context())
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ChecksumMismatch);
    assert!(
        !harness.executor().saw("push"),
        "an unverifiable artifact is never pushed"
    );
}

#[tokio::test]
async fn repairing_server_reuses_a_matching_sibling_binary_already_on_the_device() {
    let harness = Harness::new();
    let sibling = "/data/local/tmp/frida-server-16";
    harness
        .executor()
        .reply("devices -l", Reply::ok(DEVICE_ROW))
        .reply("shell su -c 'id'", Reply::ok("uid=0(root)\n"))
        .reply(
            "shell getprop ro.product.cpu.abilist",
            Reply::ok("arm64-v8a\n"),
        )
        .replies(
            "pidof frida-server",
            [Reply::silent(), Reply::ok("5555"), Reply::ok("5555")],
        )
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        )
        .reply(
            "for f in '/data/local/tmp'/frida-server*",
            Reply::ok(format!("{DEFAULT_SERVER_PATH}\n{sibling}\n")),
        )
        .reply(
            format!("shell {DEFAULT_SERVER_PATH} --version"),
            Reply::ok("17.99.0\n"),
        )
        .reply(
            format!("shell {sibling} --version"),
            Reply::ok(FRIDA_VERSION),
        )
        .reply("shell chmod 755", Reply::ok(""))
        .reply("su -c 'rm -f", Reply::ok(""))
        .reply("readlink /proc/5555/exe", Reply::ok(format!("{sibling}\n")))
        .reply("shell ps -A", Reply::ok(PS_ROWS));

    let after = engine(&harness)
        .repair(CheckId::Server, &context())
        .await
        .expect("repair starts matching sibling binary without downloading");

    assert!(after.ready, "repaired report should be ready: {after:?}");
    assert_eq!(after.server_path.as_deref(), Some(sibling));
    assert_eq!(after.server_version.as_deref(), Some(FRIDA_VERSION));
    assert_eq!(
        after.check(CheckId::ServerBinary).expect("binary").status,
        CheckStatus::Pass
    );
    assert_eq!(
        after.check(CheckId::Server).expect("server").status,
        CheckStatus::Pass
    );
    assert!(!harness.executor().saw("push"));
}

#[tokio::test]
async fn a_report_serialises_with_camel_case_fields_and_every_check() {
    let harness = Harness::new();
    harness.seed_server_artifact(FRIDA_VERSION, Abi::Arm64);
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness).run(&context()).await;
    let value = serde_json::to_value(&report).expect("the report serialises");

    assert_eq!(value["ready"], serde_json::json!(true));
    assert_eq!(value["deviceSerial"], serde_json::json!(SERIAL));
    assert_eq!(value["targetAvailable"], serde_json::json!(true));
    assert_eq!(value["checks"].as_array().map(Vec::len), Some(7));
    assert_eq!(value["checks"][0]["id"], serde_json::json!("device"));
    assert_eq!(value["checks"][4]["id"], serde_json::json!("server-binary"));
    assert_eq!(value["checks"][0]["status"], serde_json::json!("pass"));
    assert_eq!(value["checks"][0]["action"], serde_json::json!(null));
    assert!(value["checkedAt"]
        .as_str()
        .is_some_and(|at| at.ends_with('Z')));
}

#[tokio::test]
async fn advisories_never_change_the_seven_checks_or_the_gate() {
    let harness = Harness::new();
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness).run(&context()).await;

    assert_eq!(CheckId::ALL.len(), 7, "the contract still has seven checks");
    assert_eq!(report.checks.len(), 7, "every check is reported");
    assert!(report.ready, "a healthy device is ready: {report:?}");
    assert_eq!(
        report
            .checks
            .iter()
            .map(|check| check.id)
            .collect::<Vec<_>>(),
        CheckId::ALL.to_vec(),
        "the report order is the contract order"
    );
}

#[tokio::test]
async fn a_host_without_a_utf8_python_environment_gets_an_informational_advisory() {
    let harness = Harness::new();
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness).run(&context()).await;

    let warning = report
        .warnings
        .iter()
        .find(|warning| warning.id == "host-encoding")
        .expect("an unset encoding is worth telling the user about");
    assert_eq!(warning.severity, "info");
    assert!(
        warning.suggestion.contains("PYTHONIOENCODING"),
        "{}",
        warning.suggestion
    );
    assert!(report.ready, "an advisory is never a failure");
}

#[tokio::test]
async fn a_host_that_already_sets_utf8_gets_no_encoding_advisory() {
    let harness = Harness::new();
    harness.platform().set_env("PYTHONIOENCODING", "utf-8");
    healthy_device(&harness, FRIDA_VERSION);

    let report = engine(&harness).run(&context()).await;

    assert!(
        !report
            .warnings
            .iter()
            .any(|warning| warning.id == "host-encoding"),
        "a configured host needs no advice: {:?}",
        report.warnings
    );

    harness.platform().set_env("PYTHONUTF8", "1");
    harness.platform().set_env("PYTHONIOENCODING", "cp936");
    let report = engine(&harness).run(&context()).await;
    assert!(
        !report
            .warnings
            .iter()
            .any(|warning| warning.id == "host-encoding"),
        "PYTHONUTF8=1 is enough on its own"
    );
}

#[tokio::test]
async fn a_version_drift_from_the_download_target_is_an_advisory() {
    let harness = Harness::new();
    healthy_device(&harness, FRIDA_VERSION);
    let drifting = context().with_target_version("99.0.0");

    let report = engine(&harness).run(&drifting).await;

    let warning = report
        .warnings
        .iter()
        .find(|warning| warning.id == "target-version-drift")
        .expect("a different download target is worth telling the user about");
    assert_eq!(warning.severity, "info");
    assert!(
        warning.message.contains("99.0.0") && warning.message.contains(FRIDA_VERSION),
        "{}",
        warning.message
    );
    assert!(
        report.ready,
        "the CLI and the server match, so the run is fine: {report:?}"
    );

    let aligned = context().with_target_version(FRIDA_VERSION);
    let report = engine(&harness).run(&aligned).await;
    assert!(
        !report
            .warnings
            .iter()
            .any(|warning| warning.id == "target-version-drift"),
        "a matching target needs no advice"
    );
}

#[tokio::test]
async fn a_packed_apk_adds_a_warning_and_the_protection_list() {
    let harness = Harness::new();
    healthy_device(&harness, FRIDA_VERSION);
    harness.executor().reply(
        "unzip -l '/data/app/~~a==/com.example.app-1==/base.apk'",
        Reply::ok(
            "Archive: base.apk\n\
             lib/arm64-v8a/libjiagu_v7.so\n\
             classes.dex\n",
        ),
    );

    let report = engine(&harness).run(&context()).await;

    assert_eq!(report.protections.len(), 1, "{report:?}");
    assert_eq!(report.protections[0].vendor, "360 Jiagu");
    assert!(
        !report.protections[0].hook_advice.is_empty(),
        "a warning without advice is noise"
    );

    let warning = report
        .warnings
        .iter()
        .find(|warning| warning.id == "packer-antidebug")
        .expect("a packed APK is worth a warning");
    assert_eq!(warning.severity, "warn");
    assert!(warning.message.contains("360 Jiagu"), "{}", warning.message);
    assert!(
        warning.suggestion.contains("loader") || warning.suggestion.contains("decrypt"),
        "{}",
        warning.suggestion
    );
    assert!(
        report.ready,
        "a packer is advice, not a failed precondition: {report:?}"
    );
}

#[tokio::test]
async fn a_clean_apk_adds_no_protection_warning() {
    let harness = Harness::new();
    healthy_device(&harness, FRIDA_VERSION);
    harness.executor().reply(
        "unzip -l",
        Reply::ok("classes.dex\nlib/arm64-v8a/libnative.so\n"),
    );

    let report = engine(&harness).run(&context()).await;

    assert!(report.protections.is_empty());
    assert!(!report
        .warnings
        .iter()
        .any(|warning| warning.id == "packer-antidebug"));
}

#[tokio::test]
async fn no_packaging_probe_runs_without_a_reachable_device() {
    let harness = Harness::new();
    // Nothing is routed: the device check fails, so the packaging advisory must
    // not add device calls to a run that could not reach the device anyway.
    let report = engine(&harness).run(&context()).await;

    assert!(!report.ready);
    assert!(report.protections.is_empty());
    assert_eq!(
        harness.executor().calls(),
        ["adb devices -l"],
        "no probe may follow a failed device check"
    );
}

/// Adds a `frida-ps` executable to the harness PATH and resolves it.
fn with_frida_ps(harness: &Harness) {
    let _ = harness.platform().write_executable("bin", "frida-ps");
    harness
        .platform()
        .set_probe("frida-ps", ProbeResponse::Ok(FRIDA_VERSION.to_owned()));
    harness.toolchain().invalidate();
}

/// A context that attaches to the example app on a remote endpoint.
fn remote_context(host: &str) -> PreflightContext {
    PreflightContext::new("")
        .with_remote_host(host)
        .with_token("secret")
        .with_target(Target::new(TargetKind::Package, "com.example.app"))
}

#[tokio::test]
async fn a_remote_endpoint_passes_all_seven_checks_without_adb() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps -H 127.0.0.1:7891",
        Reply::ok(
            "     PID  Name\n\
             ----  --------------------\n\
             4321  com.example.app\n",
        ),
    );

    let report = engine(&harness)
        .run(&remote_context(" 127.0.0.1:7891 "))
        .await;

    assert!(report.ready, "the remote endpoint is ready: {report:?}");
    assert_eq!(report.device_serial, "remote:127.0.0.1:7891");
    assert_eq!(
        report
            .checks
            .iter()
            .map(|check| check.id.as_str())
            .collect::<Vec<_>>(),
        [
            "device",
            "root",
            "abi",
            "cli",
            "server-binary",
            "server",
            "target"
        ]
    );
    assert_eq!(
        report.server_path.as_deref(),
        Some("remote://127.0.0.1:7891")
    );
    assert_eq!(report.cli_version.as_deref(), Some(FRIDA_VERSION));
    assert_eq!(report.server_version.as_deref(), Some(FRIDA_VERSION));
    assert!(report.target_available);

    let calls = harness.executor().calls();
    assert!(
        calls.iter().all(|call| call.starts_with("frida-ps -H")),
        "a remote run never reaches adb: {calls:?}"
    );
    assert!(calls.iter().any(|call| call.contains("--token secret")));
}

#[tokio::test]
async fn a_remote_endpoint_that_does_not_answer_fails_only_the_server_check() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps -H 127.0.0.1:7891",
        Reply::fail("Failed to connect: unable to connect to remote frida-server\n"),
    );

    let report = engine(&harness)
        .run(&remote_context("127.0.0.1:7891"))
        .await;

    assert!(!report.ready);
    assert_eq!(
        report
            .check(CheckId::Server)
            .expect("the server check")
            .status,
        CheckStatus::Fail
    );
    assert_eq!(
        report
            .check(CheckId::Device)
            .expect("the device check")
            .status,
        CheckStatus::Pass
    );
    assert!(report.failures().iter().all(|check| check
        .action
        .as_deref()
        .is_some_and(|action| !action.is_empty())));
}

#[tokio::test]
async fn a_malformed_remote_endpoint_fails_the_first_check_and_stops() {
    let harness = Harness::new();

    let report = engine(&harness)
        .run(&remote_context("127.0.0.1:7891;id"))
        .await;

    assert!(!report.ready);
    assert_eq!(
        report
            .check(CheckId::Device)
            .expect("the device check")
            .status,
        CheckStatus::Fail
    );
    assert!(harness.executor().calls().is_empty());
    for check in &report.checks[1..] {
        assert!(
            check.message.contains("Not checked"),
            "{} must be reported as skipped",
            check.id.as_str()
        );
    }
}

// ---------------------------------------------------------------------------
// Gadget endpoints and USB iOS devices: five checks that need no adb at all
// ---------------------------------------------------------------------------

/// The serial a USB iPhone reports; it is not an `adb` serial at all.
const GADGET_IPHONE_SERIAL: &str = "3c2f9e8b1a2b3c4d";

/// Every call a run made, as one list, so an assertion can name what it saw.
fn calls(harness: &Harness) -> Vec<String> {
    harness.executor().calls()
}

#[tokio::test]
async fn a_gadget_reports_ready_without_a_single_adb_call() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::ok("     PID  Name\n    ----  ----\n     0  Gadget\n"),
    );

    let report = engine(&harness)
        .run(&PreflightContext::new("").with_gadget(true))
        .await;

    assert!(
        report.ready,
        "a gadget needs no adb, root, or server binary: {report:?}"
    );
    assert_eq!(report.checks.len(), 7);
    assert_eq!(
        report.device_serial,
        format!("gadget:{}", crate::core::storage::DEFAULT_GADGET_HOST)
    );
    for check in &report.checks {
        assert_eq!(
            check.status,
            CheckStatus::Pass,
            "{} failed: {}",
            check.id.as_str(),
            check.message
        );
    }
    assert!(report.checks.iter().all(|check| check.action.is_none()));

    let calls = calls(&harness);
    assert!(
        calls.iter().all(|call| !call.starts_with("adb ")),
        "a gadget has no adb channel: {calls:?}"
    );
    assert!(
        harness.executor().saw("frida-ps -H 127.0.0.1:27042"),
        "the endpoint is probed over TCP: {calls:?}"
    );
}

#[tokio::test]
async fn a_gadget_refuses_spawn_and_names_the_target_to_attach_to() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::ok("     PID  Name\n    ----  ----\n     0  Gadget\n"),
    );

    let report = engine(&harness)
        .run(
            &PreflightContext::new("")
                .with_gadget(true)
                .with_mode(InjectionMode::Spawn),
        )
        .await;

    assert!(!report.ready);
    let target = report
        .check(CheckId::Target)
        .expect("the target check runs");
    assert_eq!(target.status, CheckStatus::Fail);
    assert!(
        target.message.contains("cannot spawn"),
        "{}",
        target.message
    );
    let action = target.action.as_deref().expect("a failing check acts");
    assert!(
        action.contains("Attach instead") && action.contains("Gadget"),
        "the action must name the gadget target: {action}"
    );

    // The server check still passed: a refused mode is not a dead endpoint.
    assert_eq!(
        report.check(CheckId::Server).map(|check| check.status),
        Some(CheckStatus::Pass)
    );
}

#[tokio::test]
async fn a_gadget_protocol_mismatch_points_at_the_toolchain_settings() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::fail("Failed to load script: Error: ProtocolError: unexpected message type"),
    );

    let report = engine(&harness)
        .run(&PreflightContext::new("").with_gadget(true))
        .await;

    assert!(!report.ready);
    let server = report
        .check(CheckId::Server)
        .expect("the server check runs");
    assert_eq!(server.status, CheckStatus::Fail);
    assert!(
        server.message.contains("major version"),
        "{}",
        server.message
    );
    let action = server.action.as_deref().expect("a failing check acts");
    assert!(
        action.contains("Open settings") && action.contains("matches the desktop Frida CLI"),
        "the action must open the toolchain settings: {action}"
    );
    assert_eq!(
        report.server_path.as_deref(),
        Some("gadget://127.0.0.1:27042")
    );
}

#[tokio::test]
async fn a_usb_ios_device_runs_the_checks_without_any_adb_call() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::ok("     PID  Name\n    ----  ----\n     1  SpringBoard\n    42  WeChat\n"),
    );

    let report = engine(&harness)
        .run(
            &PreflightContext::new(GADGET_IPHONE_SERIAL)
                .with_platform(crate::core::adb::DevicePlatform::Ios)
                .with_target(Target::new(TargetKind::Name, "SpringBoard")),
        )
        .await;

    assert!(report.ready, "a jailbroken device needs no adb: {report:?}");
    assert_eq!(report.server_path.as_deref(), Some("usb-frida://ios"));
    assert_eq!(report.server_version.as_deref(), Some(FRIDA_VERSION));

    let calls = calls(&harness);
    assert!(
        calls.iter().all(|call| !call.starts_with("adb ")),
        "a USB iPhone has no adb channel: {calls:?}"
    );
    assert!(
        harness
            .executor()
            .saw(&format!("frida-ps -D {GADGET_IPHONE_SERIAL}")),
        "the target list comes from Frida itself: {calls:?}"
    );
    for check in &report.checks {
        assert!(!check.message.is_empty());
    }
}

#[tokio::test]
async fn a_usb_ios_device_is_recognised_from_the_last_device_scan() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    let _ = harness
        .platform()
        .write_executable("bin", "frida-ls-devices");
    harness.toolchain().invalidate();
    harness.executor().reply(
        "frida-ls-devices",
        Reply::ok(format!(
            "Id                  Type  Name               OS\n\
             ------------------  ----  -----------------  --------------------\n\
             {:<18}  {:<4}  {:<17}  {}\n",
            GADGET_IPHONE_SERIAL, "usb", "iPhone 14 Pro Max", "iPhone OS 16.5.1"
        )),
    );
    harness.executor().reply(
        "frida-ps",
        Reply::ok("     PID  Name\n    ----  ----\n     1  SpringBoard\n"),
    );

    let adb = Arc::new(harness.adb());
    adb.devices().await.expect("the scan caches the platform");
    let preflight = Preflight::new(Arc::clone(&adb), Arc::clone(harness.toolchain()));

    let report = preflight
        .run(
            &PreflightContext::new(GADGET_IPHONE_SERIAL)
                .with_target(Target::new(TargetKind::Name, "SpringBoard")),
        )
        .await;

    assert!(report.ready, "{report:?}");
    assert_eq!(report.server_path.as_deref(), Some("usb-frida://ios"));
    assert_eq!(
        harness.executor().count("devices -l"),
        1,
        "the pre-flight run reuses the cached scan instead of asking adb again"
    );
}

#[tokio::test]
async fn a_usb_ios_server_mismatch_points_at_the_toolchain_settings() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::fail("ProtocolError: invalid message type"),
    );

    let report = engine(&harness)
        .run(
            &PreflightContext::new(GADGET_IPHONE_SERIAL)
                .with_platform(crate::core::adb::DevicePlatform::Ios),
        )
        .await;

    assert!(!report.ready);
    let server = report
        .check(CheckId::Server)
        .expect("the server check runs");
    assert_eq!(server.status, CheckStatus::Fail);
    let action = server.action.as_deref().expect("a failing check acts");
    assert!(
        action.contains("Open settings"),
        "a version skew is a settings fix: {action}"
    );
    assert_eq!(report.server_path.as_deref(), Some("usb-frida://ios"));
}
