//! Behavioural tests for the `adb` transport, at its public interface.
//!
//! Every case replays a scripted `adb`, so a parser quirk, a retry, a fallback
//! chain, and the whole server lifecycle are asserted without a device.

use std::path::{Path, PathBuf};

use super::test_support::{Harness, Reply, FRIDA_VERSION, SERIAL};
use super::{
    versions_match, Adb, RootProbe, ServerStartRequest, ServerState, DEFAULT_SERVER_PATH,
    SERVER_LOG_PATH,
};
use crate::error::{AppError, ErrorCode, RecoveryKind};
use crate::events::EventName;

/// The `adb devices -l` listing every device test starts from.
fn device_listing() -> Reply {
    Reply::ok(
        "List of devices attached\n\
         192.168.1.31:5555\tdevice product:redfin model:Pixel_5 device:redfin transport_id:4\n\
         R58M1234AB\tdevice product:beyond1 model:SM_G973F device:beyond1 transport_id:3\n",
    )
}

/// Routes the answer for a device path-kind probe.
///
/// The needle includes `]; then printf` because the discovery script below also
/// contains the `-d` test, and the first matching rule wins.
fn route_path_kind(harness: &Harness, remote: &str, kind: &str) {
    harness.executor().reply(
        format!("if [ -d '{remote}' ]; then printf"),
        Reply::ok(kind),
    );
}

/// A local file that looks like a server artifact.
fn local_artifact(harness: &Harness) -> PathBuf {
    harness
        .platform()
        .write_file("local/frida-server", "binary")
}

#[tokio::test]
async fn devices_are_parsed_sorted_and_announced() {
    let harness = Harness::new();
    harness.executor().reply("devices -l", device_listing());

    let devices = harness.adb().devices().await.expect("the list is read");

    assert_eq!(
        devices
            .iter()
            .map(|d| d.serial.as_str())
            .collect::<Vec<_>>(),
        ["192.168.1.31:5555", SERIAL]
    );
    assert!(devices.iter().all(|device| device.is_authorized));
    assert_eq!(devices[1].model.as_deref(), Some("SM_G973F"));
    assert_eq!(devices[1].label(), "SM_G973F");
    assert!(harness.sink().names().contains(&EventName::AppLog));
}

#[tokio::test]
async fn every_device_scoped_call_needs_an_explicit_serial() {
    let harness = Harness::new();
    let adb = harness.adb();
    let local = local_artifact(&harness);

    let errors: Vec<AppError> = vec![
        adb.apps("", false).await.unwrap_err(),
        adb.apps("   ", true).await.unwrap_err(),
        adb.processes("").await.unwrap_err(),
        adb.shell("", &["id"]).await.unwrap_err(),
        adb.shell_command("", "id").await.unwrap_err(),
        adb.push("", &local, DEFAULT_SERVER_PATH).await.unwrap_err(),
        adb.forward("", 27042, 27042).await.unwrap_err(),
        adb.probe_root("").await.unwrap_err(),
        adb.probe_abi("").await.unwrap_err(),
        adb.getprop("", "ro.build.version.sdk").await.unwrap_err(),
        adb.selinux_mode("").await.unwrap_err(),
        adb.package_installed("", "com.example.app")
            .await
            .unwrap_err(),
        adb.server_status("", None).await.unwrap_err(),
        adb.server_start(ServerStartRequest::new(" "))
            .await
            .unwrap_err(),
        adb.server_stop("").await.unwrap_err(),
        adb.server_pid("").await.unwrap_err(),
        adb.find_server_binary("", None).await.unwrap_err(),
    ];

    assert_eq!(errors.len(), 17);
    for error in &errors {
        assert_eq!(error.code, ErrorCode::DeviceNotFound, "{}", error.message);
        assert!(!error.message.is_empty());
        assert_eq!(
            error.recovery.as_ref().map(|action| action.kind),
            Some(RecoveryKind::Redetect)
        );
    }

    assert!(
        harness.executor().calls().is_empty(),
        "no adb call may be made without a serial: {:?}",
        harness.executor().calls()
    );
}

#[tokio::test]
async fn an_unauthorized_transport_maps_to_device_unauthorized() {
    let harness = Harness::new();
    harness.executor().reply(
        "devices -l",
        Reply::fail("error: device unauthorized. This adb server's $ADB_VENDOR_KEYS is not set"),
    );

    let error = harness.adb().devices().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::DeviceUnauthorized);
    assert_eq!(
        harness.executor().count("devices -l"),
        1,
        "an authorization failure is not retried"
    );
}

#[tokio::test]
async fn an_offline_device_maps_to_device_not_found() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell getprop", Reply::fail("error: device offline"));

    let error = harness
        .adb()
        .getprop(SERIAL, "ro.build.version.sdk")
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::DeviceNotFound);
    assert!(error.message.contains("offline"), "{}", error.message);
}

#[tokio::test]
async fn a_missing_adb_is_adb_unavailable_with_a_settings_recovery() {
    let harness = Harness::without_adb();
    harness.executor().reply("devices -l", device_listing());

    let error = harness.adb().devices().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::AdbUnavailable);
    assert_eq!(
        error.recovery.as_ref().map(|action| action.kind),
        Some(RecoveryKind::OpenSettings)
    );
    assert!(
        harness.executor().calls().is_empty(),
        "nothing is spawned without adb"
    );
}

#[tokio::test]
async fn a_transient_daemon_failure_is_retried_once_and_then_succeeds() {
    let harness = Harness::new();
    harness.executor().replies(
        "devices -l",
        [Reply::fail("error: closed"), device_listing()],
    );

    let devices = harness.adb().devices().await.expect("the retry succeeds");

    assert_eq!(devices.len(), 2);
    assert_eq!(harness.executor().count("devices -l"), 2);
}

#[tokio::test]
async fn a_persistent_daemon_failure_maps_to_adb_unavailable() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("devices -l", Reply::fail("error: cannot connect to daemon"));

    let error = harness.adb().devices().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::AdbUnavailable);
    assert_eq!(
        harness.executor().count("devices -l"),
        2,
        "one silent retry"
    );
}

#[tokio::test]
async fn apps_default_to_third_party_packages_and_include_system_on_request() {
    let harness = Harness::new();
    harness.executor().reply(
        "pm list packages -f -3",
        Reply::ok(
            "package:/data/app/~~a==/com.example.app-1==/base.apk=com.example.app\n\
             package:/system/app/Settings/Settings.apk=com.android.settings\n",
        ),
    );
    let adb = harness.adb();

    let apps = adb
        .apps(SERIAL, false)
        .await
        .expect("the packages are read");

    assert_eq!(apps.len(), 2);
    let example = apps
        .iter()
        .find(|app| app.package == "com.example.app")
        .expect("the third-party app");
    assert!(!example.system);
    assert_eq!(
        example.path.as_deref(),
        Some("/data/app/~~a==/com.example.app-1==/base.apk")
    );
    assert!(
        apps.iter()
            .find(|app| app.package == "com.android.settings")
            .expect("the system app")
            .system
    );

    harness.executor().reply(
        "pm list packages -f",
        Reply::ok("package:/system/app/Settings/Settings.apk=com.android.settings\n"),
    );

    let with_system = adb.apps(SERIAL, true).await.expect("the packages are read");

    assert_eq!(with_system.len(), 1);
    assert!(
        !harness.executor().saw("pm list packages -f -3 -3"),
        "include_system must not be silently ignored"
    );
}

#[tokio::test]
async fn processes_prefer_ps_a_and_fall_back_to_ps() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell ps -A", Reply::fail("ps: unknown option -A"))
        .reply(
            "shell ps",
            Reply::ok(
                "USER     PID   PPID  VSIZE  RSS   WCHAN    PC         S NAME\n\
                 root      1     0    1234   100   ffffffff 00000000 S init\n\
                 u0_a12  4321  700  2345678 98765 ffffffff 00000000 S com.example.app\n",
            ),
        );

    let processes = harness
        .adb()
        .processes(SERIAL)
        .await
        .expect("the fallback works");

    assert_eq!(processes.len(), 2);
    assert_eq!(processes[0].name, "com.example.app");
    assert_eq!(processes[0].package.as_deref(), Some("com.example.app"));

    let calls = harness.executor().calls();
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.ends_with("shell ps -A"))
            .count(),
        1
    );
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.ends_with("shell ps"))
            .count(),
        1
    );
}

#[tokio::test]
async fn processes_report_the_first_failure_when_both_commands_fail() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell ps -A", Reply::fail("error: device unauthorized"))
        .reply("shell ps", Reply::fail("error: device unauthorized"));

    let error = harness.adb().processes(SERIAL).await.unwrap_err();

    assert_eq!(error.code, ErrorCode::DeviceUnauthorized);
}

#[tokio::test]
async fn push_appends_the_file_name_when_the_target_is_a_directory() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    route_path_kind(&harness, "/data/local/tmp", "directory");
    harness
        .executor()
        .reply("push", Reply::ok("1 file pushed, 0 skipped."));

    let target = harness
        .adb()
        .push(SERIAL, &local, "/data/local/tmp")
        .await
        .expect("the push succeeds");

    assert_eq!(target, "/data/local/tmp/frida-server");
    assert!(harness.executor().saw(&format!(
        "push {} /data/local/tmp/frida-server",
        local.display()
    )));
}

#[tokio::test]
async fn push_keeps_the_path_that_is_missing_or_already_a_file() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    route_path_kind(&harness, "/data/local/tmp/frida-server", "missing");
    harness.executor().reply("push", Reply::ok("1 file pushed"));

    let target = harness
        .adb()
        .push(SERIAL, &local, "/data/local/tmp/frida-server")
        .await
        .expect("the push succeeds");

    assert_eq!(target, DEFAULT_SERVER_PATH);
}

#[tokio::test]
async fn push_refuses_a_target_that_is_neither_file_nor_directory() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    route_path_kind(&harness, "/data/local/tmp/frida-server", "other");

    let error = harness
        .adb()
        .push(SERIAL, &local, DEFAULT_SERVER_PATH)
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ServerPushFailed);
    assert!(!harness.executor().saw("push"), "nothing is transferred");
}

#[tokio::test]
async fn push_maps_a_transfer_failure_to_server_push_failed() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    route_path_kind(&harness, DEFAULT_SERVER_PATH, "missing");
    harness.executor().reply(
        "push",
        Reply::fail("adb: error: failed to copy 'frida-server' to '/data/local/tmp/frida-server': remote No space left on device"),
    );

    let error = harness
        .adb()
        .push(SERIAL, &local, DEFAULT_SERVER_PATH)
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ServerPushFailed);
    assert!(
        error
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("No space left"),
        "{error:?}"
    );
}

#[tokio::test]
async fn push_checks_the_serial_before_the_local_path() {
    let harness = Harness::new();

    let error = harness
        .adb()
        .push("", Path::new(""), DEFAULT_SERVER_PATH)
        .await
        .unwrap_err();

    assert_eq!(
        error.code,
        ErrorCode::DeviceNotFound,
        "the serial is validated first: {}",
        error.message
    );
    assert!(harness.executor().calls().is_empty());
}

#[tokio::test]
async fn a_push_failure_names_the_file_but_never_the_host_path() {
    let harness = Harness::new();
    let missing = harness
        .platform()
        .root()
        .join("private/local/does-not-exist/frida-server");

    let error = harness
        .adb()
        .push(SERIAL, &missing, DEFAULT_SERVER_PATH)
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ServerPushFailed);
    assert!(error.message.contains("frida-server"), "{}", error.message);
    assert!(
        !error.message.contains("does-not-exist"),
        "an error that reaches the webview must not carry a host path: {}",
        error.message
    );
}

#[tokio::test]
async fn push_refuses_a_remote_path_with_a_shell_metacharacter() {
    let harness = Harness::new();
    let local = local_artifact(&harness);

    let error = harness
        .adb()
        .push(SERIAL, &local, "/data/local/tmp/frida-server; reboot")
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::Internal);
    assert!(
        harness.executor().calls().is_empty(),
        "an unsafe path never reaches adb"
    );
}

#[tokio::test]
async fn push_refuses_a_local_directory() {
    let harness = Harness::new();
    let directory = harness.platform().root().join("local/artifact-dir");
    std::fs::create_dir_all(&directory).expect("the directory is created");

    let error = harness
        .adb()
        .push(SERIAL, &directory, DEFAULT_SERVER_PATH)
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ServerPushFailed);
}

#[tokio::test]
async fn forward_requests_both_tcp_endpoints() {
    let harness = Harness::new();
    harness.executor().reply("forward", Reply::ok(""));

    harness
        .adb()
        .forward(SERIAL, 27042, 27042)
        .await
        .expect("the forward succeeds");

    assert!(harness
        .executor()
        .saw(&format!("adb -s {SERIAL} forward tcp:27042 tcp:27042")));
}

#[tokio::test]
async fn probe_root_walks_the_su_strategies_in_order() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell su -c 'id'", Reply::fail("su: not found"))
        .reply(
            "shell su 0 id",
            Reply::ok("uid=0(root) gid=0(root) groups=0(root)"),
        );

    let probe = harness
        .adb()
        .probe_root(SERIAL)
        .await
        .expect("the probe runs");

    assert_eq!(
        probe,
        RootProbe {
            rooted: true,
            identity: "uid=0(root) gid=0(root) groups=0(root)".to_owned(),
        }
    );
}

#[tokio::test]
async fn probe_root_reports_a_non_root_shell_with_its_identity() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell su -c 'id'", Reply::silent())
        .reply("shell su 0 id", Reply::silent())
        .reply(
            "shell id",
            Reply::ok("uid=2000(shell) gid=2000(shell) groups=2000(shell)"),
        );

    let probe = harness
        .adb()
        .probe_root(SERIAL)
        .await
        .expect("a non-root shell is a result, not an error");

    assert!(!probe.rooted);
    assert_eq!(
        probe.identity,
        "uid=2000(shell) gid=2000(shell) groups=2000(shell)"
    );
}

#[tokio::test]
async fn probe_abi_reads_the_primary_abi_of_the_supported_list() {
    let harness = Harness::new();
    harness.executor().reply(
        "shell getprop ro.product.cpu.abilist",
        Reply::ok("arm64-v8a,armeabi-v7a,armeabi\n"),
    );

    let abi = harness
        .adb()
        .probe_abi(SERIAL)
        .await
        .expect("the ABI is read");

    assert_eq!(abi, "arm64-v8a");
}

#[tokio::test]
async fn probe_abi_falls_back_to_the_primary_abi_property() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell getprop ro.product.cpu.abilist", Reply::ok("\n"))
        .reply("shell getprop ro.product.cpu.abi", Reply::ok("arm64-v8a\n"));

    assert_eq!(
        harness
            .adb()
            .probe_abi(SERIAL)
            .await
            .expect("the ABI is read"),
        "arm64-v8a"
    );
}

#[tokio::test]
async fn probe_abi_fails_when_neither_property_answers() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell getprop ro.product.cpu.abilist", Reply::ok(""))
        .reply("shell getprop ro.product.cpu.abi", Reply::ok(""));

    let error = harness.adb().probe_abi(SERIAL).await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Internal);
}

#[tokio::test]
async fn package_installed_reads_pm_path() {
    let harness = Harness::new();
    harness
        .executor()
        .reply(
            "shell pm path com.example.app",
            Reply::ok("package:/data/app/com.example.app/base.apk\n"),
        )
        .reply("shell pm path com.missing", Reply::ok(""));

    let adb = harness.adb();

    assert!(adb
        .package_installed(SERIAL, "com.example.app")
        .await
        .expect("pm path answers"));
    assert!(!adb
        .package_installed(SERIAL, "com.missing")
        .await
        .expect("pm path answers"));
}

#[tokio::test]
async fn selinux_mode_is_normalised() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell getenforce", Reply::ok("Enforcing\n"));

    assert_eq!(
        harness
            .adb()
            .selinux_mode(SERIAL)
            .await
            .expect("getenforce answers"),
        "enforcing"
    );
}

#[tokio::test]
async fn server_status_reports_a_stopped_server() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::silent())
        .reply("ps -A | grep", Reply::ok(""));

    let status = harness
        .adb()
        .server_status(SERIAL, None)
        .await
        .expect("the status is read");

    assert_eq!(status.state, ServerState::Stopped);
    assert_eq!(status.pid, None);
    assert_eq!(status.cli_version.as_deref(), Some(FRIDA_VERSION));
    assert!(!status.is_ready());
    assert!(status.error.is_some_and(|error| !error.is_empty()));
}

#[tokio::test]
async fn server_status_reports_a_matching_running_server() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::ok("4321\n"))
        .reply("if [ -f ", Reply::ok(DEFAULT_SERVER_PATH))
        .reply("--version", Reply::ok(FRIDA_VERSION));

    let status = harness
        .adb()
        .server_status(SERIAL, None)
        .await
        .expect("the status is read");

    assert_eq!(status.state, ServerState::Running);
    assert_eq!(status.pid.as_deref(), Some("4321"));
    assert_eq!(status.path.as_deref(), Some(DEFAULT_SERVER_PATH));
    assert_eq!(status.server_version.as_deref(), Some(FRIDA_VERSION));
    assert!(status.version_match);
    assert!(status.is_ready());
    assert_eq!(status.error, None);
}

#[tokio::test]
async fn server_status_flags_a_version_mismatch() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::ok("4321"))
        .reply("if [ -f ", Reply::ok(DEFAULT_SERVER_PATH))
        .reply("--version", Reply::ok("17.16.0\n"));

    let status = harness
        .adb()
        .server_status(SERIAL, None)
        .await
        .expect("the status is read");

    assert_eq!(status.state, ServerState::Mismatch);
    assert!(!status.version_match);
    assert!(!status.is_ready());
    let error = status.error.expect("a mismatch explains itself");
    assert!(error.contains(FRIDA_VERSION), "{error}");
    assert!(error.contains("17.16.0"), "{error}");
}

#[tokio::test]
async fn server_status_degrades_when_the_version_cannot_be_read() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::ok("4321"))
        .reply("if [ -f ", Reply::ok(DEFAULT_SERVER_PATH))
        .reply("--version", Reply::ok("\n"));

    let status = harness
        .adb()
        .server_status(SERIAL, None)
        .await
        .expect("the status is read");

    assert_eq!(status.state, ServerState::Degraded);
    assert_eq!(status.path.as_deref(), Some(DEFAULT_SERVER_PATH));
    assert!(!status.version_match);
}

#[tokio::test]
async fn server_status_is_unavailable_when_the_device_cannot_be_reached() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::fail("error: device offline"))
        .reply("ps -A | grep", Reply::fail("error: device offline"));

    let status = harness
        .adb()
        .server_status(SERIAL, None)
        .await
        .expect("the status is read");

    assert_eq!(status.state, ServerState::Unavailable);
    assert!(status.error.is_some_and(|error| error.contains("offline")));
}

#[tokio::test]
async fn server_pid_falls_back_from_pidof_to_ps() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::silent())
        .reply(
            "ps -A | grep",
            Reply::ok(
                "root 4321 1 1234 100 0 0 S frida-server
                 u0_a1 4322 1 1234 100 0 0 S /data/local/tmp/frida-server
",
            ),
        );

    let pid = harness
        .adb()
        .server_pid(SERIAL)
        .await
        .expect("the pids are read");

    assert_eq!(pid.as_deref(), Some("4321 4322"));
    assert!(
        harness.executor().saw("ps -A | grep"),
        "ps is the documented fallback when pidof is missing or silent"
    );
}

#[tokio::test]
async fn server_start_reports_the_installed_path_when_the_target_was_a_directory() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("4321")])
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -d '/data/local/tmp' ]; then printf",
            Reply::ok("directory"),
        )
        .reply("push", Reply::ok("1 file pushed"))
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok(FRIDA_VERSION))
        .reply("su -c 'rm -f", Reply::ok(""))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        );

    let status = harness
        .adb()
        .server_start(
            ServerStartRequest::new(SERIAL)
                .with_local_path(&local)
                .with_remote_path("/data/local/tmp"),
        )
        .await
        .expect("the server starts");

    assert_eq!(
        status.path.as_deref(),
        Some(DEFAULT_SERVER_PATH),
        "the status names the file that was installed, not the directory it went into"
    );
    assert!(harness
        .executor()
        .saw(&format!("shell chmod 755 {DEFAULT_SERVER_PATH}")));
}

#[tokio::test]
async fn server_start_honours_an_explicit_expected_version_over_the_cli() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::ok("4321"))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        )
        .reply(
            "--version",
            Reply::ok(
                "16.0.0
",
            ),
        );

    let status = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL).with_expected_version("16.0.0"))
        .await
        .expect("the requested version is already running");

    assert_eq!(status.server_version.as_deref(), Some("16.0.0"));
    // The CLI still disagrees and the status says so; leaving the process alone
    // is the caller's expectation winning, which is what `expected_version` is.
    assert_eq!(status.state, ServerState::Mismatch);
    let calls = harness.executor().calls();
    for forbidden in ["kill", "push", "chmod", "nohup"] {
        assert!(
            !calls.iter().any(|call| call.contains(forbidden)),
            "an explicit expected version is not overridden by the CLI ({forbidden}): {calls:?}"
        );
    }
}

#[tokio::test]
async fn server_start_pushes_verifies_and_launches_the_binary() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("4321")])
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
        );

    let status = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL).with_local_path(&local))
        .await
        .expect("the server starts");

    assert_eq!(status.state, ServerState::Running);
    assert_eq!(status.pid.as_deref(), Some("4321"));
    assert!(status.version_match);

    let calls = harness.executor().calls();
    assert!(calls
        .iter()
        .any(|call| call.contains(&format!("push {}", local.display()))));
    assert!(calls
        .iter()
        .any(|call| call.contains(&format!("shell chmod 755 {DEFAULT_SERVER_PATH}"))));
    assert!(calls
        .iter()
        .any(|call| call.contains(&format!("shell {DEFAULT_SERVER_PATH} --version"))));
    assert!(
        calls.iter().any(|call| call.contains(SERVER_LOG_PATH)),
        "the launch redirects the server log"
    );
    assert!(
        calls.iter().any(|call| call.contains("su -c 'rm -f")),
        "the first launch strategy is su -c"
    );
}

#[tokio::test]
async fn server_start_leaves_a_matching_running_server_alone() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::ok("4321"))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        )
        .reply("--version", Reply::ok(FRIDA_VERSION));

    let status = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL))
        .await
        .expect("a matching server needs no work");

    assert_eq!(status.state, ServerState::Running);
    assert!(status.version_match);
    let calls = harness.executor().calls();
    for forbidden in ["kill", "push", "chmod", "nohup"] {
        assert!(
            !calls.iter().any(|call| call.contains(forbidden)),
            "a matching server is not restarted ({forbidden}): {calls:?}"
        );
    }
}

#[tokio::test]
async fn server_start_falls_back_through_the_launch_strategies() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("777")])
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -d '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok("missing"),
        )
        .reply("push", Reply::ok("1 file pushed"))
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok(FRIDA_VERSION))
        .reply("su -c 'rm -f", Reply::fail("su: not found"))
        .reply("su 0 sh -c 'rm -f", Reply::fail("su: permission denied"))
        .reply("sh -c 'rm -f", Reply::ok(""))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        );

    let status = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL).with_local_path(&local))
        .await
        .expect("the third strategy works");

    assert_eq!(status.state, ServerState::Running);

    let calls = harness.executor().calls();
    assert!(calls.iter().any(|call| call.contains("su -c 'rm -f")));
    assert!(calls.iter().any(|call| call.contains("su 0 sh -c 'rm -f")));
    assert!(calls.iter().any(|call| call.contains("sh -c 'rm -f")));
}

#[tokio::test]
async fn server_start_refuses_a_binary_that_is_not_the_cli_version() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("4321")])
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -d '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok("missing"),
        )
        .reply("push", Reply::ok("1 file pushed"))
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok("17.16.0\n"));

    let error = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL).with_local_path(&local))
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ServerVersionMismatch);
    assert!(
        !harness.executor().saw("nohup"),
        "a mismatched binary is never launched"
    );
}

#[tokio::test]
async fn server_start_requires_an_explicit_expected_version_to_match() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("99")])
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -d '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok("missing"),
        )
        .reply("push", Reply::ok("1 file pushed"))
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok(format!("v{FRIDA_VERSION}\n")))
        .reply("su -c 'rm -f", Reply::ok(""))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        );

    let status = harness
        .adb()
        .server_start(
            ServerStartRequest::new(SERIAL)
                .with_local_path(&local)
                .with_expected_version(format!("v{FRIDA_VERSION}")),
        )
        .await
        .expect("a cosmetic v prefix still matches");

    assert_eq!(status.state, ServerState::Running);
}

#[tokio::test]
async fn server_start_restarts_a_running_server_when_forced() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    harness
        .executor()
        .replies(
            "pidof frida-server",
            [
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
        .reply("--version", Reply::ok(FRIDA_VERSION))
        .reply("su -c 'rm -f", Reply::ok(""))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        );

    let status = harness
        .adb()
        .server_start(
            ServerStartRequest::new(SERIAL)
                .with_local_path(&local)
                .with_force_restart(),
        )
        .await
        .expect("the restart succeeds");

    assert_eq!(status.pid.as_deref(), Some("2000"));
    assert!(harness.executor().saw("su -c 'kill -9 1000'"));
}

#[tokio::test]
async fn server_start_reports_a_launch_that_produced_no_pid() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    harness
        .executor()
        .reply("pidof frida-server", Reply::silent())
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -d '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok("missing"),
        )
        .reply("push", Reply::ok("1 file pushed"))
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok(FRIDA_VERSION))
        .reply("su -c 'rm -f", Reply::ok(""));

    let error = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL).with_local_path(&local))
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ServerNotRunning);
    assert!(error.message.contains("did not start"), "{}", error.message);
}

#[tokio::test]
async fn server_start_uses_a_binary_already_on_the_device() {
    let harness = Harness::new();
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("4321")])
        .reply("ps -A | grep", Reply::ok(""))
        .reply("if [ -f ", Reply::ok(DEFAULT_SERVER_PATH))
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok(FRIDA_VERSION))
        .reply("su -c 'rm -f", Reply::ok(""));

    let status = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL))
        .await
        .expect("the device binary is used");

    assert_eq!(status.state, ServerState::Running);
    assert!(
        !harness.executor().saw("push"),
        "nothing is transferred when the device already has a binary"
    );
}

#[tokio::test]
async fn server_start_rejects_an_unsafe_remote_path_before_touching_the_device() {
    let harness = Harness::new();
    let local = local_artifact(&harness);

    let error = harness
        .adb()
        .server_start(
            ServerStartRequest::new(SERIAL)
                .with_local_path(&local)
                .with_remote_path("/data/local/tmp/frida-server|reboot"),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::Internal);
    assert!(harness.executor().calls().is_empty());
}

#[tokio::test]
async fn server_stop_verifies_the_process_is_gone() {
    let harness = Harness::new();
    harness
        .executor()
        .replies("pidof frida-server", [Reply::ok("1000"), Reply::silent()])
        .reply("ps -A | grep", Reply::ok(""))
        .reply("su -c 'kill -9 1000'", Reply::ok(""));

    let stop = harness
        .adb()
        .server_stop(SERIAL)
        .await
        .expect("the process is stopped");

    assert!(stop.was_running);
    assert!(stop.detail.contains("1000"), "{}", stop.detail);
}

#[tokio::test]
async fn server_stop_is_a_no_op_when_nothing_runs() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::silent())
        .reply("ps -A | grep", Reply::ok(""));

    let stop = harness
        .adb()
        .server_stop(SERIAL)
        .await
        .expect("nothing to stop is not a failure");

    assert!(!stop.was_running);
    assert!(!harness.executor().saw("kill"));
}

#[tokio::test]
async fn server_stop_tries_every_strategy_and_then_reports_the_survivor() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::ok("1000"));

    let error = harness.adb().server_stop(SERIAL).await.unwrap_err();

    assert_eq!(error.code, ErrorCode::Internal);
    assert!(error.message.contains("still running"), "{}", error.message);

    let calls = harness.executor().calls();
    assert!(calls
        .iter()
        .any(|call| call.contains("su -c 'kill -9 1000'")));
    assert!(calls
        .iter()
        .any(|call| call.contains("su 0 sh -c 'kill -9 1000'")));
    assert!(calls
        .iter()
        .any(|call| call.contains("pkill -9 -f frida-server")));
}

#[tokio::test]
async fn find_server_binary_reports_every_candidate_it_checked() {
    let harness = Harness::new();
    harness.executor().reply("if [ -f ", Reply::fail(""));

    let error = harness
        .adb()
        .find_server_binary(SERIAL, None)
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ServerNotRunning);
    let detail = error.detail.unwrap_or_default();
    assert!(detail.contains(DEFAULT_SERVER_PATH), "{detail}");
}

#[tokio::test]
async fn a_server_binary_discovered_in_a_directory_is_used() {
    let harness = Harness::new();
    harness.executor().reply(
        "if [ -f '/data/local/tmp/frida-server' ]; then printf",
        Reply::ok("/data/local/tmp/frida-server/frida-server-17.16.4-android-arm64\n"),
    );

    let found = harness
        .adb()
        .find_server_binary(SERIAL, Some("/data/local/tmp/frida-server"))
        .await
        .expect("the nested build is found");

    assert_eq!(
        found,
        "/data/local/tmp/frida-server/frida-server-17.16.4-android-arm64"
    );
}

#[tokio::test]
async fn the_version_rule_is_exact_and_shared_with_the_caller() {
    assert!(versions_match("17.16.4", "17.16.4"));
    assert!(versions_match("v17.16.4", "17.16.4"));
    assert!(!versions_match("17.16.40", "17.16.4"));
    assert!(!versions_match("", "17.16.4"));
}

/// The transport is `Send + Sync`, so a Tauri command can hold it in state.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Adb>();
};
