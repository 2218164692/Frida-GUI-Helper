//! Behavioural tests for the `adb` transport, at its public interface.
//!
//! Every case replays a scripted `adb`, so a parser quirk, a retry, a fallback
//! chain, and the whole server lifecycle are asserted without a device.

use std::path::{Path, PathBuf};

use super::test_support::{Harness, Reply, FRIDA_VERSION, SERIAL};
use super::{
    validate_remote_host, versions_match, Adb, DevicePlatform, RootProbe, ServerStartRequest,
    ServerState, DEFAULT_SERVER_PATH, SERVER_LOG_PATH,
};
use crate::error::{AppError, ErrorCode, RecoveryKind};
use crate::events::EventName;
use crate::platform::fake::ProbeResponse;

/// Adds a `frida-ps` executable to the harness PATH and resolves it.
fn with_frida_ps(harness: &Harness) {
    let _ = harness.platform().write_executable("bin", "frida-ps");
    harness
        .platform()
        .set_probe("frida-ps", ProbeResponse::Ok(FRIDA_VERSION.to_owned()));
    harness.toolchain().invalidate();
}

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
async fn a_restricted_ps_list_falls_back_to_the_frida_server_processes() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness
        .executor()
        .reply("shell ps -A", Reply::ok("USER PID NAME\nroot 1 init\n"))
        .reply(
            "frida-ps -D R58M1234AB",
            Reply::ok(
                "     PID  Name\n\
                 ----  --------------------\n\
                  1    init\n\
                  4321 com.example.app\n\
                  4322 com.example.app:worker\n",
            ),
        );

    let processes = harness
        .adb()
        .processes(SERIAL)
        .await
        .expect("the server list is used");

    assert_eq!(processes.len(), 3);
    assert_eq!(
        processes
            .iter()
            .map(|process| process.name.as_str())
            .collect::<Vec<_>>(),
        ["com.example.app", "com.example.app:worker", "init"]
    );
    assert!(harness.executor().saw("frida-ps -D R58M1234AB"));
}

#[tokio::test]
async fn a_short_ps_list_is_kept_when_frida_ps_has_nothing_more() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness
        .executor()
        .reply(
            "shell ps -A",
            Reply::ok("USER PID NAME\nroot 1 init\nu0_a10 4321 com.example.app\n"),
        )
        .reply(
            "frida-ps -D R58M1234AB",
            Reply::ok("PID Name\n--- ----\n12 init\n"),
        );

    let processes = harness.adb().processes(SERIAL).await.expect("a list");

    assert_eq!(
        processes.len(),
        2,
        "the ADB answer is not replaced by a worse one"
    );
    assert!(processes
        .iter()
        .any(|process| process.name == "com.example.app"));
}

#[tokio::test]
async fn a_host_without_frida_ps_keeps_the_adb_process_list() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("shell ps -A", Reply::ok("USER PID NAME\nroot 1 init\n"));

    let processes = harness.adb().processes(SERIAL).await.expect("a list");

    assert_eq!(processes.len(), 1);
    assert_eq!(processes[0].name, "init");
    assert!(!harness.executor().saw("frida-ps"));
}

#[tokio::test]
async fn frida_ps_lists_a_remote_endpoint_with_its_token() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps -H 127.0.0.1:7891",
        Reply::ok("     PID  Name\n    ----  --------\n    1234  com.example.app\n"),
    );

    let processes = harness
        .adb()
        .frida_processes(None, Some(" 127.0.0.1:7891 "), Some(" secret "))
        .await
        .expect("the remote list answers");

    assert_eq!(processes.len(), 1);
    assert_eq!(processes[0].pid, 1234);
    assert_eq!(processes[0].package.as_deref(), Some("com.example.app"));
    assert!(
        harness
            .executor()
            .saw("frida-ps -H 127.0.0.1:7891 --token secret"),
        "the endpoint and the token are one argument each: {:?}",
        harness.executor().calls()
    );
}

#[tokio::test]
async fn frida_ps_over_usb_uses_d_and_omits_a_blank_token() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps -D R58M1234AB",
        Reply::ok("PID Name\n--- ----\n42 init\n"),
    );

    harness
        .adb()
        .frida_processes(Some(SERIAL), None, Some("   "))
        .await
        .expect("the USB list answers");

    let calls = harness.executor().calls();
    assert_eq!(calls, ["frida-ps -D R58M1234AB"], "{calls:?}");
    assert!(!calls.iter().any(|call| call.contains("--token")));
}

#[tokio::test]
async fn a_remote_endpoint_with_a_shell_metacharacter_never_reaches_a_child() {
    let harness = Harness::new();
    with_frida_ps(&harness);

    for host in [
        "127.0.0.1:7891;id",
        "host|sh",
        "host`id`",
        "host$HOME",
        "host name",
    ] {
        let error = harness
            .adb()
            .frida_processes(None, Some(host), None)
            .await
            .expect_err("the endpoint is refused");
        assert_eq!(error.code, ErrorCode::DeviceNotFound, "{host}");
    }

    assert!(harness.executor().calls().is_empty());
}

#[tokio::test]
async fn remote_server_status_reports_a_running_matching_server() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps -H 127.0.0.1:7891",
        Reply::ok("PID Name\n--- ----\n42 com.example.app\n"),
    );

    let status = harness
        .adb()
        .remote_server_status("127.0.0.1:7891", Some("secret"))
        .await
        .expect("a status is always reported");

    assert_eq!(status.state, ServerState::Running);
    assert_eq!(status.path.as_deref(), Some("remote://127.0.0.1:7891"));
    assert_eq!(status.cli_version.as_deref(), Some(FRIDA_VERSION));
    assert_eq!(status.server_version.as_deref(), Some(FRIDA_VERSION));
    assert!(status.version_match);
    assert!(status.is_ready());
    assert_eq!(status.error, None);
}

#[tokio::test]
async fn remote_server_status_reports_stopped_without_leaking_the_token() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps -H 127.0.0.1:7891",
        Reply::fail("Failed to connect: authentication rejected for token secret\n"),
    );

    let status = harness
        .adb()
        .remote_server_status("127.0.0.1:7891", Some("secret"))
        .await
        .expect("an unreachable endpoint is not an error");

    assert_eq!(status.state, ServerState::Stopped);
    assert_eq!(status.server_version, None);
    assert!(!status.version_match);
    let error = status.error.expect("the reason is reported");
    assert!(
        !error.contains("secret"),
        "the token must never reach a status: {error}"
    );
    assert!(error.contains("127.0.0.1:7891"), "{error}");
}

#[test]
fn validate_remote_host_trims_and_refuses_unsafe_values() {
    assert_eq!(
        validate_remote_host("  127.0.0.1:7891 ").expect("valid"),
        "127.0.0.1:7891"
    );
    assert_eq!(
        validate_remote_host("frida.example.com").expect("valid"),
        "frida.example.com"
    );

    for host in [
        "",
        "   ",
        "host name",
        "host\ttab",
        "host\u{0}nul",
        "host;id",
        "host&id",
        "host|id",
        "host$HOME",
        "host`id`",
        "host\"quoted\"",
        "host'quoted'",
        "host<redirect",
        "host>redirect",
    ] {
        let error = validate_remote_host(host).expect_err("the endpoint is refused");
        assert_eq!(error.code, ErrorCode::DeviceNotFound, "{host:?}");
        if !host.trim().is_empty() {
            assert!(
                !error.message.contains(host.trim()),
                "the rejected value is not echoed back: {}",
                error.message
            );
        }
    }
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
async fn server_start_picks_matching_sibling_binary_when_default_path_mismatches() {
    let harness = Harness::new();
    let sibling = "/data/local/tmp/frida-server-16";
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("7777")])
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok(DEFAULT_SERVER_PATH),
        )
        .reply(
            "for f in '/data/local/tmp'/frida-server*",
            Reply::ok(format!(
                "{DEFAULT_SERVER_PATH}\n{sibling}\n/data/local/tmp/frida-server.log\n"
            )),
        )
        .reply("shell chmod 755", Reply::ok(""))
        .reply(
            format!("shell {DEFAULT_SERVER_PATH} --version"),
            Reply::ok("17.99.0\n"),
        )
        .reply(
            format!("shell {sibling} --version"),
            Reply::ok(FRIDA_VERSION),
        )
        .reply("readlink /proc/7777/exe", Reply::ok(format!("{sibling}\n")))
        .reply("su -c 'rm -f", Reply::ok(""));

    let status = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL))
        .await
        .expect("matching sibling binary starts cleanly");

    assert_eq!(status.state, ServerState::Running);
    assert_eq!(status.path.as_deref(), Some(sibling));
    assert_eq!(status.server_version.as_deref(), Some(FRIDA_VERSION));
    assert!(status.version_match);
    assert!(harness.executor().saw(sibling));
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

#[tokio::test]
async fn a_stopped_device_still_reports_the_server_binary_it_carries() {
    let harness = Harness::new();
    harness
        .executor()
        .reply("pidof frida-server", Reply::silent())
        .reply("ps -A | grep", Reply::ok(""))
        // The device carries a versioned binary, not the default path.
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::fail("not found"),
        )
        .reply(
            "for f in '/data/local/tmp'/frida-server*;",
            Reply::ok("/data/local/tmp/frida-server-16\n"),
        )
        .reply("--version", Reply::ok(FRIDA_VERSION));

    let status = harness
        .adb()
        .server_status(SERIAL, None)
        .await
        .expect("the status is read");

    assert_eq!(status.state, ServerState::Stopped);
    assert_eq!(status.pid, None);
    assert_eq!(
        status.path.as_deref(),
        Some("/data/local/tmp/frida-server-16"),
        "a stopped server must still say which binary the device has"
    );
    assert_eq!(
        status.server_version, None,
        "nothing runs, so nothing answered"
    );
}

#[tokio::test]
async fn a_start_without_a_remote_path_does_not_pin_the_default_one() {
    let harness = Harness::new();
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("900")])
        .reply("ps -A | grep", Reply::ok(""))
        // The default path is absent; only the versioned sibling exists.
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::fail("absent"),
        )
        .reply(
            "for f in '/data/local/tmp'/frida-server*;",
            Reply::ok("/data/local/tmp/frida-server-17\n"),
        )
        .reply(
            "if [ -f '/data/local/tmp/frida-server-17' ]; then printf",
            Reply::ok("/data/local/tmp/frida-server-17"),
        )
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok(FRIDA_VERSION))
        .reply("su -c 'rm -f", Reply::ok(""));

    let status = harness
        .adb()
        .server_start(ServerStartRequest::new(SERIAL).with_expected_version(FRIDA_VERSION))
        .await
        .expect("the versioned on-device binary is reused");

    assert_eq!(status.state, ServerState::Running);
    assert!(status.version_match);
    let calls = harness.executor().calls();
    assert!(
        calls
            .iter()
            .any(|call| call.contains("/data/local/tmp/frida-server-17 --version")),
        "the versioned sibling must be verified: {calls:?}"
    );
    assert!(
        !calls.iter().any(|call| call.contains("push")),
        "no push is needed when the device already carries a matching binary"
    );
}

#[tokio::test]
async fn a_start_that_names_a_remote_path_still_honours_it() {
    let harness = Harness::new();
    let local = local_artifact(&harness);
    harness
        .executor()
        .replies("pidof frida-server", [Reply::silent(), Reply::ok("901")])
        .reply("ps -A | grep", Reply::ok(""))
        .reply(
            "if [ -d '/data/local/tmp/custom-server' ]; then printf",
            Reply::ok("missing"),
        )
        .reply("push", Reply::ok("1 file pushed"))
        .reply("shell chmod 755", Reply::ok(""))
        .reply("--version", Reply::ok(FRIDA_VERSION))
        .reply("su -c 'rm -f", Reply::ok(""));

    harness
        .adb()
        .server_start(
            ServerStartRequest::new(SERIAL)
                .with_local_path(&local)
                .with_remote_path("/data/local/tmp/custom-server"),
        )
        .await
        .expect("the named path is used");

    let calls = harness.executor().calls();
    assert!(
        calls
            .iter()
            .any(|call| call.contains("push") && call.contains("/data/local/tmp/custom-server")),
        "an explicit remote path is a pin, not a hint: {calls:?}"
    );
}

#[test]
fn a_package_name_is_accepted_only_in_android_grammar() {
    for valid in [
        "com.example.app",
        "a.b",
        "com.example.app_2",
        "com.example.a1.b2",
        "Com.Example.App",
    ] {
        assert!(
            super::is_safe_package_name(valid),
            "{valid} must be accepted"
        );
    }

    for invalid in [
        "",
        "   ",
        "com",
        ".com.example",
        "com..example",
        "com.example.",
        "1com.example",
        "com.example; reboot",
        "com/example",
        "com.example/../../data",
        "$(id)",
        "com.例子.app",
        "com.example app",
    ] {
        assert!(
            !super::is_safe_package_name(invalid),
            "{invalid:?} must be refused"
        );
    }
}

#[test]
fn a_packer_is_detected_from_its_library_name() {
    let entries = vec![
        "lib/arm64-v8a/libjiagu.so".to_owned(),
        "classes.dex".to_owned(),
        "assets/ijiami.dat".to_owned(),
    ];

    let detected = super::detect_protections_from_entries(&entries);

    assert_eq!(detected.len(), 2, "{detected:?}");
    assert_eq!(detected[0].vendor, "360 Jiagu");
    assert_eq!(detected[0].category, "packer");
    assert_eq!(detected[0].risk_level, "high");
    assert_eq!(detected[0].indicators, ["lib/arm64-v8a/libjiagu.so"]);
    assert!(!detected[0].hook_advice.is_empty());
    assert_eq!(detected[1].vendor, "iJiami");
}

#[test]
fn every_known_packer_and_anti_debug_library_is_recognised() {
    let cases = [
        ("libshella-1.0.so", "Tencent Legu"),
        ("libshellx.so", "Tencent Legu"),
        ("mix.dex", "Tencent Legu"),
        ("libsecexe.so", "Bangcle SecShell"),
        ("libDexHelper.so", "Bangcle SecShell"),
        ("secData0.jar", "Bangcle SecShell"),
        ("libexecmain.so", "iJiami"),
        ("libbaiduprotect.so", "Baidu Protect"),
        ("libnesec.so", "NetEase Yidun"),
        ("libx3g.so", "Dingxiang Naga"),
        ("libddog.so", "Dingxiang Naga"),
        ("libkwscmm.so", "KiwiSec PayEgis"),
        ("libegis.so", "KiwiSec PayEgis"),
        ("/data/data/com.example.app/.jiagu", "360 Jiagu"),
    ];

    for (entry, vendor) in cases {
        let detected = super::detect_protections_from_entries(&[entry.to_owned()]);

        assert_eq!(detected.len(), 1, "{entry} must match exactly one product");
        assert_eq!(detected[0].vendor, vendor, "{entry}");
        assert!(
            !detected[0].indicators.is_empty(),
            "{entry} must name its evidence"
        );
    }
}

#[test]
fn a_clean_apk_detects_nothing() {
    let entries = vec![
        "classes.dex".to_owned(),
        "lib/arm64-v8a/libc++_shared.so".to_owned(),
        "resources.arsc".to_owned(),
        String::new(),
    ];

    assert!(super::detect_protections_from_entries(&entries).is_empty());
    assert!(super::detect_protections_from_entries(&[]).is_empty());
}

#[test]
fn a_detection_quotes_a_bounded_number_of_indicators() {
    let entries: Vec<String> = (0..50)
        .map(|index| format!("lib/arm64-v8a/libjiagu_{index}.so"))
        .collect();

    let detected = super::detect_protections_from_entries(&entries);

    assert_eq!(detected.len(), 1);
    assert_eq!(
        detected[0].indicators.len(),
        super::MAX_INDICATORS,
        "a hundred matching entries must not become a hundred indicators"
    );
}

#[tokio::test]
async fn the_apk_protection_report_names_the_packers_it_found() {
    let harness = Harness::new();
    harness
        .executor()
        .reply(
            "shell pm path",
            Reply::ok("package:/data/app/~~a==/com.example.app-1==/base.apk\n"),
        )
        .reply(
            "unzip -l '/data/app/~~a==/com.example.app-1==/base.apk'",
            Reply::ok(
                "Archive: base.apk\n\
                 lib/arm64-v8a/libjiagu.so\n\
                 classes.dex\n",
            ),
        )
        .reply("ls -1R", Reply::fail("denied"));

    let report = harness
        .adb()
        .inspect_apk_protections(SERIAL, "com.example.app")
        .await
        .expect("the report is produced");

    assert_eq!(report.package, "com.example.app");
    assert_eq!(
        report.apk_paths,
        ["/data/app/~~a==/com.example.app-1==/base.apk"]
    );
    assert_eq!(report.protections.len(), 1);
    assert_eq!(report.protections[0].vendor, "360 Jiagu");
    assert!(
        !report.safe_to_hook_app_classes,
        "a packer hides the app's own classes"
    );
    assert!(report.summary.contains("360 Jiagu"), "{}", report.summary);
}

#[tokio::test]
async fn an_apk_without_a_packer_is_safe_to_hook() {
    let harness = Harness::new();
    harness
        .executor()
        .reply(
            "shell pm path",
            Reply::ok("package:/data/app/~~b==/com.example.app-2==/base.apk\n"),
        )
        .reply(
            "unzip -l",
            Reply::ok("classes.dex\nlib/arm64-v8a/libnative.so\n"),
        )
        .reply("ls -1R", Reply::fail("not found"));

    let report = harness
        .adb()
        .inspect_apk_protections(SERIAL, "com.example.app")
        .await
        .expect("the report is produced");

    assert!(report.protections.is_empty());
    assert!(report.safe_to_hook_app_classes);
    assert!(
        report.summary.contains("No known packer"),
        "{}",
        report.summary
    );
}

#[tokio::test]
async fn an_unsafe_package_never_reaches_a_device_path() {
    let harness = Harness::new();

    let error = harness
        .adb()
        .inspect_apk_protections(SERIAL, "com.example; reboot")
        .await
        .expect_err("the name is not a package");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert!(
        harness.executor().calls().is_empty(),
        "nothing may be sent for a refused name: {:?}",
        harness.executor().calls()
    );

    let blank = harness
        .adb()
        .inspect_apk_protections("  ", "com.example.app")
        .await
        .expect_err("a serial is required");
    assert_eq!(blank.code, ErrorCode::DeviceNotFound);
}

#[tokio::test]
async fn crash_evidence_collects_every_source_it_can_read() {
    let harness = Harness::new();
    harness
        .executor()
        .reply(
            "shell logcat -d -b crash",
            Reply::ok("FATAL EXCEPTION: main\n  at com.example.app.Main.run(Main.java:7)\n"),
        )
        .reply("shell logcat -d -t 120", Reply::ok("DEBUG: signal 11\n"))
        .reply(
            "dumpsys dropbox",
            Reply::ok("data_app_native_crash\nProcess: com.example.app\n"),
        )
        // Reads are matched before the listing that names the file: the fake
        // answers the first rule whose needle appears anywhere in the command.
        .reply("gzip -dc", Reply::ok("line one\nline two\n"))
        .reply("head -n 80", Reply::fail("no such file"))
        .reply("tombstones", Reply::fail("no such directory"))
        .reply("crashsdk/logs", Reply::ok("latest.log.gz\nolder.log\n"));

    let evidence = harness
        .adb()
        .collect_crash_evidence(SERIAL, Some("com.example.app"))
        .await
        .expect("collection is best-effort");

    assert_eq!(evidence.serial, SERIAL);
    assert_eq!(evidence.package.as_deref(), Some("com.example.app"));
    assert_eq!(
        evidence.crash_logcat,
        [
            "FATAL EXCEPTION: main",
            "  at com.example.app.Main.run(Main.java:7)"
        ]
    );
    assert_eq!(evidence.runtime_logcat, ["DEBUG: signal 11"]);
    assert_eq!(evidence.dropbox.len(), 2);
    assert_eq!(evidence.app_crash_logs.len(), 1);
    assert_eq!(
        evidence.app_crash_logs[0].path,
        "/data/data/com.example.app/crashsdk/logs/latest.log.gz"
    );
    assert_eq!(evidence.app_crash_logs[0].lines, ["line one", "line two"]);
    assert!(!evidence.is_empty());
    assert!(
        evidence.summary.starts_with("Collected"),
        "{}",
        evidence.summary
    );
    assert!(!evidence.collected_at.is_empty());
}

#[tokio::test]
async fn crash_evidence_survives_a_device_that_answers_nothing() {
    let harness = Harness::new();

    let evidence = harness
        .adb()
        .collect_crash_evidence(SERIAL, None)
        .await
        .expect("an empty collection is not an error");

    assert!(evidence.is_empty());
    assert!(
        evidence.summary.contains("No crash evidence"),
        "{}",
        evidence.summary
    );
    assert!(evidence.app_crash_logs.is_empty());
}

#[tokio::test]
async fn crash_evidence_never_names_an_unsafe_app_directory() {
    let harness = Harness::new();
    harness.executor().reply("shell", Reply::ok(""));

    let evidence = harness
        .adb()
        .collect_crash_evidence(SERIAL, Some("../etc"))
        .await
        .expect("the collection skips the app-private source");

    assert!(evidence.app_crash_logs.is_empty());
    assert!(
        harness
            .executor()
            .calls()
            .iter()
            .all(|call| !call.contains("etc")),
        "an unsafe package must not be interpolated into a path: {:?}",
        harness.executor().calls()
    );
}

// ---------------------------------------------------------------------------
// Multi-platform discovery, Frida's own app list, and USB iOS server probing
// ---------------------------------------------------------------------------

/// The `frida-ls-devices` table a USB iPhone shows up in.
fn frida_ls_devices_listing(with_android: bool) -> Reply {
    let divider = "------------------  ----  -----------------  --------------------";
    let mut output = format!("Id                  Type  Name               OS\n{divider}\n");
    output.push_str(&format!(
        "{:<18}  {:<4}  {:<17}  {}\n",
        "local", "local", "Local System", "Windows 11"
    ));
    if with_android {
        output.push_str(&format!(
            "{:<18}  {:<4}  {:<17}  {}\n",
            SERIAL, "usb", "SM_G973F", "Android 11"
        ));
    }
    output.push_str(&format!(
        "{:<18}  {:<4}  {:<17}  {}\n",
        "3c2f9e8b1a2b3c4d", "usb", "iPhone 14 Pro Max", "iPhone OS 16.5.1"
    ));

    Reply::ok(output)
}

/// A `frida-ps -ai` listing with the CJK names a real iPhone reports.
fn frida_apps_listing() -> Reply {
    Reply::ok(
        " PID  Name             Identifier\n\
         ----  ---------------  --------------------------------------------\n\
          620  Chrome           com.google.chrome.ios\n\
          614  地图               com.apple.Maps\n\
            -  备忘录              com.apple.mobilenotes\n\
          700  微信               com.tencent.xin\n",
    )
}

/// Adds `frida-ls-devices` to the harness PATH and resolves it.
fn with_frida_ls_devices(harness: &Harness) {
    let _ = harness
        .platform()
        .write_executable("bin", "frida-ls-devices");
    harness.toolchain().invalidate();
}

/// Removes `adb` from the harness PATH while keeping the Frida tools resolvable.
fn without_adb_but_with_frida(harness: &Harness) {
    let bin = harness.platform().root().join("bin");
    for name in ["adb", "adb.exe"] {
        let _ = std::fs::remove_file(bin.join(name));
    }
    harness.toolchain().invalidate();
}

#[tokio::test]
async fn a_usb_ios_device_is_found_without_adb_and_remembers_its_platform() {
    let harness = Harness::new();
    without_adb_but_with_frida(&harness);
    with_frida_ls_devices(&harness);
    harness
        .executor()
        .reply("frida-ls-devices", frida_ls_devices_listing(false));

    let adb = harness.adb();
    let devices = adb
        .devices()
        .await
        .expect("Frida finds the phone even though adb does not");

    assert_eq!(devices.len(), 1);
    let phone = &devices[0];
    assert_eq!(phone.serial, "3c2f9e8b1a2b3c4d");
    assert_eq!(phone.platform, DevicePlatform::Ios);
    assert_eq!(phone.label(), "iPhone 14 Pro Max");
    assert_eq!(phone.os_version.as_deref(), Some("iPhone OS 16.5.1"));
    assert!(phone.is_authorized);

    assert!(
        adb.is_ios_serial("3c2f9e8b1a2b3c4d"),
        "the last scan is cached, so a command needs no second frida-ls-devices"
    );
    assert!(!adb.is_ios_serial(SERIAL), "an unseen serial is not iOS");
    assert!(!adb.is_ios_serial("   "));

    let calls = harness.executor().calls();
    assert_eq!(harness.executor().count("frida-ls-devices"), 1);
    assert!(
        calls.iter().all(|call| !call.starts_with("adb ")),
        "a host with no adb must not have tried to spawn one: {calls:?}"
    );
    assert!(
        adb.is_ios_serial("3c2f9e8b1a2b3c4d"),
        "the cache answers a second question without a new scan"
    );
    assert_eq!(harness.executor().count("frida-ls-devices"), 1);
}

#[tokio::test]
async fn a_usb_ios_device_is_merged_into_the_adb_list() {
    let harness = Harness::new();
    with_frida_ls_devices(&harness);
    harness.executor().reply("devices -l", device_listing());
    harness
        .executor()
        .reply("frida-ls-devices", frida_ls_devices_listing(true));

    let adb = harness.adb();
    let devices = adb.devices().await.expect("the listing is read");

    let serials: Vec<&str> = devices.iter().map(|d| d.serial.as_str()).collect();
    assert_eq!(
        serials,
        ["192.168.1.31:5555", "3c2f9e8b1a2b3c4d", SERIAL],
        "the iPhone is appended and the list stays sorted, without a duplicate"
    );
    assert_eq!(
        devices
            .iter()
            .find(|d| d.serial == "3c2f9e8b1a2b3c4d")
            .map(|d| d.platform),
        Some(DevicePlatform::Ios)
    );
    assert_eq!(
        devices
            .iter()
            .find(|d| d.serial == SERIAL)
            .map(|d| d.platform),
        Some(DevicePlatform::Android),
        "the adb row keeps its own platform"
    );
    assert!(
        !adb.is_ios_serial(SERIAL),
        "an Android serial is not an iOS one"
    );
}

#[tokio::test]
async fn an_adb_failure_still_reports_a_device_frida_can_see() {
    let harness = Harness::new();
    with_frida_ls_devices(&harness);
    harness
        .executor()
        .reply("devices -l", Reply::fail("error: cannot connect to daemon"));
    harness
        .executor()
        .reply("frida-ls-devices", frida_ls_devices_listing(false));

    let devices = harness.adb().devices().await.expect("Frida answers");

    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].platform, DevicePlatform::Ios);
}

#[tokio::test]
async fn an_adb_failure_with_no_usb_device_still_reports_the_adb_error() {
    let harness = Harness::new();
    with_frida_ls_devices(&harness);
    harness
        .executor()
        .reply("devices -l", Reply::fail("error: cannot connect to daemon"));
    harness
        .executor()
        .reply("frida-ls-devices", Reply::ok("Id  Type  Name  OS\n"));

    let error = harness.adb().devices().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::AdbUnavailable);
}

#[tokio::test]
async fn frida_apps_parses_the_iphone_listing_and_filters_system_bundles() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply("frida-ps", frida_apps_listing());

    let apps = harness
        .adb()
        .frida_apps(Some(SERIAL), None, None, false)
        .await
        .expect("the app list is read");

    assert_eq!(
        apps.iter()
            .map(|app| (app.name.as_str(), app.package.as_str()))
            .collect::<Vec<_>>(),
        [
            ("Chrome", "com.google.chrome.ios"),
            ("微信", "com.tencent.xin"),
        ]
    );
    assert!(
        harness.executor().saw("frida-ps -D R58M1234AB -ai"),
        "a USB device is addressed with -D and asked for identifiers: {:?}",
        harness.executor().calls()
    );
}

#[tokio::test]
async fn frida_apps_sends_the_token_beside_the_host_and_never_logs_it() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply("frida-ps", frida_apps_listing());

    let apps = harness
        .adb()
        .frida_apps(None, Some("127.0.0.1:7891"), Some("secret"), true)
        .await
        .expect("the endpoint answers");

    assert_eq!(apps.len(), 4, "include_system keeps the Apple bundles");
    let calls = harness.executor().calls();
    assert!(calls
        .iter()
        .any(|call| call.contains("frida-ps -H 127.0.0.1:7891 --token secret -ai")));
    for event in harness.sink().events() {
        let encoded = serde_json::to_string(event.body()).expect("the event serialises");
        assert!(
            !encoded.contains("secret"),
            "a token must never be logged: {encoded}"
        );
    }
}

#[tokio::test]
async fn frida_apps_reports_a_protocol_mismatch_as_a_version_error() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::fail(
            "Failed to communicate with remote frida-server; please ensure that major versions \
             match and that the remote Frida has the feature you are trying to use",
        ),
    );

    let error = harness
        .adb()
        .frida_apps(Some(SERIAL), None, None, false)
        .await
        .unwrap_err();

    assert_eq!(error.code, ErrorCode::ServerVersionMismatch);
}

#[tokio::test]
async fn a_usb_ios_server_reports_running_when_frida_ps_answers() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::ok("     PID  Name\n    ----  ----\n     1  SpringBoard\n"),
    );

    let status = harness
        .adb()
        .usb_frida_server_status("3c2f9e8b1a2b3c4d")
        .await
        .expect("the probe answers");

    assert_eq!(status.state, ServerState::Running);
    assert_eq!(status.path.as_deref(), Some("usb-frida://ios"));
    assert!(status.version_match);
    assert_eq!(status.server_version.as_deref(), Some(FRIDA_VERSION));
    assert!(status.is_ready());
    assert!(harness.executor().saw("frida-ps -D 3c2f9e8b1a2b3c4d"));
}

#[tokio::test]
async fn a_usb_ios_server_reports_mismatch_on_a_protocol_error() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::fail("ProtocolError: invalid message type"),
    );

    let status = harness
        .adb()
        .usb_frida_server_status("3c2f9e8b1a2b3c4d")
        .await
        .expect("a mismatch is a report, not an error");

    assert_eq!(status.state, ServerState::Mismatch);
    assert_eq!(status.path.as_deref(), Some("usb-frida://ios"));
    assert!(!status.version_match);
    let error = status.error.expect("the mismatch is explained");
    assert!(
        error.contains("major version") && error.contains("Toolchain"),
        "the message must name the fix: {error}"
    );
}

#[tokio::test]
async fn a_usb_ios_server_with_no_answer_is_stopped() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::fail("unable to connect to remote frida-server"),
    );

    let status = harness
        .adb()
        .usb_frida_server_status("3c2f9e8b1a2b3c4d")
        .await
        .expect("the probe answers");

    assert_eq!(status.state, ServerState::Stopped);
    assert!(
        status
            .error
            .as_deref()
            .is_some_and(|error| error.contains("No Frida server answered")),
        "{:?}",
        status.error
    );
}

#[tokio::test]
async fn a_gadget_endpoint_reports_its_own_path_and_a_mismatch() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().replies(
        "frida-ps",
        [
            Reply::ok("     PID  Name\n    ----  ----\n     0  Gadget\n"),
            Reply::fail("Failed to load script: Error: ProtocolError: unexpected message type"),
        ],
    );

    let adb = harness.adb();
    let status = adb
        .gadget_server_status("127.0.0.1:27042", None)
        .await
        .expect("the gadget answers");
    assert_eq!(status.state, ServerState::Running);
    assert_eq!(status.path.as_deref(), Some("gadget://127.0.0.1:27042"));
    assert!(status.is_ready());

    let status = adb
        .gadget_server_status("127.0.0.1:27042", None)
        .await
        .expect("the gadget answers");
    assert_eq!(status.state, ServerState::Mismatch);
    assert_eq!(status.path.as_deref(), Some("gadget://127.0.0.1:27042"));
    assert!(
        status
            .error
            .as_deref()
            .is_some_and(|error| error.contains("major version")),
        "{:?}",
        status.error
    );
}

#[tokio::test]
async fn a_remote_server_reports_mismatch_instead_of_stopped() {
    let harness = Harness::new();
    with_frida_ps(&harness);
    harness.executor().reply(
        "frida-ps",
        Reply::fail(
            "Failed to communicate with remote frida-server; please ensure that major versions \
             match and that the remote Frida has the feature you are trying to use",
        ),
    );

    let status = harness
        .adb()
        .remote_server_status("127.0.0.1:7891", None)
        .await
        .expect("a mismatch is a report, not an error");

    assert_eq!(status.state, ServerState::Mismatch);
    assert_eq!(status.path.as_deref(), Some("remote://127.0.0.1:7891"));
    assert!(
        status
            .error
            .as_deref()
            .is_some_and(|error| error.contains("major version")),
        "{:?}",
        status.error
    );
}
