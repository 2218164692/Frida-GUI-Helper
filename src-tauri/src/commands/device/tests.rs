//! Contract tests for the device transport commands.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, run, wire_keys, Harness};
use crate::core::adb::test_support::Reply;
use crate::error::ErrorCode;

const SERIAL: &str = "R58M1234AB";

const DEVICES: &str = "List of devices attached\n\
R58M1234AB            device usb:1-1 product:demo model:Pixel_7 device:panther transport_id:1\n\
EMULATOR01            offline\n";

fn harness() -> Harness {
    let harness = Harness::new();
    harness
        .executor
        .reply("devices -l", Reply::ok(DEVICES))
        .reply(
            "pm list packages",
            Reply::ok("package:/data/app/base.apk=com.example.app\n"),
        )
        .reply(
            "ps -A",
            Reply::ok("USER      PID   PPID  NAME\nroot      1     0     init\n"),
        );
    harness
}

#[test]
fn device_list_reports_every_transport_with_its_camel_case_fields() {
    let harness = harness();

    let devices = run(device_list(harness.state())).expect("adb answers");
    let encoded = serde_json::to_value(&devices).expect("devices serialise");

    assert_eq!(encoded.as_array().map(Vec::len), Some(2));
    let online = encoded
        .as_array()
        .and_then(|devices| {
            devices
                .iter()
                .find(|device| field(device, "serial") == &json!(SERIAL))
        })
        .expect("the attached device is reported");
    let offline = encoded
        .as_array()
        .and_then(|devices| {
            devices
                .iter()
                .find(|device| field(device, "serial") == &json!("EMULATOR01"))
        })
        .expect("the unauthorized transport is reported too");

    assert_eq!(
        wire_keys(online),
        [
            "isAuthorized",
            "model",
            "product",
            "serial",
            "state",
            "transportId"
        ]
    );
    assert_eq!(field(online, "model"), &json!("Pixel_7"));
    assert_eq!(field(online, "isAuthorized"), &json!(true));
    assert_eq!(field(offline, "isAuthorized"), &json!(false));
}

#[test]
fn device_apps_asks_for_third_party_only_by_default() {
    let harness = harness();

    let apps = run(device_apps(
        harness.state(),
        decode(json!({"serial": SERIAL, "includeSystem": false})),
    ))
    .expect("adb answers");
    let encoded = serde_json::to_value(&apps).expect("apps serialise");

    assert_eq!(
        wire_keys(&encoded[0]),
        ["name", "package", "path", "system"]
    );
    assert_eq!(field(&encoded[0], "package"), &json!("com.example.app"));

    let call = harness
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("pm list packages"))
        .expect("the package list was requested");
    assert!(call.contains("-3"), "third-party only: {call}");
}

#[test]
fn device_processes_maps_the_ps_table_onto_camel_case_rows() {
    let harness = harness();

    let processes = run(device_processes(
        harness.state(),
        decode(json!({"serial": SERIAL})),
    ))
    .expect("adb answers");
    let encoded = serde_json::to_value(&processes).expect("processes serialise");

    assert!(!encoded.as_array().map(Vec::is_empty).unwrap_or(true));
    assert_eq!(wire_keys(&encoded[0]), ["name", "package", "pid", "user"]);
    assert_eq!(field(&encoded[0], "pid"), &json!(1));
}

#[test]
fn a_blank_serial_is_refused_before_adb_is_touched() {
    let harness = harness();

    for error in [
        run(device_apps(
            harness.state(),
            decode(json!({"serial": "  ", "includeSystem": false})),
        ))
        .expect_err("blank serial"),
        run(device_processes(
            harness.state(),
            decode(json!({"serial": ""})),
        ))
        .expect_err("blank serial"),
        run(server_status(
            harness.state(),
            decode(json!({"serial": ""})),
        ))
        .expect_err("blank serial"),
    ] {
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
    }

    assert!(
        harness.executor.calls().is_empty(),
        "the boundary check runs first: {:?}",
        harness.executor.calls()
    );
}

#[test]
fn server_status_reports_a_stopped_server_instead_of_failing() {
    let harness = Harness::new();
    harness
        .executor
        .reply("pidof frida-server", Reply::silent())
        .reply("[f]rida-server", Reply::ok(""));

    let status = run(server_status(
        harness.state(),
        decode(json!({"serial": SERIAL, "remotePath": null})),
    ))
    .expect("a stopped server is a status, not an error");
    let encoded = serde_json::to_value(&status).expect("the status serialises");

    assert_eq!(
        wire_keys(&encoded),
        [
            "cliVersion",
            "error",
            "path",
            "pid",
            "serverVersion",
            "state",
            "versionMatch"
        ]
    );
    assert_eq!(field(&encoded, "state"), &json!("stopped"));
    assert_eq!(
        field(&encoded, "cliVersion"),
        &json!(crate::state::test_support::FRIDA_VERSION)
    );
}

#[test]
fn server_stop_reports_that_nothing_was_running() {
    let harness = Harness::new();
    harness
        .executor
        .reply("pidof frida-server", Reply::silent())
        .reply("[f]rida-server", Reply::ok(""));

    let stop = run(server_stop(
        harness.state(),
        decode(json!({"serial": SERIAL})),
    ))
    .expect("stopping an idle device succeeds");
    let encoded = serde_json::to_value(&stop).expect("the outcome serialises");

    assert_eq!(wire_keys(&encoded), ["detail", "wasRunning"]);
    assert_eq!(field(&encoded, "wasRunning"), &json!(false));
}

#[test]
fn server_start_reuses_a_server_that_already_matches_the_cli() {
    let harness = Harness::new();
    harness
        .executor
        .reply("pidof frida-server", Reply::ok("4242"))
        .reply("if [ -f", Reply::ok("/data/local/tmp/frida-server"))
        .reply(
            "--version",
            Reply::ok(crate::state::test_support::FRIDA_VERSION),
        );

    let status = run(server_start(
        harness.state(),
        decode(json!({"serial": SERIAL})),
    ))
    .expect("an already-matching server is left alone");
    let encoded = serde_json::to_value(&status).expect("the status serialises");

    assert_eq!(field(&encoded, "state"), &json!("running"));
    assert_eq!(field(&encoded, "versionMatch"), &json!(true));
    assert_eq!(field(&encoded, "pid"), &json!("4242"));
    assert!(
        !harness.executor.saw("push"),
        "nothing is pushed to a device that already runs the right binary: {:?}",
        harness.executor.calls()
    );
}

#[test]
fn a_forced_restart_stops_pushes_verifies_and_polls_for_the_new_pid() {
    let harness = Harness::new();
    let artifact = harness.platform.write_file("cache/frida-server", "binary");
    harness
        .executor
        // 4242 before the stop, nothing once it was killed, 4242 after the launch.
        .replies(
            "pidof frida-server",
            [
                Reply::ok("4242"),
                Reply::ok("4242"),
                Reply::silent(),
                Reply::ok("4242"),
            ],
        )
        // `pidof` answered nothing, so the fallback scan runs and finds nothing.
        .reply("[f]rida-server", Reply::ok(""))
        .reply("printf directory", Reply::ok("missing"))
        .reply("printf '%s", Reply::ok("/data/local/tmp/frida-server"))
        .reply("push", Reply::ok("1 file pushed"))
        .reply("chmod", Reply::ok(""))
        .reply(
            "frida-server --version",
            Reply::ok(crate::state::test_support::FRIDA_VERSION),
        )
        .reply("su -c", Reply::ok(""));

    let status = run(server_start(
        harness.state(),
        decode(json!({
            "serial": SERIAL,
            "localPath": artifact.to_string_lossy(),
            "forceRestart": true,
        })),
    ))
    .expect("a forced start pushes, launches, and reports the new pid");
    let encoded = serde_json::to_value(&status).expect("the status serialises");

    assert!(
        harness.executor.saw("push"),
        "{:?}",
        harness.executor.calls()
    );
    assert!(
        harness.executor.saw("chmod"),
        "the pushed binary is made executable"
    );
    assert_eq!(field(&encoded, "state"), &json!("running"));
    assert_eq!(field(&encoded, "versionMatch"), &json!(true));
    assert_eq!(field(&encoded, "pid"), &json!("4242"));
}

/// A harness whose `frida-ps` resolves and whose remote endpoint answers.
///
/// The `frida-ps` binary is the one path a remote call needs: with no `adb`
/// channel there is nothing else to ask, and resolution has to land on a real
/// file before the scripted executor sees the command.
fn remote_harness(host: &str) -> Harness {
    let harness = Harness::new();
    let _ = harness.platform.write_executable("bin", "frida-ps");
    harness.platform.set_probe(
        "frida-ps",
        crate::platform::fake::ProbeResponse::Ok(
            crate::state::test_support::FRIDA_VERSION.to_owned(),
        ),
    );
    harness.executor.reply(
        format!("frida-ps -H {host}"),
        Reply::ok("  PID  Name\n-----  ----\n 4242  com.example.app\n"),
    );
    harness
}

#[test]
fn device_processes_uses_frida_ps_for_a_remote_endpoint_and_no_serial() {
    let host = "127.0.0.1:7891";
    let harness = remote_harness(host);

    let processes = run(device_processes(
        harness.state(),
        decode(json!({"remoteHost": host, "token": "s3cret"})),
    ))
    .expect("the remote endpoint answers");
    let encoded = serde_json::to_value(&processes).expect("processes serialise");

    assert_eq!(field(&encoded[0], "pid"), &json!(4242));
    assert_eq!(field(&encoded[0], "package"), &json!("com.example.app"));

    let call = harness
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("frida-ps"))
        .expect("frida-ps was asked");
    assert!(call.contains(&format!("-H {host}")), "{call}");
    assert!(
        call.contains("--token s3cret"),
        "the token travels beside -H only: {call}"
    );
    assert!(
        !harness.executor.saw("ps -A"),
        "a remote list never probes the device: {:?}",
        harness.executor.calls()
    );
    assert!(
        harness
            .state()
            .logs()
            .secrets()
            .iter()
            .any(|secret| secret == "s3cret"),
        "the token is registered for redaction before it is used"
    );
}

#[test]
fn a_saved_remote_connection_supplies_the_endpoint_and_token() {
    let host = "127.0.0.1:7892";
    let harness = remote_harness(host);
    let mut settings = harness.state().settings();
    settings.connection = crate::core::storage::ConnectionSettings {
        mode: crate::core::storage::ConnectionMode::Remote,
        remote_host: host.to_owned(),
        token: "saved-token".to_owned(),
    };
    harness
        .state()
        .save_settings(&settings)
        .expect("the connection is saved");

    let status =
        run(server_status(harness.state(), decode(json!({})))).expect("the saved endpoint answers");
    let encoded = serde_json::to_value(&status).expect("the status serialises");

    assert_eq!(field(&encoded, "path"), &json!(format!("remote://{host}")));
    assert_eq!(field(&encoded, "state"), &json!("running"));

    let call = harness
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("frida-ps"))
        .expect("frida-ps was asked");
    assert!(call.contains(&format!("-H {host}")), "{call}");
    assert!(call.contains("--token saved-token"), "{call}");
}

#[test]
fn a_remote_request_without_a_serial_needs_no_device_and_refuses_a_bad_endpoint() {
    let harness = Harness::new();

    let error = run(device_processes(harness.state(), decode(json!({}))))
        .expect_err("neither a serial nor an endpoint was named");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert!(error.message.contains("serial"), "{}", error.message);

    let error = run(device_processes(
        harness.state(),
        decode(json!({"remoteHost": "127.0.0.1; reboot"})),
    ))
    .expect_err("an endpoint carrying a shell metacharacter is unusable");
    assert_eq!(error.code, ErrorCode::DeviceNotFound);
    assert!(harness.executor.calls().is_empty(), "nothing was spawned");
}
