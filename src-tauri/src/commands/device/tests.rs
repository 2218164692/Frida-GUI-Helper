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
            "platform",
            "product",
            "serial",
            "state",
            "transportId"
        ],
        "osVersion is omitted for an adb device, which never reports one"
    );
    assert_eq!(field(online, "platform"), &json!("android"));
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

/// The serial a USB iPhone reports through Frida's own transport.
const IOS_SERIAL: &str = "3c2f9e8b1a2b3c4d";

/// A `frida-ps -ai` listing with the CJK names a real iPhone reports.
const IOS_APPS: &str = " PID  Name             Identifier\n\
 ----  ---------------  --------------------------------------------\n\
  620  Chrome           com.google.chrome.ios\n\
  614  地图               com.apple.Maps\n\
  700  微信               com.tencent.xin\n";

/// The one process a Gadget endpoint exposes.
const GADGET_PROCESSES: &str = "     PID  Name\n    ----  ----\n     0  Gadget\n";

/// A harness whose `frida-ps` resolves, so a Frida-native list is possible.
fn frida_ps_harness() -> Harness {
    let harness = Harness::new();
    let _ = harness.platform.write_executable("bin", "frida-ps");
    harness.platform.set_probe(
        "frida-ps",
        crate::platform::fake::ProbeResponse::Ok(
            crate::state::test_support::FRIDA_VERSION.to_owned(),
        ),
    );
    harness.state().toolchain.invalidate();
    harness
}

/// The `frida-ls-devices` listing that names one USB iPhone.
fn ios_devices() -> String {
    let divider = "------------------  ----  -----------------  --------------------";
    format!(
        "Id                  Type  Name               OS\n{divider}\n\
         {:<18}  {:<4}  {:<17}  {}\n",
        IOS_SERIAL, "usb", "iPhone 14 Pro Max", "iPhone OS 16.5.1"
    )
}

/// A harness whose device scan already cached `IOS_SERIAL` as a USB iPhone.
///
/// The cache is what every command reads (`Adb::is_ios_serial`), so the scan is
/// the one shared step; everything after it must reach Frida, never `adb`.
fn ios_harness(frida_ps: Reply) -> Harness {
    let harness = frida_ps_harness();
    let _ = harness.platform.write_executable("bin", "frida-ls-devices");
    harness.state().toolchain.invalidate();
    harness
        .executor
        .reply("devices -l", Reply::ok("List of devices attached\n"))
        .reply("frida-ls-devices", Reply::ok(ios_devices()))
        .reply("frida-ps", frida_ps);
    run(device_list(harness.state())).expect("the shared device scan answers");
    harness
}

/// Saves one connection mode so a command resolves it from the store.
fn save_connection(harness: &Harness, mode: crate::core::storage::ConnectionMode, host: &str) {
    let mut settings = harness.state().settings();
    settings.connection = crate::core::storage::ConnectionSettings {
        mode,
        remote_host: host.to_owned(),
        token: String::new(),
    };
    harness
        .state()
        .save_settings(&settings)
        .expect("the connection is saved");
}

#[test]
fn device_apps_uses_frida_ps_for_a_remote_endpoint_and_needs_no_serial() {
    let host = "127.0.0.1:7891";
    let harness = frida_ps_harness();
    harness.executor.reply("frida-ps", Reply::ok(IOS_APPS));

    let apps = run(device_apps(
        harness.state(),
        decode(json!({"remoteHost": host, "token": "s3cret", "includeSystem": true})),
    ))
    .expect("the remote endpoint answers");
    let encoded = serde_json::to_value(&apps).expect("apps serialise");

    assert_eq!(
        encoded.as_array().map(|apps| apps
            .iter()
            .map(|app| field(app, "name"))
            .collect::<Vec<_>>()),
        Some(vec![&json!("Chrome"), &json!("地图"), &json!("微信"),]),
        "a CJK display name is kept and a double-width one does not shift the id"
    );

    let call = harness
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("frida-ps"))
        .expect("frida-ps was asked");
    assert!(call.contains(&format!("-H {host}")), "{call}");
    assert!(
        call.contains("-ai"),
        "the application list is requested: {call}"
    );
    assert!(call.contains("--token s3cret"), "{call}");
    assert!(
        !harness.executor.saw("pm list packages"),
        "a remote list never probes a device: {:?}",
        harness.executor.calls()
    );
}

#[test]
fn device_apps_and_processes_use_frida_on_a_usb_iphone_and_never_adb() {
    let harness = ios_harness(Reply::ok(IOS_APPS));

    let apps = run(device_apps(
        harness.state(),
        decode(json!({"serial": IOS_SERIAL, "includeSystem": true})),
    ))
    .expect("the phone answers over USB");
    let encoded = serde_json::to_value(&apps).expect("apps serialise");
    assert_eq!(encoded.as_array().map(Vec::len), Some(3));

    let call = harness
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("frida-ps"))
        .expect("frida-ps was asked");
    assert!(call.contains(&format!("-D {IOS_SERIAL}")), "{call}");
    assert!(call.contains("-ai"), "{call}");

    let before = harness.executor.calls().len();
    let processes = run(device_processes(
        harness.state(),
        decode(json!({"serial": IOS_SERIAL})),
    ))
    .expect("the phone's process list answers");
    assert!(
        !processes.is_empty(),
        "the frida-ps listing is parsed into processes"
    );

    let new_calls = &harness.executor.calls()[before..];
    assert!(
        new_calls.iter().any(|call| call.contains("frida-ps")),
        "the USB iPhone is listed through Frida: {new_calls:?}"
    );
    assert!(
        new_calls.iter().all(|call| !call.contains("adb")),
        "a USB iPhone has no adb channel to use: {new_calls:?}"
    );
}

#[test]
fn server_status_reports_a_gadget_endpoint_and_a_remote_protocol_mismatch() {
    let gadget_host = "127.0.0.1:27042";
    let harness = frida_ps_harness();
    harness
        .executor
        .reply("frida-ps", Reply::ok(GADGET_PROCESSES));
    save_connection(
        &harness,
        crate::core::storage::ConnectionMode::Gadget,
        gadget_host,
    );

    let status =
        run(server_status(harness.state(), decode(json!({})))).expect("the gadget answers");
    let encoded = serde_json::to_value(&status).expect("the status serialises");
    assert_eq!(field(&encoded, "path"), &json!("gadget://127.0.0.1:27042"));
    assert_eq!(field(&encoded, "state"), &json!("running"));

    let call = harness
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("frida-ps"))
        .expect("frida-ps was asked");
    assert!(call.contains(&format!("-H {gadget_host}")), "{call}");
    assert!(
        harness
            .executor
            .calls()
            .iter()
            .all(|call| !call.contains("adb")),
        "a gadget needs no adb: {:?}",
        harness.executor.calls()
    );

    let remote = frida_ps_harness();
    remote.executor.reply(
        "frida-ps",
        Reply::fail(
            "Failed to communicate with remote frida-server; please ensure that major versions \
             match",
        ),
    );
    save_connection(
        &remote,
        crate::core::storage::ConnectionMode::Remote,
        "127.0.0.1:7891",
    );

    let status =
        run(server_status(remote.state(), decode(json!({})))).expect("a mismatch is a report");
    let encoded = serde_json::to_value(&status).expect("the status serialises");
    assert_eq!(field(&encoded, "state"), &json!("mismatch"));
    assert_eq!(
        field(&encoded, "path"),
        &json!("remote://127.0.0.1:7891"),
        "a mismatch still names the endpoint that answered"
    );
}

#[test]
fn server_status_on_a_usb_iphone_is_answered_over_frida() {
    let harness = ios_harness(Reply::ok(GADGET_PROCESSES));
    let before = harness.executor.calls().len();

    let status = run(server_status(
        harness.state(),
        decode(json!({"serial": IOS_SERIAL})),
    ))
    .expect("the USB iPhone answers");
    let encoded = serde_json::to_value(&status).expect("the status serialises");

    assert_eq!(field(&encoded, "path"), &json!("usb-frida://ios"));
    assert_eq!(field(&encoded, "state"), &json!("running"));

    let new_calls = &harness.executor.calls()[before..];
    assert!(
        new_calls
            .iter()
            .any(|call| call.contains(&format!("frida-ps -D {IOS_SERIAL}"))),
        "{new_calls:?}"
    );
    assert!(
        new_calls.iter().all(|call| !call.contains("adb")),
        "the USB transport replaces adb entirely: {new_calls:?}"
    );
}

#[test]
fn a_usb_iphone_server_lifecycle_is_refused_before_adb_is_touched() {
    let harness = ios_harness(Reply::ok(GADGET_PROCESSES));
    let before = harness.executor.calls().len();

    for error in [
        run(server_start(
            harness.state(),
            decode(json!({"serial": IOS_SERIAL})),
        ))
        .expect_err("a jailbroken iPhone's server is not pushed by adb"),
        run(server_stop(
            harness.state(),
            decode(json!({"serial": IOS_SERIAL})),
        ))
        .expect_err("nothing adb can kill"),
    ] {
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(
            error.message.contains("jailbroken") && error.message.contains("Sileo"),
            "the refusal names the mechanism that actually manages it: {}",
            error.message
        );
    }

    assert_eq!(
        harness.executor.calls().len(),
        before,
        "the refusal happens before any process is spawned: {:?}",
        harness.executor.calls()
    );
}
