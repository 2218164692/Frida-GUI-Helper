//! Tool behaviour: the envelopes, the added parameters, and the new tools.
//!
//! Every test here drives a real loopback listener against fake modules, so a
//! test proves the whole path an external agent takes: JSON-RPC in, tool
//! dispatch, core delegation, and the structured result back out.

use std::time::{Duration, Instant};

use serde_json::json;

use super::{Fixture, BRIDGE_ATTACH_FAIL, DEVICE_SERIAL};
use crate::core::adb::test_support::Reply;
use crate::core::operations::OperationId;
use crate::events::LogLevel;
use crate::platform::fake::ProbeResponse;

/// A script with two required parameters, so a merge is observable.
const TWO_PARAMS: &str = "/* @frida-gui {\"parameters\":[{\"name\":\"pkg\",\"type\":\"string\",\"required\":true},{\"name\":\"needle\",\"type\":\"string\",\"required\":true}]} */\nJava.perform(function () { attach('{{pkg}}', '{{needle}}'); });";

/// A script whose one parameter is a number, for strict profile validation.
const NUMBER_PARAM: &str = "/* @frida-gui {\"parameters\":[{\"name\":\"count\",\"type\":\"number\",\"required\":true}]} */\nconsole.log('{{count}}');";

/// A hook script that the safety analyzer must rate above `safe`.
const INVASIVE: &str =
    "Interceptor.attach(Module.getExportByName(null, 'open'), { onEnter() {} });";

/// Starts one CLI-run session and returns its id, without waiting for ready.
async fn cli_session(fixture: &Fixture, target: &str) -> String {
    let started = fixture
        .call(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "pid",
                "target": target,
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
            }),
        )
        .await;

    started["sessionId"]
        .as_str()
        .expect("a session id")
        .to_owned()
}

#[tokio::test]
async fn every_tool_response_carries_ok_and_a_failure_carries_the_error_fields() {
    let fixture = Fixture::start(false).await;

    for (name, arguments) in [
        ("get_workbench_status", json!({})),
        ("get_settings", json!({})),
        ("get_toolchain_snapshot", json!({})),
        ("list_hub_templates", json!({})),
        (
            "parse_script_params",
            json!({"source": "console.log('hi');"}),
        ),
        ("list_profiles", json!({})),
        ("list_sessions", json!({})),
        ("read_app_logs", json!({"limit": 5})),
    ] {
        let payload = fixture.call(name, arguments).await;
        assert_eq!(payload["ok"], json!(true), "{name}: {payload}");
    }

    let failure = fixture
        .refuse("call_rpc", json!({"sessionId": "nope", "method": "ping"}))
        .await;
    assert_eq!(failure["ok"], json!(false));
    assert_eq!(failure["code"], json!("session_not_found"));
    for field in ["message", "detail", "recovery", "retryable"] {
        assert!(
            failure.get(field).is_some(),
            "a failure keeps the AppError field {field}: {failure}"
        );
    }

    // A tool that reports its own verdict keeps it instead of gaining a second
    // `ok`: one key, one meaning. `toolchain-report` needs no device, and this
    // fixture has no `frida-ps`, so the operation itself reports `ok: false`
    // while the call succeeded.
    let raw = fixture
        .tool(
            "run_diagnostic_operation",
            json!({"operationId": "toolchain-report"}),
        )
        .await;
    assert_eq!(raw["isError"], json!(false), "{raw}");
    assert_eq!(
        raw["structuredContent"]["ok"],
        json!(false),
        "the operation's verdict is kept, not overwritten: {raw}"
    );
    let refused_operation = fixture
        .refuse(
            "run_diagnostic_operation",
            json!({"operationId": "device-abi"}),
        )
        .await;
    assert_eq!(refused_operation["code"], json!("params_invalid"));
}

#[tokio::test]
async fn call_rpc_and_eval_in_session_reach_the_bridge_and_refuse_a_cli_session() {
    let fixture = Fixture::bridged(false).await;

    let started = fixture
        .call(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "pid",
                "target": "4242",
                "scriptSource": "rpc.exports = { ping: () => 'pong' };",
                "checkServerReady": false,
                "waitForReadyMs": 5000,
            }),
        )
        .await;
    let id = started["sessionId"]
        .as_str()
        .expect("a session id")
        .to_owned();
    assert_eq!(started["session"]["runner"], json!("bridge"));
    assert_eq!(started["session"]["pid"], json!(4242));

    let called = fixture
        .call(
            "call_rpc",
            json!({"sessionId": id, "method": "ping", "args": [1, 2], "timeoutMs": 5000}),
        )
        .await;
    assert_eq!(called["sessionId"], json!(id));
    assert_eq!(called["method"], json!("ping"));
    assert_eq!(called["result"], json!({"method": "ping"}));

    let evaluated = fixture
        .call(
            "eval_in_session",
            json!({"sessionId": id, "code": "1 + 1", "timeoutMs": 5000}),
        )
        .await;
    assert_eq!(evaluated["sessionId"], json!(id));
    assert_eq!(evaluated["result"], json!(42));

    let refused = fixture
        .refuse(
            "call_rpc",
            json!({"sessionId": id, "method": "ping", "args": 5}),
        )
        .await;
    assert_eq!(refused["code"], json!("params_invalid"), "{refused}");

    fixture.call("stop_session", json!({"sessionId": id})).await;

    // A CLI-run session has no RPC surface, and the refusal says why rather than
    // timing out on a channel that does not exist.
    let cli = Fixture::with_cli(false).await;
    let cli_id = cli_session(&cli, "4242").await;

    for (name, arguments) in [
        ("call_rpc", json!({"sessionId": cli_id, "method": "ping"})),
        (
            "eval_in_session",
            json!({"sessionId": cli_id, "code": "1 + 1"}),
        ),
    ] {
        let refusal = cli.refuse(name, arguments).await;
        assert_eq!(refusal["code"], json!("internal"), "{name}: {refusal}");
        assert!(
            refusal["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("CLI runner"),
            "{name} must name the runner: {refusal}"
        );
    }
}

#[tokio::test]
async fn a_second_agent_is_refused_unless_forced_and_the_force_warns() {
    let fixture = Fixture::bridged(false).await;

    let saved = fixture
        .call(
            "save_local_script",
            json!({"name": "Probe", "source": "console.log('probe');"}),
        )
        .await;
    let script_id = saved["script"]["id"]
        .as_str()
        .expect("a saved script id")
        .to_owned();

    let first = fixture
        .call(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "package",
                "target": "com.example.app",
                "scriptId": script_id,
                "checkServerReady": false,
                "waitForReadyMs": 5000,
            }),
        )
        .await;
    let id = first["sessionId"]
        .as_str()
        .expect("a session id")
        .to_owned();
    assert_eq!(
        first["session"]["scriptId"],
        json!(script_id),
        "a session started from the library names its script"
    );

    let refused = fixture
        .refuse(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "package",
                "target": "com.example.app",
                "scriptSource": "console.log('again');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
            }),
        )
        .await;
    assert_eq!(refused["code"], json!("params_invalid"), "{refused}");
    let message = refused["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&id),
        "the refusal names the live session: {message}"
    );
    let detail = refused["detail"].as_str().unwrap_or_default();
    for hint in [
        "call_rpc",
        "eval_in_session",
        "restart_session",
        "stop_session",
    ] {
        assert!(
            detail.contains(hint),
            "the refusal recommends {hint}: {detail}"
        );
    }
    assert!(detail.contains("force"), "{detail}");

    let forced = fixture
        .call(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "package",
                "target": "com.example.app",
                "scriptSource": "console.log('again');",
                "checkServerReady": false,
                "waitForReadyMs": 5000,
                "force": true,
            }),
        )
        .await;
    assert_eq!(
        forced["warnings"][0]["kind"],
        json!("duplicate-agent"),
        "{forced}"
    );
    assert!(
        forced["warnings"][0]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Java hooks"),
        "the warning explains the consequence: {forced}"
    );

    for session in [
        id,
        forced["sessionId"].as_str().unwrap_or_default().to_owned(),
    ] {
        fixture
            .call("stop_session", json!({"sessionId": session}))
            .await;
    }

    // A hub template id names the script too, so the session tab can link back.
    let from_hub = fixture
        .call(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "pid",
                "target": "9001",
                "hubTemplateId": "connection-probe",
                "checkServerReady": false,
                "waitForReadyMs": 5000,
            }),
        )
        .await;
    assert_eq!(from_hub["session"]["scriptId"], json!("connection-probe"));
    assert_eq!(from_hub["session"]["scriptName"], json!("Connection probe"));
    fixture
        .call("stop_session", json!({"sessionId": from_hub["sessionId"]}))
        .await;
}

#[tokio::test]
async fn a_failed_attach_comes_back_with_redacted_crash_evidence() {
    let fixture = Fixture::configured(false, |platform| {
        let _ = platform.write_executable("bin", "python3");
        let _ = platform.set_command_script("python3", BRIDGE_ATTACH_FAIL);
    })
    .await;
    fixture.diagnostics.register_secret("hunter2-secret");
    fixture.executor().reply(
        "shell logcat -d -b crash",
        Reply::ok(
            "FATAL EXCEPTION: hunter2-secret leaked\n  at com.example.app.Main.run(Main.java:7)\n",
        ),
    );

    let refused = fixture
        .refuse(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "package",
                "target": "com.example.app",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 5000,
            }),
        )
        .await;

    assert_eq!(refused["code"], json!("target_not_found"), "{refused}");
    assert!(
        refused["sessionId"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "a failed attach still names its session: {refused}"
    );
    let evidence = &refused["crashEvidence"];
    assert!(evidence.is_object(), "evidence is collected: {refused}");
    assert!(
        evidence["summary"]
            .as_str()
            .unwrap_or_default()
            .starts_with("Collected"),
        "the evidence explains itself: {refused}"
    );
    let first = evidence["crashLogcat"][0]
        .as_str()
        .expect("the crash buffer is retained");
    assert!(first.contains("FATAL EXCEPTION"), "{first}");
    assert!(
        !first.contains("hunter2-secret"),
        "every collected line is redacted: {first}"
    );
    assert_eq!(evidence["serial"], json!(DEVICE_SERIAL));

    // With collection switched off the failure carries no device read at all.
    let calm = Fixture::configured(false, |platform| {
        let _ = platform.write_executable("bin", "python3");
        let _ = platform.set_command_script("python3", BRIDGE_ATTACH_FAIL);
    })
    .await;
    let plain = calm
        .refuse(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "package",
                "target": "com.example.app",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 5000,
                "collectCrashOnFailure": false,
            }),
        )
        .await;
    assert!(plain.get("crashEvidence").is_none(), "{plain}");
    assert!(
        !calm.executor().saw("logcat"),
        "{:?}",
        calm.executor().calls()
    );

    // The evidence also travels onto the session, so list_sessions shows it.
    let listed = fixture.call("list_sessions", json!({})).await;
    assert!(
        listed["sessions"][0]["crashEvidence"].is_object(),
        "the session keeps its evidence: {listed}"
    );
    assert_eq!(listed["sessions"][0]["state"], json!("failed"));
}

#[tokio::test]
async fn restart_session_merges_values_and_accepts_a_script_override() {
    let fixture = Fixture::bridged(false).await;

    let started = fixture
        .call(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "pid",
                "target": "4242",
                "scriptSource": TWO_PARAMS,
                "values": {"pkg": "com.a", "needle": "B"},
                "checkServerReady": false,
                "waitForReadyMs": 5000,
            }),
        )
        .await;
    let id = started["sessionId"]
        .as_str()
        .expect("a session id")
        .to_owned();
    assert_eq!(started["session"]["values"]["pkg"], json!("com.a"));

    let merged = fixture
        .call(
            "restart_session",
            json!({"sessionId": id, "values": {"pkg": "com.b"}, "waitForReadyMs": 5000}),
        )
        .await;
    assert_eq!(merged["previousSessionId"], json!(id));
    let merged_id = merged["sessionId"]
        .as_str()
        .expect("a restarted session id")
        .to_owned();
    assert_ne!(merged_id, id, "a restart starts a new session");
    assert_eq!(merged["session"]["values"]["pkg"], json!("com.b"));
    assert_eq!(
        merged["session"]["values"]["needle"],
        json!("B"),
        "mergeValues defaults to true, so the other value survives"
    );

    let replaced = fixture
        .call(
            "restart_session",
            json!({
                "sessionId": merged_id,
                "values": {"pkg": "x", "needle": "y"},
                "mergeValues": false,
                "waitForReadyMs": 5000,
            }),
        )
        .await;
    assert_eq!(replaced["session"]["values"]["pkg"], json!("x"));
    assert_eq!(replaced["session"]["values"]["needle"], json!("y"));

    let overridden = fixture
        .call(
            "restart_session",
            json!({
                "sessionId": replaced["sessionId"],
                "scriptSource": "console.log('plain');",
                "scriptName": "plain",
                "waitForReadyMs": 5000,
            }),
        )
        .await;
    assert_eq!(overridden["session"]["scriptName"], json!("plain"));
    assert_eq!(overridden["session"]["runner"], json!("bridge"));

    fixture
        .call(
            "stop_session",
            json!({"sessionId": overridden["sessionId"]}),
        )
        .await;
}

#[tokio::test]
async fn start_session_passes_env_and_extra_args_to_the_engine() {
    let fixture = Fixture::with_cli(false).await;

    let collected = fixture
        .call(
            "run_and_collect_logs",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "pid",
                "target": "4242",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
                "waitMs": 10000,
                "env": {"MCP_TEST_ENV": "hello"},
                "extraArgs": ["--runtime=qjs"],
            }),
        )
        .await;

    let messages: Vec<&str> = collected["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .collect();
    assert!(
        messages.contains(&"env=hello"),
        "env overrides reach the child: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|line| line.starts_with("argv=") && line.contains("--runtime=qjs")),
        "extra CLI args reach the child: {messages:?}"
    );
}

#[tokio::test]
async fn run_and_collect_logs_attaches_evidence_when_the_session_fails() {
    let fixture = Fixture::configured(false, |platform| {
        let _ = platform.write_executable("bin", "python3");
        let _ = platform.set_command_script("python3", BRIDGE_ATTACH_FAIL);
    })
    .await;
    fixture.executor().reply(
        "shell logcat -d -b crash",
        Reply::ok(
            "FATAL EXCEPTION: surfaceflinger died
",
        ),
    );

    let collected = fixture
        .call(
            "run_and_collect_logs",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "package",
                "target": "com.example.app",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
                "waitMs": 5000,
            }),
        )
        .await;

    assert_eq!(
        collected["session"]["state"],
        json!("failed"),
        "{collected}"
    );
    assert_eq!(
        collected["crashEvidence"]["crashLogcat"][0],
        json!("FATAL EXCEPTION: surfaceflinger died"),
        "{collected}"
    );
    assert_eq!(
        collected["session"]["crashEvidence"]["crashLogcat"][0],
        json!("FATAL EXCEPTION: surfaceflinger died"),
        "the evidence also travels on the session: {collected}"
    );
    assert_eq!(collected["timedOut"], json!(false));

    // The same failure with collection switched off sends no device read.
    let calm = Fixture::configured(false, |platform| {
        let _ = platform.write_executable("bin", "python3");
        let _ = platform.set_command_script("python3", BRIDGE_ATTACH_FAIL);
    })
    .await;
    let plain = calm
        .call(
            "run_and_collect_logs",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "package",
                "target": "com.example.app",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
                "waitMs": 5000,
                "collectCrashOnFailure": false,
            }),
        )
        .await;
    assert!(plain.get("crashEvidence").is_none(), "{plain}");
    assert!(
        !calm.executor().saw("logcat"),
        "{:?}",
        calm.executor().calls()
    );
}

#[tokio::test]
async fn read_session_logs_filters_deduplicates_and_aggregates() {
    let fixture = Fixture::with_cli(false).await;

    let collected = fixture
        .call(
            "run_and_collect_logs",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "pid",
                "target": "4242",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
                "waitMs": 10000,
                "maxLines": 200,
            }),
        )
        .await;
    assert_eq!(collected["timedOut"], json!(false), "{collected}");
    assert!(
        collected.get("logs").is_none(),
        "the log key is `entries` in both readers: {collected}"
    );
    let entries = collected["entries"].as_array().expect("entries");
    assert!(
        entries.len() >= 8,
        "the stub prints its transcript: {collected}"
    );

    let id = collected["sessionId"]
        .as_str()
        .expect("a session id")
        .to_owned();
    let next_seq = collected["nextSeq"].as_u64().expect("a cursor");

    let default = fixture
        .call("read_session_logs", json!({"sessionId": id}))
        .await;
    let default_matched = default["matched"].as_u64().expect("a count");
    assert_eq!(
        default["entries"].as_array().map(Vec::len),
        Some(usize::try_from(default_matched).expect("a small count")),
        "every match is returned when it fits: {default}"
    );
    assert_eq!(default["nextSeq"].as_u64(), Some(next_seq));
    assert!(
        default["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .all(|entry| entry["message"] != json!("____")),
        "banner lines are excluded by default: {default}"
    );

    let with_meta = fixture
        .call(
            "read_session_logs",
            json!({"sessionId": id, "includeMeta": true}),
        )
        .await;
    assert_eq!(
        with_meta["matched"].as_u64(),
        Some(default_matched + 2),
        "the two CLI banner lines are the difference: {with_meta}"
    );

    let stderr = fixture
        .call(
            "read_session_logs",
            json!({"sessionId": id, "stream": "stderr"}),
        )
        .await;
    assert_eq!(stderr["matched"], json!(1), "{stderr}");
    assert!(stderr["entries"][0]["message"]
        .as_str()
        .unwrap_or_default()
        .contains("warn on stderr"));

    let tagged = fixture
        .call(
            "read_session_logs",
            json!({"sessionId": id, "regex": "^\\[TAG\\]"}),
        )
        .await;
    assert_eq!(tagged["matched"], json!(2), "{tagged}");

    let excluded = fixture
        .call(
            "read_session_logs",
            json!({"sessionId": id, "excludeRegex": "mode=fast"}),
        )
        .await;
    assert_eq!(
        excluded["matched"].as_u64(),
        Some(default_matched - 1),
        "{excluded}"
    );

    let deduped = fixture
        .call(
            "read_session_logs",
            json!({"sessionId": id, "dedupe": true}),
        )
        .await;
    assert_eq!(
        deduped["matched"],
        json!(default_matched),
        "a filter never changes the match count: {deduped}"
    );
    assert_eq!(
        deduped["entries"].as_array().map(Vec::len),
        Some(usize::try_from(default_matched - 1).expect("a small count")),
        "the two identical lines collapse into one: {deduped}"
    );
    let repeated = deduped["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["message"] == json!("dup line"))
        .expect("the duplicated line is kept");
    assert_eq!(repeated["repeatCount"], json!(2), "{repeated}");

    let aggregated = fixture
        .call(
            "read_session_logs",
            json!({"sessionId": id, "aggregate": true}),
        )
        .await;
    let groups = aggregated["aggregated"].as_array().expect("groups");
    assert_eq!(
        groups[0]["key"],
        json!("stdout"),
        "the loudest group is first, and untagged stdout lines share the pipe as their key: {aggregated}"
    );
    assert_eq!(groups[0]["count"], json!(6));
    let tagged_group = groups
        .iter()
        .find(|group| group["key"] == json!("TAG"))
        .expect("the [tag] prefix is a key");
    assert_eq!(tagged_group["count"], json!(2));
    let boot = groups
        .iter()
        .find(|group| group["key"] == json!("boot"))
        .expect("the kind= token is a key");
    assert_eq!(boot["count"], json!(2));
    assert!(
        boot["sample"]
            .as_str()
            .unwrap_or_default()
            .contains("mode="),
        "{boot}"
    );
    assert!(groups[0]["firstAt"].is_string(), "{aggregated}");
    let counts: Vec<u64> = groups
        .iter()
        .map(|group| group["count"].as_u64().expect("a count"))
        .collect();
    let mut sorted = counts.clone();
    sorted.sort_unstable_by(|left, right| right.cmp(left));
    assert_eq!(counts, sorted, "groups are sorted by count: {aggregated}");

    // The cursor is exact: asking again with it finds nothing new.
    let after = fixture
        .call(
            "read_session_logs",
            json!({"sessionId": id, "sinceSeq": next_seq}),
        )
        .await;
    assert_eq!(after["matched"], json!(0), "{after}");

    // `minMatches` is resolved against what is already retained, so a waiting
    // reader returns at once when the session is gone.
    let minimum = fixture
        .call(
            "read_session_logs",
            json!({"sessionId": id, "minMatches": 3, "waitMs": 3000}),
        )
        .await;
    assert!(
        minimum["matched"].as_u64().unwrap_or_default() >= 3,
        "{minimum}"
    );

    let begun = Instant::now();
    let invalid = fixture
        .refuse(
            "read_session_logs",
            json!({"sessionId": id, "regex": "(", "waitMs": 60000}),
        )
        .await;
    assert_eq!(invalid["code"], json!("params_invalid"), "{invalid}");
    assert!(invalid["message"]
        .as_str()
        .unwrap_or_default()
        .contains("regex"));
    assert!(
        begun.elapsed() < Duration::from_secs(5),
        "an invalid pattern is refused before any wait"
    );

    let stream = fixture
        .refuse(
            "read_session_logs",
            json!({"sessionId": id, "stream": "logs"}),
        )
        .await;
    assert_eq!(stream["code"], json!("params_invalid"), "{stream}");
}

#[tokio::test]
async fn run_and_collect_logs_collapses_duplicates_bounds_its_wait_and_aggregates() {
    let fixture = Fixture::with_cli(false).await;

    let collected = fixture
        .call(
            "run_and_collect_logs",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "pid",
                "target": "4242",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
                "waitMs": 999999,
                "dedupe": true,
                "aggregate": true,
            }),
        )
        .await;

    assert_eq!(
        collected["waitMs"],
        json!(120000),
        "the wait budget is bounded: {collected}"
    );
    assert_eq!(collected["timedOut"], json!(false));
    let repeated = collected["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["message"] == json!("dup line"))
        .expect("the duplicate is kept once");
    assert_eq!(repeated["repeatCount"], json!(2));
    assert!(
        collected["aggregated"]
            .as_array()
            .is_some_and(|groups| groups.iter().any(|group| group["key"] == json!("TAG"))),
        "{collected}"
    );
    assert!(collected["nextSeq"].as_u64().unwrap_or_default() > 0);
    assert_eq!(
        collected["returned"],
        json!(collected["entries"].as_array().map(Vec::len).unwrap_or(0))
    );
}

#[tokio::test]
async fn list_sessions_filters_by_serial_state_target_and_activity() {
    let fixture = Fixture::with_cli(false).await;
    let first = cli_session(&fixture, "4242").await;
    let second = cli_session(&fixture, "4321").await;

    // Let the transcript stubs finish, so the states are terminal and the
    // filters are decided against something stable.
    for id in [&first, &second] {
        fixture
            .call(
                "read_session_logs",
                json!({"sessionId": id, "waitMs": 5000}),
            )
            .await;
    }

    let all = fixture.call("list_sessions", json!({})).await;
    assert_eq!(all["count"], json!(2), "{all}");

    let by_serial = fixture
        .call("list_sessions", json!({"serial": DEVICE_SERIAL}))
        .await;
    assert_eq!(by_serial["count"], json!(2));
    let missing = fixture
        .call("list_sessions", json!({"serial": "nope"}))
        .await;
    assert_eq!(missing["count"], json!(0));

    let by_target = fixture.call("list_sessions", json!({"target": "4"})).await;
    assert_eq!(
        by_target["count"],
        json!(2),
        "a substring match: {by_target}"
    );
    let by_exact_target = fixture
        .call("list_sessions", json!({"target": "4242"}))
        .await;
    assert_eq!(by_exact_target["count"], json!(1), "{by_exact_target}");
    assert_eq!(by_exact_target["sessions"][0]["sessionId"], json!(first));
    let by_case = fixture
        .call("list_sessions", json!({"target": "4321"}))
        .await;
    assert_eq!(by_case["sessions"][0]["sessionId"], json!(second));

    let finished = fixture
        .call("list_sessions", json!({"state": "exited"}))
        .await;
    assert_eq!(finished["count"], json!(2), "{finished}");

    let active = fixture
        .call("list_sessions", json!({"activeOnly": true}))
        .await;
    assert_eq!(active["count"], json!(0), "{active}");

    let invalid = fixture
        .refuse("list_sessions", json!({"state": "dead"}))
        .await;
    assert_eq!(invalid["code"], json!("params_invalid"), "{invalid}");
    assert!(invalid["message"]
        .as_str()
        .unwrap_or_default()
        .contains("starting"));
}

#[tokio::test]
async fn collect_crash_evidence_redacts_every_collected_line() {
    let fixture = Fixture::start(false).await;
    fixture.diagnostics.register_secret("hunter2-secret");
    fixture
        .executor()
        .reply(
            "shell logcat -d -b crash",
            Reply::ok(
                "FATAL EXCEPTION: hunter2-secret leaked\n  at com.example.app.Main.run(Main.java:7)\n",
            ),
        )
        .reply(
            "shell logcat -d -t 120",
            Reply::ok("DEBUG: hunter2-secret signal 11\n"),
        )
        .reply("dumpsys dropbox", Reply::ok("data_app_native_crash\n"));

    let evidence = fixture
        .call(
            "collect_crash_evidence",
            json!({"serial": DEVICE_SERIAL, "package": "com.example.app"}),
        )
        .await;

    assert_eq!(evidence["serial"], json!(DEVICE_SERIAL));
    assert_eq!(evidence["package"], json!("com.example.app"));
    assert_eq!(
        evidence["crashLogcat"][0],
        json!("FATAL EXCEPTION: <DEVICE_SERIAL> leaked"),
        "the registered secret is replaced: {evidence}"
    );
    assert_eq!(
        evidence["runtimeLogcat"][0],
        json!("DEBUG: <DEVICE_SERIAL> signal 11")
    );
    assert!(evidence["summary"]
        .as_str()
        .is_some_and(|summary| summary.contains("Collected")));

    let serialised = evidence.to_string();
    assert!(
        !serialised.contains("hunter2-secret"),
        "no collected line may leak the secret: {serialised}"
    );

    let blank = fixture
        .refuse("collect_crash_evidence", json!({"serial": "  "}))
        .await;
    assert_eq!(blank["code"], json!("params_invalid"), "{blank}");
}

#[tokio::test]
async fn inspect_apk_protections_reports_the_packer_and_refuses_an_unsafe_name() {
    let fixture = Fixture::start(false).await;
    fixture
        .executor()
        .reply(
            "shell pm path",
            Reply::ok("package:/data/app/~~a==/com.example.app-1==/base.apk\n"),
        )
        .reply(
            "unzip -l",
            Reply::ok("Archive: base.apk\nlib/arm64-v8a/libjiagu.so\nclasses.dex\n"),
        );

    let report = fixture
        .call(
            "inspect_apk_protections",
            json!({"serial": DEVICE_SERIAL, "package": "com.example.app"}),
        )
        .await;
    assert_eq!(report["package"], json!("com.example.app"));
    assert_eq!(report["protections"][0]["vendor"], json!("360 Jiagu"));
    assert_eq!(report["safeToHookAppClasses"], json!(false));
    assert!(report["summary"]
        .as_str()
        .unwrap_or_default()
        .contains("360 Jiagu"));

    let refused = fixture
        .refuse(
            "inspect_apk_protections",
            json!({"serial": DEVICE_SERIAL, "package": "com.example; reboot"}),
        )
        .await;
    assert_eq!(refused["code"], json!("params_invalid"), "{refused}");
}

#[tokio::test]
async fn the_diagnostic_operation_schema_lists_every_allowlisted_id() {
    let fixture = Fixture::start(false).await;
    let catalog = fixture.rpc("tools/list", json!({})).await;
    let tool = catalog["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|tool| tool["name"] == json!("run_diagnostic_operation"))
        .expect("the tool is advertised");

    let published: Vec<&str> = tool["inputSchema"]["properties"]["operationId"]["enum"]
        .as_array()
        .expect("an enum")
        .iter()
        .map(|value| value.as_str().expect("a string id"))
        .collect();
    let expected: Vec<&str> = OperationId::ALL.iter().map(|id| id.as_str()).collect();
    assert_eq!(published, expected);
    assert_eq!(published.len(), 18);

    let description = tool["description"].as_str().unwrap_or_default();
    assert!(description.contains("device-abi"), "{description}");
    assert!(description.contains("frida-smoke-usb"), "{description}");

    let unknown = fixture
        .refuse(
            "run_diagnostic_operation",
            json!({"operationId": "nonsense", "serial": DEVICE_SERIAL}),
        )
        .await;
    assert_eq!(unknown["code"], json!("params_invalid"), "{unknown}");
}

#[tokio::test]
async fn read_app_logs_filters_by_source_session_and_query() {
    let fixture = Fixture::start(false).await;
    let logs = fixture.diagnostics.logs();
    logs.push(LogLevel::Info, "adb", "adb probe finished");
    logs.push(LogLevel::Info, "frida:s-test", "session s-test attached");
    logs.push(LogLevel::Info, "storage", "profile s-test saved");
    logs.push(LogLevel::Warn, "mcp", "mcp listener started");

    let by_source = fixture
        .call("read_app_logs", json!({"source": "adb"}))
        .await;
    assert_eq!(by_source["matched"], json!(1), "{by_source}");
    assert_eq!(
        by_source["entries"][0]["message"],
        json!("adb probe finished")
    );

    let by_session = fixture
        .call("read_app_logs", json!({"sessionId": "s-test"}))
        .await;
    assert_eq!(by_session["matched"], json!(2), "{by_session}");
    for entry in by_session["entries"].as_array().expect("entries") {
        let mentioned = entry["source"] == json!("frida:s-test")
            || entry["message"]
                .as_str()
                .unwrap_or_default()
                .contains("s-test");
        assert!(mentioned, "{entry}");
    }

    let by_query = fixture
        .call("read_app_logs", json!({"query": "PROBE"}))
        .await;
    assert_eq!(
        by_query["matched"],
        json!(1),
        "the query is case-insensitive"
    );
    assert!(by_query["nextSeq"].as_u64().unwrap_or_default() > 0);
}

#[tokio::test]
async fn preflight_carries_the_pinned_target_version_into_its_advisories() {
    let fixture = Fixture::configured(false, |platform| {
        platform.set_probe("frida", ProbeResponse::Ok("17.10.0".to_owned()));
    })
    .await;
    fixture
        .executor()
        .reply(
            "devices -l",
            Reply::ok(format!(
                "List of devices attached\n{DEVICE_SERIAL}\tdevice product:beyond1 model:SM_G973F device:beyond1 transport_id:3\n"
            )),
        )
        .reply("shell su -c 'id'", Reply::ok("uid=0(root) gid=0(root)\n"))
        .reply(
            "shell getprop ro.product.cpu.abilist",
            Reply::ok("arm64-v8a,armeabi-v7a\n"),
        )
        .reply("pidof frida-server", Reply::ok("4321\n"))
        .reply(
            "if [ -f '/data/local/tmp/frida-server' ]; then printf",
            Reply::ok("/data/local/tmp/frida-server"),
        )
        .reply("--version", Reply::ok("17.10.0"))
        .reply("shell ps -A", Reply::ok("USER PID PPID NAME\n"));

    let report = fixture
        .call("run_preflight", json!({"serial": DEVICE_SERIAL}))
        .await;

    assert_eq!(report["cliVersion"], json!("17.10.0"), "{report}");
    let drift = report["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .find(|warning| warning["id"] == json!("target-version-drift"))
        .expect("the drift advisory is populated from the injected pin");
    assert_eq!(drift["severity"], json!("info"));
    assert!(drift["message"]
        .as_str()
        .unwrap_or_default()
        .contains(crate::frida_target_version()));
}

#[tokio::test]
async fn profiles_are_listed_with_bounded_source_and_target_validity() {
    let fixture = Fixture::start(false).await;
    for (name, serial, target, kind, mode, source) in [
        (
            "Attached app",
            DEVICE_SERIAL,
            "com.example.app",
            "package",
            "attach",
            "console.log('a');",
        ),
        (
            "Dead pid",
            DEVICE_SERIAL,
            "4242",
            "pid",
            "attach",
            "console.log('b');",
        ),
        (
            "Gone device",
            "GONE123",
            "com.example.app",
            "package",
            "spawn",
            "console.log('c');",
        ),
    ] {
        fixture
            .call(
                "save_profile",
                json!({
                    "name": name,
                    "deviceSerial": serial,
                    "target": target,
                    "targetKind": kind,
                    "mode": mode,
                    "scriptSource": source,
                }),
            )
            .await;
    }

    let bounded = fixture.call("list_profiles", json!({})).await;
    assert_eq!(bounded["count"], json!(3), "{bounded}");
    for profile in bounded["profiles"].as_array().expect("profiles") {
        assert!(
            profile["scriptSource"]
                .as_str()
                .unwrap_or_default()
                .starts_with('['),
            "a listing replaces source with its size: {profile}"
        );
    }

    let with_source = fixture
        .call("list_profiles", json!({"includeSource": true}))
        .await;
    assert!(with_source["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .any(|profile| profile["scriptSource"] == json!("console.log('a');")));

    let one_device = fixture
        .call("list_profiles", json!({"serial": DEVICE_SERIAL}))
        .await;
    assert_eq!(one_device["count"], json!(2));

    fixture
        .executor()
        .reply(
            "devices -l",
            Reply::ok(format!(
                "List of devices attached\n{DEVICE_SERIAL}\tdevice product:beyond1 model:SM_G973F device:beyond1 transport_id:3\n"
            )),
        )
        .reply(
            "shell ps -A",
            Reply::ok(
                "USER PID PPID VSZ RSS WCHAN ADDR S NAME\n\
                 u0_a10 4321 700 2345678 98765 0 0 S com.example.app\n",
            ),
        )
        .reply(
            "pm list packages -f",
            Reply::ok("package:/data/app/~~a==/com.example.app-1==/base.apk=com.example.app\n"),
        );

    let checked = fixture
        .call("list_profiles", json!({"checkTargetValidity": true}))
        .await;
    let validity = |target: &str, serial: &str| {
        checked["profiles"]
            .as_array()
            .expect("profiles")
            .iter()
            .find(|profile| {
                profile["target"] == json!(target) && profile["deviceSerial"] == json!(serial)
            })
            .map(|profile| profile["targetValidity"].clone())
            .expect("every profile is annotated")
    };

    assert_eq!(
        validity("com.example.app", DEVICE_SERIAL)["valid"],
        json!(true)
    );
    let dead = validity("4242", DEVICE_SERIAL);
    assert_eq!(dead["valid"], json!(false));
    assert!(dead["reason"].as_str().unwrap_or_default().contains("4242"));
    let gone = validity("com.example.app", "GONE123");
    assert_eq!(gone["valid"], json!(false));
    assert!(gone["reason"]
        .as_str()
        .unwrap_or_default()
        .contains("no longer attached"));

    // One listing per concern, not one per profile: the same device answers once.
    assert_eq!(
        fixture.executor().count("devices -l"),
        1,
        "the device listing is reused: {:?}",
        fixture.executor().calls()
    );
    assert_eq!(fixture.executor().count("shell ps -A"), 1);
    assert_eq!(fixture.executor().count("pm list packages -f"), 1);
}

#[tokio::test]
async fn save_profile_refuses_variables_the_script_schema_rejects() {
    let fixture = Fixture::start(false).await;
    let saved = fixture
        .call(
            "save_local_script",
            json!({"name": "Counter", "source": NUMBER_PARAM}),
        )
        .await;
    let script_id = saved["script"]["id"]
        .as_str()
        .expect("a saved script id")
        .to_owned();

    let refused = fixture
        .refuse(
            "save_profile",
            json!({
                "name": "Bad",
                "deviceSerial": DEVICE_SERIAL,
                "target": "4242",
                "scriptId": script_id,
                "variables": {"count": "abc"},
            }),
        )
        .await;
    assert_eq!(refused["code"], json!("params_invalid"), "{refused}");
    assert_eq!(
        fixture.call("list_profiles", json!({})).await["count"],
        json!(0),
        "a refused profile is never written"
    );

    let accepted = fixture
        .call(
            "save_profile",
            json!({
                "name": "Good",
                "deviceSerial": DEVICE_SERIAL,
                "target": "4242",
                "scriptId": script_id,
                "variables": {"count": "3"},
            }),
        )
        .await;
    assert_eq!(accepted["profile"]["variables"]["count"], json!("3"));

    let inline = fixture
        .refuse(
            "save_profile",
            json!({
                "name": "Bad inline",
                "deviceSerial": DEVICE_SERIAL,
                "target": "4242",
                "scriptSource": NUMBER_PARAM,
                "variables": {"count": "many"},
            }),
        )
        .await;
    assert_eq!(inline["code"], json!("params_invalid"), "{inline}");
    assert!(inline["message"]
        .as_str()
        .unwrap_or_default()
        .contains("number"));
}

#[tokio::test]
async fn scripts_and_hub_templates_publish_their_safety_verdict() {
    let fixture = Fixture::start(false).await;

    let saved = fixture
        .call(
            "save_local_script",
            json!({"name": "Hook", "source": INVASIVE}),
        )
        .await;
    let safety = &saved["safety"];
    assert_ne!(safety["tier"], json!("safe"), "{saved}");
    assert!(
        safety["notes"]
            .as_array()
            .is_some_and(|notes| !notes.is_empty()),
        "{saved}"
    );

    let id = saved["script"]["id"].as_str().expect("an id");
    let read = fixture.call("get_local_script", json!({"id": id})).await;
    assert_eq!(read["safety"]["tier"], safety["tier"]);

    let benign = fixture
        .call(
            "save_local_script",
            json!({"name": "Benign", "source": "console.log('hi');"}),
        )
        .await;
    assert_eq!(benign["safety"]["tier"], json!("safe"), "{benign}");

    let hub = fixture.call("list_hub_templates", json!({})).await;
    let templates = hub["templates"].as_array().expect("templates");
    assert_eq!(templates.len(), 18, "the hub ships eighteen templates");
    let ids: Vec<&str> = templates
        .iter()
        .filter_map(|template| template["id"].as_str())
        .collect();
    assert!(ids.contains(&"jni-hook"), "{ids:?}");
    assert!(ids.contains(&"dlopen-hook"), "{ids:?}");
    for template in templates {
        let tier = template["safetyTier"]
            .as_str()
            .unwrap_or_else(|| panic!("every template reports a tier: {template}"));
        assert!(
            ["safe", "moderate", "high-noise", "invasive"].contains(&tier),
            "{template}"
        );
        assert!(
            template["safetyNotes"]
                .as_str()
                .is_some_and(|notes| !notes.is_empty()),
            "{template}"
        );
    }

    let catalog = fixture.rpc("tools/list", json!({})).await;
    let description = catalog["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|tool| tool["name"] == json!("list_hub_templates"))
        .and_then(|tool| tool["description"].as_str())
        .expect("the hub tool is advertised")
        .to_owned();
    assert!(description.contains("safetyTier"), "{description}");
    assert!(description.contains("safetyNotes"), "{description}");
}

#[tokio::test]
async fn the_remote_connection_token_is_redacted_round_tripped_and_clearable() {
    let fixture = Fixture::start(false).await;

    let saved = fixture
        .tool(
            "update_settings",
            json!({"connection": {
                "mode": "remote",
                "remoteHost": "127.0.0.1:7891",
                "token": "remote-s3cret",
            }}),
        )
        .await;
    assert_eq!(saved["isError"], json!(false), "{saved}");
    let connection = &saved["structuredContent"]["settings"]["connection"];
    assert_eq!(connection["mode"], json!("remote"));
    assert_eq!(connection["remoteHost"], json!("127.0.0.1:7891"));
    assert_eq!(
        connection["token"],
        json!(crate::core::mcp::tools::REDACTED_TOKEN),
        "the remote token is a secret in every tool response"
    );

    // A client that echoes the redacted payload back must not overwrite the
    // token with the marker.
    let echoed = fixture
        .tool("update_settings", json!({"connection": connection.clone()}))
        .await;
    assert_eq!(echoed["isError"], json!(false), "{echoed}");
    let after_echo = fixture.tool("get_settings", json!({})).await;
    assert_eq!(
        after_echo["structuredContent"]["connection"]["token"],
        json!(crate::core::mcp::tools::REDACTED_TOKEN),
        "a token in force is still configured after a redacted round-trip"
    );

    // An explicit empty string is how a caller clears it.
    let cleared = fixture
        .tool("update_settings", json!({"connection": {"token": ""}}))
        .await;
    assert_eq!(cleared["isError"], json!(false), "{cleared}");
    let after_clear = fixture.tool("get_settings", json!({})).await;
    assert_eq!(
        after_clear["structuredContent"]["connection"]["token"],
        json!(""),
        "an empty token reports as empty, so a caller can tell it is unset"
    );
    assert_eq!(
        after_clear["structuredContent"]["connection"]["mode"],
        json!("remote"),
        "clearing the token does not change the mode"
    );

    let status = fixture.tool("get_workbench_status", json!({})).await;
    assert_eq!(
        status["structuredContent"]["settings"]["connectionMode"],
        json!("remote")
    );

    // The schema advertises the block, so a client that validates its payload
    // against it does not have to guess that `connection` is accepted.
    let catalog = fixture.rpc("tools/list", json!({})).await;
    let schema = catalog["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|tool| tool["name"] == json!("update_settings"))
        .and_then(|tool| tool.get("inputSchema"))
        .expect("update_settings is advertised");
    assert_eq!(
        schema["properties"]["connection"]["properties"]["mode"]["enum"],
        json!(["usb", "remote", "gadget"])
    );
    assert!(schema["properties"]["connection"]["properties"]["token"].is_object());
}

/// A fixture whose `frida-ps` resolves and whose `frida` CLI is the transcript
/// stub, so a remote call has the two programs it actually needs.
async fn remote_fixture() -> Fixture {
    let stub = super::cli_stub();
    let fixture = Fixture::configured(false, move |platform| {
        let _ = platform.write_executable("bin", "frida-ps");
        platform.set_probe(
            "frida-ps",
            ProbeResponse::Ok(crate::core::adb::test_support::FRIDA_VERSION.to_owned()),
        );
        let _ = platform.set_command_script("frida", &stub);
    })
    .await;
    fixture.executor.reply(
        "frida-ps -H 127.0.0.1:7891",
        Reply::ok("  PID  Name\n-----  ----\n 4242  com.example.app\n"),
    );
    fixture
}

#[tokio::test]
async fn remote_mode_tools_work_without_a_serial_and_keep_the_token_secret() {
    let fixture = remote_fixture().await;

    // With neither a serial nor an endpoint there is nothing to ask.
    let refused = fixture
        .refuse("list_processes", json!({"token": "tok-remote"}))
        .await;
    assert_eq!(
        refused["code"],
        json!("params_invalid"),
        "a token alone names no endpoint: {refused}"
    );

    let processes = fixture
        .call(
            "list_processes",
            json!({"remoteHost": "127.0.0.1:7891", "token": "tok-remote"}),
        )
        .await;
    assert_eq!(processes["ok"], json!(true), "{processes}");
    assert_eq!(processes["serial"], json!("remote:127.0.0.1:7891"));
    assert_eq!(processes["remoteHost"], json!("127.0.0.1:7891"));
    assert_eq!(processes["total"], json!(1), "{processes}");
    assert_eq!(processes["processes"][0]["pid"], json!(4242));

    let call = fixture
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("frida-ps"))
        .expect("frida-ps was asked");
    assert!(call.contains("-H 127.0.0.1:7891"), "{call}");
    assert!(call.contains("--token tok-remote"), "{call}");
    assert!(
        fixture
            .diagnostics
            .logs()
            .secrets()
            .iter()
            .any(|secret| secret == "tok-remote"),
        "the token is registered with the log ring before it is used"
    );

    let report = fixture
        .call(
            "run_preflight",
            json!({"remoteHost": "127.0.0.1:7891", "token": "tok-remote"}),
        )
        .await;
    assert_eq!(report["ok"], json!(true), "{report}");
    assert_eq!(report["deviceSerial"], json!("remote:127.0.0.1:7891"));
    assert_eq!(
        report["checks"].as_array().map(Vec::len),
        Some(7),
        "a remote run reports the same seven checks: {report}"
    );

    // The schemas advertise the endpoint, so an agent sees that `serial` is not
    // required in remote mode.
    let catalog = fixture.rpc("tools/list", json!({})).await;
    for name in [
        "list_processes",
        "get_server_status",
        "run_preflight",
        "start_session",
    ] {
        let schema = catalog["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .find(|tool| tool["name"] == json!(name))
            .and_then(|tool| tool.get("inputSchema"))
            .unwrap_or_else(|| panic!("{name} is advertised"));
        assert!(
            schema["properties"]["remoteHost"].is_object()
                && schema["properties"]["token"].is_object(),
            "{name} advertises remoteHost and token: {schema}"
        );
        assert!(
            schema["required"]
                .as_array()
                .is_none_or(|required| !required.contains(&json!("serial"))),
            "{name} does not require a serial: {schema}"
        );
    }
}

#[tokio::test]
async fn a_saved_remote_connection_answers_without_repeating_the_endpoint() {
    let fixture = remote_fixture().await;
    let saved = fixture
        .tool(
            "update_settings",
            json!({"connection": {
                "mode": "remote",
                "remoteHost": "127.0.0.1:7891",
                "token": "saved-tok",
            }}),
        )
        .await;
    assert_eq!(saved["isError"], json!(false), "{saved}");

    let status = fixture.call("get_server_status", json!({})).await;
    assert_eq!(status["ok"], json!(true), "{status}");
    assert_eq!(status["path"], json!("remote://127.0.0.1:7891"));
    assert_eq!(status["state"], json!("running"));

    let started = fixture
        .call(
            "start_session",
            json!({
                "mode": "attach",
                "targetKind": "pid",
                "target": "4242",
                "scriptSource": "console.log('hi');",
                "waitForReadyMs": 0,
            }),
        )
        .await;
    assert_eq!(started["ok"], json!(true), "{started}");
    assert_eq!(
        started["session"]["serial"],
        json!("remote:127.0.0.1:7891"),
        "a remote session is filed under its endpoint"
    );
    assert!(
        fixture
            .diagnostics
            .logs()
            .secrets()
            .iter()
            .any(|secret| secret == "saved-tok"),
        "the inherited token is registered as a secret too"
    );

    let call = fixture
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("frida-ps"))
        .expect("the remote server was asked");
    assert!(call.contains("--token saved-tok"), "{call}");
}

/// A `frida-ps -ai` listing with the CJK names a real iPhone reports.
const IOS_APPS: &str = " PID  Name             Identifier\n\
 ----  ---------------  --------------------------------------------\n\
  620  Chrome           com.google.chrome.ios\n\
  614  地图               com.apple.Maps\n\
  700  微信               com.tencent.xin\n";

/// The one process a `frida-gadget` endpoint exposes.
const GADGET_PROCESSES: &str = "     PID  Name\n    ----  ----\n     0  Gadget\n";

/// A fixture whose `frida-ps` resolves and whose `frida` CLI is the stub, so a
/// Gadget endpoint can be asked everything it actually answers.
async fn gadget_fixture() -> Fixture {
    let stub = super::cli_stub();
    Fixture::configured(false, move |platform| {
        let _ = platform.write_executable("bin", "frida-ps");
        platform.set_probe(
            "frida-ps",
            ProbeResponse::Ok(crate::state::test_support::FRIDA_VERSION.to_owned()),
        );
        let _ = platform.set_command_script("frida", &stub);
    })
    .await
}

#[tokio::test]
async fn gadget_mode_is_persisted_reported_and_answered_without_a_device() {
    let fixture = gadget_fixture().await;
    fixture
        .executor
        .reply("frida-ps", Reply::ok(GADGET_PROCESSES));

    let saved = fixture
        .tool("update_settings", json!({"connection": {"mode": "gadget"}}))
        .await;
    assert_eq!(saved["isError"], json!(false), "{saved}");
    assert_eq!(
        saved["structuredContent"]["settings"]["connection"]["mode"],
        json!("gadget")
    );

    let status = fixture.tool("get_workbench_status", json!({})).await;
    assert_eq!(
        status["structuredContent"]["settings"]["connectionMode"],
        json!("gadget"),
        "the status panel reports the saved Gadget mode"
    );

    let before = fixture.executor.calls().len();
    let server = fixture.call("get_server_status", json!({})).await;
    assert_eq!(server["ok"], json!(true), "{server}");
    assert_eq!(server["path"], json!("gadget://127.0.0.1:27042"));
    assert_eq!(server["state"], json!("running"));

    let report = fixture.call("run_preflight", json!({})).await;
    assert_eq!(report["ok"], json!(true), "{report}");
    assert_eq!(report["deviceSerial"], json!("gadget:127.0.0.1:27042"));
    assert_eq!(
        report["checks"].as_array().map(Vec::len),
        Some(7),
        "a Gadget run reports the same seven checks: {report}"
    );

    let new_calls = &fixture.executor.calls()[before..];
    assert!(
        new_calls.iter().any(|call| call.contains("frida-ps")),
        "the gadget was asked over Frida: {new_calls:?}"
    );
    assert!(
        new_calls.iter().all(|call| !call.contains("adb")),
        "a gadget needs no adb channel: {new_calls:?}"
    );

    // The catalog says so too, so a client that validates its payload does not
    // have to guess how a Gadget is addressed.
    let catalog = fixture.rpc("tools/list", json!({})).await;
    for name in [
        "list_apps",
        "get_server_status",
        "run_preflight",
        "start_session",
    ] {
        let schema = catalog["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .find(|tool| tool["name"] == json!(name))
            .and_then(|tool| tool.get("inputSchema"))
            .unwrap_or_else(|| panic!("{name} is advertised"));
        assert!(
            schema["properties"]["isGadget"].is_object(),
            "{name} advertises isGadget: {schema}"
        );
    }
}

#[tokio::test]
async fn a_remote_app_list_needs_no_serial_and_keeps_cjk_names() {
    let fixture = Fixture::configured(false, |platform| {
        let _ = platform.write_executable("bin", "frida-ps");
        platform.set_probe(
            "frida-ps",
            ProbeResponse::Ok(crate::state::test_support::FRIDA_VERSION.to_owned()),
        );
    })
    .await;
    fixture.executor.reply("frida-ps", Reply::ok(IOS_APPS));

    let apps = fixture
        .call(
            "list_apps",
            json!({
                "remoteHost": "127.0.0.1:7891",
                "token": "tok-ios",
                "includeSystem": true,
            }),
        )
        .await;

    assert_eq!(apps["ok"], json!(true), "{apps}");
    assert_eq!(apps["serial"], json!("remote:127.0.0.1:7891"));
    assert_eq!(apps["total"], json!(3), "{apps}");
    assert_eq!(
        apps["apps"].as_array().map(|rows| rows
            .iter()
            .map(|row| row["name"].clone())
            .collect::<Vec<_>>()),
        Some(vec![json!("Chrome"), json!("地图"), json!("微信")]),
        "a CJK display name is kept and a double-width one does not shift the id"
    );

    let call = fixture
        .executor
        .calls()
        .into_iter()
        .find(|call| call.contains("frida-ps"))
        .expect("frida-ps was asked");
    assert!(call.contains("-H 127.0.0.1:7891"), "{call}");
    assert!(call.contains("-ai"), "{call}");
    assert!(call.contains("--token tok-ios"), "{call}");
    assert!(
        !apps.to_string().contains("tok-ios"),
        "the token is never echoed: {apps}"
    );
}

#[tokio::test]
async fn a_gadget_session_omits_serial_and_target() {
    let fixture = Fixture::with_cli(false).await;
    let saved = fixture
        .tool("update_settings", json!({"connection": {"mode": "gadget"}}))
        .await;
    assert_eq!(saved["isError"], json!(false), "{saved}");

    let started = fixture
        .call(
            "start_session",
            json!({
                "mode": "attach",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
            }),
        )
        .await;

    assert_eq!(started["ok"], json!(true), "{started}");
    assert_eq!(
        started["session"]["serial"],
        json!("gadget:127.0.0.1:27042"),
        "a gadget session is filed under its endpoint"
    );
    assert_eq!(
        started["session"]["target"],
        json!("Gadget"),
        "the one process a gadget exposes is the default target"
    );
    assert_eq!(started["session"]["targetKind"], json!("name"));

    fixture
        .call("stop_session", json!({"sessionId": started["sessionId"]}))
        .await;
}

#[tokio::test]
async fn restart_session_can_move_a_session_onto_a_gadget() {
    let fixture = Fixture::with_cli(false).await;

    let started = fixture
        .call(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "name",
                "target": "demo",
                "scriptSource": "console.log('hi');",
                "checkServerReady": false,
                "waitForReadyMs": 0,
            }),
        )
        .await;
    assert_eq!(started["ok"], json!(true), "{started}");

    let restarted = fixture
        .call(
            "restart_session",
            json!({
                "sessionId": started["sessionId"],
                "isGadget": true,
                "waitForReadyMs": 0,
            }),
        )
        .await;
    assert_eq!(restarted["ok"], json!(true), "{restarted}");
    assert_eq!(
        restarted["session"]["target"],
        json!("demo"),
        "a restart keeps the process the session already targets"
    );

    let logs = fixture
        .call(
            "read_session_logs",
            json!({
                "sessionId": restarted["sessionId"],
                "query": "-H 127.0.0.1:27042",
                "waitMs": 5000,
            }),
        )
        .await;
    let messages = logs["entries"]
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry["message"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    assert!(
        messages.contains("-H 127.0.0.1:27042"),
        "the restart was moved onto the gadget endpoint: {messages}"
    );
}
